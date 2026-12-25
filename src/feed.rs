//! One source's view of the lead's workers, for the roster and `events`:
//! the model fed by that source's event stream, and the stream's health.
//!
//! The lead's own session is the first feed. A stream of any other feed that
//! ends is reconnected every [`RETRY_SECS`]; its workers stay as they were
//! last seen until then, so they are neither dropped nor taken for closed.

use std::collections::HashMap;
use std::process::Child;
use std::sync::mpsc::Sender;

use anyhow::Result;

use crate::events::{self, Event};
use crate::model::{Model, Row};
use crate::rex::Rex;
use crate::source::Source;

/// How long to wait between attempts to reconnect a lost source.
pub const RETRY_SECS: u64 = 5;

/// A message from a feed's event stream: the feed's index, the stream's
/// generation, and the event, or `None` when the stream ended.
pub type Message = (usize, u64, Option<Event>);

/// Starts a feed's event stream: called with the feed's index, its source and
/// the new stream's generation.
pub type Connect<'c> = dyn FnMut(usize, &Source, u64) -> Result<()> + 'c;

pub struct Feed<'a> {
    pub source: Source,
    pub rex: &'a dyn Rex,
    pub model: Model,
    /// Bumped on each connect, so a stopped stream's last messages are
    /// told apart from the new one's.
    pub generation: u64,
    /// Whether the event stream is up.
    pub live: bool,
    /// When to try to reconnect, in Unix seconds, while it is down.
    pub retry_at: u64,
}

impl<'a> Feed<'a> {
    pub fn new(source: Source, rex: &'a dyn Rex, model: Model) -> Self {
        Self {
            source,
            rex,
            model,
            generation: 0,
            live: false,
            retry_at: 0,
        }
    }

    /// Start a new event stream and read every block's records afresh, as
    /// changes while no stream ran were missed. Subscribes first, so nothing
    /// falls between them. On failure the next try is due in
    /// [`RETRY_SECS`].
    pub fn connect(&mut self, index: usize, connect: &mut Connect, now: u64) -> Result<()> {
        self.generation += 1;
        let res = connect(index, &self.source, self.generation)
            .and_then(|()| self.model.resync(self.rex, &self.source.session, now));
        self.live = res.is_ok();
        if res.is_err() {
            self.retry_at = now + RETRY_SECS;
        }
        res
    }

    /// Whether `generation` is the current stream's.
    pub fn current(&self, generation: u64) -> bool {
        self.live && generation == self.generation
    }

    /// The stream ended: try again in [`RETRY_SECS`], so a stream that
    /// keeps ending at once isn't restarted in a tight loop.
    pub fn lost(&mut self, now: u64) {
        self.live = false;
        self.retry_at = now + RETRY_SECS;
    }

    /// Whether the feed is done with: listed at least once, with no workers
    /// left. A source never reached may still have workers.
    pub fn done(&self, now: u64) -> bool {
        self.model.listed() && self.model.should_exit(now)
    }

    /// Take one message from the stream of generation `generation`: an
    /// event goes into the model, with a fresh listing when it needs one;
    /// the end of the stream marks the feed lost. Returns whether the stream
    /// ended. Messages from a stopped stream are ignored.
    pub fn take(&mut self, generation: u64, event: Option<Event>, now: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(event) = event else {
            self.lost(now);
            return true;
        };
        // A failed listing leaves the rows as they were; `retry` tries again.
        if self.model.apply(event, now).blocks {
            let _ = self.model.refresh(self.rex, &self.source.session, now);
        }
        false
    }

    /// Make the calls that failed again, once due: see [`Model::retry`]. A
    /// lost feed waits for its reconnect, which reads everything afresh.
    pub fn retry(&mut self, now: u64) {
        if self.live {
            let _ = self.model.retry(self.rex, &self.source.session, now);
        }
    }

    /// Whether a reconnect is due.
    pub fn due(&self, now: u64) -> bool {
        !self.live && now >= self.retry_at
    }

    /// The rows, marked with the source's name unless it is the lead's own
    /// session (the first feed).
    pub fn rows(&self, now: u64, home: bool) -> Vec<Row> {
        let mut rows = self.model.rows(now);
        if !home {
            for r in &mut rows {
                r.host = Some(self.source.name().to_owned());
            }
        }
        rows
    }
}

/// The real event streams, one `rex events` per feed, all sending to one
/// channel. A connect stops the feed's last stream first.
pub struct Streams<T: Send + 'static> {
    tx: Sender<T>,
    wrap: fn(Message) -> T,
    children: HashMap<usize, Child>,
}

impl<T: Send + 'static> Streams<T> {
    pub fn new(tx: Sender<T>, wrap: fn(Message) -> T) -> Self {
        Self {
            tx,
            wrap,
            children: HashMap::new(),
        }
    }

    pub fn connect(&mut self, index: usize, source: &Source, generation: u64) -> Result<()> {
        self.stop(index);
        let wrap = self.wrap;
        let child = events::spawn(&source.cli(), &source.session, self.tx.clone(), move |e| {
            wrap((index, generation, e))
        })?;
        self.children.insert(index, child);
        Ok(())
    }

    fn stop(&mut self, index: usize) {
        if let Some(mut child) = self.children.remove(&index) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl<T: Send + 'static> Drop for Streams<T> {
    fn drop(&mut self) {
        let all: Vec<usize> = self.children.keys().copied().collect();
        for index in all {
            self.stop(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rex::fake::Fake;

    fn feed(rex: &Fake) -> Feed<'_> {
        let mut feed = Feed::new(
            Source::parse("bert:session:away").unwrap(),
            rex,
            Model::new("block:lead".into(), None, 0),
        );
        feed.connect(1, &mut |_, _, _| Ok(()), 0).unwrap();
        feed
    }

    fn lists(rex: &Fake) -> usize {
        rex.params("session.list_blocks").len()
    }

    /// The lead's worker `block:w` turning up on the stream.
    fn tag(feed: &mut Feed, now: u64) {
        let meta = Event::Status {
            block: "block:w".into(),
            id: "meta".into(),
            record: crate::model::Record {
                app: "rexlead".into(),
                state: "idle".into(),
                msg: Some(r#"{"lead":"block:lead"}"#.into()),
                updated_at: None,
                pid: None,
            },
        };
        assert!(!feed.take(1, Some(meta), now));
    }

    #[test]
    fn a_structural_event_lists_the_blocks_again() {
        let rex = Fake::default();
        let mut feed = feed(&rex);
        assert_eq!(lists(&rex), 1);
        for event in [
            Event::BlockCreated("block:w".into(), None),
            Event::BlockChanged("block:w".into()),
            Event::ViewChanged,
        ] {
            assert!(!feed.take(1, Some(event), 0));
        }
        assert_eq!(lists(&rex), 4);
        // Other events don't; nor do those of a stopped stream.
        tag(&mut feed, 0);
        assert!(feed.model.holds("block:w", 3));
        assert!(!feed.take(0, Some(Event::BlockClosed("block:w".into(), None)), 0));
        assert!(feed.model.holds("block:w", 3));
        assert!(!feed.take(1, Some(Event::BlockClosed("block:w".into(), None)), 0));
        assert!(!feed.model.holds("block:w", 3));
        assert_eq!(lists(&rex), 4);
    }

    #[test]
    fn a_failed_listing_leaves_the_feed_live() {
        let rex = Fake::default();
        let mut feed = feed(&rex);
        tag(&mut feed, 3);
        let rows = feed.rows(3, true);
        assert_eq!(rows.len(), 1);
        rex.fail("session.list_blocks");
        assert!(!feed.take(1, Some(Event::BlockChanged("block:w".into())), 3));
        assert_eq!(lists(&rex), 2);
        assert_eq!(feed.rows(3, true), rows);
        assert!(feed.current(1));
        assert!(!feed.due(3));
    }

    /// Whether process `pid` is gone, reaped by its parent.
    fn gone(pid: u32) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        let alive = unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), 0) } == 0;
        !alive && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    #[test]
    fn stopping_a_stream_ends_its_process_and_dropping_ends_them_all() {
        let (tx, _rx) = std::sync::mpsc::channel::<Message>();
        let mut streams = Streams::new(tx, |m| m);
        let sleep = || {
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap()
        };
        // Into the streams at once, so a failed spawn leaves none running.
        let mut pids = Vec::new();
        for index in 0..2 {
            let child = sleep();
            pids.push(child.id());
            streams.children.insert(index, child);
        }
        let (pa, pb) = (pids[0], pids[1]);
        streams.stop(0);
        assert!(gone(pa));
        assert!(!gone(pb));
        drop(streams);
        assert!(gone(pb));
    }
}

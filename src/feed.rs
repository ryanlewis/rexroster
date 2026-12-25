//! One source's view of the lead's workers, for the roster and `events`:
//! the model fed by that source's event stream, and the stream's health.
//!
//! The lead's own session is the first feed. A stream of any other feed that
//! ends is reconnected every [`RETRY_SECS`]; its workers stay as they were
//! last seen until then, so they are neither dropped nor taken for closed.

use std::cell::RefCell;
use std::collections::HashMap;
use std::process::Child;
use std::sync::mpsc::Sender;
use std::time::Instant;

use anyhow::{Result, bail};
use serde_json::Value;

use crate::events::{self, Event};
use crate::model::{Model, RETRY_PASS, Row, status_records};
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
    /// While [`Answers`] are fetched: the events since, with their times. An
    /// answer may be older than they are.
    fetching: Option<Vec<(Event, u64)>>,
    /// Whether one of them had the blocks listed anew.
    listed: bool,
}

/// What a source's server answered when calls that had failed were made
/// again, off the caller's thread, as the server may hang. The model then
/// reads them as it would the server.
pub struct Answers {
    /// The stream's generation when they were asked for.
    generation: u64,
    /// The calls made: see [`Model::failed`].
    made: Vec<Option<String>>,
    /// The answers by method, after the block's id for a block's.
    got: RefCell<HashMap<String, Result<Value>>>,
}

impl Answers {
    /// Make the calls `due` to `rex`. Those not reached within
    /// [`RETRY_PASS`] are left for the next time.
    pub fn fetch(rex: &dyn Rex, session: &str, generation: u64, due: Vec<Option<String>>) -> Self {
        let start = Instant::now();
        let (mut made, mut got) = (Vec::new(), HashMap::new());
        for id in due {
            if start.elapsed() >= RETRY_PASS {
                break;
            }
            if let Some(id) = &id {
                let status = rex.block_call(session, id, "program_status");
                // The model may ask whether the program of a block without
                // both of a worker's records is gone.
                let doubtful = status.as_ref().is_ok_and(|status| {
                    let records = status_records(status);
                    let has = |id: &str| records.iter().any(|(rid, _)| rid == id);
                    !has("") || !has("meta")
                });
                if doubtful {
                    let process = rex.block_call(session, id, "process");
                    got.insert(format!("{id} process"), process);
                }
                got.insert(format!("{id} program_status"), status);
            } else {
                let params = serde_json::json!({ "session_id": session });
                let list = rex.call("session.list_blocks", params);
                got.insert("session.list_blocks".into(), list);
            }
            made.push(id);
        }
        Self {
            generation,
            made,
            got: RefCell::new(got),
        }
    }

    fn answer(&self, call: &str) -> Result<Value> {
        match self.got.borrow_mut().remove(call) {
            Some(answer) => answer,
            None => bail!("{call} was not asked"),
        }
    }
}

impl Rex for Answers {
    fn call(&self, method: &str, _params: Value) -> Result<Value> {
        self.answer(method)
    }

    fn block_call(&self, _session: &str, block: &str, method: &str) -> Result<Value> {
        self.answer(&format!("{block} {method}"))
    }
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
            fetching: None,
            listed: false,
        }
    }

    /// Start a new event stream and read every block's records afresh, as
    /// changes while no stream ran were missed. Subscribes first, so nothing
    /// falls between them. On failure the next try is due in
    /// [`RETRY_SECS`].
    pub fn connect(&mut self, index: usize, connect: &mut Connect, now: u64) -> Result<()> {
        self.generation += 1;
        self.fetching = None;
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
        if let Some(since) = &mut self.fetching {
            since.push((event.clone(), now));
        }
        let list = self.model.apply(event, now).blocks;
        self.listed |= list;
        // A failed listing leaves the rows as they were; it is tried again.
        if list {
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

    /// The failed calls to make again now, as [`Feed::retry`], but with
    /// [`Answers::fetch`] and [`Feed::take_answers`]. `None` when there are
    /// none, or while the last ones are still out.
    pub fn start_fetch(&mut self, now: u64) -> Option<Vec<Option<String>>> {
        if !self.live || self.fetching.is_some() {
            return None;
        }
        self.model.patient = true;
        let due = Some(self.model.failed(now)).filter(|due| !due.is_empty())?;
        (self.fetching, self.listed) = (Some(Vec::new()), false);
        Some(due)
    }

    /// Take the answers to [`Feed::start_fetch`]'s calls into the model. What
    /// events told of meanwhile stands. A listing is left out if an event
    /// had a newer one made, and so is a block that closed, though it may be
    /// back.
    pub fn take_answers(&mut self, answers: &Answers, now: u64) {
        if !self.current(answers.generation) {
            return;
        }
        let since = self.fetching.take().unwrap_or_default();
        let session = &self.source.session;
        let closed = |id: &str| {
            let mut events = since.iter().map(|(event, _)| event);
            events.any(|e| matches!(e, Event::BlockClosed(block, _) if block == id))
        };
        for id in &answers.made {
            match id {
                None if self.listed => {}
                None => self.model.list_again(answers, session, now),
                Some(id) if closed(id) => {}
                Some(id) => self.model.read_again(answers, session, id, now, &since),
            }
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
    use serde_json::json;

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

    /// `block:w` in a listing, and its records with its root's state.
    fn worker(rex: &Fake, state: &str) {
        let block = json!({"block_id": "block:w", "label": "w", "placement": "detached"});
        rex.on("session.list_blocks", json!({"blocks": [block]}));
        let meta = json!({"lead": "block:lead"}).to_string();
        rex.on(
            "block:w program_status",
            json!({"records": [
                {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
                {"app": "claude", "state": state},
            ]}),
        );
    }

    fn states(feed: &Feed, now: u64) -> Vec<String> {
        let rows = feed.rows(now, true).into_iter();
        rows.map(|r| r.state).collect()
    }

    /// Make the calls due at `now`, as the roster's other thread does.
    fn fetch(feed: &mut Feed, rex: &Fake, now: u64) -> Answers {
        let due = feed.start_fetch(now).expect("a call is due");
        Answers::fetch(rex, "session:away", feed.generation, due)
    }

    #[test]
    fn answers_fetched_elsewhere_bring_the_state_missed_and_call_nothing() {
        let rex = Fake::default();
        worker(&rex, "done");
        let mut feed = feed(&rex);
        assert!(feed.start_fetch(0).is_none(), "nothing failed");
        // It turned blocked while the source was away.
        feed.lost(10);
        worker(&rex, "blocked");
        rex.fail("block:w program_status");
        feed.connect(1, &mut |_, _, _| Ok(()), 20).unwrap();
        assert_eq!(states(&feed, 20), ["done"]);
        assert!(feed.start_fetch(20).is_none(), "not due yet");
        let failed = fetch(&mut feed, &rex, 21);
        assert!(feed.start_fetch(60).is_none(), "one at a time");
        feed.take_answers(&failed, 21);
        assert_eq!(states(&feed, 21), ["done"]);
        rex.heal();
        assert!(feed.start_fetch(22).is_none(), "waits longer each time");
        let answers = fetch(&mut feed, &rex, 23);
        let calls = rex.methods().len();
        feed.take_answers(&answers, 23);
        assert_eq!(rex.methods().len(), calls);
        assert_eq!(states(&feed, 23), ["blocked"]);
        assert!(feed.start_fetch(100).is_none());
    }

    /// `state` for a record of `block:w`, and one cleared.
    fn set(id: &str, state: &str) -> Event {
        let record = json!({"app": "claude", "state": state});
        Event::Status {
            block: "block:w".into(),
            id: id.into(),
            record: crate::model::Record::from_json(&record).unwrap(),
        }
    }

    fn cleared(ids: &[&str]) -> Event {
        Event::StatusRemoved {
            block: "block:w".into(),
            ids: ids.iter().map(|id| (*id).to_owned()).collect(),
            why: crate::events::Removal::Cleared,
        }
    }

    /// The worker's state after a read at 0 that failed and one at 1 that
    /// answers `records`, with `events` while that was out.
    fn read_amid(records: &Value, events: Vec<Event>) -> Vec<String> {
        let rex = Fake::default();
        worker(&rex, "done");
        rex.fail("block:w program_status");
        let mut feed = feed(&rex);
        rex.heal();
        rex.on("block:w program_status", json!({ "records": records }));
        let answers = fetch(&mut feed, &rex, 1);
        for event in events {
            assert!(!feed.take(1, Some(event), 1));
        }
        feed.take_answers(&answers, 1);
        assert!(feed.start_fetch(100).is_none(), "asked again");
        states(&feed, 1)
    }

    #[test]
    fn an_answer_is_taken_under_the_events_since_it_was_asked_for() {
        let meta = json!({"lead": "block:lead"}).to_string();
        let meta = json!({"id": "meta", "app": "rexlead", "state": "idle", "msg": meta});
        let root = |state| json!({"app": "claude", "state": state});
        let sub = json!({"id": "sub", "app": "claude", "state": "blocked"});
        // A busy worker's row shows at once, with its newest state.
        let busy = vec![set("", "working"), set("", "blocked"), set("", "working")];
        assert_eq!(read_amid(&json!([meta, root("done")]), busy), ["working"]);
        // A record cleared meanwhile stays cleared.
        let records = json!([meta, root("done"), sub]);
        assert_eq!(read_amid(&records, vec![]), ["blocked"]);
        assert_eq!(read_amid(&records, vec![cleared(&["sub"])]), ["done"]);
        // A worker that clears them all is one still, as at home.
        let all = vec![cleared(&["", "meta", "sub"])];
        assert_eq!(read_amid(&records, all), ["starting"]);
    }

    #[test]
    fn an_answer_for_a_stream_that_was_lost_is_not_taken() {
        let rex = Fake::default();
        worker(&rex, "blocked");
        rex.fail("block:w program_status");
        let mut feed = feed(&rex);
        rex.heal();
        let answers = fetch(&mut feed, &rex, 1);
        feed.lost(2);
        feed.take_answers(&answers, 2);
        assert!(states(&feed, 2).is_empty());
        rex.fail("block:w program_status");
        feed.connect(1, &mut |_, _, _| Ok(()), 7).unwrap();
        feed.take_answers(&answers, 7);
        assert!(states(&feed, 7).is_empty());
        rex.heal();
        let answers = fetch(&mut feed, &rex, 40);
        feed.take_answers(&answers, 40);
        assert_eq!(states(&feed, 40), ["blocked"]);
    }

    #[test]
    fn a_source_whose_reads_keep_failing_is_done_after_five_minutes() {
        let rex = Fake::default();
        worker(&rex, "done");
        rex.fail("block:w program_status");
        let mut feed = feed(&rex);
        for now in 1..300 {
            if let Some(due) = feed.start_fetch(now) {
                let answers = Answers::fetch(&rex, "session:away", feed.generation, due);
                feed.take_answers(&answers, now);
            }
            assert!(!feed.done(now), "done at {now}");
        }
        assert!(feed.done(300));
    }

    #[test]
    fn an_answer_for_a_block_that_closed_is_not_taken_for_one_that_came_back() {
        let rex = Fake::default();
        worker(&rex, "blocked");
        rex.fail("block:w program_status");
        let mut feed = feed(&rex);
        rex.heal();
        let answers = fetch(&mut feed, &rex, 1);
        // Its window moves to another session and back, and it goes on.
        assert!(!feed.take(1, Some(set("", "working")), 1));
        assert!(!feed.take(1, Some(Event::BlockClosed("block:w".into(), None)), 1));
        worker(&rex, "done");
        rex.fail("block:w program_status");
        assert!(!feed.take(1, Some(Event::BlockCreated("block:w".into(), None)), 1));
        rex.heal();
        feed.take_answers(&answers, 1);
        assert!(states(&feed, 1).is_empty());
        let answers = fetch(&mut feed, &rex, 2);
        feed.take_answers(&answers, 2);
        assert_eq!(states(&feed, 2), ["done"]);
    }

    #[test]
    fn a_listing_made_again_counts_no_call_that_was_not_sent() {
        let rex = Fake::default();
        worker(&rex, "done");
        let mut feed = feed(&rex);
        // Its program ends, and Rex is to be asked about that from 10 on.
        assert!(!feed.take(1, Some(cleared(&["", "meta"])), 0));
        rex.on("block:w program_status", json!({"records": []}));
        let shell = json!({"pid": 7, "name": "zsh", "argv0": "-zsh"});
        rex.on(
            "block:w process",
            json!({"child": shell, "foreground": shell}),
        );
        rex.fail("session.list_blocks");
        assert!(!feed.take(1, Some(Event::ViewChanged), 8));
        rex.heal();
        let blocks = ["block:w", "block:x"].map(|b| json!({"block_id": b, "label": b}));
        rex.on("session.list_blocks", json!({ "blocks": blocks }));
        let answers = fetch(&mut feed, &rex, 12);
        feed.take_answers(&answers, 12);
        assert_eq!(states(&feed, 12).len(), 1);
        // The new block is read next.
        assert_eq!(feed.model.failed(13), [Some("block:x".to_owned())]);
        // The next real listing asks at once: that wasn't put off.
        assert!(!feed.take(1, Some(Event::ViewChanged), 13));
        assert!(rex.methods().contains(&"block:w process".to_owned()));
        assert!(states(&feed, 13).is_empty());
    }

    #[test]
    fn a_failed_listing_is_made_again_unless_an_event_had_it_made() {
        let rex = Fake::default();
        let mut feed = feed(&rex);
        worker(&rex, "blocked");
        rex.fail("session.list_blocks");
        assert!(!feed.take(1, Some(Event::ViewChanged), 1));
        rex.heal();
        let answers = fetch(&mut feed, &rex, 2);
        feed.take_answers(&answers, 2);
        // Its records come next.
        let answers = fetch(&mut feed, &rex, 3);
        feed.take_answers(&answers, 3);
        assert_eq!(states(&feed, 3), ["blocked"]);

        // An answer without the worker, then an event that lists it.
        rex.on("session.list_blocks", json!({"blocks": []}));
        rex.fail("session.list_blocks");
        assert!(!feed.take(1, Some(Event::ViewChanged), 4));
        rex.heal();
        let answers = fetch(&mut feed, &rex, 5);
        worker(&rex, "blocked");
        assert!(!feed.take(1, Some(Event::ViewChanged), 5));
        feed.take_answers(&answers, 5);
        assert_eq!(states(&feed, 5), ["blocked"]);
    }

    #[test]
    fn a_slow_call_leaves_the_rest_for_the_next_time() {
        let rex = Fake::default();
        rex.on_call("block:a program_status", |_| std::thread::sleep(RETRY_PASS));
        let due = ["block:a", "block:b"].map(|b| Some(b.to_owned()));
        let answers = Answers::fetch(&rex, "s", 1, due.to_vec());
        assert_eq!(answers.made, due[..1]);
    }

    #[test]
    fn asks_for_the_program_only_of_a_block_without_both_records() {
        for (ids, asked) in [
            (vec!["", "meta"], false),
            (vec![""], true),
            (vec!["meta", "sub"], true),
            (vec![], true),
        ] {
            let rex = Fake::default();
            let records: Vec<_> = ids
                .iter()
                .map(|id| json!({"id": id, "state": "idle"}))
                .collect();
            rex.on("block:a program_status", json!({"records": records}));
            Answers::fetch(&rex, "s", 1, vec![Some("block:a".into())]);
            let process = rex.methods().contains(&"block:a process".to_owned());
            assert_eq!(process, asked, "{ids:?}");
        }
    }

    #[test]
    fn a_worker_whose_program_ended_unseen_goes_once_it_is_read_again() {
        let rex = Fake::default();
        worker(&rex, "done");
        let mut feed = feed(&rex);
        feed.lost(10);
        rex.on("block:w program_status", json!({"records": []}));
        let shell = json!({"pid": 7, "name": "zsh", "argv0": "-zsh"});
        rex.on(
            "block:w process",
            json!({"child": shell, "foreground": shell}),
        );
        rex.fail("block:w program_status");
        feed.connect(1, &mut |_, _, _| Ok(()), 20).unwrap();
        rex.heal();
        let answers = fetch(&mut feed, &rex, 21);
        feed.take_answers(&answers, 21);
        assert!(states(&feed, 40).is_empty());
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

//! `rexroster events`: one line per change in a lead's workers that the lead
//! has to act on, for an agent's background monitor to wake it with.
//!
//! The roster's model does the work: it finds the lead's workers from their
//! meta records and gives each an effective state, in which an idle root with
//! a working subagent still counts as working. This module only diffs those
//! states between events and words the changes that matter: a worker stopped
//! (with its report's first line, when one was written this turn), a worker
//! blocked or in error, a new worker ready for its brief, a worker's program
//! exited, a worker's block closed.
//! Starting work is silent, and a stop waits until it has lasted `SETTLE`
//! seconds. A program that cleared its records may have exited or may run on;
//! the model says which in the end. With a reports dir, the tracker's state is
//! kept there so a restart picks up where the last run stopped.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::events::Event;
use crate::feed::{Connect, Feed, Message, Streams};
use crate::model::{Meta, Model, Row};
use crate::rex;
use crate::source::{self, Source};

/// How long a worker has to stay stopped before its stop is printed: a
/// worker's root record goes idle for a moment while its subagents start and
/// finish, and each of those would otherwise wake the lead.
const SETTLE: u64 = 10;

/// How long `events` waits for a message before it does what is due. That is
/// due in whole seconds, and the look that makes sure of a dialog in just one:
/// with a wait of a second, a slow call before it made it miss that.
const TICK: Duration = Duration::from_millis(250);

/// What a line says of a worker that waits in a dialog it set no status for.
const NO_STATUS: &str = "no status yet, read its screen";

/// The file in the reports dir that keeps the tracker's state across
/// restarts of `rexroster events`.
const STATE_FILE: &str = ".rexroster-events.json";

/// What the lead last knew about a worker.
#[derive(Debug, Clone)]
struct Seen {
    label: String,
    /// The worker's source, when it is not the lead's own session.
    host: Option<String>,
    state: String,
    /// When its current turn started, in Unix seconds: reports older than
    /// this belong to an earlier turn.
    turn: u64,
    /// When its current stop started.
    since: u64,
    /// Whether its current stop was printed. A stop not yet printed is held.
    printed: bool,
    /// Whether its current stop is a new worker's first: worded `ready`.
    ready: bool,
    /// Its meta record, which its block may no longer hold.
    meta: Option<Meta>,
    /// Set once its program exited, which was printed, or with `false` may
    /// have.
    exited: Option<bool>,
    /// Whether it is stuck in a startup dialog without a status, which was
    /// printed.
    stuck: bool,
    /// Whether it was loaded from a state file and not yet found again.
    restored: bool,
}

impl Seen {
    /// A worker as the state file holds it: `None` if a field is missing or
    /// of the wrong type. `host`, `meta`, `exited` and `stuck` are
    /// optional, and a malformed one is none.
    fn from_json(w: &Value) -> Option<Seen> {
        let s = |k: &str| w.get(k)?.as_str().map(str::to_owned);
        let n = |k: &str| w.get(k)?.as_u64();
        let b = |k: &str| w.get(k)?.as_bool();
        Some(Seen {
            label: s("label")?,
            host: s("host"),
            state: s("state")?,
            turn: n("turn")?,
            since: n("since")?,
            printed: b("printed")?,
            ready: b("ready")?,
            meta: w.get("meta").and_then(Meta::from_json),
            exited: b("exited"),
            stuck: b("stuck").unwrap_or(false),
            restored: true,
        })
    }

    fn held(&self) -> bool {
        stopped(&self.state) && !self.printed
    }

    /// The name lines give: the label, after `<host>/` for another source.
    fn name(&self) -> String {
        display_name(self.host.as_deref(), &self.label)
    }
}

fn display_name(host: Option<&str>, label: &str) -> String {
    match host {
        Some(host) => source::qualify(host, label),
        None => label.to_owned(),
    }
}

/// Diffs the model's rows into lines.
#[derive(Debug, Default)]
pub struct Tracker {
    seen: HashMap<String, Seen>,
    primed: bool,
    /// When a fresh tracker's first diff was, in Unix seconds.
    started: u64,
    /// Blocks that couldn't be read at that diff, and haven't been since:
    /// their workers may be as old as any it saw.
    late: HashSet<String>,
    /// Workers whose program exited, their block still open: one that was
    /// only suspended may go on, or a new worker may start there.
    left: HashMap<String, Seen>,
}

fn stopped(state: &str) -> bool {
    matches!(state, "idle" | "done")
}

impl Tracker {
    /// The tracker the last run left in `path`, so a restart diffs against
    /// what it knew. A missing or unreadable file is a fresh start.
    pub fn load(path: &Path) -> Tracker {
        match Self::read_seen(path) {
            Some(seen) => Tracker {
                seen,
                primed: true,
                ..Tracker::default()
            },
            None => Tracker::default(),
        }
    }

    /// The workers in the state file at `path`: `None` if it is missing or
    /// unreadable, isn't an object, or any one worker in it is malformed.
    fn read_seen(path: &Path) -> Option<HashMap<String, Seen>> {
        let text = std::fs::read_to_string(path).ok()?;
        let v = serde_json::from_str::<Value>(&text).ok()?;
        v.as_object()?
            .iter()
            .map(|(block, w)| Some((block.clone(), Seen::from_json(w)?)))
            .collect()
    }

    fn to_json(&self) -> String {
        let map: serde_json::Map<String, Value> = self
            .seen
            .iter()
            .map(|(block, w)| {
                let mut v = json!({
                    "label": w.label,
                    "state": w.state,
                    "turn": w.turn,
                    "since": w.since,
                    "printed": w.printed,
                    "ready": w.ready,
                });
                if let Some(host) = &w.host {
                    v["host"] = host.clone().into();
                }
                if let Some(meta) = &w.meta {
                    v["meta"] = meta.to_json();
                }
                if let Some(exited) = w.exited {
                    v["exited"] = exited.into();
                }
                if w.stuck {
                    v["stuck"] = true.into();
                }
                (block.clone(), v)
            })
            .collect();
        Value::Object(map).to_string()
    }

    /// Write the tracker to `path`, replacing it whole.
    fn save(path: &Path, json: &str) -> Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
    }

    /// The lines for the change from the last call to `rows`. A fresh
    /// tracker's first call only records where every worker stands, except
    /// that a worker already blocked or in error is reported. A stop is held
    /// until the worker has stayed stopped for `SETTLE` seconds; working
    /// again within that drops it.
    #[cfg(test)]
    fn diff(&mut self, rows: &[Row], now: u64, reports: Option<&Path>) -> Vec<String> {
        self.diff_keeping(rows, now, reports, |_| false, |_| false)
    }

    /// [`Tracker::diff`], except that a worker whose key is `unknown` is not
    /// taken for closed when it is missing from `rows`, and one that is
    /// `forgotten` is there no more because its program exited.
    fn diff_keeping(
        &mut self,
        rows: &[Row],
        now: u64,
        reports: Option<&Path>,
        unknown: impl Fn(&str) -> bool,
        forgotten: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let fresh = !self.primed;
        self.primed = true;
        for row in rows {
            let left = self.left.remove(&row.block);
            let prev = self.seen.get(&row.block).cloned().or(left);
            let was = prev.as_ref().map(|p| p.state.clone());
            // A worker read late is part of the fresh start, unless its state
            // is known to have changed since.
            let late = self.late.remove(&row.block);
            let changed = row.changed.is_some_and(|at| at >= self.started);
            let fresh = fresh || (late && !changed);
            let mut w = prev.unwrap_or_else(|| Seen {
                label: row.label.clone(),
                host: row.host.clone(),
                state: String::new(),
                turn: if late { self.started } else { now },
                since: now,
                printed: true,
                ready: false,
                meta: None,
                exited: None,
                stuck: false,
                restored: false,
            });
            w.restored = false;
            w.label.clone_from(&row.label);
            // Another run in the same terminal waits in its own dialog.
            let pid = w.meta.as_ref().and_then(|m| m.pid);
            if w.exited == Some(true) || pid.is_some_and(|pid| row.meta.pid != Some(pid)) {
                w.stuck = false;
            }
            w.meta = Some(row.meta.clone());
            if was.as_deref() != Some(row.state.as_str()) {
                if stopped(&row.state) {
                    if !was.as_deref().is_some_and(stopped) {
                        // A fresh start knows of nothing to report, except a
                        // worker that may wait for its brief: Claude Code is
                        // `idle` before its first turn, and `done` after one
                        // that wasn't interrupted.
                        w.since = now;
                        w.printed = fresh && row.state != "idle";
                        w.ready = was.as_deref().is_none_or(|s| s == "starting")
                            && !(late && row.state == "done")
                            // Not one that goes on after it was suspended.
                            && w.exited != Some(true);
                    }
                } else {
                    let held = was.is_some() && w.held();
                    match row.state.as_str() {
                        // Back to work within the settle: the same turn.
                        "working" | "blocked" | "error" if held => {}
                        // One read late may have reported since the start.
                        "working" if !late && was.as_deref() != Some("blocked") => w.turn = now,
                        // The program ended: its stop stands.
                        _ if held => out.push(stop_line(&w, reports)),
                        _ => {}
                    }
                    w.printed = true;
                    if let Some(line) = word(row) {
                        out.push(line);
                    }
                }
                w.state.clone_from(&row.state);
            }
            if row.exited == Some(true) && w.exited != Some(true) {
                out.push(format!("{} exited", w.name()));
            }
            w.exited = row.exited;
            let stuck = row.stuck.unwrap_or(w.stuck && row.state == "starting");
            if stuck && !w.stuck {
                out.push(format!("{} blocked: {NO_STATUS}", w.name()));
            }
            w.stuck = stuck;
            if w.held() && now.saturating_sub(w.since) >= SETTLE {
                out.push(stop_line(&w, reports));
                w.printed = true;
            }
            self.seen.insert(row.block.clone(), w);
        }
        let mut gone: Vec<String> = self
            .seen
            .keys()
            .filter(|b| !rows.iter().any(|r| &r.block == *b))
            .filter(|b| !unknown(b))
            .cloned()
            .collect();
        gone.sort();
        for block in gone {
            let mut w = self.seen.remove(&block).expect("listed above");
            if w.held() {
                out.push(stop_line(&w, reports));
            }
            let forgotten = forgotten(&block);
            if w.exited == Some(false) || (forgotten && w.exited.is_none()) {
                out.push(format!("{} exited", w.name()));
            }
            if forgotten {
                w.exited = Some(true);
                self.left.insert(block, w);
                continue;
            }
            // A worker that closed while no watcher ran may have reported.
            let report = (w.restored && w.state == "working")
                .then(|| reports.and_then(|dir| report_line(dir, &w.label, w.turn)))
                .flatten();
            out.push(match report {
                Some(report) => format!("{} closed: {report}", w.name()),
                None => format!("{} closed", w.name()),
            });
        }
        out
    }

    /// Give the worker `block` its label if none of its rows had one.
    fn name(&mut self, block: &str, label: &str) {
        if let Some(w) = self.seen.get_mut(block)
            && w.label.is_empty()
        {
            label.clone_into(&mut w.label);
        }
    }
}

/// The line for a held stop.
fn stop_line(w: &Seen, reports: Option<&Path>) -> String {
    let name = w.name();
    if w.ready {
        return format!("{name} ready");
    }
    let s = &w.state;
    match reports {
        Some(dir) => {
            let report = report_line(dir, &w.label, w.turn);
            format!("{name} {s}: {}", report.as_deref().unwrap_or("no report"))
        }
        None => format!("{name} {s}"),
    }
}

/// The line for a worker's new state, if the lead needs one at once.
fn word(row: &Row) -> Option<String> {
    let name = display_name(row.host.as_deref(), &row.label);
    match row.state.as_str() {
        "blocked" | "error" => Some(format!("{name} {}: {}", row.state, row.msg)),
        _ => None,
    }
}

/// The first line and path of the newest `<dir>/<name>#*.md` written at or
/// after `turn`, if there is one.
fn report_line(dir: &Path, name: &str, turn: u64) -> Option<String> {
    let prefix = format!("{name}#");
    let newest = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let file = e.file_name().into_string().ok()?;
            if !file.starts_with(&prefix) || !file.ends_with(".md") {
                return None;
            }
            let mtime = e.metadata().ok()?.modified().ok()?;
            let secs = mtime.duration_since(UNIX_EPOCH).ok()?.as_secs();
            (secs >= turn).then_some((secs, e.path()))
        })
        .max();
    let (_, path) = newest?;
    let first = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| t.lines().next().map(str::to_owned))
        .unwrap_or_default();
    Some(format!("{first} ({})", path.display()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// A mistyped `--reports` would make every stop read `no report`, so it has
/// to name a directory from the start.
fn check_reports(dir: &Path) -> Result<()> {
    let meta = std::fs::metadata(dir).with_context(|| format!("--reports {}", dir.display()))?;
    anyhow::ensure!(
        meta.is_dir(),
        "--reports {}: not a directory",
        dir.display()
    );
    Ok(())
}

/// The line printed, before failing, when the lead's own event stream ends.
const ENDED: &str = "rexroster events: the rex event stream ended";

/// The tracker's key for `block` in the feed at `index`. Block ids need only
/// be unique on their own server.
fn key(index: usize, feed: &Feed, block: &str) -> String {
    match index {
        0 => block.to_owned(),
        _ => source::qualify(feed.source.name(), block),
    }
}

/// The block that `key` names if it is the worker `w` of the feed at
/// `index`: the reverse of [`key`].
fn block_of<'k>(index: usize, feed: &Feed, key: &'k str, w: &Seen) -> Option<&'k str> {
    match (index, &w.host) {
        (0, None) => Some(key),
        (1.., Some(_)) => key.strip_prefix(&source::qualify(feed.source.name(), "")),
        _ => None,
    }
}

/// The lead's workers in every source, and the lines their changes make.
struct Follow<'a> {
    /// The lead's own session first, then the other sources.
    feeds: Vec<Feed<'a>>,
    tracker: Tracker,
    reports: Option<PathBuf>,
}

impl<'a> Follow<'a> {
    fn new(mut feeds: Vec<Feed<'a>>, tracker: Tracker, reports: Option<PathBuf>) -> Self {
        for feed in &mut feeds {
            feed.model.dialogs = true;
        }
        Self {
            feeds,
            tracker,
            reports,
        }
    }

    /// Connect every source and give the first lines. The lead's own session
    /// must connect; another source that can't is reported and retried.
    fn start(&mut self, connect: &mut Connect, now: u64) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for (i, feed) in self.feeds.iter_mut().enumerate() {
            for (key, w) in &self.tracker.seen {
                if let Some(meta) = &w.meta
                    && let Some(block) = block_of(i, feed, key, w)
                {
                    feed.model.recall(block.to_owned(), meta.clone());
                }
            }
            let res = feed.connect(i, connect, now);
            match res {
                Err(err) if i == 0 => return Err(err),
                Err(err) => out.push(format!(
                    "rexroster events: {}: can't connect, retrying: {err:#}",
                    feed.source.name()
                )),
                Ok(()) => {}
            }
        }
        out.extend(self.diff(now));
        Ok(out)
    }

    /// Take one message from a stream. The end of the lead's own stream is
    /// an error; another source's end is a line, and it is retried.
    fn message(&mut self, (i, generation, event): Message, now: u64) -> Result<Vec<String>> {
        let mut out = Vec::new();
        if let Some(feed) = self.feeds.get(i)
            && let Some(Event::BlockClosed(block, Some(label))) = &event
        {
            self.tracker.name(&key(i, feed, block), label);
        }
        if let Some(feed) = self.feeds.get_mut(i)
            && feed.take(generation, event, now)
        {
            anyhow::ensure!(i != 0, "the rex event stream ended");
            out.push(format!(
                "rexroster events: {}: the rex event stream ended, reconnecting",
                feed.source.name()
            ));
        }
        out.extend(self.diff(now));
        Ok(out)
    }

    /// What is due whether or not an event came: reconnect lost sources,
    /// make failed calls again, and let held stops settle.
    fn tick(&mut self, connect: &mut Connect, now: u64) -> Vec<String> {
        let start = Instant::now();
        let mut out = self.reconnect(connect, now);
        for feed in &mut self.feeds {
            feed.retry(now + start.elapsed().as_secs());
        }
        out.extend(self.diff(now));
        out
    }

    /// Reconnect the lost sources that are due a try.
    fn reconnect(&mut self, connect: &mut Connect, now: u64) -> Vec<String> {
        let mut out = Vec::new();
        for (i, feed) in self.feeds.iter_mut().enumerate() {
            if feed.due(now) && feed.connect(i, connect, now).is_ok() {
                out.push(format!(
                    "rexroster events: {}: reconnected",
                    feed.source.name()
                ));
            }
        }
        out
    }

    /// Done once no source has workers left, nor a block that can't be read
    /// but was a worker when last known.
    fn done(&self, now: u64) -> bool {
        self.tracker.seen.is_empty() && self.feeds.iter().all(|f| f.done(now))
    }

    fn diff(&mut self, now: u64) -> Vec<String> {
        // A source never listed (down since the start) says nothing about
        // the workers a restored tracker knew there, nor does a block whose
        // records can't be read or may yet come.
        let unlisted: Vec<String> = self
            .feeds
            .iter()
            .skip(1)
            .filter(|f| !f.model.listed())
            .map(|f| source::qualify(f.source.name(), ""))
            .collect();
        let mut unsure = Vec::new();
        let mut forgotten = HashSet::new();
        let mut rows = Vec::new();
        for (i, feed) in self.feeds.iter().enumerate() {
            unsure.extend(feed.model.unsure().map(|b| key(i, feed, b)));
            forgotten.extend(feed.model.forgotten(now).map(|b| key(i, feed, b)));
            for mut row in feed.rows(now, i == 0) {
                row.block = key(i, feed, &row.block);
                rows.push(row);
            }
        }
        if !self.tracker.primed {
            self.tracker.started = now;
            self.tracker.late.extend(unsure.iter().cloned());
        }
        let unknown = |b: &str| {
            unlisted.iter().any(|host| b.starts_with(host)) || unsure.iter().any(|u| u == b)
        };
        let forgotten = |b: &str| forgotten.contains(b);
        let reports = self.reports.as_deref();
        self.tracker
            .diff_keeping(&rows, now, reports, unknown, forgotten)
    }
}

/// Follow the lead's workers in `session` and in `sources` until none is
/// left, printing a line per change. The end of the lead's own event stream
/// prints a line too, then fails, so a lost Rex server is not mistaken for
/// quiet workers.
pub fn run(
    session: &str,
    lead: String,
    reports: Option<PathBuf>,
    sources: Vec<Source>,
) -> Result<()> {
    if let Some(dir) = &reports {
        check_reports(dir)?;
    }
    let me = std::env::var("REX_BLOCK").ok().filter(|s| !s.is_empty());
    let sources: Vec<Source> = std::iter::once(Source::local(session))
        .chain(sources)
        .collect();
    let clis: Vec<rex::Cli> = sources.iter().map(Source::cli).collect();
    let feeds = sources
        .into_iter()
        .zip(&clis)
        .enumerate()
        .map(|(i, (source, cli))| {
            // The roster's own block is only ever in the lead's session.
            let me = if i == 0 { me.clone() } else { None };
            Feed::new(source, cli, Model::new(lead.clone(), me, now()))
        })
        .collect();
    let state = reports.as_deref().map(|dir| dir.join(STATE_FILE));
    let tracker = state.as_deref().map(Tracker::load).unwrap_or_default();
    let mut follow = Follow::new(feeds, tracker, reports);
    let (tx, rx) = mpsc::channel::<Message>();
    let mut streams = Streams::new(tx, |m| m);
    let mut connect =
        |i: usize, source: &Source, generation: u64| streams.connect(i, source, generation);
    let mut out = std::io::stdout().lock();
    let mut saved = String::new();
    let mut print = |lines: Vec<String>, tracker: &Tracker| -> Result<()> {
        for line in lines {
            writeln!(out, "{line}")?;
        }
        out.flush()?;
        if let Some(path) = &state {
            let json = tracker.to_json();
            // The state is a convenience for the next run: a failed write
            // must not stop this one.
            if json != saved && Tracker::save(path, &json).is_ok() {
                saved = json;
            }
        }
        Ok(())
    };
    let lines = follow.start(&mut connect, now())?;
    print(lines, &follow.tracker)?;
    loop {
        if follow.done(now()) {
            return Ok(());
        }
        let lines = match rx.recv_timeout(TICK) {
            Ok(message) => match follow.message(message, now()) {
                // What is due gets done even while events keep coming.
                Ok(mut lines) => {
                    lines.extend(follow.tick(&mut connect, now()));
                    lines
                }
                Err(err) => {
                    print(vec![ENDED.to_owned()], &follow.tracker)?;
                    return Err(err);
                }
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                print(vec![ENDED.to_owned()], &follow.tracker)?;
                anyhow::bail!("the rex event stream ended");
            }
            // A quiet moment still lets a held stop settle.
            Err(mpsc::RecvTimeoutError::Timeout) => follow.tick(&mut connect, now()),
        };
        print(lines, &follow.tracker)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(block: &str, state: &str, msg: &str) -> Row {
        Row {
            block: block.to_owned(),
            label: format!("w-{block}"),
            shown: false,
            state: state.to_owned(),
            age: None,
            changed: None,
            msg: msg.to_owned(),
            task: None,
            meta: Meta::default(),
            exited: None,
            stuck: None,
            host: None,
        }
    }

    #[test]
    fn the_first_call_reports_only_blocked_workers() {
        let mut t = Tracker::default();
        let lines = t.diff(
            &[row("a", "done", ""), row("b", "blocked", "Allow touch?")],
            10,
            None,
        );
        assert_eq!(lines, ["w-b blocked: Allow touch?"]);
    }

    #[test]
    fn a_turn_gives_one_line_when_it_stops() {
        let mut t = Tracker::default();
        t.diff(&[row("a", "idle", "")], 10, None);
        assert!(t.diff(&[row("a", "working", "ls")], 11, None).is_empty());
        assert!(t.diff(&[row("a", "working", "date")], 12, None).is_empty());
        assert!(t.diff(&[row("a", "done", "")], 13, None).is_empty());
        // done then idle is the same stop
        assert!(t.diff(&[row("a", "idle", "")], 14, None).is_empty());
        assert_eq!(t.diff(&[row("a", "idle", "")], 23, None), ["w-a idle"]);
        assert!(t.diff(&[row("a", "idle", "")], 40, None).is_empty());
    }

    #[test]
    fn blocked_and_closed_are_reported() {
        let mut t = Tracker::default();
        t.diff(&[row("a", "working", "")], 10, None);
        assert_eq!(
            t.diff(&[row("a", "blocked", "Bash: touch x")], 11, None),
            ["w-a blocked: Bash: touch x"]
        );
        assert!(t.diff(&[row("a", "working", "")], 12, None).is_empty());
        assert_eq!(t.diff(&[], 13, None), ["w-a closed"]);
    }

    #[test]
    fn a_lost_root_record_is_an_exit() {
        let mut t = Tracker::default();
        t.diff(&[row("a", "working", "")], 10, None);
        assert_eq!(
            t.diff(
                &[Row {
                    exited: Some(true),
                    ..row("a", "starting", "")
                }],
                11,
                None
            ),
            ["w-a exited"]
        );
    }

    #[test]
    fn a_new_worker_is_silent_until_ready() {
        let mut t = Tracker::default();
        t.diff(&[], 10, None);
        assert!(t.diff(&[row("a", "starting", "")], 11, None).is_empty());
        assert!(t.diff(&[row("a", "idle", "")], 12, None).is_empty());
        assert_eq!(t.diff(&[row("a", "idle", "")], 22, None), ["w-a ready"]);
    }

    fn reports_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rexroster-follow-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write a report stamped `secs`. The kernel stamps files from a coarse
    /// clock that can lag `now()` by a few ms, so a report written just as
    /// a second turns over could otherwise look older than its turn.
    fn write_report(path: &Path, text: &str, secs: u64) {
        std::fs::write(path, text).unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }

    #[test]
    fn reports_must_be_an_existing_directory() {
        let dir = reports_dir("check");
        assert!(check_reports(&dir).is_ok());
        let file = dir.join("file");
        std::fs::write(&file, "").unwrap();
        for bad in [dir.join("missing"), file] {
            let err = format!("{:#}", check_reports(&bad).unwrap_err());
            assert!(err.contains(&bad.display().to_string()), "{err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stop_carries_this_turns_report() {
        let dir = reports_dir("this-turn");
        let mut t = Tracker::default();
        t.diff(&[row("a", "idle", "")], 0, Some(&dir));
        let turn = now();
        t.diff(&[row("a", "working", "")], turn, Some(&dir));
        let path = dir.join("w-a#1.md");
        write_report(&path, "w-a#1 succeeded\nremaining: nothing\n", turn);
        t.diff(&[row("a", "done", "")], turn, Some(&dir));
        assert_eq!(
            t.diff(&[row("a", "done", "")], turn + SETTLE, Some(&dir)),
            [format!("w-a done: w-a#1 succeeded ({})", path.display())]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_older_report_is_not_this_turns() {
        let dir = reports_dir("older");
        std::fs::write(dir.join("w-a#1.md"), "w-a#1 succeeded\n").unwrap();
        let mut t = Tracker::default();
        t.diff(&[row("a", "done", "")], 0, Some(&dir));
        let later = now() + 60;
        t.diff(&[row("a", "working", "")], later, Some(&dir));
        t.diff(&[row("a", "idle", "")], later, Some(&dir));
        assert_eq!(
            t.diff(&[row("a", "idle", "")], later + SETTLE, Some(&dir)),
            ["w-a idle: no report"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_blocked_prompt_does_not_start_a_new_turn() {
        let dir = reports_dir("blocked");
        let mut t = Tracker::default();
        t.diff(&[row("a", "idle", "")], 0, Some(&dir));
        let turn = now();
        t.diff(&[row("a", "working", "")], turn, Some(&dir));
        write_report(&dir.join("w-a#1.md"), "w-a#1 failed\n", turn);
        t.diff(&[row("a", "blocked", "")], turn + 100, Some(&dir));
        t.diff(&[row("a", "working", "")], turn + 200, Some(&dir));
        t.diff(&[row("a", "done", "")], turn + 300, Some(&dir));
        let lines = t.diff(&[row("a", "done", "")], turn + 300 + SETTLE, Some(&dir));
        assert!(
            lines[0].starts_with("w-a done: w-a#1 failed ("),
            "{lines:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stop_is_dropped_when_work_resumes_within_the_settle() {
        let mut t = Tracker::default();
        t.diff(&[row("a", "working", "")], 10, None);
        assert!(t.diff(&[row("a", "idle", "")], 11, None).is_empty());
        assert!(t.diff(&[row("a", "working", "")], 20, None).is_empty());
        assert!(t.diff(&[row("a", "working", "")], 40, None).is_empty());
        // a later stop settles from its own start
        assert!(t.diff(&[row("a", "done", "")], 41, None).is_empty());
        assert!(t.diff(&[row("a", "done", "")], 50, None).is_empty());
        assert_eq!(t.diff(&[row("a", "done", "")], 51, None), ["w-a done"]);
    }

    #[test]
    fn a_dropped_stop_keeps_its_turn() {
        let dir = reports_dir("dropped");
        let mut t = Tracker::default();
        t.diff(&[row("a", "idle", "")], 0, Some(&dir));
        let turn = now();
        t.diff(&[row("a", "working", "")], turn, Some(&dir));
        write_report(&dir.join("w-a#1.md"), "w-a#1 succeeded\n", turn);
        t.diff(&[row("a", "idle", "")], turn + 100, Some(&dir));
        t.diff(&[row("a", "working", "")], turn + 105, Some(&dir));
        t.diff(&[row("a", "done", "")], turn + 200, Some(&dir));
        let lines = t.diff(&[row("a", "done", "")], turn + 200 + SETTLE, Some(&dir));
        assert!(
            lines[0].starts_with("w-a done: w-a#1 succeeded ("),
            "{lines:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_held_stop_is_printed_before_closed() {
        let mut t = Tracker::default();
        t.diff(&[row("a", "working", "")], 10, None);
        assert!(t.diff(&[row("a", "done", "")], 11, None).is_empty());
        assert_eq!(t.diff(&[], 12, None), ["w-a done", "w-a closed"]);
    }

    fn restart(t: &Tracker, dir: &Path) -> Tracker {
        let path = dir.join(STATE_FILE);
        Tracker::save(&path, &t.to_json()).unwrap();
        Tracker::load(&path)
    }

    #[test]
    fn a_restart_prints_a_gap_stop_and_a_gap_close() {
        let dir = reports_dir("gap");
        let mut t = Tracker::default();
        t.diff(&[row("a", "idle", ""), row("b", "idle", "")], 0, Some(&dir));
        let turn = now();
        t.diff(
            &[row("a", "working", ""), row("b", "working", "")],
            turn,
            Some(&dir),
        );
        let path = dir.join("w-b#1.md");
        write_report(&path, "w-b#1 succeeded\n", turn);
        // no watcher runs while a stops and b closes
        let mut t = restart(&t, &dir);
        let later = turn + 1800;
        assert_eq!(
            t.diff(&[row("a", "done", "")], later, Some(&dir)),
            [format!("w-b closed: w-b#1 succeeded ({})", path.display())]
        );
        assert_eq!(
            t.diff(&[row("a", "done", "")], later + SETTLE, Some(&dir)),
            ["w-a done: no report"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restart_does_not_repeat_a_printed_stop() {
        let dir = reports_dir("repeat");
        let mut t = Tracker::default();
        t.diff(&[row("a", "working", "")], 10, Some(&dir));
        t.diff(&[row("a", "done", "")], 11, Some(&dir));
        assert_eq!(t.diff(&[row("a", "done", "")], 21, Some(&dir)).len(), 1);
        let mut t = restart(&t, &dir);
        assert!(t.diff(&[row("a", "done", "")], 30, Some(&dir)).is_empty());
        assert!(t.diff(&[row("a", "done", "")], 60, Some(&dir)).is_empty());
        assert_eq!(t.diff(&[], 61, Some(&dir)), ["w-a closed"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restart_carries_the_turn_start() {
        let dir = reports_dir("carry");
        let mut t = Tracker::default();
        t.diff(&[row("a", "idle", "")], 0, Some(&dir));
        let turn = now();
        t.diff(&[row("a", "working", "")], turn, Some(&dir));
        let path = dir.join("w-a#1.md");
        write_report(&path, "w-a#1 succeeded\n", turn);
        let mut t = restart(&t, &dir);
        let later = turn + 60;
        assert!(
            t.diff(&[row("a", "working", "")], later, Some(&dir))
                .is_empty()
        );
        t.diff(&[row("a", "done", "")], later, Some(&dir));
        assert_eq!(
            t.diff(&[row("a", "done", "")], later + SETTLE, Some(&dir)),
            [format!("w-a done: w-a#1 succeeded ({})", path.display())]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_or_unreadable_state_file_is_a_fresh_start() {
        let dir = reports_dir("fresh");
        let path = dir.join(STATE_FILE);
        let missing = Tracker::load(&path);
        std::fs::write(&path, "not json").unwrap();
        for mut t in [missing, Tracker::load(&path)] {
            assert_eq!(
                t.diff(
                    &[row("a", "done", ""), row("b", "blocked", "Allow?")],
                    10,
                    Some(&dir)
                ),
                ["w-b blocked: Allow?"]
            );
            let rows = [row("a", "done", ""), row("b", "blocked", "Allow?")];
            assert!(t.diff(&rows, 30, Some(&dir)).is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_file_restores_every_worker() {
        let dir = reports_dir("restore");
        let path = dir.join(STATE_FILE);
        std::fs::write(
            &path,
            r#"{"block:a":{"label":"w-a","state":"done","turn":5,"since":7,"printed":false,"ready":true},
                "block:b":{"label":"w-b","host":"bert","state":"working","turn":1,"since":2,"printed":true,"ready":false,"extra":1}}"#,
        )
        .unwrap();
        let t = Tracker::load(&path);
        assert!(t.primed);
        assert_eq!(t.seen.len(), 2);
        let a = &t.seen["block:a"];
        assert_eq!(
            (a.label.as_str(), a.host.as_deref(), a.state.as_str()),
            ("w-a", None, "done")
        );
        assert_eq!((a.turn, a.since, a.printed, a.ready), (5, 7, false, true));
        let b = &t.seen["block:b"];
        assert_eq!(b.host.as_deref(), Some("bert"));
        assert_eq!(b.name(), source::qualify("bert", "w-b"));
        // An empty object is a restart with no workers, not a fresh start.
        std::fs::write(&path, "{}").unwrap();
        let t = Tracker::load(&path);
        assert!(t.primed && t.seen.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_bad_worker_in_the_state_file_makes_a_fresh_start() {
        let dir = reports_dir("bad-worker");
        let path = dir.join(STATE_FILE);
        let good = json!({"label":"w-a","host":"bert","state":"done","turn":5,"since":7,"printed":false,"ready":true});
        let mut bad = Vec::new();
        for key in ["label", "state", "turn", "since", "printed", "ready"] {
            let mut missing = good.clone();
            missing.as_object_mut().unwrap().remove(key);
            bad.push(missing);
            let mut wrong = good.clone();
            wrong[key] = json!([]);
            bad.push(wrong);
        }
        // A host that isn't a string is no host, not a bad worker.
        let mut odd_host = good.clone();
        odd_host["host"] = json!(3);
        std::fs::write(&path, json!({"block:a": odd_host}).to_string()).unwrap();
        assert_eq!(Tracker::load(&path).seen["block:a"].host, None);
        for worker in bad {
            let state = json!({"block:good": good, "block:bad": worker});
            std::fs::write(&path, state.to_string()).unwrap();
            let t = Tracker::load(&path);
            assert!(!t.primed && t.seen.is_empty(), "{state}");
        }
        // So is a file that isn't an object of workers.
        for text in ["[]", "3", "null", r#"{"block:a":3}"#] {
            std::fs::write(&path, text).unwrap();
            let t = Tracker::load(&path);
            assert!(!t.primed && t.seen.is_empty(), "{text}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    mod sources {
        use super::*;
        use crate::events::Event;
        use crate::feed::RETRY_SECS;
        use crate::model::Record;
        use crate::rex::fake::Fake;
        use serde_json::json;

        const LEAD: &str = "block:lead";

        /// A server whose session holds one worker of ours, `label`, working.
        fn server(block: &str, label: &str) -> Fake {
            let rex = Fake::default();
            rex.on(
                "session.list_blocks",
                json!({"blocks": [{"block_id": block, "label": label, "placement": "detached"}]}),
            );
            let meta = json!({"lead": LEAD, "task": "t"}).to_string();
            rex.on(
                &format!("{block} program_status"),
                json!({"records": [
                    {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
                    {"app": "claude-code", "state": "working"},
                ]}),
            );
            rex
        }

        fn status(block: &str, state: &str, msg: Option<&str>) -> Option<Event> {
            Some(Event::Status {
                block: block.into(),
                id: String::new(),
                record: Record {
                    app: "claude-code".into(),
                    state: state.into(),
                    msg: msg.map(Into::into),
                    updated_at: None,
                    pid: None,
                },
            })
        }

        fn follow<'a>(local: &'a Fake, bert: &'a Fake) -> Follow<'a> {
            let feed = |source: &str, rex: &'a Fake| {
                let source = Source::parse(source).unwrap();
                Feed::new(source, rex, Model::new(LEAD.into(), None, 0))
            };
            let feeds = vec![
                feed(":session:home", local),
                feed("bert:session:away", bert),
            ];
            Follow::new(feeds, Tracker::default(), None)
        }

        #[test]
        fn one_stream_merges_every_source() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            let mut connected = Vec::new();
            let mut connect = |i: usize, s: &Source, g: u64| {
                connected.push((i, s.to_string(), g));
                Ok(())
            };
            assert!(f.start(&mut connect, 10).unwrap().is_empty());
            assert_eq!(
                connected,
                [
                    (0, ":session:home".to_owned(), 1),
                    (1, "bert:session:away".to_owned(), 1)
                ]
            );
            let blocked = (1, 1, status("block:b", "blocked", Some("Allow push?")));
            assert_eq!(
                f.message(blocked, 11).unwrap(),
                ["bert/docs blocked: Allow push?"]
            );
            f.message((0, 1, status("block:a", "done", None)), 12)
                .unwrap();
            f.message((1, 1, status("block:b", "done", None)), 12)
                .unwrap();
            let mut none = |_: usize, _: &Source, _: u64| Ok(());
            assert_eq!(f.tick(&mut none, 22), ["fix done", "bert/docs done"]);
            // Each source's sessions are its own: the remote's list is asked
            // of the remote.
            assert_eq!(
                bert.params("session.list_blocks")[0]["session_id"],
                "session:away"
            );
            f.message((0, 1, Some(Event::BlockClosed("block:a".into(), None))), 30)
                .unwrap();
            assert!(!f.done(30), "bert still has a worker");
            assert_eq!(
                f.message((1, 1, Some(Event::BlockClosed("block:b".into(), None))), 31)
                    .unwrap(),
                ["bert/docs closed"]
            );
            assert!(f.done(31));
        }

        #[test]
        fn a_lost_source_is_reported_kept_and_reconnected() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            let mut ok = |_: usize, _: &Source, _: u64| Ok(());
            f.start(&mut ok, 10).unwrap();
            assert_eq!(
                f.message((1, 1, None), 11).unwrap(),
                ["rexroster events: bert: the rex event stream ended, reconnecting"]
            );
            // Its worker is neither closed nor forgotten while it is down.
            assert_eq!(
                f.message((0, 1, Some(Event::BlockClosed("block:a".into(), None))), 12)
                    .unwrap(),
                ["fix closed"]
            );
            assert!(!f.done(12));
            // The stopped stream's late messages are ignored.
            assert!(
                f.message((1, 1, status("block:b", "blocked", Some("x"))), 12)
                    .unwrap()
                    .is_empty()
            );
            // The first try waits RETRY_SECS; a failed one is quiet, and the
            // next waits RETRY_SECS again.
            let mut down = |_: usize, _: &Source, _: u64| Err(anyhow::anyhow!("no route"));
            assert!(f.tick(&mut down, 11 + RETRY_SECS - 1).is_empty());
            assert_eq!(f.feeds[1].generation, 1);
            let t = 11 + RETRY_SECS;
            assert!(f.tick(&mut down, t).is_empty());
            assert_eq!(f.feeds[1].generation, 2);
            let mut tries = 0;
            let mut count = |_: usize, _: &Source, g: u64| {
                tries += 1;
                assert_eq!(g, 3);
                Ok(())
            };
            assert!(f.tick(&mut count, t + RETRY_SECS - 1).is_empty());
            assert_eq!(
                f.tick(&mut count, t + RETRY_SECS),
                ["rexroster events: bert: reconnected"]
            );
            assert_eq!(tries, 1);
            // The new stream's events count.
            assert_eq!(
                f.message((1, 3, status("block:b", "blocked", Some("Allow?"))), 20)
                    .unwrap(),
                ["bert/docs blocked: Allow?"]
            );
        }

        #[test]
        fn a_reconnect_reports_what_changed_while_down() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            let mut ok = |_: usize, _: &Source, _: u64| Ok(());
            f.start(&mut ok, 10).unwrap();
            f.message((1, 1, None), 11).unwrap();
            let meta = json!({"lead": LEAD, "task": "t"}).to_string();
            bert.on(
                "block:b program_status",
                json!({"records": [
                    {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
                    {"app": "claude-code", "state": "blocked", "msg": "Allow push?"},
                ]}),
            );
            assert_eq!(
                f.tick(&mut ok, 11 + RETRY_SECS),
                [
                    "rexroster events: bert: reconnected",
                    "bert/docs blocked: Allow push?"
                ]
            );
        }

        #[test]
        fn a_source_that_cant_connect_at_start_is_reported() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            bert.fail("session.list_blocks");
            let mut f = follow(&local, &bert);
            let mut ok = |_: usize, _: &Source, _: u64| Ok(());
            let lines = f.start(&mut ok, 10).unwrap();
            assert_eq!(lines.len(), 1);
            assert!(
                lines[0].starts_with("rexroster events: bert: can't connect, retrying: "),
                "{lines:?}"
            );
            // A source never reached may have workers: not done, even past
            // the startup grace.
            assert!(!f.done(10 + crate::model::STARTUP_GRACE_SECS + 1));
            // The lead's own session must connect.
            local.fail("session.list_blocks");
            let mut f = follow(&local, &bert);
            assert!(f.start(&mut ok, 10).is_err());
            local.heal();
            bert.fail("session.list_blocks");
            // And its stream ending is the end.
            local.heal();
            let mut f = follow(&local, &bert);
            f.start(&mut ok, 10).unwrap();
            assert!(f.message((0, 1, None), 11).is_err());
        }

        /// An event as Rex sends it: `kind` for `block`, with its label.
        fn labelled(kind: &str, block: &str, label: &str) -> Option<Event> {
            let event = json!({"type": kind, "payload": {"block_id": block, "label": label}});
            let line = json!({"type": "session_event", "payload": {"event": event}});
            crate::events::parse(&line.to_string())
        }

        fn meta_record(block: &str) -> Option<Event> {
            Some(Event::Status {
                block: block.into(),
                id: "meta".into(),
                record: Record {
                    app: "rexlead".into(),
                    state: "idle".into(),
                    msg: Some(json!({ "lead": LEAD }).to_string()),
                    updated_at: None,
                    pid: None,
                },
            })
        }

        /// Only the lead's own session.
        fn alone(rex: &Fake) -> Follow<'_> {
            let source = Source::parse(":session:home").unwrap();
            let feed = Feed::new(source, rex, Model::new(LEAD.into(), None, 0));
            Follow::new(vec![feed], Tracker::default(), None)
        }

        fn ok(_: usize, _: &Source, _: u64) -> Result<()> {
            Ok(())
        }

        const STATUS: &str = "block:a program_status";

        /// `block:a`'s worker, waiting on a prompt.
        fn block_a(rex: &Fake) {
            let meta = json!({"lead": LEAD, "task": "t"}).to_string();
            rex.on(
                STATUS,
                json!({"records": [
                    {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
                    {"app": "claude-code", "state": "blocked", "msg": "Allow?"},
                ]}),
            );
        }

        #[test]
        fn a_worker_whose_status_call_failed_is_read_again_without_an_event() {
            let rex = server("block:a", "fix");
            block_a(&rex);
            rex.fail(STATUS);
            let mut f = alone(&rex);
            assert!(f.start(&mut ok, 100).unwrap().is_empty());
            rex.heal();
            assert_eq!(f.tick(&mut ok, 101), ["fix blocked: Allow?"]);
            // Once read, it isn't asked for again.
            for now in 102..200 {
                assert!(f.tick(&mut ok, now).is_empty());
            }
            assert_eq!(rex.params(STATUS).len(), 2);
        }

        #[test]
        fn a_retry_keeps_what_events_brought_since_the_call_failed() {
            let rex = server("block:a", "fix");
            rex.fail(STATUS);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            // No meta record yet, so not known to be a worker.
            let blocked = (0, 1, status("block:a", "blocked", Some("Allow?")));
            assert!(f.message(blocked, 100).unwrap().is_empty());
            rex.heal();
            assert_eq!(f.tick(&mut ok, 101), ["fix blocked: Allow?"]);
        }

        #[test]
        fn a_block_that_always_fails_is_asked_ever_less_often_and_stops_holding_the_exit() {
            let rex = server("block:a", "fix");
            rex.fail(STATUS);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            let (mut asked, mut done) = (Vec::new(), None);
            for now in 101..=240 {
                let before = rex.params(STATUS).len();
                assert!(f.tick(&mut ok, now).is_empty());
                if rex.params(STATUS).len() > before {
                    asked.push(now - 100);
                }
                if f.done(now) {
                    done.get_or_insert(now - 100);
                }
            }
            assert_eq!(asked, [1, 3, 7, 15, 31, 61, 91, 121]);
            assert_eq!(done, Some(60));
        }

        #[test]
        fn a_remembered_worker_is_closed_only_once_its_block_is_gone() {
            let dir = reports_dir("unread");
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.reports = Some(dir.clone());
            f.start(&mut ok, 100).unwrap();
            // The state file's keys: the lead's own blocks go by their ids.
            let mut keys: Vec<_> = f.tracker.seen.keys().cloned().collect();
            keys.sort();
            assert_eq!(keys, ["bert/block:b", "block:a"]);
            let tracker = restart(&f.tracker, &dir);
            local.fail(STATUS);
            bert.fail("block:b program_status");
            let mut f = follow(&local, &bert);
            f.tracker = tracker;
            f.reports = Some(dir.clone());
            assert!(f.start(&mut ok, 110).unwrap().is_empty());
            // However long the calls fail, while the block is there.
            for now in 111..300 {
                assert!(f.tick(&mut ok, now).is_empty(), "{now}");
                assert!(!f.done(now), "{now}");
            }
            let closed = labelled("block_closed", "block:a", "fix");
            assert_eq!(f.message((0, 1, closed), 300).unwrap(), ["fix closed"]);
            // A listing without it says the same.
            bert.on("session.list_blocks", json!({"blocks": []}));
            assert_eq!(
                f.message((1, 1, Some(Event::ViewChanged)), 301).unwrap(),
                ["bert/docs closed"]
            );
            assert!(f.done(301));
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_remembered_worker_read_as_no_longer_ours_is_closed() {
            let dir = reports_dir("unread-other");
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            let tracker = restart(&f.tracker, &dir);
            rex.fail(STATUS);
            let mut f = alone(&rex);
            f.tracker = tracker;
            assert!(f.start(&mut ok, 110).unwrap().is_empty());
            rex.heal();
            let other = json!({"lead": "block:other"}).to_string();
            let meta = json!({"id": "meta", "state": "idle", "app": "rexlead", "msg": other});
            rex.on(STATUS, json!({"records": [{"state": "idle"}, meta]}));
            assert_eq!(f.tick(&mut ok, 111), ["fix closed"]);
            assert!(f.done(111));
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// `block:a`'s worker, in `state` since `at`, in Unix seconds under 60.
        fn stopped_since(rex: &Fake, state: &str, at: Option<u64>) {
            let at = at.map(|s| format!("1970-01-01T00:00:{s:02}Z"));
            let meta = json!({ "lead": LEAD }).to_string();
            rex.on(
                STATUS,
                json!({"records": [
                    {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
                    {"app": "claude-code", "state": state,
                        "updated_at": at},
                ]}),
            );
        }

        #[test]
        fn a_stop_from_before_the_start_is_silent_though_read_late() {
            // One with no time may be as old, so it counts as old.
            for at in [Some(5), Some(39), None] {
                let rex = server("block:a", "fix");
                stopped_since(&rex, "done", at);
                rex.fail(STATUS);
                let mut f = alone(&rex);
                f.start(&mut ok, 40).unwrap();
                rex.heal();
                for now in 41..80 {
                    assert!(f.tick(&mut ok, now).is_empty(), "{at:?} {now}");
                }
                // Its next turn counts.
                let event = |state| (0, 1, status("block:a", state, None));
                f.message(event("working"), 80).unwrap();
                f.message(event("done"), 81).unwrap();
                assert_eq!(f.tick(&mut ok, 91), ["fix done"]);
            }
        }

        #[test]
        fn a_stop_between_the_start_and_a_late_read_is_reported() {
            let dir = reports_dir("late-read");
            write_report(&dir.join("fix#1.md"), "fix#1 succeeded\n", 41);
            // An idle one may be new: it gets the word for that.
            for (state, want) in [
                ("done", "fix done: fix#1 succeeded ("),
                ("idle", "fix ready"),
            ] {
                let rex = server("block:a", "fix");
                rex.fail(STATUS);
                let mut f = alone(&rex);
                f.reports = Some(dir.clone());
                f.start(&mut ok, 40).unwrap();
                stopped_since(&rex, state, Some(42));
                for now in 41..44 {
                    assert!(f.tick(&mut ok, now).is_empty(), "{now}");
                }
                rex.heal();
                assert!(f.tick(&mut ok, 47).is_empty());
                let lines = f.tick(&mut ok, 57);
                assert_eq!(lines.len(), 1, "{lines:?}");
                assert!(lines[0].starts_with(want), "{lines:?}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_stop_in_the_second_of_the_late_read_is_reported() {
            // Also one whose clock runs ahead, or that stopped as `events`
            // started: a line too many beats a stop lost for good.
            for at in [40, 42, 43, 45] {
                let rex = server("block:a", "fix");
                rex.fail(STATUS);
                let mut f = alone(&rex);
                f.start(&mut ok, 40).unwrap();
                assert!(f.tick(&mut ok, 41).is_empty());
                rex.heal();
                stopped_since(&rex, "done", Some(at));
                let lines: Vec<_> = (43..80).flat_map(|n| f.tick(&mut ok, n)).collect();
                assert_eq!(lines, ["fix done"], "{at}");
            }
        }

        #[test]
        fn a_stop_an_event_brought_before_the_late_read_is_reported() {
            // Whatever time the record gives: an event is news.
            for at in [None, Some(30), Some(41)] {
                let rex = server("block:a", "fix");
                rex.fail(STATUS);
                let mut f = alone(&rex);
                f.start(&mut ok, 40).unwrap();
                f.message((0, 1, status("block:a", "working", None)), 40)
                    .unwrap();
                let mut done = status("block:a", "done", None);
                if let Some(Event::Status { record, .. }) = &mut done {
                    record.updated_at = at;
                }
                let mut lines = f.message((0, 1, done), 41).unwrap();
                rex.heal();
                stopped_since(&rex, "done", Some(41));
                lines.extend((41..80).flat_map(|n| f.tick(&mut ok, n)));
                assert_eq!(lines, ["fix done"], "{at:?}");
            }
        }

        #[test]
        fn a_worker_read_late_at_work_keeps_the_report_it_wrote_before() {
            let dir = reports_dir("late-turn");
            write_report(&dir.join("fix#1.md"), "fix#1 succeeded\n", 46);
            let rex = server("block:a", "fix");
            stopped_since(&rex, "working", Some(30));
            rex.fail(STATUS);
            let mut f = alone(&rex);
            f.reports = Some(dir.clone());
            f.start(&mut ok, 40).unwrap();
            rex.heal();
            assert!(f.tick(&mut ok, 47).is_empty());
            let done = (0, 1, status("block:a", "done", None));
            assert!(f.message(done, 49).unwrap().is_empty());
            let lines = f.tick(&mut ok, 59);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].starts_with("fix done: fix#1 succeeded ("),
                "{lines:?}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_worker_moved_to_another_session_and_back_is_followed_again() {
            // Rex keeps a block's id when its window moves.
            let rex = server("block:a", "fix");
            block_a(&rex);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            let there = json!({"blocks": [{"block_id": "block:a", "label": "fix"}]});
            rex.on("session.list_blocks", json!({"blocks": []}));
            let mut lines = |event, now| f.message((0, 1, event), now).unwrap();
            assert_eq!(lines(Some(Event::ViewChanged), 110), ["fix closed"]);
            assert!(lines(labelled("block_closed", "block:a", "fix"), 110).is_empty());
            rex.on("session.list_blocks", there);
            assert_eq!(
                lines(labelled("block_created", "block:a", "fix"), 120),
                ["fix blocked: Allow?"]
            );
            assert!(lines(Some(Event::ViewChanged), 120).is_empty());
            assert!(lines(status("block:a", "working", None), 121).is_empty());
            assert_eq!(
                lines(status("block:a", "blocked", Some("Push?")), 122),
                ["fix blocked: Push?"]
            );
        }

        #[test]
        fn a_worker_back_while_its_source_was_down_is_followed_again() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.start(&mut ok, 100).unwrap();
            let closed = labelled("block_closed", "block:b", "docs");
            assert_eq!(
                f.message((1, 1, closed), 110).unwrap(),
                ["bert/docs closed"]
            );
            f.message((1, 1, None), 111).unwrap();
            f.tick(&mut ok, 111 + RETRY_SECS);
            assert_eq!(
                f.message((1, 2, status("block:b", "blocked", Some("Allow?"))), 120)
                    .unwrap(),
                ["bert/docs blocked: Allow?"]
            );
        }

        #[test]
        fn the_exit_waits_for_a_block_that_hung_ones_kept_from_a_retry() {
            let rex = Fake::default();
            rex.on(
                "session.list_blocks",
                json!({"blocks": [
                    {"block_id": "block:0", "label": "hung"},
                    {"block_id": "block:a", "label": "fix"},
                ]}),
            );
            block_a(&rex);
            rex.fail("block:0 program_status");
            rex.fail(STATUS);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            rex.heal();
            rex.fail("block:0 program_status");
            rex.on_call("block:0 program_status", |_| {
                std::thread::sleep(Duration::from_millis(600));
            });
            // The pass ends with the slow call, and a rest follows it. The
            // hung block is due again too, for longer.
            assert!(f.tick(&mut ok, 101).is_empty());
            assert_eq!(rex.params(STATUS).len(), 1);
            assert!(!f.done(200));
            assert_eq!(f.tick(&mut ok, 200), ["fix blocked: Allow?"]);
        }

        #[test]
        fn a_clock_set_back_does_not_put_retries_off() {
            let rex = server("block:a", "fix");
            block_a(&rex);
            rex.fail(STATUS);
            let mut f = alone(&rex);
            f.start(&mut ok, 10_000).unwrap();
            // Still failing after the step, it is asked no more than usual,
            // and holds the exit no longer.
            for now in 6400..6500 {
                assert!(f.tick(&mut ok, now).is_empty());
            }
            assert_eq!(rex.params(STATUS).len(), 1 + 7);
            assert!(f.done(6500));
            rex.heal();
            let first = (6500..7000).find(|now| !f.tick(&mut ok, *now).is_empty());
            assert!(first.is_some_and(|t| t <= 6530), "{first:?}");
        }

        /// Rex dropping `block:a`'s records, as it words it.
        fn removed(ids: &[&str], reason: &str) -> Message {
            let payload = json!({"block_id": "block:a", "name": "program_status_removed",
                "payload": {"ids": ids, "reason": reason}});
            let line = json!({"type": "session_event",
                "payload": {"event": {"type": "block_event", "payload": payload}}});
            (0, 1, crate::events::parse(&line.to_string()))
        }

        /// What `state=clear` removes.
        const ALL: &[&str] = &["", "meta"];

        fn root(state: &str, msg: Option<&str>) -> Message {
            (0, 1, status("block:a", state, msg))
        }

        /// A `program_status` answer holding only a root record.
        fn only_root(rex: &Fake, state: &str, msg: Option<&str>) {
            rex.on(
                STATUS,
                json!({"records": [{"app": "claude-code", "state": state, "msg": msg}]}),
            );
        }

        #[test]
        fn a_worker_that_clears_its_records_is_followed_on() {
            // Claude Code clears them when the user trusts its folder.
            let rex = server("block:a", "fix");
            block_a(&rex);
            let mut f = alone(&rex);
            assert_eq!(f.start(&mut ok, 100).unwrap(), ["fix blocked: Allow?"]);
            assert!(f.message(removed(ALL, "clear"), 110).unwrap().is_empty());
            assert!(!f.done(110));
            assert!(f.message(root("idle", None), 112).unwrap().is_empty());
            assert!(f.tick(&mut ok, 121).is_empty());
            assert_eq!(f.tick(&mut ok, 122), ["fix ready"]);
            f.message(root("working", None), 130).unwrap();
            // Its task is still known.
            let lines = f.message(root("blocked", None), 131).unwrap();
            assert_eq!(lines, ["fix blocked: t"]);
            assert_eq!(rex.params(STATUS).len(), 1);
        }

        /// What Rex answers for a pane with its own shell in front.
        fn shell_in_front() -> Value {
            let shell = json!({"pid": 7, "name": "zsh", "argv0": "-zsh"});
            json!({"child": shell, "foreground": shell})
        }

        /// `block:a`'s pane has its own shell in front.
        fn at_prompt(rex: &Fake) {
            rex.on(PROCESS, shell_in_front());
        }

        const PROCESS: &str = "block:a process";

        fn closed() -> Message {
            (0, 1, labelled("block_closed", "block:a", "fix"))
        }

        #[test]
        fn a_program_that_ends_after_a_clear_exited() {
            let rex = server("block:a", "fix");
            // In a pane that stays open, Rex says nothing more.
            at_prompt(&rex);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(f.message(removed(ALL, "clear"), 110).unwrap().is_empty());
            assert!(f.tick(&mut ok, 119).is_empty());
            assert!(!f.done(119));
            assert_eq!(f.tick(&mut ok, 120), ["fix exited"]);
            // What the user runs there next is theirs, a clear included.
            assert!(f.done(120));
            for event in [
                root("blocked", None),
                removed(&[""], "clear"),
                root("idle", None),
                closed(),
            ] {
                assert!(f.message(event, 125).unwrap().is_empty());
                assert!(f.tick(&mut ok, 140).is_empty());
                assert!(f.done(140));
            }
            // Its block may close first.
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(&[""], "clear"), 110).unwrap();
            assert_eq!(
                f.message(closed(), 111).unwrap(),
                ["fix exited", "fix closed"]
            );
        }

        #[test]
        fn a_program_that_ends_without_a_clear_exited_at_once() {
            for (ids, reason) in [
                (&[""][..], "foreground"),
                (&[""], "child_exited"),
                (&["meta"], "foreground"),
                (ALL, "foreground"),
            ] {
                let rex = server("block:a", "fix");
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                let lines = f.message(removed(ids, reason), 110).unwrap();
                assert_eq!(lines, ["fix exited"]);
                // What the user runs there next is theirs.
                assert!(f.message(root("blocked", None), 111).unwrap().is_empty());
                assert!(f.tick(&mut ok, 119).is_empty());
                assert!(!f.done(119), "its block may be closing");
                assert!(f.tick(&mut ok, 120).is_empty());
                assert!(f.done(120));
                assert!(f.message(closed(), 121).unwrap().is_empty());
                // A block of its own closes with it.
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                f.message(removed(ids, reason), 110).unwrap();
                assert_eq!(f.message(closed(), 110).unwrap(), ["fix closed"]);
            }
        }

        /// What Rex answers for `block:a`'s pane with Claude Code in front.
        fn claude_in_front(rex: &Fake) {
            let shell = json!({"pid": 7, "name": "zsh", "argv0": "-zsh"});
            let claude = json!({"pid": 8, "name": "2.1.358", "argv0": "claude"});
            rex.on(PROCESS, json!({"child": shell, "foreground": claude}));
        }

        /// `block:a`'s root record as the program `pid` sets it.
        fn root_by(pid: u64, state: &str) -> Message {
            let record = json!({"app": "claude-code", "state": state, "owner": {"pid": pid}});
            let payload = json!({"block_id": "block:a", "name": "program_status_changed",
                "payload": {"record": record}});
            let line = json!({"type": "session_event",
                "payload": {"event": {"type": "block_event", "payload": payload}}});
            (0, 1, crate::events::parse(&line.to_string()))
        }

        #[test]
        fn a_worker_that_waits_in_a_dialog_without_a_record_is_kept() {
            // Claude Code asks about an MCP server after the folder prompt.
            let rex = server("block:a", "fix");
            claude_in_front(&rex);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(ALL, "clear"), 110).unwrap();
            for now in 110..200 {
                assert!(f.tick(&mut ok, now).is_empty(), "{now}");
                assert!(!f.done(now));
            }
            // Every 10 s up to 170, then every 30 s; twice at first, to learn
            // that it is Claude Code.
            assert_eq!(rex.params(PROCESS).len(), 7);
            f.message(root("idle", None), 200).unwrap();
            assert_eq!(f.tick(&mut ok, 210), ["fix ready"]);
            f.tick(&mut ok, 300);
            assert_eq!(rex.params(PROCESS).len(), 7);
            // One that ends in the dialog is noticed, though nothing says so,
            // and a call that fails is no end.
            f.message(removed(&[""], "clear"), 300).unwrap();
            rex.fail(PROCESS);
            assert!((301..340).all(|now| f.tick(&mut ok, now).is_empty()));
            rex.heal();
            at_prompt(&rex);
            assert_eq!(f.tick(&mut ok, 340), ["fix exited"]);
            assert!(f.done(340));
        }

        const MODES: &str = "block:a modes";
        const TITLE: &str = "block:a title";
        const SCREEN: &str = "block:a format";
        const DIALOG: &str = "❯ Continue without it\n\nenter to confirm · esc to reject\n";
        const MAIN: &str =
            "enter to confirm\n────\n❯ Try \"fix lint errors\"\n────\n manual mode on\n";

        /// What Rex answers for the text on any block's screen.
        fn screen(rex: &Fake, text: &str) {
            rex.on(SCREEN, json!({ "content": text }));
        }
        const STUCK: &str = "fix blocked: no status yet, read its screen";

        /// What Rex answers for `block:a`'s terminal modes: as Claude Code
        /// has them in a startup dialog, or before it shows anything.
        fn dialog(rex: &Fake, shown: bool) {
            let paste = json!({"name": "bracketed_paste", "number": 2004, "set": shown});
            rex.on(MODES, json!({ "modes": [paste] }));
            // The shell it was started from may have set one.
            rex.on(TITLE, json!({"title": "~/repo", "owner": {"pid": 7}}));
            screen(rex, if shown { DIALOG } else { "" });
        }

        /// The lines of a tick every second, with their times.
        fn ticks(f: &mut Follow, times: std::ops::Range<u64>) -> Vec<(u64, String)> {
            let mut out = Vec::new();
            for now in times {
                out.extend(f.tick(&mut ok, now).into_iter().map(|line| (now, line)));
            }
            out
        }

        #[test]
        fn a_worker_stuck_in_a_dialog_without_a_status_is_reported_once() {
            // After the folder prompt, or as the first thing it shows, in a
            // worker started before `events` or after.
            for start in ["cleared", "first", "spawned"] {
                let rex = server("block:a", "fix");
                claude_in_front(&rex);
                dialog(&rex, true);
                match start {
                    "first" => records_by(&rex, 8, true, None),
                    "spawned" => rex.on("session.list_blocks", json!({"blocks": []})),
                    _ => {}
                }
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                match start {
                    "cleared" => drop(f.message(removed(ALL, "clear"), 100).unwrap()),
                    "spawned" => {
                        records_by(&rex, 8, true, None);
                        let created = labelled("block_created", "block:a", "fix");
                        f.message((0, 1, created), 100).unwrap();
                        f.message((0, 1, meta_record("block:a")), 100).unwrap();
                    }
                    _ => {}
                }
                assert_eq!(ticks(&mut f, 100..400), [(132, STUCK.into())], "{start}");
                // Answered.
                f.message(root("idle", None), 400).unwrap();
                assert_eq!(f.tick(&mut ok, 410), ["fix ready"]);
                // The next wait is another one.
                f.message(removed(ALL, "clear"), 500).unwrap();
                assert_eq!(ticks(&mut f, 500..700), [(532, STUCK.into())]);
            }
        }

        #[test]
        fn a_new_worker_that_quits_before_any_status_exited() {
            let rex = server("block:a", "fix");
            rex.on("session.list_blocks", json!({"blocks": []}));
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            let created = labelled("block_created", "block:a", "fix");
            f.message((0, 1, created), 100).unwrap();
            f.message((0, 1, meta_record("block:a")), 100).unwrap();
            assert!(ticks(&mut f, 100..115).is_empty());
            // In a pane whose shell stays.
            at_prompt(&rex);
            let lines = ticks(&mut f, 115..140);
            assert_eq!(lines, [(120, "fix exited".into())]);
        }

        #[test]
        fn a_dialog_is_known_by_the_keys_it_names_last() {
            for (text, stuck) in [
                (DIALOG, true),
                ("[✔] two\n\n  space to select · esc to reject all", true),
                (
                    "↑/↓ to navigate · Enter to\ncontinue · ctrl+t to disable",
                    true,
                ),
                (MAIN, false),
                ("enter to confirm\n────\n❯ fix it", false),
                ("❯ fix it\n manual mode on · esc to interrupt", false),
                ("", false),
            ] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, None);
                claude_in_front(&rex);
                dialog(&rex, true);
                screen(&rex, text);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                assert_eq!(!ticks(&mut f, 100..200).is_empty(), stuck, "{text}");
            }
        }

        #[test]
        fn a_second_dialog_without_a_status_is_reported_too() {
            let rex = server("block:a", "fix");
            claude_in_front(&rex);
            dialog(&rex, true);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(ALL, "clear"), 100).unwrap();
            assert_eq!(ticks(&mut f, 100..161).len(), 1);
            dialog(&rex, false);
            assert!(ticks(&mut f, 161..200).is_empty());
            dialog(&rex, true);
            assert_eq!(ticks(&mut f, 200..400), [(254, STUCK.into())]);
        }

        #[test]
        fn a_new_run_stuck_in_the_same_terminal_is_reported_too() {
            let tagged = |pid| {
                let mut meta = meta_record("block:a");
                if let Some(Event::Status { record, .. }) = &mut meta {
                    record.pid = Some(pid);
                }
                (0, 1, meta)
            };
            // Run again after its exit was seen, or before; or the same one,
            // its record set again.
            for (exits, pid, again) in [(true, 9, true), (false, 9, true), (false, 8, false)] {
                let rex = server("block:a", "fix");
                claude_in_front(&rex);
                dialog(&rex, true);
                records_by(&rex, 8, true, None);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                assert_eq!(ticks(&mut f, 100..150), [(132, STUCK.into())]);
                if exits {
                    at_prompt(&rex);
                    let lines = ticks(&mut f, 150..165);
                    assert_eq!(lines, [(152, "fix exited".into())]);
                    claude_in_front(&rex);
                }
                f.message(removed(ALL, "clear"), 165).unwrap();
                f.message(tagged(pid), 165).unwrap();
                let want = Vec::from_iter(again.then(|| (197, STUCK.to_owned())));
                assert_eq!(ticks(&mut f, 165..300), want, "{exits} {pid}");
            }
        }

        #[test]
        fn a_title_counts_only_if_claude_code_set_it_on_its_main_screen() {
            // A shell sets one for the command it starts, and Rex may take it
            // for the program's. One that ended may have left one, too.
            for (title, pid, stuck) in [
                ("rexroster tag: ~/repo", 8, true),
                ("claude", 8, true),
                ("Claude Code", 6, true),
                ("Claude Code", 8, false),
                ("✳ Claude Code", 8, false),
            ] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, None);
                claude_in_front(&rex);
                dialog(&rex, true);
                let owner = json!({"pid": pid, "name": "2.1.358"});
                rex.on(TITLE, json!({"title": title, "owner": owner}));
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                let want = Vec::from_iter(stuck.then(|| (132, STUCK.to_owned())));
                assert_eq!(ticks(&mut f, 100..200), want, "{title} {pid}");
            }
        }

        #[test]
        fn an_answered_dialog_is_not_reported_whenever_that_was() {
            // Its text stays until the main screen is drawn. Pastes are off
            // while Claude Code loads, and come back just before the title.
            // A session's own title tells once a look has seen the dialog's.
            for (title, from) in [("Claude Code", 101), ("sailing trip", 111)] {
                for answered in from..132 {
                    let rex = server("block:a", "fix");
                    records_by(&rex, 8, true, None);
                    claude_in_front(&rex);
                    dialog(&rex, true);
                    let mut f = alone(&rex);
                    f.start(&mut ok, 100).unwrap();
                    let mut lines = ticks(&mut f, 100..answered);
                    rex.on(MODES, json!({"modes": []}));
                    lines.extend(ticks(&mut f, answered..answered + 4));
                    let paste = json!({"name": "bracketed_paste", "number": 2004, "set": true});
                    rex.on(MODES, json!({ "modes": [paste] }));
                    lines.extend(ticks(&mut f, answered + 4..answered + 5));
                    rex.on(TITLE, json!({"title": title, "owner": {"pid": 8}}));
                    lines.extend(ticks(&mut f, answered + 5..answered + 90));
                    assert_eq!(lines, [], "{title} {answered}");
                }
            }
        }

        #[test]
        fn a_worker_killed_in_a_dialog_only_exited() {
            for killed in 101..132 {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, None);
                claude_in_front(&rex);
                dialog(&rex, true);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                assert!(ticks(&mut f, 100..killed).is_empty());
                // The shell takes pastes, too, and the text stays.
                at_prompt(&rex);
                let lines = ticks(&mut f, killed..killed + 60);
                let lines: Vec<&str> = lines.iter().map(|l| &*l.1).collect();
                assert_eq!(lines, ["fix exited"], "{killed}");
            }
        }

        #[test]
        fn a_look_without_an_answer_is_no_gap_between_dialogs() {
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, true);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..115).is_empty());
            rex.fail(MODES);
            assert!(ticks(&mut f, 115..400).is_empty());
            rex.heal();
            let looks = rex.params(MODES).len();
            let mut now = 400;
            while rex.params(MODES).len() == looks {
                assert!(f.tick(&mut ok, now).is_empty());
                now += 1;
                assert!(now < 500);
            }
            // The first good look was at now - 1, and the next one is sure.
            assert_eq!(ticks(&mut f, now..now + 90), [(now + 1, STUCK.into())]);
        }

        #[test]
        fn a_slow_rex_still_finds_the_dialog() {
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, true);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            rex.on_call(PROCESS, |_| std::thread::sleep(Duration::from_millis(500)));
            let from = rex.methods().len();
            // The first pass only learns that it is Claude Code.
            assert!(ticks(&mut f, 101..111).is_empty());
            assert_eq!(rex.methods()[from..], [PROCESS]);
            // After a rest, the look asks everything at once.
            assert!(ticks(&mut f, 111..120).is_empty());
            assert_eq!(rex.methods()[from + 1..], [PROCESS, MODES, TITLE, SCREEN]);
            assert_eq!(ticks(&mut f, 120..170).len(), 1);
        }

        #[test]
        fn a_slow_look_does_not_put_off_the_one_that_makes_sure() {
            // The two must be closer than Claude Code takes to load.
            for ms in [0, 600, 1000] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, None);
                claude_in_front(&rex);
                dialog(&rex, true);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                assert!(ticks(&mut f, 100..125).is_empty());
                rex.on_call(MODES, move |_| {
                    std::thread::sleep(Duration::from_millis(ms))
                });
                let mut looks = Vec::new();
                let mut now = 125;
                let lines = loop {
                    let before = rex.params(MODES).len();
                    let lines = f.tick(&mut ok, now);
                    if rex.params(MODES).len() > before {
                        looks.push(now);
                    }
                    if !lines.is_empty() {
                        break lines;
                    }
                    now += 1;
                    assert!(now < 200, "{ms}");
                };
                assert_eq!(lines, [STUCK]);
                assert_eq!(looks[1] - looks[0], 2, "{ms}: {looks:?}");
                assert_eq!(looks.len(), 2, "{ms}: {looks:?}");
            }
        }

        #[test]
        fn two_looks_far_apart_do_not_make_sure() {
            // The second look comes late: Claude Code may have loaded since.
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, true);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..131).is_empty());
            assert!(f.tick(&mut ok, 133).is_empty());
            assert_eq!(ticks(&mut f, 134..150), [(135, STUCK.into())]);
        }

        #[test]
        fn a_look_answered_much_later_than_the_last_does_not_make_sure() {
            // Claude Code may have loaded between its start and its answers.
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, true);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..131).is_empty());
            rex.on_call(MODES, |_| std::thread::sleep(Duration::from_millis(1300)));
            assert!(ticks(&mut f, 131..133).is_empty());
            // From then on each takes as long, and that is no reason to wait.
            assert_eq!(ticks(&mut f, 133..160).len(), 1);
        }

        #[test]
        fn a_title_the_shell_sets_late_does_not_hide_a_stuck_worker() {
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, true);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..115).is_empty());
            rex.on(TITLE, json!({"title": "fix", "owner": {"pid": 7}}));
            assert!(ticks(&mut f, 115..125).is_empty());
            rex.on(TITLE, json!({"title": "fix", "owner": {"pid": 8}}));
            assert_eq!(ticks(&mut f, 125..200), [(132, STUCK.into())]);
        }

        #[test]
        fn looks_for_a_dialog_become_rare_but_do_not_end() {
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, false);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..1000).is_empty());
            let calls = |key: &str| rex.methods().iter().filter(|m| *m == key).count();
            let (looks, asks) = (calls(MODES), calls(PROCESS));
            assert!(ticks(&mut f, 1000..2200).is_empty());
            assert_eq!((calls(MODES) - looks, calls(PROCESS) - asks), (10, 40));
            dialog(&rex, true);
            assert_eq!(ticks(&mut f, 2200..2460).len(), 1);
        }

        #[test]
        fn a_dialog_that_has_a_status_is_not_reported_again() {
            // Its record that names the lead is gone, and whether it still
            // runs isn't known at first.
            let dir = reports_dir("dialog-with-status");
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, Some("working"));
            let mut f = alone(&rex);
            f.start(&mut ok, 90).unwrap();
            let mut next = rerun(&rex, &f, &dir);
            records_by(&rex, 8, false, Some("blocked"));
            rex.fail(PROCESS);
            dialog(&rex, true);
            next.start(&mut ok, 100).unwrap();
            rex.heal();
            claude_in_front(&rex);
            let lines = ticks(&mut next, 100..300);
            assert!(lines.iter().all(|(_, line)| line != STUCK), "{lines:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_new_run_after_a_restart_is_reported_too() {
            // The pid of the last one isn't known then, but its exit is.
            let dir = reports_dir("restart-new-run");
            let rex = server("block:a", "fix");
            claude_in_front(&rex);
            dialog(&rex, true);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(ALL, "clear"), 100).unwrap();
            assert_eq!(ticks(&mut f, 100..140).len(), 1);
            records_by(&rex, 8, false, None);
            let mut next = rerun(&rex, &f, &dir);
            next.start(&mut ok, 150).unwrap();
            assert!(ticks(&mut next, 150..200).is_empty());
            at_prompt(&rex);
            let lines: Vec<String> = ticks(&mut next, 200..225)
                .into_iter()
                .map(|l| l.1)
                .collect();
            assert_eq!(lines, ["fix exited"]);
            claude_in_front(&rex);
            next.message((0, 1, meta_record("block:a")), 225).unwrap();
            assert_eq!(ticks(&mut next, 225..300), [(257, STUCK.into())]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_clock_set_back_does_not_hold_up_a_stuck_worker() {
            let rex = server("block:a", "fix");
            claude_in_front(&rex);
            dialog(&rex, true);
            records_by(&rex, 8, true, None);
            let mut f = alone(&rex);
            f.start(&mut ok, 5000).unwrap();
            assert!(ticks(&mut f, 5000..5015).is_empty());
            assert_eq!(ticks(&mut f, 1400..1500), [(1422, STUCK.into())]);
        }

        #[test]
        fn a_worker_that_only_starts_slowly_is_not_blocked() {
            // Nothing shown for minutes; then a dialog, answered at once; then
            // its main screen, long before the status that goes with it.
            let rex = server("block:a", "fix");
            claude_in_front(&rex);
            dialog(&rex, false);
            records_by(&rex, 8, true, None);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..400).is_empty());
            assert!(!f.done(400));
            dialog(&rex, true);
            assert!(ticks(&mut f, 400..430).is_empty());
            dialog(&rex, false);
            assert!(ticks(&mut f, 430..500).is_empty());
            dialog(&rex, true);
            let owner = json!({"pid": 8, "name": "2.1.358"});
            rex.on(TITLE, json!({"title": "Claude Code", "owner": owner}));
            assert!(ticks(&mut f, 500..700).is_empty());
            f.message(root("idle", None), 700).unwrap();
            assert_eq!(f.tick(&mut ok, 710), ["fix ready"]);
        }

        #[test]
        fn a_program_that_never_sends_a_status_is_not_blocked() {
            let front = |name: &str, argv0: &str| json!({"pid": 8, "name": name, "argv0": argv0});
            let on = json!({"name": "bracketed_paste", "number": 2004, "set": true});
            for front in [
                front("bash", "bash"),
                front("zsh", "-zsh"),
                front("make", "make"),
                front("bash", "/tmp/claude.sh"),
                front("python3.13", "python3"),
                json!({"pid": 8, "name": "python3.13", "argv0": "/usr/bin/python3",
                    "script": "/opt/bin/claude"}),
            ] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, None);
                rex.on(PROCESS, json!({"child": front, "foreground": front}));
                rex.on(MODES, json!({ "modes": [on] }));
                rex.on(TITLE, json!({"title": ""}));
                screen(&rex, DIALOG);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                assert!(ticks(&mut f, 100..300).is_empty(), "{front}");
                assert!(!f.done(300));
            }
            // Nor is `claude -p`, whatever it prints.
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, false);
            let off = json!({"name": "bracketed_paste", "number": 2004, "set": false});
            let other = json!({"name": "wraparound", "number": 7, "set": true});
            rex.on(MODES, json!({ "modes": [off, other] }));
            screen(&rex, DIALOG);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..300).is_empty());
            // Nor is Claude Code told to set no title, on its main screen: it
            // never sets a status then either.
            let rex = server("block:a", "fix");
            records_by(&rex, 8, true, None);
            claude_in_front(&rex);
            dialog(&rex, true);
            screen(&rex, MAIN);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!(ticks(&mut f, 100..300).is_empty());
            // Nor when Rex doesn't say how its terminal is.
            for answer in [None, Some(json!({})), Some(json!({"modes": null}))] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, None);
                claude_in_front(&rex);
                dialog(&rex, true);
                match answer {
                    Some(answer) => rex.on(MODES, answer),
                    None => rex.fail(TITLE),
                }
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                assert!(ticks(&mut f, 100..300).is_empty());
            }
        }

        #[test]
        fn a_restart_reports_a_stuck_worker_unless_the_last_run_did() {
            for meta in [true, false] {
                for reported in [true, false] {
                    let dir = reports_dir("restart-stuck");
                    let rex = server("block:a", "fix");
                    claude_in_front(&rex);
                    dialog(&rex, true);
                    let mut f = alone(&rex);
                    f.start(&mut ok, 100).unwrap();
                    f.message(removed(ALL, "clear"), 100).unwrap();
                    let until = if reported { 140 } else { 115 };
                    assert_eq!(ticks(&mut f, 100..until).len(), usize::from(reported));
                    records_by(&rex, 8, meta, None);
                    let mut next = rerun(&rex, &f, &dir);
                    assert!(next.start(&mut ok, 150).unwrap().is_empty());
                    let want: &[_] = if reported {
                        &[]
                    } else {
                        &[(182, STUCK.to_owned())]
                    };
                    assert_eq!(ticks(&mut next, 150..300), want, "{meta} {reported}");
                    next.message(root("idle", None), 300).unwrap();
                    assert_eq!(next.tick(&mut ok, 310), ["fix ready"]);
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
        }

        #[test]
        fn a_restart_does_not_take_a_program_without_a_dialog_for_the_worker() {
            let dir = reports_dir("restart-no-dialog");
            let rex = server("block:a", "fix");
            claude_in_front(&rex);
            dialog(&rex, false);
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(ALL, "clear"), 100).unwrap();
            records_by(&rex, 8, false, None);
            let mut next = rerun(&rex, &f, &dir);
            assert!(next.start(&mut ok, 150).unwrap().is_empty());
            assert!(ticks(&mut next, 150..195).is_empty());
            assert!(next.feeds[0].model.rows(195).is_empty());
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_worker_already_at_its_first_prompt_is_ready() {
            for (state, want) in [
                ("idle", &["fix ready"][..]),
                ("done", &[]),
                ("working", &[]),
            ] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, Some(state));
                let mut f = alone(&rex);
                assert!(f.start(&mut ok, 100).unwrap().is_empty());
                assert!(f.tick(&mut ok, 109).is_empty());
                assert_eq!(f.tick(&mut ok, 110), want, "{state}");
                assert!(ticks(&mut f, 111..200).is_empty());
                // Briefed before the line was due.
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                f.message(root("working", None), 105).unwrap();
                assert!(ticks(&mut f, 105..200).is_empty());
            }
        }

        #[test]
        fn a_restart_keeps_a_worker_that_waits_in_a_dialog() {
            let dir = reports_dir("restart-dialog");
            let rex = server("block:a", "fix");
            let mut f = after_rex_restart(&rex, &dir, Some(removed(ALL, "clear")));
            claude_in_front(&rex);
            for now in 120..200 {
                let lines = if now == 120 {
                    f.start(&mut ok, now).unwrap()
                } else {
                    f.tick(&mut ok, now)
                };
                assert!(lines.is_empty(), "{now}: {lines:?}");
                assert!(!f.done(now));
            }
            f.message(root("idle", None), 200).unwrap();
            assert_eq!(f.tick(&mut ok, 210), ["fix ready"]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_suspended_program_that_goes_on_is_the_worker_again() {
            // Ctrl-Z, then `fg`: within 10 s, and after it was forgotten.
            for back in [113, 140] {
                let dir = reports_dir("suspended");
                let path = dir.join("fix#1.md");
                write_report(&path, "fix#1 succeeded\n", 108);
                let rex = server("block:a", "fix");
                let mut f = alone(&rex);
                f.reports = Some(dir.clone());
                f.start(&mut ok, 100).unwrap();
                f.message(root_by(8, "working"), 105).unwrap();
                let lines = f.message(removed(&[""], "foreground"), 110).unwrap();
                assert_eq!(lines, ["fix exited"]);
                f.tick(&mut ok, back - 1);
                // Another program's record is not the worker's.
                let lines = f.message(root_by(9, "blocked"), back - 1).unwrap();
                assert!(lines.is_empty(), "{lines:?}");
                f.message(root_by(8, "done"), back).unwrap();
                assert!(!f.done(back + 9));
                let done = format!("fix done: fix#1 succeeded ({})", path.display());
                assert_eq!(f.tick(&mut ok, back + 10), [done]);
                let _ = std::fs::remove_dir_all(&dir);
            }
        }

        #[test]
        fn records_lost_for_another_reason_are_no_exit() {
            for reason in ["reset", "prompt", "something new"] {
                let rex = server("block:a", "fix");
                claude_in_front(&rex);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                f.message(removed(ALL, reason), 110).unwrap();
                assert!((111..150).all(|now| f.tick(&mut ok, now).is_empty()));
                // It ends, and its shell says so.
                at_prompt(&rex);
                assert_eq!(f.tick(&mut ok, 150), ["fix exited"], "{reason}");
            }
            // Rex keeps so many records per block, and drops the oldest.
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(&["meta"], "evicted"), 110).unwrap();
            f.message(removed(&[""], "evicted"), 110).unwrap();
            assert!((111..150).all(|now| f.tick(&mut ok, now).is_empty()));
            assert!(rex.params(PROCESS).is_empty());
            f.message(root("done", None), 150).unwrap();
            assert_eq!(f.tick(&mut ok, 160), ["fix done"]);
        }

        #[test]
        fn a_reconnect_waits_for_a_worker_whose_records_are_not_back() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.start(&mut ok, 100).unwrap();
            f.message((1, 1, None), 110).unwrap();
            bert.on("block:b program_status", json!({"records": []}));
            let lines = f.tick(&mut ok, 115);
            assert_eq!(lines, ["rexroster events: bert: reconnected"]);
            assert!(!f.feeds[1].done(116));
            let lines = f.message((1, 2, status("block:b", "blocked", None)), 116);
            assert_eq!(lines.unwrap(), ["bert/docs blocked: t"]);
        }

        #[test]
        fn another_leads_worker_without_records_holds_nothing_open() {
            // Its window moves to another session and back, or the source is
            // lost for a while. Its program is still in front.
            for moves in [true, false] {
                let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
                let listed = json!({"blocks": [{"block_id": "block:b", "label": "docs"}]});
                let status = "block:b program_status";
                let theirs = json!({"id": "meta", "app": "rexlead", "state": "idle",
                    "msg": json!({"lead": "block:other-lead"}).to_string()});
                bert.on(status, json!({ "records": [theirs] }));
                let claude = json!({"pid": 8, "name": "2.1.358", "argv0": "claude"});
                bert.on(
                    "block:b process",
                    json!({"child": claude, "foreground": claude}),
                );
                let mut f = follow(&local, &bert);
                f.start(&mut ok, 100).unwrap();
                let cleared = Event::StatusRemoved {
                    block: "block:b".into(),
                    ids: vec![String::new(), "meta".into()],
                    why: crate::events::Removal::Cleared,
                };
                f.message((1, 1, Some(cleared)), 105).unwrap();
                bert.on(status, json!({"records": []}));
                if moves {
                    bert.on("session.list_blocks", json!({"blocks": []}));
                    f.message((1, 1, Some(Event::ViewChanged)), 110).unwrap();
                    bert.on("session.list_blocks", listed);
                    f.message((1, 1, Some(Event::ViewChanged)), 111).unwrap();
                } else {
                    f.message((1, 1, None), 110).unwrap();
                    let lines = f.tick(&mut ok, 115);
                    assert_eq!(lines, ["rexroster events: bert: reconnected"]);
                }
                assert_eq!(f.message(closed(), 120).unwrap(), ["fix closed"]);
                for now in 121..160 {
                    assert!(f.tick(&mut ok, now).is_empty(), "{now}");
                }
                assert_eq!(f.feeds[1].model.unsure().count(), 0, "{moves}");
                assert!(bert.params("block:b process").is_empty(), "{moves}");
                assert!(f.done(160), "{moves}");
            }
        }

        #[test]
        fn a_reconnect_does_not_wait_for_a_worker_that_exited() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.start(&mut ok, 100).unwrap();
            let ended = Event::StatusRemoved {
                block: "block:b".into(),
                ids: vec![String::new()],
                why: crate::events::Removal::Ended,
            };
            let lines = f.message((1, 1, Some(ended)), 105).unwrap();
            assert_eq!(lines, ["bert/docs exited"]);
            f.message((1, 1, None), 110).unwrap();
            bert.on("block:b program_status", json!({"records": []}));
            let lines = f.tick(&mut ok, 115);
            assert_eq!(lines, ["rexroster events: bert: reconnected"]);
            assert!(f.feeds[1].done(116));
            // Nor is what runs there now the worker.
            let blocked = (1, 2, status("block:b", "blocked", None));
            assert!(f.message(blocked, 116).unwrap().is_empty());
        }

        #[test]
        fn a_cleared_worker_whose_window_moves_away_and_back_is_followed_again() {
            let listed = json!({"blocks": [{"block_id": "block:a", "label": "fix"}]});
            for closes in [true, false] {
                let rex = server("block:a", "fix");
                claude_in_front(&rex);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                f.message(removed(ALL, "clear"), 110).unwrap();
                f.message(root("working", None), 111).unwrap();
                rex.on("session.list_blocks", json!({"blocks": []}));
                let moved = || (0, 1, Some(Event::ViewChanged));
                let mut lines = Vec::new();
                if closes {
                    lines.extend(f.message(closed(), 120).unwrap());
                }
                lines.extend(f.message(moved(), 120).unwrap());
                assert_eq!(lines, ["fix closed"]);
                // Rex sends its record before it says the block is there.
                f.message(root("blocked", None), 130).unwrap();
                only_root(&rex, "blocked", None);
                rex.on("session.list_blocks", listed.clone());
                let created = (0, 1, labelled("block_created", "block:a", "fix"));
                assert_eq!(f.message(created, 130).unwrap(), ["fix blocked: t"]);
                assert!(!f.done(200));
            }
        }

        #[test]
        fn a_clock_set_back_does_not_hold_an_exit_up() {
            for (ids, reason) in [(ALL, "clear"), (&[""][..], "foreground")] {
                let rex = server("block:a", "fix");
                at_prompt(&rex);
                let mut f = alone(&rex);
                f.start(&mut ok, 10_000).unwrap();
                f.message(removed(ids, reason), 10_100).unwrap();
                for now in 6_400..6_440 {
                    f.tick(&mut ok, now);
                }
                assert!(f.tracker.seen.is_empty() && f.done(6_440), "{reason}");
            }
        }

        #[test]
        fn a_fresh_run_does_not_take_a_pane_whose_program_ended_for_a_worker() {
            // Rex keeps the meta record when only the program is gone.
            let rex = server("block:a", "fix");
            let meta = json!({"lead": LEAD, "task": "t"}).to_string();
            let meta = json!({"id": "meta", "app": "rexlead", "state": "idle", "msg": meta});
            rex.on(STATUS, json!({ "records": [meta] }));
            at_prompt(&rex);
            let mut f = alone(&rex);
            assert!(f.start(&mut ok, 100).unwrap().is_empty());
            assert!((101..140).all(|now| f.tick(&mut ok, now).is_empty()));
            assert!(f.done(140));
            // Nor does a roster, whose listings only read new blocks.
            let mut m = Model::new(LEAD.into(), None, 100);
            m.refresh(&rex, "s", 100).unwrap();
            assert!(m.rows(100).is_empty() && m.should_exit(130));
            // One that is still to set a root record, run by a shell script
            // that Rex started as `-bash`, is a worker.
            records_by(&rex, 8, true, None);
            let script = json!({"pid": 8, "name": "bash", "argv0": "-bash"});
            rex.on(PROCESS, json!({"child": script, "foreground": script}));
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert!((101..200).all(|now| f.tick(&mut ok, now).is_empty()));
            assert!(!f.done(200));
        }

        /// `block:a`'s records in Rex, by the program `pid`.
        fn records_by(rex: &Fake, pid: u64, meta: bool, root: Option<&str>) {
            let msg = json!({"lead": LEAD, "task": "t"}).to_string();
            let owner = json!({"pid": pid});
            let meta = meta.then(|| {
                json!({"id": "meta", "app": "rexlead", "state": "idle", "msg": msg, "owner": owner})
            });
            let root = root.map(|s| json!({"app": "claude-code", "state": s, "owner": owner}));
            let records: Vec<Value> = meta.into_iter().chain(root).collect();
            rex.on(STATUS, json!({ "records": records }));
        }

        #[test]
        fn a_program_not_known_to_be_gone_is_asked_about_again() {
            // The first `process` call fails, or finds it still quitting.
            for (meta, state) in [(true, None), (false, Some("done"))] {
                for fails in [true, false] {
                    if !fails && state.is_some() {
                        continue;
                    }
                    let dir = reports_dir("asked-again");
                    let rex = server("block:a", "fix");
                    records_by(&rex, 8, true, Some("working"));
                    let mut f = alone(&rex);
                    f.start(&mut ok, 90).unwrap();
                    let mut next = rerun(&rex, &f, &dir);
                    records_by(&rex, 8, meta, state);
                    if fails {
                        rex.fail(PROCESS);
                    } else {
                        claude_in_front(&rex);
                    }
                    next.start(&mut ok, 100).unwrap();
                    rex.heal();
                    at_prompt(&rex);
                    let lines: Vec<String> =
                        (101..130).flat_map(|now| next.tick(&mut ok, now)).collect();
                    assert_eq!(lines.last().unwrap(), "fix exited", "{state:?} {fails}");
                    assert!(next.done(130));
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
        }

        #[test]
        fn an_exited_pane_that_moves_away_and_back_is_no_worker() {
            for meta in [true, false] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, Some("working"));
                at_prompt(&rex);
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                let listed = json!({"blocks": [{"block_id": "block:a", "label": "fix"}]});
                let lines = f.message(removed(&[""], "foreground"), 110).unwrap();
                assert_eq!(lines, ["fix exited"]);
                f.tick(&mut ok, 120);
                records_by(&rex, 8, meta, None);
                rex.on("session.list_blocks", json!({"blocks": []}));
                f.message((0, 1, Some(Event::ViewChanged)), 130).unwrap();
                rex.on("session.list_blocks", listed);
                let lines = f.message((0, 1, Some(Event::ViewChanged)), 131).unwrap();
                assert!(lines.is_empty(), "{lines:?}");
                assert_eq!(f.feeds[0].model.unsure().count(), 0);
                assert!((132..170).all(|now| f.tick(&mut ok, now).is_empty()));
                assert!(f.done(170), "{meta}");
            }
        }

        #[test]
        fn a_quit_is_noticed_whatever_is_left_in_the_pane() {
            let bash = json!({"pid": 7, "name": "bash", "argv0": "bash"});
            let login = json!({"pid": 8, "name": "bash", "argv0": "-bash"});
            let sub = json!({"pid": 9, "name": "bash", "argv0": "sh"});
            let vim = json!({"pid": 9, "name": "vim", "argv0": "vim"});
            for (process, gone) in [
                // A block kept open after its command ended.
                (json!({"last_exit": {"exit_code": 0}, "home": "/"}), true),
                (json!({"last_exit": null, "home": "/"}), false),
                (json!({}), false),
                // A shell that isn't a login shell.
                (json!({"child": bash, "foreground": bash}), true),
                // The worker runs in this one, or started the one in front.
                (json!({"child": login, "foreground": login}), false),
                (
                    json!({"child": bash, "foreground": sub, "ancestors": [login, bash]}),
                    false,
                ),
                (
                    json!({"child": bash, "foreground": sub, "ancestors": [bash]}),
                    true,
                ),
                // Rex doesn't say what started it.
                (json!({"child": bash, "foreground": sub}), false),
                (
                    json!({"child": bash, "foreground": vim, "ancestors": [bash]}),
                    false,
                ),
            ] {
                let rex = server("block:a", "fix");
                records_by(&rex, 8, true, Some("working"));
                rex.on(PROCESS, process.clone());
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                f.message(removed(ALL, "clear"), 110).unwrap();
                assert!((110..120).all(|now| f.tick(&mut ok, now).is_empty()));
                let want: &[&str] = if gone { &["fix exited"] } else { &[] };
                assert_eq!(f.tick(&mut ok, 120), want, "{process}");
            }
        }

        #[test]
        fn a_suspended_program_goes_on_after_a_reconnect() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.start(&mut ok, 100).unwrap();
            let by = |pid: u64, state: &str| {
                let mut e = root_by(pid, state);
                if let Some(Event::Status { block, .. }) = &mut e.2 {
                    *block = "block:b".into();
                }
                (1, e.1, e.2)
            };
            f.message(by(8, "working"), 101).unwrap();
            let cleared = Event::StatusRemoved {
                block: "block:b".into(),
                ids: vec![String::new(), "meta".into()],
                why: crate::events::Removal::Cleared,
            };
            f.message((1, 1, Some(cleared)), 102).unwrap();
            f.message(by(8, "working"), 103).unwrap();
            f.message((1, 1, None), 110).unwrap();
            bert.on("block:b program_status", json!({"records": []}));
            bert.on("block:b process", shell_in_front());
            f.tick(&mut ok, 115);
            assert_eq!(f.tick(&mut ok, 125), ["bert/docs exited"]);
            let (_, _, blocked) = by(8, "blocked");
            let lines = f.message((1, 2, blocked), 140).unwrap();
            assert_eq!(lines, ["bert/docs blocked: t"]);
        }

        #[test]
        fn a_listing_after_slow_answers_asks_nothing_and_a_pass_stops_when_slow() {
            let rex = Fake::default();
            let blocks: Vec<Value> = ["block:a", "block:b"]
                .iter()
                .map(|b| json!({"block_id": b, "label": b}))
                .collect();
            rex.on("session.list_blocks", json!({ "blocks": blocks }));
            let msg = json!({"lead": LEAD}).to_string();
            for b in ["block:a", "block:b"] {
                rex.on(
                    &format!("{b} program_status"),
                    json!({"records": [
                        {"id": "meta", "app": "rexlead", "state": "idle", "msg": msg},
                        {"app": "claude-code", "state": "working"},
                    ]}),
                );
            }
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            for b in ["block:a", "block:b"] {
                let cleared = Event::StatusRemoved {
                    block: b.into(),
                    ids: vec![String::new(), "meta".into()],
                    why: crate::events::Removal::Cleared,
                };
                f.message((0, 1, Some(cleared)), 110).unwrap();
                rex.on_call(&format!("{b} process"), |_| {
                    std::thread::sleep(Duration::from_millis(600))
                });
            }
            let asked = || rex.params(PROCESS).len() + rex.params("block:b process").len();
            f.tick(&mut ok, 120);
            assert_eq!(asked(), 1);
            f.message((0, 1, Some(Event::ViewChanged)), 121).unwrap();
            assert_eq!(asked(), 1);
            f.tick(&mut ok, 130);
            assert_eq!(asked(), 2);
        }

        #[test]
        fn a_tag_after_an_exit_makes_a_new_worker() {
            // Within the hold, and once the last one is forgotten.
            for at in [112, 130] {
                let rex = server("block:a", "fix");
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                f.message(removed(&[""], "foreground"), 110).unwrap();
                f.tick(&mut ok, at);
                f.message(removed(&["meta"], "clear"), at).unwrap();
                f.message((0, 1, meta_record("block:a")), at).unwrap();
                f.message(root("idle", None), at).unwrap();
                assert!(!f.done(at + 9));
                assert_eq!(f.tick(&mut ok, at + 10), ["fix ready"]);
            }
        }

        #[test]
        fn a_second_tag_in_one_terminal_starts_a_new_run() {
            let dir = reports_dir("second-tag");
            write_report(&dir.join("fix#1.md"), "fix#1 succeeded\n", 105);
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.reports = Some(dir.clone());
            f.start(&mut ok, 100).unwrap();
            f.message(root("done", None), 110).unwrap();
            // The stop it held was one.
            let lines = f.message(removed(ALL, "clear"), 112).unwrap();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].starts_with("fix done: "), "{lines:?}");
            assert!(!f.done(112));
            // However long the new program reports nothing, it hasn't exited.
            let tagged = (0, 1, meta_record("block:a"));
            assert!(f.message(tagged, 112).unwrap().is_empty());
            for now in 113..150 {
                assert!(f.tick(&mut ok, now).is_empty(), "{now}");
            }
            // The last run's report isn't this one's.
            f.message(root("working", None), 150).unwrap();
            f.message(root("done", None), 160).unwrap();
            assert_eq!(f.tick(&mut ok, 170), ["fix done: no report"]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_run_that_starts_right_after_a_clear_is_a_new_turn() {
            let dir = reports_dir("clear-turn");
            write_report(&dir.join("fix#1.md"), "fix#1 succeeded\n", 105);
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.reports = Some(dir.clone());
            f.start(&mut ok, 100).unwrap();
            f.message(removed(ALL, "clear"), 110).unwrap();
            f.message(root("working", None), 111).unwrap();
            f.message(root("done", None), 112).unwrap();
            assert_eq!(f.tick(&mut ok, 122), ["fix done: no report"]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_cleared_worker_goes_to_the_lead_a_new_meta_record_names() {
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(ALL, "clear"), 110).unwrap();
            f.message(root("idle", None), 111).unwrap();
            let mut other = meta_record("block:a");
            if let Some(Event::Status { record, .. }) = &mut other {
                record.msg = Some(r#"{"lead":"block:other"}"#.into());
            }
            let lines = f.message((0, 1, other), 112).unwrap();
            assert_eq!(lines, ["fix ready", "fix closed"]);
            assert!(f.done(112));
        }

        /// A new run of `events` with the state the last one left in `dir`.
        fn rerun<'a>(rex: &'a Fake, f: &Follow, dir: &Path) -> Follow<'a> {
            let mut next = alone(rex);
            next.tracker = restart(&f.tracker, dir);
            next.reports = Some(dir.to_owned());
            next
        }

        #[test]
        fn a_restart_keeps_a_worker_that_cleared_its_records() {
            let dir = reports_dir("restart-cleared");
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            f.message(removed(ALL, "clear"), 110).unwrap();
            f.message(root("working", None), 111).unwrap();
            only_root(&rex, "blocked", None);
            let mut f = rerun(&rex, &f, &dir);
            assert_eq!(f.start(&mut ok, 120).unwrap(), ["fix blocked: t"]);
            // And the next one, though the first call fails.
            rex.fail(STATUS);
            let mut f = rerun(&rex, &f, &dir);
            assert!(f.start(&mut ok, 130).unwrap().is_empty());
            rex.heal();
            only_root(&rex, "error", Some("boom"));
            assert_eq!(f.tick(&mut ok, 131), ["fix error: boom"]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A run of `events` that starts at 120, as a restarted Rex has brought
        /// `block:a` back as a shell: with the state of one that followed the
        /// worker, last told `last`.
        fn after_rex_restart<'a>(rex: &'a Fake, dir: &Path, last: Option<Message>) -> Follow<'a> {
            let mut f = alone(rex);
            f.start(&mut ok, 100).unwrap();
            if let Some(last) = last {
                f.message(last, 110).unwrap();
            }
            rex.on(STATUS, json!({"records": []}));
            at_prompt(rex);
            rerun(rex, &f, dir)
        }

        #[test]
        fn a_restart_keeps_a_worker_that_rex_resumes() {
            let dir = reports_dir("restart-resumed");
            let rex = server("block:a", "fix");
            let mut f = after_rex_restart(&rex, &dir, None);
            assert!(f.start(&mut ok, 120).unwrap().is_empty());
            assert!(f.tick(&mut ok, 129).is_empty());
            assert!(!f.done(129));
            // It was working, and comes back idle: a stop.
            assert!(f.message(root("idle", None), 129).unwrap().is_empty());
            assert!(f.tick(&mut ok, 138).is_empty());
            assert_eq!(f.tick(&mut ok, 139), ["fix idle: no report"]);
            let lines = f.message(root("blocked", None), 140).unwrap();
            assert_eq!(lines, ["fix blocked: t"]);
            // A stop the last run printed isn't printed again.
            block_a(&rex);
            let mut f = after_rex_restart(&rex, &dir, Some(root("done", None)));
            f.tracker.seen.get_mut("block:a").unwrap().printed = true;
            f.start(&mut ok, 120).unwrap();
            f.message(root("idle", None), 121).unwrap();
            for now in 122..150 {
                assert!(f.tick(&mut ok, now).is_empty(), "{now}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_restart_closes_a_worker_that_rex_does_not_resume() {
            let dir = reports_dir("restart-shell");
            let rex = server("block:a", "fix");
            let mut f = after_rex_restart(&rex, &dir, None);
            assert!(f.start(&mut ok, 120).unwrap().is_empty());
            assert!(f.tick(&mut ok, 129).is_empty());
            assert!(!f.done(129));
            assert_eq!(f.tick(&mut ok, 130), ["fix closed"]);
            assert!(f.done(130));
            // What the user runs in that shell is theirs.
            assert!(f.message(root("blocked", None), 131).unwrap().is_empty());
            // One that ended after a clear had exited too.
            let path = dir.join("fix#1.md");
            write_report(&path, "fix#1 succeeded\n", 115);
            block_a(&rex);
            let mut f = after_rex_restart(&rex, &dir, Some(removed(ALL, "clear")));
            assert!(f.start(&mut ok, 120).unwrap().is_empty());
            assert_eq!(f.tick(&mut ok, 130), ["fix exited", "fix closed"]);
            // The report of one that was working comes with it.
            block_a(&rex);
            let mut f = after_rex_restart(&rex, &dir, Some(root("working", None)));
            assert!(f.start(&mut ok, 120).unwrap().is_empty());
            let closed = format!("fix closed: fix#1 succeeded ({})", path.display());
            assert_eq!(f.tick(&mut ok, 130), [closed]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_restart_waits_for_a_resume_only_from_when_it_read_the_block() {
            let dir = reports_dir("restart-unread");
            let rex = server("block:a", "fix");
            let mut f = after_rex_restart(&rex, &dir, None);
            rex.fail(STATUS);
            assert!(f.start(&mut ok, 120).unwrap().is_empty());
            rex.heal();
            for now in 121..131 {
                assert!(f.tick(&mut ok, now).is_empty(), "{now}");
            }
            assert_eq!(f.tick(&mut ok, 131), ["fix closed"]);
            // A slow answer counts from when it came.
            block_a(&rex);
            let mut f = after_rex_restart(&rex, &dir, None);
            rex.on_call(STATUS, |_| std::thread::sleep(Duration::from_millis(1100)));
            assert!(f.start(&mut ok, 120).unwrap().is_empty());
            assert!(f.tick(&mut ok, 130).is_empty());
            assert_eq!(f.tick(&mut ok, 135), ["fix closed"]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_restart_closes_a_worker_whose_block_is_gone_at_once() {
            let dir = reports_dir("restart-gone");
            let rex = server("block:a", "fix");
            let mut f = after_rex_restart(&rex, &dir, None);
            rex.on("session.list_blocks", json!({"blocks": []}));
            assert_eq!(f.start(&mut ok, 120).unwrap(), ["fix closed"]);
            // So it does one that is closed while it waits.
            let rex = server("block:a", "fix");
            block_a(&rex);
            let mut f = after_rex_restart(&rex, &dir, None);
            f.start(&mut ok, 120).unwrap();
            let closed = (0, 1, labelled("block_closed", "block:a", "fix"));
            assert_eq!(f.message(closed, 121).unwrap(), ["fix closed"]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_restart_forgets_a_worker_whose_program_is_gone() {
            let dir = reports_dir("restart-program-gone");
            let process = |child: Value, front: Value| json!({"child": child, "foreground": front});
            let shell = json!({"pid": 7, "name": "zsh", "argv0": "-zsh"});
            let claude = json!({"pid": 8, "name": "2.1.358", "argv0": "claude"});
            let script = json!({"pid": 7, "name": "bash", "argv0": "/bin/bash"});
            let (kept, gone) = (["fix blocked: t"], ["fix exited"]);
            for (process, app, want) in [
                (
                    Some(process(shell.clone(), shell.clone())),
                    "claude-code",
                    gone,
                ),
                (Some(process(shell, claude.clone())), "claude-code", kept),
                (Some(process(script.clone(), script)), "claude-code", kept),
                (Some(json!({})), "claude-code", kept),
                (None, "claude-code", kept),
                // The user's own, of another kind.
                (Some(process(claude.clone(), claude)), "codex", gone),
            ] {
                let rex = server("block:a", "fix");
                let mut f = alone(&rex);
                f.start(&mut ok, 100).unwrap();
                f.message(removed(ALL, "clear"), 110).unwrap();
                f.message(root("working", None), 111).unwrap();
                let blocked = json!({"app": app, "state": "blocked"});
                rex.on(STATUS, json!({"records": [blocked]}));
                match &process {
                    Some(answer) => rex.on(PROCESS, answer.clone()),
                    None => rex.fail(PROCESS),
                }
                let mut next = rerun(&rex, &f, &dir);
                assert_eq!(next.start(&mut ok, 120).unwrap(), want, "{process:?} {app}");
                assert_eq!(next.tracker.seen.is_empty(), want == gone);
                assert!(next.tick(&mut ok, 140).is_empty());
                // Only a call that failed is made again.
                let calls = rex.params(PROCESS).len();
                assert!(calls <= 1 || process.is_none(), "{calls}");
                // Nor does the next run bring it back.
                let mut last = rerun(&rex, &next, &dir);
                assert!(last.start(&mut ok, 150).unwrap().is_empty());
                assert_eq!(last.tracker.seen.is_empty(), want == gone);
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_program_that_ended_while_a_source_was_away_exited() {
            // On a reconnect, and for a restart whose first read fails.
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.start(&mut ok, 100).unwrap();
            f.message((1, 1, None), 110).unwrap();
            bert.on("block:b process", shell_in_front());
            let left = json!({"app": "claude-code", "state": "done"});
            bert.on("block:b program_status", json!({"records": [left]}));
            let lines = f.tick(&mut ok, 110 + RETRY_SECS);
            assert_eq!(lines[1..], ["bert/docs exited"]);

            let dir = reports_dir("restart-unread-gone");
            let mut f = alone(&local);
            f.start(&mut ok, 100).unwrap();
            only_root(&local, "working", None);
            at_prompt(&local);
            local.fail(STATUS);
            let mut f = rerun(&local, &f, &dir);
            assert!(f.start(&mut ok, 120).unwrap().is_empty());
            local.heal();
            assert_eq!(f.tick(&mut ok, 121), ["fix exited"]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_meta_record_left_by_an_ended_program_makes_no_worker() {
            // Rex keeps it when it drops the root record.
            let dir = reports_dir("restart-meta-left");
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            let meta = json!({"id": "meta", "state": "idle", "app": "rexlead",
                "msg": json!({"lead": LEAD}).to_string()});
            rex.on(STATUS, json!({"records": [meta]}));
            at_prompt(&rex);
            let mut next = rerun(&rex, &f, &dir);
            assert_eq!(next.start(&mut ok, 120).unwrap(), ["fix exited"]);
            // An exit already printed isn't printed again.
            f.message(removed(&[""], "foreground"), 110).unwrap();
            let mut next = rerun(&rex, &f, &dir);
            assert!(next.start(&mut ok, 112).unwrap().is_empty());
            assert!(next.done(112 + 30));
            // A run that never knew it doesn't take it for a worker.
            let mut fresh = alone(&rex);
            assert!(fresh.start(&mut ok, 120).unwrap().is_empty());
            assert!(fresh.tracker.seen.is_empty());
            // Nobody's block isn't asked about.
            let user = server("block:a", "fix");
            only_root(&user, "working", None);
            alone(&user).start(&mut ok, 120).unwrap();
            assert!(user.params(PROCESS).is_empty());
            // One that has yet to report runs on.
            rex.fail(PROCESS);
            let mut fresh = alone(&rex);
            fresh.start(&mut ok, 120).unwrap();
            assert!(!fresh.done(200));
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_cleared_worker_does_not_outlive_a_failed_read_and_a_rex_restart() {
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.start(&mut ok, 100).unwrap();
            let cleared = Event::StatusRemoved {
                block: "block:b".into(),
                ids: vec![String::new(), "meta".into()],
                why: crate::events::Removal::Cleared,
            };
            f.message((1, 1, Some(cleared)), 110).unwrap();
            f.message((1, 1, None), 110).unwrap();
            bert.fail("block:b program_status");
            let lines = f.tick(&mut ok, 110 + RETRY_SECS);
            assert_eq!(lines, ["rexroster events: bert: reconnected"]);
            bert.heal();
            bert.on("block:b program_status", json!({"records": []}));
            bert.on("block:b process", shell_in_front());
            for now in 116..126 {
                assert!(f.tick(&mut ok, now).is_empty(), "{now}");
            }
            let lines = f.tick(&mut ok, 126);
            assert_eq!(lines, ["bert/docs exited", "bert/docs closed"]);
        }

        #[test]
        fn a_restart_takes_no_worker_the_state_file_does_not_give_to_this_lead() {
            let dir = reports_dir("restart-other");
            let rex = server("block:a", "fix");
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            Tracker::save(&dir.join(STATE_FILE), &f.tracker.to_json()).unwrap();
            let text = std::fs::read_to_string(dir.join(STATE_FILE)).unwrap();
            let mut state: Value = serde_json::from_str(&text).unwrap();
            // Another lead's, and one from a version that didn't say whose.
            for meta in [json!({"lead": "block:other"}), Value::Null] {
                state["block:a"]["meta"] = meta;
                std::fs::write(dir.join(STATE_FILE), state.to_string()).unwrap();
                for records in [json!([{"state": "working"}]), json!([])] {
                    rex.on(STATUS, json!({ "records": records }));
                    let mut f = alone(&rex);
                    f.tracker = Tracker::load(&dir.join(STATE_FILE));
                    assert_eq!(f.start(&mut ok, 120).unwrap(), ["fix closed"]);
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_reconnect_keeps_a_cleared_worker_but_not_a_shell() {
            for (records, want) in [
                (json!([{"app": "claude-code", "state": "working"}]), None),
                (json!([]), Some("bert/docs closed")),
            ] {
                let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
                let dir = reports_dir("reconnect-cleared");
                let mut f = follow(&local, &bert);
                f.start(&mut ok, 100).unwrap();
                // Also in a run that only has the state file to go by.
                bert.on("block:b program_status", json!({ "records": records }));
                if want.is_some() {
                    bert.on("block:b process", shell_in_front());
                }
                let mut next = follow(&local, &bert);
                next.tracker = restart(&f.tracker, &dir);
                let want: Vec<&str> = want.into_iter().collect();
                assert!(next.start(&mut ok, 105).unwrap().is_empty());
                assert_eq!(next.tick(&mut ok, 115), want);
                f.message((1, 1, None), 110).unwrap();
                let lines = f.tick(&mut ok, 115);
                assert_eq!(lines, ["rexroster events: bert: reconnected"]);
                assert!(f.tick(&mut ok, 124).is_empty());
                assert_eq!(f.tick(&mut ok, 125), want);
                let _ = std::fs::remove_dir_all(&dir);
            }
        }

        #[test]
        fn a_block_that_is_no_terminal_is_never_asked_and_holds_nothing_up() {
            let rex = server("block:a", "fix");
            let block =
                |id: &str, flavor: &str| json!({"block_id": id, "label": "x", "flavor": flavor});
            let forward = block("block:p", "com.superlogical.port_forward");
            rex.on(
                "session.list_blocks",
                json!({"blocks": [block("block:a", rex::SHELL_FLAVOR), forward]}),
            );
            rex.fail("block:p program_status");
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            assert_eq!(f.tracker.seen.len(), 1);
            let created = labelled("block_created", "block:p", "x");
            f.message((0, 1, created), 110).unwrap();
            f.message((0, 1, labelled("block_closed", "block:a", "fix")), 111)
                .unwrap();
            assert!(f.done(111));
            assert!(rex.params("block:p program_status").is_empty());
        }

        #[test]
        fn a_failed_listing_is_tried_again_without_an_event() {
            let rex = Fake::default();
            rex.on("session.list_blocks", json!({"blocks": []}));
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            block_a(&rex);
            rex.fail("session.list_blocks");
            // The view changes more than once as a worker starts: that
            // doesn't put the next try off.
            for _ in 0..5 {
                f.message((0, 1, Some(Event::ViewChanged)), 100).unwrap();
            }
            assert!(f.tick(&mut ok, 101).is_empty());
            assert!(f.tick(&mut ok, 102).is_empty());
            assert_eq!(rex.params("session.list_blocks").len(), 7);
            rex.heal();
            rex.on(
                "session.list_blocks",
                json!({"blocks": [{"block_id": "block:a", "label": "fix"}]}),
            );
            assert_eq!(f.tick(&mut ok, 103), ["fix blocked: Allow?"]);
            for now in 104..200 {
                f.tick(&mut ok, now);
            }
            assert_eq!(rex.params("session.list_blocks").len(), 8);
        }

        #[test]
        fn lines_carry_the_label_rex_gave_with_the_event() {
            let rex = Fake::default();
            rex.on("session.list_blocks", json!({"blocks": []}));
            let mut f = alone(&rex);
            f.start(&mut ok, 100).unwrap();
            let mut lines = |event| f.message((0, 1, event), 100).unwrap();
            // The listing fails as it is created.
            rex.fail("session.list_blocks");
            assert!(lines(labelled("block_created", "block:a", "fix")).is_empty());
            assert!(lines(meta_record("block:a")).is_empty());
            assert_eq!(
                lines(status("block:a", "blocked", Some("Allow?"))),
                ["fix blocked: Allow?"]
            );
            // It has gone again by the time it is listed.
            rex.heal();
            assert_eq!(
                lines(labelled("block_created", "block:b", "docs")),
                ["fix closed"]
            );
            assert!(lines(meta_record("block:b")).is_empty());
            assert_eq!(
                lines(status("block:b", "blocked", Some("Push?"))),
                ["docs blocked: Push?"]
            );
            assert_eq!(
                lines(labelled("block_closed", "block:b", "docs")),
                ["docs closed"]
            );
            // Rex names it only as it closes.
            assert!(lines(meta_record("block:c")).is_empty());
            assert_eq!(
                lines(labelled("block_closed", "block:c", "late")),
                ["late closed"]
            );
        }

        #[test]
        fn a_restart_with_a_source_down_does_not_close_its_workers() {
            let dir = reports_dir("source-down");
            let (local, bert) = (server("block:a", "fix"), server("block:b", "docs"));
            let mut f = follow(&local, &bert);
            f.reports = Some(dir.clone());
            let mut ok = |_: usize, _: &Source, _: u64| Ok(());
            f.start(&mut ok, 10).unwrap();
            let mut t = restart(&f.tracker, &dir);
            bert.fail("session.list_blocks");
            let mut f = follow(&local, &bert);
            std::mem::swap(&mut f.tracker, &mut t);
            f.reports = Some(dir.clone());
            let lines = f.start(&mut ok, 20).unwrap();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].contains("can't connect"), "{lines:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

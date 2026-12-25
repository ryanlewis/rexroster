//! The roster's in-memory model: every block in the session with its status
//! records, of which the rows are the blocks whose `meta` record names our lead.
//!
//! Status changes arrive complete in the event stream, so they need no calls.
//! Only structural events (a block created, the view changed) cost one
//! `session.list_blocks`, plus one `program_status` per block whose records
//! haven't been read yet. A call that failed is made again by
//! [`Model::retry`], soon at first and then ever less often.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{Value, json};

use crate::events::{Event, Removal};
use crate::rex::{self, Rex, Shown};

/// How long after a failed call it is made again. Each further failure
/// doubles the wait, up to [`RETRY_MAX_SECS`], so one that always fails
/// costs little.
const RETRY_FIRST_SECS: u64 = 1;
const RETRY_MAX_SECS: u64 = 30;
/// How long a pass of retries goes on starting calls. One that took this
/// long or more is followed by a rest of [`RETRY_REST`] times its own length,
/// up to [`RETRY_MAX_SECS`], so calls that hang leave most of the time for
/// events: a server that takes 5 s to fail holds them up once in 30 s.
pub const RETRY_PASS: Duration = Duration::from_millis(500);
const RETRY_REST: u32 = 5;
/// How long a block whose records can't be read may be a worker for all we
/// know, and keeps the roster open. That covers the first five retries, and
/// a block that never answers (one that isn't a terminal, say) doesn't keep
/// it open for good.
const UNREAD_GRACE_SECS: u64 = 60;
/// The same for a block that hasn't been retried yet, because slow calls to
/// others came first: longer, but not for good either.
const UNTRIED_GRACE_SECS: u64 = 300;
/// How long a roster that has never had a worker waits before giving up.
/// `open` runs right after the first `spawn`, before its meta record lands.
pub const STARTUP_GRACE_SECS: u64 = 30;

/// How long a worker may go without a root record before Rex is asked whether
/// its program is gone, and how long one whose program ended stays a worker, as
/// its block may be about to close. Claude Code clears its records both as it
/// exits and as it goes on from its folder prompt, and then took up to 2 s to
/// set one. After a restart, Rex brings blocks back as shells and resumes the
/// program in them; Claude Code took up to 3 s.
const HOLD_SECS: u64 = 10;
/// How long Rex is asked that every [`HOLD_SECS`], and not every
/// [`RETRY_MAX_SECS`].
const ASK_OFTEN_SECS: u64 = 60;
/// How long after the first look that found Claude Code in a startup dialog it
/// counts as stuck there. That look is [`HOLD_SECS`] after its start, or later.
const STUCK_SECS: u64 = 20;
/// How long after the start of that look another one makes sure, no sooner and
/// no later. Once a dialog is answered, there is a moment in which it still
/// seems to be there: its text is, and Claude Code takes pastes again but hasn't
/// set its title yet. Before that it loads, and takes none. Slowed to 1% of a
/// CPU, it nearly always loads for longer than this, so that a look this long
/// before finds no dialog. Where it loads faster, that is no proof.
const SURE_SECS: u64 = 2;
/// How much longer that look may take than the one before. Its answers can be
/// from any time until its end, so a slower one may miss that Claude Code loaded.
const SURE_SLACK: Duration = Duration::from_secs(1);
/// How long a worker without a status is looked at for a dialog each time Rex
/// is asked about it. After that it is once every [`LOOK_RARE_SECS`].
const LOOK_OFTEN_SECS: u64 = 600;
const LOOK_RARE_SECS: u64 = 120;

/// One program-status record.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub app: String,
    pub state: String,
    pub msg: Option<String>,
    /// Unix seconds, from the record's `updated_at`.
    pub updated_at: Option<u64>,
    /// The process that set it.
    pub pid: Option<u64>,
}

impl Record {
    pub fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            app: v["app"].as_str().unwrap_or_default().to_owned(),
            state: v["state"].as_str()?.to_owned(),
            msg: v["msg"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            updated_at: v["updated_at"].as_str().and_then(parse_utc),
            pid: v["owner"]["pid"].as_u64(),
        })
    }
}

/// What a `meta` record carries, from `rexroster tag`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Meta {
    pub lead: String,
    pub task: Option<String>,
    /// The worker's working directory, when its record carries one.
    pub cwd: Option<String>,
    /// The app its last root record named. Not in the record: noted since.
    pub app: Option<String>,
    /// The process that set its last record: the same one when a suspended
    /// program goes on. Not saved, as a restarted Rex starts new ones.
    pub pid: Option<u64>,
}

impl Meta {
    fn from_record(r: &Record) -> Option<Self> {
        if r.app != "rexlead" {
            return None;
        }
        let meta = Self::from_json(&serde_json::from_str(r.msg.as_deref()?).ok()?)?;
        Some(Self { pid: r.pid, ..meta })
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            lead: v["lead"].as_str()?.to_owned(),
            task: v["task"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            cwd: v["cwd"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            app: v["app"].as_str().map(str::to_owned),
            pid: None,
        })
    }

    pub fn to_json(&self) -> Value {
        json!({"lead": self.lead, "task": self.task, "cwd": self.cwd, "app": self.app})
    }
}

/// `msg` with the worker's `cwd` shortened: a leading `cd <cwd> && ` or
/// `cd <cwd>; ` (after an optional `Running `) is dropped, and the path
/// elsewhere becomes `.`. Only whole path segments match, so `/a/b` leaves
/// `/a/bc` alone.
pub fn strip_cwd(msg: &str, cwd: &str) -> String {
    let cwd = cwd.trim_end_matches('/');
    if cwd.is_empty() {
        return msg.to_owned();
    }
    let (lead, rest) = match msg.strip_prefix("Running ") {
        Some(r) => ("Running ", r),
        None => ("", msg),
    };
    let mut out = String::with_capacity(msg.len());
    out.push_str(lead);
    push_dotted(&mut out, drop_cd(rest, cwd), cwd);
    out
}

/// `s` without a leading `cd <cwd> && ` or `cd <cwd>; `. The cwd may end
/// in `/` and be quoted with `'` or `"`.
fn drop_cd<'a>(s: &'a str, cwd: &str) -> &'a str {
    let Some(r) = s.strip_prefix("cd ") else {
        return s;
    };
    ["", "'", "\""]
        .into_iter()
        .find_map(|q| {
            let r = r.strip_prefix(q)?.strip_prefix(cwd)?;
            let r = r.strip_prefix('/').unwrap_or(r).strip_prefix(q)?;
            r.strip_prefix(" && ").or_else(|| r.strip_prefix("; "))
        })
        .map_or(s, str::trim_start)
}

/// Push `s` onto `out` with `cwd` written `.` where it is a whole path:
/// at the start or after whitespace, a quote, `=` or shell syntax, and at the
/// end or before `/`, whitespace, a quote or shell syntax.
fn push_dotted(out: &mut String, s: &str, cwd: &str) {
    let opens = |c: char| c.is_whitespace() || "'\"=(;&|<>`".contains(c);
    let closes = |c: char| c.is_whitespace() || "/'\");&|<>`".contains(c);
    let mut last = 0;
    // The matches don't overlap, so each starts at or after `last`.
    for (i, _) in s.match_indices(cwd) {
        let end = i + cwd.len();
        if !s[..i].chars().next_back().is_none_or(opens)
            || !s[end..].chars().next().is_none_or(closes)
        {
            continue;
        }
        out.push_str(&s[last..i]);
        out.push('.');
        last = end;
    }
    out.push_str(&s[last..]);
}

/// A call that failed, to be made again.
#[derive(Debug, Clone, Copy)]
struct Retry {
    /// When it first failed, in Unix seconds, as `at`.
    since: u64,
    wait: u64,
    /// When to make it again.
    at: u64,
}

/// Whether `at` has come, for a wait of at most `max` seconds: one that seems
/// longer means that the clock was set back.
fn due(at: u64, now: u64, max: u64) -> bool {
    now >= at || at > now + max
}

impl Retry {
    /// The retry after a failure at `now`, given the one that was pending. A
    /// failure before that was due, of a call some event asked for, doesn't
    /// put it off.
    fn after(pending: Option<Self>, now: u64) -> Self {
        let (since, wait) = match pending {
            Some(r) if !r.due(now) => return r,
            Some(r) => (r.since.min(now), (r.wait * 2).min(RETRY_MAX_SECS)),
            None => (now, RETRY_FIRST_SECS),
        };
        let at = now + wait;
        Self { since, wait, at }
    }

    /// Whether to make the call.
    fn due(&self, now: u64) -> bool {
        due(self.at, now, RETRY_MAX_SECS)
    }

    /// Whether it was made again since it first failed.
    fn retried(&self) -> bool {
        self.wait > RETRY_FIRST_SECS
    }

    /// Whether a block whose read this is may still be a worker, for longer
    /// if `patient`: see [`Model::patient`].
    fn holds(&self, now: u64, patient: bool) -> bool {
        let grace = if self.retried() && !patient {
            UNREAD_GRACE_SECS
        } else {
            UNTRIED_GRACE_SECS
        };
        now.saturating_sub(self.since) < grace
    }

    /// Whether a listing should make the call: nothing has, though it was
    /// due, since [`RETRY_MAX_SECS`] after the last failure.
    fn overdue(&self, now: u64) -> bool {
        now >= self.at - self.wait + RETRY_MAX_SECS
    }
}

/// When to ask Rex whether a worker's program is gone or stuck, and what was
/// found.
#[derive(Debug, Clone)]
struct Ask {
    /// Since when it isn't known to run, in Unix seconds.
    since: u64,
    /// The next time.
    at: u64,
    /// Whether its records were removed, and not just never seen.
    cleared: bool,
    /// Since when every look found it in a startup dialog.
    dialog: Option<u64>,
    /// The title when a look last found one.
    title: Option<String>,
    /// When the last look began that found that it was long enough, and how
    /// long that look took.
    long: Option<(u64, Duration)>,
    /// See [`Row::stuck`].
    stuck: Option<bool>,
    /// Whether Claude Code was in front when last asked.
    claude: bool,
}

impl Ask {
    fn from(since: u64, cleared: bool) -> Self {
        let at = since + HOLD_SECS;
        Self {
            since,
            at,
            cleared,
            dialog: None,
            title: None,
            long: None,
            stuck: None,
            claude: false,
        }
    }

    /// Asked at `now`, and it wasn't gone.
    fn again(self, now: u64) -> Self {
        let often = now.saturating_sub(self.since) < ASK_OFTEN_SECS;
        let wait = if often { HOLD_SECS } else { RETRY_MAX_SECS };
        Self {
            at: now + wait,
            ..self
        }
    }

    /// Whether to look for a dialog when Rex is asked at `now`.
    fn looks(&self, now: u64) -> bool {
        let age = now.saturating_sub(self.since);
        age < LOOK_OFTEN_SECS || age % LOOK_RARE_SECS < RETRY_MAX_SECS
    }

    /// Whether a look at `now` makes sure of the last one: see [`SURE_SECS`].
    fn sure(&self, now: u64) -> bool {
        self.long
            .is_some_and(|(at, _)| at == now.saturating_sub(SURE_SECS))
    }

    /// Take what a look at `now` that `took` so long found: the title, if it was
    /// in a dialog.
    fn looked(&mut self, title: Option<String>, now: u64, took: Duration) {
        let Some(title) = title else {
            (self.dialog, self.long, self.stuck) = (None, None, Some(false));
            return;
        };
        // One found later than now means that the clock was set back.
        let since = self.dialog.filter(|at| *at <= now).unwrap_or(now);
        let long = now - since >= STUCK_SECS;
        let even = self.long.is_some_and(|(_, t)| took <= t + SURE_SLACK);
        if long && even && self.sure(now) {
            self.stuck = Some(true);
        } else if long && self.stuck != Some(true) {
            self.at = now + SURE_SECS;
        }
        (self.dialog, self.long) = (Some(since), long.then_some((now, took)));
        self.title = Some(title);
    }
}

#[derive(Debug, Clone, Default)]
struct Block {
    label: String,
    placed: bool,
    records: HashMap<String, Record>,
    /// The last meta record that named a lead. It outlives the record: a
    /// program may clear its records and run on, as Claude Code does when
    /// the user trusts its folder.
    meta: Option<Meta>,
    /// The `meta` it had before all its records were gone: in an earlier run,
    /// before a source was lost, or in this session before its window moved
    /// away. It counts again once the block holds a record. A restarted Rex
    /// brings blocks back as shells, which hold none unless it resumes their
    /// program.
    recalled: Option<Meta>,
    /// Set while nothing shows that its program runs, such as a new root
    /// record.
    ask: Option<Ask>,
    /// Set once its program ended: when it stops being a worker, in Unix
    /// seconds.
    forget: Option<u64>,
    /// When the effective state last changed, in Unix seconds.
    since: Option<u64>,
    /// See [`Row::changed`].
    changed: Option<u64>,
    /// See [`Row::late`].
    late: bool,
    /// When a `block_created` event announced it, in Unix seconds.
    created: Option<u64>,
    /// Whether its records have been fetched.
    fetched: bool,
    /// Set while the last try to fetch them failed.
    retry: Option<Retry>,
    /// Whether a resync failed to fetch its records, so those it has may be
    /// stale: the next fetch replaces them, as a resync would.
    stale: bool,
}

impl Block {
    /// Whether it may be a worker for all we know: its records couldn't be
    /// read, and no event showed whose it is.
    fn unread(&self) -> bool {
        self.retry.is_some() && self.meta.is_none()
    }

    /// Whether it was a worker and is none now that its program ended.
    fn forgotten(&self, now: u64) -> bool {
        self.forget.is_some_and(|at| due(at, now, HOLD_SECS))
    }

    /// Rex says its program is gone.
    fn gone(&mut self, now: u64) {
        self.ask = None;
        // One whose process we know may only be suspended. One that an earlier
        // run knew has shown no sign of the worker it was.
        let recalled = self.recalled.take().filter(|m| m.pid.is_some());
        self.meta = self.meta.take().or(recalled);
        if self.meta.is_some() {
            self.remove_record("", now, None);
            self.forget = Some(now);
        }
    }

    /// Rex removed the records `ids`.
    fn remove_records(&mut self, ids: &[String], why: Removal, now: u64) {
        for id in ids {
            let main = matches!(id.as_str(), "" | "meta");
            // Its program still stands by one that made room for others.
            if main && why == Removal::Evicted {
                continue;
            }
            self.remove_record(id, now, Some(now));
            if main && self.meta.is_some() && self.forget.is_none() {
                match why {
                    Removal::Ended => (self.ask, self.forget) = (None, Some(now + HOLD_SECS)),
                    _ => self.ask = Some(Ask::from(now, true)),
                }
            }
        }
    }

    /// The root record's state, except that an idle or done root shows its
    /// subagents' records (same app, any other id): blocked if any is
    /// blocked, else working if any is working. `None` without a root.
    fn state(&self) -> Option<&str> {
        let root = self.records.get("")?;
        if !matches!(root.state.as_str(), "idle" | "done") {
            return Some(&root.state);
        }
        let subagents: Vec<&str> = self
            .records
            .iter()
            .filter(|(id, r)| !id.is_empty() && *id != "meta" && r.app == root.app)
            .map(|(_, r)| r.state.as_str())
            .collect();
        Some(
            ["blocked", "working"]
                .into_iter()
                .find(|s| subagents.contains(s))
                .unwrap_or(&root.state),
        )
    }

    /// See [`Row::prompts`].
    fn prompts(&self) -> Vec<String> {
        let Some(root) = self
            .records
            .get("")
            .filter(|_| self.state() == Some("blocked"))
        else {
            return Vec::new();
        };
        let blocked = self
            .records
            .iter()
            .filter(|(id, r)| *id != "meta" && r.app == root.app && r.state == "blocked");
        blocked
            .map(|(id, r)| format!("{id} {}", r.msg.as_deref().unwrap_or_default()))
            .collect()
    }

    /// Run `change` and restart the age at `at` if the effective state
    /// changed, which `changed` is known to be the time of.
    fn track(&mut self, at: u64, changed: Option<u64>, change: impl FnOnce(&mut Self)) {
        let before = self.state().map(str::to_owned);
        change(self);
        let after = self.state();
        if after.is_none() {
            (self.since, self.changed) = (None, None);
        } else if after != before.as_deref() {
            (self.since, self.changed) = (Some(at), changed);
        }
    }

    fn remove_record(&mut self, id: &str, now: u64, changed: Option<u64>) {
        self.track(now, changed, |b| {
            b.records.remove(id);
        });
    }

    fn set_record(&mut self, id: String, record: Record, now: u64, changed: Option<u64>) {
        let named = (id == "meta").then(|| Meta::from_record(&record));
        if let Some(meta) = named.flatten() {
            self.meta = Some(meta);
            (self.recalled, self.forget) = (None, None);
            // Until a root record shows that its program runs.
            self.ask = Some(Ask::from(now, false));
        } else if self.forget.is_some() {
            // Another program's, unless the worker's was only suspended.
            let pid = self.meta.as_ref().and_then(|m| m.pid);
            if !id.is_empty() || pid.is_none() || pid != record.pid {
                return;
            }
            self.forget = None;
        }
        if id.is_empty() {
            self.late = !self.fetched;
        }
        self.track(record.updated_at.unwrap_or(now), changed, |b| {
            b.records.insert(id, record);
        });
        self.claim();
    }

    /// Take a block that holds records for the worker it was.
    fn claim(&mut self) {
        if self.records.is_empty() {
            return;
        }
        self.meta = self.meta.take().or(self.recalled.take());
        if let Some(root) = self.records.get("") {
            self.ask = None;
            if let Some(meta) = &mut self.meta {
                (meta.app, meta.pid) = (Some(root.app.clone()), root.pid.or(meta.pid));
            }
        }
    }

    /// What it was, if it was a worker as it left the session.
    fn leave(self) -> Option<Meta> {
        let meta = self.meta.or(self.recalled);
        meta.filter(|_| self.forget.is_none())
    }

    /// Take `records` from a `program_status` answer. With `all` they
    /// replace the block's own: those missing are removed and changed ones
    /// set, and one left with none has yet to show that it is a worker still.
    /// Without, only records the block hasn't got are set, as an event may
    /// already have brought a newer one.
    fn load_records(&mut self, mut records: Vec<(String, Record)>, now: u64, all: bool) {
        // It says whose the others are.
        records.sort_by_key(|(rid, _)| rid != "meta");
        if all {
            let gone: Vec<String> = self
                .records
                .keys()
                .filter(|k| !records.iter().any(|(rid, _)| rid == *k))
                .cloned()
                .collect();
            for rid in gone {
                self.remove_record(&rid, now, None);
            }
            if records.is_empty() && self.forget.is_none() {
                self.recalled = self.meta.take().or(self.recalled.take());
                self.ask = None;
            }
        }
        for (rid, record) in records {
            if (all && self.records.get(&rid) != Some(&record)) || !self.records.contains_key(&rid)
            {
                let at = record.updated_at;
                let root = rid.is_empty();
                self.set_record(rid, record, now, at);
                self.late |= root;
            }
        }
        self.claim();
    }
}

/// Whether nothing of the worker's program, `pid` if known, is left in its
/// pane. `None` without an answer, which doesn't make it gone: losing a worker
/// is worse than listing one too many.
fn is_gone(process: Option<&Value>, pid: Option<u64>) -> Option<bool> {
    Some(rex::is_gone(process?, pid))
}

/// Whether a pane, by its `process` answer and what it shows, has Claude Code in
/// a startup dialog; `before` is the title at the first look that found one. A
/// program that can't be told to be Claude Code never is: it may never set a
/// status. Nor is Claude Code while it loads, or on its main screen: on a busy
/// machine its status can come long after that. It sets the terminal's title
/// with that screen, which can still show the last dialog then. Told to set
/// none, it never sets a status either, so only the text tells.
fn in_dialog(process: &Value, shown: &Shown, before: Option<&str>) -> bool {
    rex::claude_in_front(process)
        && shown.takes_pastes()
        && !shown.claude_titled(process, before)
        && names_dialog_keys(&shown.text)
}

/// Whether a screen ends as Claude Code's startup dialogs do, with the keys
/// that answer them. A narrow pane may wrap that line.
fn names_dialog_keys(text: &str) -> bool {
    let lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let last: Vec<&str> = lines.rev().take(2).collect();
    let end = last.into_iter().rev().collect::<Vec<_>>().join(" ");
    let end = end.to_lowercase();
    ["enter to confirm", "enter to continue", "space to select"]
        .iter()
        .any(|keys| end.contains(keys))
}

/// The records in a `program_status` answer, with their ids. Entries
/// without a state aren't records.
pub fn status_records(status: &Value) -> Vec<(String, Record)> {
    status["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let rid = r["id"].as_str().unwrap_or_default().to_owned();
            Some((rid, Record::from_json(r)?))
        })
        .collect()
}

/// One line of the roster.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub block: String,
    pub label: String,
    pub shown: bool,
    /// The effective state (the root's, or its subagents' while it is idle
    /// or done), or `starting` before it has a root record.
    pub state: String,
    /// Seconds in the current state, when known.
    pub age: Option<u64>,
    /// When that state is known to have begun, in Unix seconds: when an
    /// event brought it, or the time in the record if a call did.
    pub changed: Option<u64>,
    /// When the program last set its root record, in Unix seconds, by its
    /// server's clock.
    pub at: Option<u64>,
    /// Whether that record may have come late, with others missed before it:
    /// a call brought it, or an event while the calls fail.
    pub late: bool,
    /// The prompts it is blocked on, its own and its subagents', each after
    /// the id of its record.
    pub prompts: Vec<String>,
    /// The root record's message, falling back to the task.
    pub msg: String,
    /// The task from the meta record.
    pub task: Option<String>,
    /// The meta record that made it our worker.
    pub meta: Meta,
    /// Set once its program ended, or with `false` may have.
    pub exited: Option<bool>,
    /// Whether it is stuck in a startup dialog without a status. `None` while
    /// that isn't known, and in the roster, which doesn't ask.
    pub stuck: Option<bool>,
    /// The source the worker runs in, for a worker outside the lead's own
    /// session: see [`crate::source::Source::name`].
    pub host: Option<String>,
}

/// What the model needs fetched after an event.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Needs {
    /// Labels and placement, from `session.list_blocks`.
    pub blocks: bool,
    /// The layout, from `session.view`, to find minimized workers.
    pub view: bool,
}

impl Needs {
    pub fn or(self, other: Needs) -> Needs {
        Needs {
            blocks: self.blocks || other.blocks,
            view: self.view || other.view,
        }
    }
}

pub struct Model {
    pub lead: String,
    /// The roster's own block, whose events are ignored.
    pub me: Option<String>,
    /// Whether to look for startup dialogs: see [`Row::stuck`].
    pub dialogs: bool,
    blocks: BTreeMap<String, Block>,
    started: u64,
    had_workers: bool,
    /// Whether a refresh has listed the blocks yet. Blocks a later listing
    /// is first to find count as created then.
    listed: bool,
    /// Set while the last listing failed.
    relist: Option<Retry>,
    /// Whether it failed though the session may be there: it may have blocks
    /// we don't know of.
    blind: bool,
    /// Whether a block that can't be read may be a worker for
    /// [`UNTRIED_GRACE_SECS`], also once it was retried. For another source,
    /// as a slow way there can fail for longer.
    pub patient: bool,
    /// When the next pass of retries may start, in Unix seconds.
    retry_from: u64,
    /// The labels of blocks a listing no longer had. Events from before it
    /// may still come, and bring a block back until its `block_closed`.
    dropped: HashMap<String, String>,
    /// Blocks that closed, for as long as the listing still has them: a
    /// listing may be behind the events, and must not bring them back.
    closed: HashSet<String>,
    /// What the workers were whose blocks left the session: one whose window
    /// moved to another session may come back, by then without its record.
    left: HashMap<String, Meta>,
}

impl Model {
    pub fn new(lead: String, me: Option<String>, now: u64) -> Self {
        Self {
            lead,
            me,
            dialogs: false,
            blocks: BTreeMap::new(),
            started: now,
            had_workers: false,
            listed: false,
            relist: None,
            blind: false,
            patient: false,
            retry_from: 0,
            dropped: HashMap::new(),
            closed: HashSet::new(),
            left: HashMap::new(),
        }
    }

    /// Take `block` for the worker `meta` says it was in an earlier run, if
    /// the first listing has it: see [`Block::recalled`].
    pub fn recall(&mut self, block: String, meta: Meta) {
        if meta.lead == self.lead {
            self.blocks.entry(block).or_default().recalled = Some(meta);
        }
    }

    /// The block, added under the label it had if it isn't there.
    fn entry(&mut self, id: String) -> &mut Block {
        let dropped = &self.dropped;
        self.blocks.entry(id).or_insert_with_key(|id| Block {
            label: dropped.get(id).cloned().unwrap_or_default(),
            ..Block::default()
        })
    }

    fn ignored(&self, block: &str) -> bool {
        block == self.lead || Some(block) == self.me.as_deref()
    }

    /// Apply one event. Returns what has to be fetched to finish the update.
    pub fn apply(&mut self, event: Event, now: u64) -> Needs {
        // A block keeps its id when its window moves to another session and
        // back, so one that closed may be created again.
        if let Event::BlockCreated(block, _) = &event {
            self.closed.remove(block);
        }
        if event
            .block()
            .is_some_and(|b| self.ignored(b) || self.closed.contains(b))
        {
            return Needs::default();
        }
        let needs = match event {
            Event::BlockCreated(block, label) => {
                let block = self.entry(block);
                block.created = Some(now);
                // A listing may have brought a newer one.
                if let Some(label) = label
                    && block.label.is_empty()
                {
                    block.label = label;
                }
                Needs {
                    blocks: true,
                    ..Needs::default()
                }
            }
            Event::BlockChanged(_) => Needs {
                blocks: true,
                ..Needs::default()
            },
            Event::ViewChanged => Needs {
                blocks: true,
                view: true,
            },
            Event::BlockClosed(block, _) => {
                if let Some(meta) = self.blocks.remove(&block).and_then(Block::leave) {
                    self.left.insert(block.clone(), meta);
                }
                self.dropped.remove(&block);
                self.closed.insert(block);
                Needs::default()
            }
            // The roster handles renames itself; the rows don't change.
            Event::SessionLabel(_) => Needs::default(),
            Event::Status { block, id, record } => {
                self.entry(block).set_record(id, record, now, Some(now));
                Needs::default()
            }
            Event::StatusRemoved { block, ids, why } => {
                if let Some(b) = self.blocks.get_mut(&block) {
                    b.remove_records(&ids, why, now);
                }
                Needs::default()
            }
        };
        self.note_workers(now);
        needs
    }

    /// Bring labels and placement up to date from `session.list_blocks`, and
    /// fetch the status records of blocks not seen before.
    pub fn refresh(&mut self, rex: &dyn Rex, session: &str, now: u64) -> Result<()> {
        self.list(rex, session, now, false)
    }

    /// [`Model::refresh`], fetching every block's records afresh and
    /// replacing those it had: for a new event stream, after one that ended,
    /// when the changes in between were missed.
    pub fn resync(&mut self, rex: &dyn Rex, session: &str, now: u64) -> Result<()> {
        self.list(rex, session, now, true)
    }

    fn list(&mut self, rex: &dyn Rex, session: &str, now: u64, all: bool) -> Result<()> {
        let start = Instant::now();
        let list = rex::list_blocks(rex, session);
        let listed = now + start.elapsed().as_secs();
        for id in self.take_list(list, now, listed, all)? {
            self.read(rex, session, &id, now, start, all);
        }
        if now >= self.retry_from {
            self.ask(rex, session, now, start, false);
        }
        self.listed = true;
        self.note_workers(now);
        self.rest(start, now, 1);
        Ok(())
    }

    /// [`Model::take_listing`], for a listing that may have failed, at
    /// `failed`.
    fn take_list(
        &mut self,
        list: Result<Vec<rex::BlockInfo>>,
        now: u64,
        failed: u64,
        all: bool,
    ) -> Result<Vec<String>> {
        let list = list.inspect_err(|err| {
            self.blind = !rex::session_gone(err);
            self.relist = Some(Retry::after(self.relist, failed));
        })?;
        (self.relist, self.blind) = (None, false);
        Ok(self.take_listing(list, now, all))
    }

    /// Take the listing that `rex` was asked for since the last one failed.
    /// Nothing else was asked, so new blocks' records are due next, and
    /// what is due already stays so.
    pub fn list_again(&mut self, rex: &dyn Rex, session: &str, now: u64) {
        let list = rex::list_blocks(rex, session);
        for id in self.take_list(list, now, now, false).unwrap_or_default() {
            let block = self.blocks.get_mut(&id).expect("just listed");
            block.retry.get_or_insert(Retry::after(None, now));
        }
        self.note_workers(now);
    }

    /// Fetch the records of `id`, one of `blocks`. With `all` they replace
    /// those it had. It was `now` at `start`, when the first of the calls
    /// this is one of was made.
    fn read(
        &mut self,
        rex: &dyn Rex,
        session: &str,
        id: &str,
        now: u64,
        start: Instant,
        all: bool,
    ) {
        let status = rex.block_call(session, id, "program_status");
        let read = now + start.elapsed().as_secs();
        let block = self.blocks.get_mut(id).expect("the caller has it");
        // A block that closed since it was listed fails too, until its
        // `block_closed` comes.
        let Ok(status) = status else {
            block.fetched = false;
            // One with nothing known has nothing to go stale: the records
            // that events bring from here on are fresh.
            block.stale |= all && (!block.records.is_empty() || block.meta.is_some());
            block.retry = Some(Retry::after(block.retry, read));
            return;
        };
        let replace = all || block.stale;
        block.fetched = true;
        block.stale = false;
        block.retry = None;
        let records = status_records(&status);
        let get = |id: &str| records.iter().find(|(rid, _)| rid == id).map(|(_, r)| r);
        let (root, meta) = (get("").map(|r| r.app.clone()), get("meta").is_some());
        // Events were missed, so its program may have ended unseen.
        let missed = replace || block.recalled.is_some();
        let known = block.meta.as_ref().or(block.recalled.as_ref());
        let known = known.and_then(|m| m.app.clone());
        block.load_records(records, now, replace);
        if block.recalled.is_some() {
            block.ask.get_or_insert(Ask::from(read, false));
        }
        let ours = block.meta.as_ref().is_some_and(|m| m.lead == self.lead);
        // A block with both records is a worker, whatever runs there.
        let rootless = !block.records.contains_key("");
        let doubtful = rootless || (missed && !meta);
        if !doubtful || !ours || block.forget.is_some() {
            return;
        }
        let other = !meta && known.is_some() && root.is_some() && known != root;
        let pid = block.meta.as_ref().and_then(|m| m.pid);
        let gone = if other {
            Some(true)
        } else {
            let process = rex.block_call(session, id, "process").ok();
            is_gone(process.as_ref(), pid)
        };
        if gone == Some(true) {
            block.gone(now);
        } else if rootless || gone.is_none() {
            block.ask.get_or_insert(Ask::from(read, false));
        }
    }

    /// Ask whether the program is gone of each worker that nothing has shown to
    /// run for a while. It may wait in a dialog: Claude Code has more after its
    /// folder prompt, and sets no record for them, so look for one if it holds
    /// no root record. Those not reached within [`RETRY_PASS`] of `start`, when
    /// it was `now`, wait for the next pass. A look that makes sure of the last
    /// one can't wait: it goes first, and is the only one while `resting`.
    fn ask(&mut self, rex: &dyn Rex, session: &str, now: u64, start: Instant, resting: bool) {
        let blocks = self.blocks.iter();
        let mut due: Vec<(bool, u64, String)> = blocks
            .filter(|(_, b)| self.is_awaited(b) || self.is_ours(b, now))
            .filter_map(|(id, b)| Some((b.ask.as_ref()?, id.clone())))
            .filter(|(ask, _)| due(ask.at, now, RETRY_MAX_SECS))
            .map(|(ask, id)| (!ask.sure(now), ask.at, id))
            .filter(|(waits, ..)| !(resting && *waits))
            .collect();
        due.sort();
        for (_, _, id) in due {
            if start.elapsed() >= RETRY_PASS {
                break;
            }
            let block = self.blocks.get_mut(&id).expect("listed above");
            let known = block.meta.as_ref().or(block.recalled.as_ref());
            let pid = known.and_then(|m| m.pid);
            let Some(mut ask) = block.ask.take() else {
                continue;
            };
            let looks = self.dialogs && !block.records.contains_key("") && ask.looks(now);
            let (mut process, mut shown) = (None, None);
            let (mut began, mut look) = (now, Instant::now());
            if !(looks && ask.claude) {
                process = rex.block_call(session, &id, "process").ok();
                ask.claude = process.as_ref().is_some_and(rex::claude_in_front);
                if looks && ask.claude && start.elapsed() >= RETRY_PASS {
                    // Its look goes first in the next pass.
                    block.ask = Some(ask);
                    break;
                }
            }
            if looks && ask.claude {
                (began, look) = (now + start.elapsed().as_secs(), Instant::now());
                (process, shown) = rex::look(rex, session, &id);
            }
            if is_gone(process.as_ref(), pid) == Some(true) {
                block.gone(now);
                continue;
            }
            ask = ask.again(now + start.elapsed().as_secs());
            if let (Some(process), Some(shown)) = (process, shown) {
                let found = in_dialog(&process, &shown, ask.title.as_deref());
                ask.looked(found.then_some(shown.title), began, look.elapsed());
            }
            let stuck = ask.stuck == Some(true);
            block.ask = Some(ask);
            // It shows no record, but it is the worker it was.
            if stuck {
                block.meta = block.meta.take().or(block.recalled.take());
            }
        }
    }

    /// After calls made from `start`, when it was `now`: if they were slow,
    /// put retries off for `times` as long as they took, up to
    /// [`RETRY_MAX_SECS`].
    fn rest(&mut self, start: Instant, now: u64, times: u32) {
        let took = start.elapsed();
        if took >= RETRY_PASS {
            // `now` and the sum are cut to whole seconds, hence the 2.
            let rest = (took * times).min(Duration::from_secs(RETRY_MAX_SECS));
            let from = now + (took + rest).as_secs() + 2;
            self.retry_from = self.retry_from.max(from);
        }
    }

    /// The calls that failed and are due again: the records of a block, or
    /// `None` for the listing. Those not retried yet go first, then the
    /// longest due.
    pub fn failed(&self, now: u64) -> Vec<Option<String>> {
        let blocks = self.blocks.iter().map(|(id, b)| (b.retry, Some(id)));
        let mut due: Vec<(bool, u64, Option<String>)> = blocks
            .chain([(self.relist, None)])
            .filter_map(|(retry, id)| Some((retry.filter(|r| r.due(now))?, id)))
            .map(|(r, id)| (r.retried(), r.at, id.cloned()))
            .collect();
        due.sort();
        due.into_iter().map(|(_, _, id)| id).collect()
    }

    /// Take the records of `id`, asked for since the last try failed, from
    /// `rex`. It may have closed, or been read, meanwhile. `since` are the
    /// events that came after they were asked for, with their times. Each was
    /// applied as it came, and the block's own are again on top of the answer,
    /// as if that had been there first.
    pub fn read_again(
        &mut self,
        rex: &dyn Rex,
        session: &str,
        id: &str,
        now: u64,
        since: &[(Event, u64)],
    ) {
        if self.blocks.get(id).is_none_or(|b| b.retry.is_none()) {
            return;
        }
        self.read(rex, session, id, now, Instant::now(), false);
        if self.blocks[id].fetched {
            for (event, at) in since.iter().filter(|(e, _)| e.block() == Some(id)) {
                self.apply(event.clone(), *at);
            }
        }
        self.note_workers(now);
    }

    /// Make the calls that are due: those that failed before, the listing or
    /// blocks' records, in the order of [`Model::failed`], and then
    /// [`Model::ask`]. Those not reached within [`RETRY_PASS`] wait for the
    /// next pass. Gives how the listing went if it was made.
    pub fn retry(&mut self, rex: &dyn Rex, session: &str, now: u64) -> Option<Result<()>> {
        // A rest longer than any is one from before the clock was set back.
        if self.retry_from > now + RETRY_MAX_SECS + 2 {
            self.retry_from = 0;
        }
        let start = Instant::now();
        if now < self.retry_from {
            self.ask(rex, session, now, start, true);
            self.rest(start, now, RETRY_REST);
            return None;
        }
        let mut listed = None;
        for id in self.failed(now) {
            if start.elapsed() >= RETRY_PASS {
                break;
            }
            match id {
                None => listed = Some(self.refresh(rex, session, now)),
                // That listing may have dropped it.
                Some(id) if self.blocks.contains_key(&id) => {
                    self.read(rex, session, &id, now, start, false);
                }
                Some(_) => {}
            }
        }
        self.ask(rex, session, now, start, false);
        self.note_workers(now);
        self.rest(start, now, RETRY_REST);
        listed
    }

    /// Bring `blocks` in line with a listing, which only the terminals in it
    /// count for: drop those it doesn't name,
    /// add new ones, and update labels and placement. Returns the blocks
    /// whose records to fetch: those never tried or whose retry is overdue,
    /// or with `all` every one. Each is in `blocks` when this returns.
    fn take_listing(&mut self, mut list: Vec<rex::BlockInfo>, now: u64, all: bool) -> Vec<String> {
        list.retain(rex::BlockInfo::is_terminal);
        let mut fresh = Vec::new();
        if all {
            // A new stream says nothing of what came before it.
            self.dropped.clear();
            self.closed.clear();
        }
        self.blocks.retain(|id, block| {
            let keep = list.iter().any(|b| &b.id == id);
            if !keep {
                let block = std::mem::take(block);
                self.dropped.insert(id.clone(), block.label.clone());
                if let Some(meta) = block.leave() {
                    self.left.insert(id.clone(), meta);
                }
            }
            keep
        });
        self.closed.retain(|id| list.iter().any(|b| &b.id == id));
        for info in list {
            if self.ignored(&info.id) || self.closed.contains(&info.id) {
                continue;
            }
            let known = self.blocks.contains_key(&info.id);
            let block = self.blocks.entry(info.id.clone()).or_default();
            // A block made since the last listing may be a worker whose
            // `block_created` event hasn't arrived yet: one spawned while the
            // roster was deciding to exit. It gets the same grace, and so does
            // one there from the start that no window shows, as workers are.
            if !known && (self.listed || !info.placed) {
                block.created.get_or_insert(now);
            }
            if all || (!block.fetched && block.retry.is_none_or(|r| r.overdue(now))) {
                fresh.push(info.id.clone());
            }
            if block.meta.is_none() && block.recalled.is_none() {
                block.recalled = self.left.remove(&info.id);
            }
            block.label = info.label;
            block.placed = info.placed;
        }
        fresh
    }

    fn note_workers(&mut self, now: u64) {
        if !self.had_workers && self.has_workers(now) {
            self.had_workers = true;
        }
    }

    /// Whether a block's last meta record names our lead, and its program
    /// hasn't ended since. The lead and the roster are never in `blocks`, so
    /// this is all a worker needs.
    fn is_ours(&self, b: &Block, now: u64) -> bool {
        b.meta.as_ref().is_some_and(|m| m.lead == self.lead) && !b.forgotten(now)
    }

    /// Whether a block may turn out to be our worker still: see
    /// [`Block::recalled`], which may also name another lead.
    fn is_awaited(&self, b: &Block) -> bool {
        b.recalled.as_ref().is_some_and(|m| m.lead == self.lead)
    }

    /// Whether any of our workers is live.
    pub fn has_workers(&self, now: u64) -> bool {
        self.workers(now).next().is_some()
    }

    fn workers(&self, now: u64) -> impl Iterator<Item = (&String, &Block)> {
        let blocks = self.blocks.iter();
        blocks.filter(move |(_, b)| self.is_ours(b, now))
    }

    /// The blocks, still open, that are no workers now that their program
    /// ended.
    pub fn forgotten(&self, now: u64) -> impl Iterator<Item = &str> {
        let blocks = self.blocks.iter();
        let forgotten = blocks.filter(move |(_, b)| b.forgotten(now));
        forgotten.map(|(id, _)| id.as_str())
    }

    pub fn rows(&self, now: u64) -> Vec<Row> {
        self.workers(now)
            .map(|(id, b)| {
                let root = b.records.get("");
                let meta = b.meta.clone().unwrap_or_default();
                let cwd = meta.cwd.clone();
                // The task gets the same rewrite as the message, so the
                // expanded view still sees them as equal and shows one.
                let task = meta.task.clone().map(|t| match &cwd {
                    Some(cwd) => strip_cwd(&t, cwd),
                    None => t,
                });
                Row {
                    block: id.clone(),
                    label: b.label.clone(),
                    shown: b.placed,
                    state: b.state().unwrap_or("starting").to_owned(),
                    age: b.since.map(|s| now.saturating_sub(s)),
                    changed: b.changed,
                    at: root.and_then(|r| r.updated_at),
                    late: b.late,
                    prompts: b.prompts(),
                    msg: {
                        let msg = root
                            .and_then(|r| r.msg.clone())
                            .or_else(|| task.clone())
                            .unwrap_or_default();
                        match &cwd {
                            Some(cwd) => strip_cwd(&msg, cwd),
                            None => msg,
                        }
                    },
                    task,
                    meta,
                    exited: b.forget.map(|_| true).or(b
                        .ask
                        .as_ref()
                        .filter(|a| a.cleared)
                        .map(|_| false)),
                    stuck: b.ask.as_ref().and_then(|a| a.stuck),
                    host: None,
                }
            })
            .collect()
    }

    /// Our workers that sit in a minimized floating layer of `view` (a
    /// `session.view` snapshot). Minimizing a shown worker hides it, so these
    /// get detached.
    pub fn to_detach(&self, view: &Value, now: u64) -> Vec<String> {
        rex::minimized_blocks(view)
            .into_iter()
            .filter(|id| self.blocks.get(id).is_some_and(|b| self.is_ours(b, now)))
            .collect()
    }

    /// Whether a refresh has listed the blocks yet.
    pub fn listed(&self) -> bool {
        self.listed
    }

    /// Whether there may be blocks that the last listing failed to tell of.
    pub fn blind(&self) -> bool {
        self.blind
    }

    /// Whether `block` is one of our workers.
    pub fn holds(&self, block: &str, now: u64) -> bool {
        let block = self.blocks.get(block);
        block.is_some_and(|b| self.is_ours(b, now))
    }

    /// The blocks that may be workers for all we know: see [`Block::unread`]
    /// and [`Model::is_awaited`].
    pub fn unsure(&self) -> impl Iterator<Item = &str> {
        let blocks = self.blocks.iter();
        let unsure = blocks.filter(|(_, b)| b.unread() || self.is_awaited(b));
        unsure.map(|(id, _)| id.as_str())
    }

    pub fn is_shown(&self, block: &str) -> bool {
        self.blocks.get(block).is_some_and(|b| b.placed)
    }

    /// The roster is done once it has had workers and has none left, or when
    /// it never got one within the startup grace. Either way, a block created
    /// within the grace that hasn't sent a meta record yet may be a worker
    /// still starting, so it keeps the roster open. So does one that may turn
    /// out to be a worker still, see [`Model::is_awaited`], and a block whose
    /// records can't be read, for a while: see [`Retry::holds`].
    pub fn should_exit(&self, now: u64) -> bool {
        let starting = self.blocks.values().any(|b| {
            b.meta.is_none()
                && b.created
                    // One created later than now: the clock was set back.
                    .is_some_and(|t| now.abs_diff(t) < STARTUP_GRACE_SECS)
        });
        let mut blocks = self.blocks.values();
        let unread =
            blocks.any(|b| b.unread() && b.retry.is_some_and(|r| r.holds(now, self.patient)));
        let done = if self.had_workers {
            !self.has_workers(now)
        } else {
            now.saturating_sub(self.started) >= STARTUP_GRACE_SECS
        };
        let awaited = self.blocks.values().any(|b| self.is_awaited(b));
        done && !starting && !unread && !awaited
    }
}

/// Parse an RFC 3339 UTC time such as `2026-11-01T11:05:52.28996Z` into Unix seconds.
pub fn parse_utc(s: &str) -> Option<u64> {
    let (date, time) = strip_utc(s)?.split_once(['T', 't'])?;
    let (y, m, d) = parse_date(date)?;
    let secs = parse_time(time)?;
    u64::try_from(days_from_civil(y, m, d) * 86_400 + secs).ok()
}

/// `s` without its UTC designator: `Z`, `+00:00` or `-00:00`.
fn strip_utc(s: &str) -> Option<&str> {
    s.strip_suffix(['Z', 'z'])
        .or_else(|| s.strip_suffix("+00:00"))
        .or_else(|| s.strip_suffix("-00:00"))
}

/// `YYYY-MM-DD` as year, month and day, if it is a real date.
fn parse_date(s: &str) -> Option<(i64, i64, i64)> {
    let mut d = s.splitn(3, '-');
    let (y, m, day) = (
        digits(d.next()?, 4)?,
        digits(d.next()?, 2)?,
        digits(d.next()?, 2)?,
    );
    ((1..=12).contains(&m) && (1..=days_in_month(y, m)).contains(&day)).then_some((y, m, day))
}

/// The number of days in month `m` of year `y`.
fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `HH:MM:SS` with an optional fraction, as whole seconds into the day.
/// `23:59:60` is a leap second; no other second is past 59.
fn parse_time(s: &str) -> Option<i64> {
    let (time, frac) = s.split_once('.').unwrap_or((s, "0"));
    if !is_digits(frac) {
        return None;
    }
    let mut t = time.splitn(3, ':');
    let (hh, mm, ss) = (
        digits(t.next()?, 2)?,
        digits(t.next()?, 2)?,
        digits(t.next()?, 2)?,
    );
    let leap = ss == 60 && hh == 23 && mm == 59;
    (hh <= 23 && mm <= 59 && (ss <= 59 || leap)).then_some(hh * 3600 + mm * 60 + ss)
}

/// Days from 1970-01-01 to a date: Howard Hinnant's `days_from_civil`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Whether `s` is one or more ASCII digits.
fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `s` as a number, if it is exactly `width` ASCII digits.
fn digits(s: &str, width: usize) -> Option<i64> {
    (s.len() == width && is_digits(s)).then(|| s.parse().ok())?
}

/// A short duration: `45s`, `12m`, `3h`, `2d`.
pub fn short_age(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events;
    use crate::rex::fake::Fake;

    const LEAD: &str = "block:lead";
    /// When the worker's first record landed in the fixture.
    const T0: u64 = 1_793_531_152;

    fn lifecycle() -> Vec<Event> {
        include_str!("../testdata/lifecycle.jsonl")
            .lines()
            .filter_map(events::parse)
            .collect()
    }

    fn status(block: &str, id: &str, app: &str, state: &str, msg: Option<&str>) -> Event {
        Event::Status {
            block: block.into(),
            id: id.into(),
            record: Record {
                app: app.into(),
                state: state.into(),
                msg: msg.map(Into::into),
                updated_at: None,
                pid: None,
            },
        }
    }

    fn meta(block: &str, lead: &str, task: Option<&str>) -> Event {
        let msg = json!({ "lead": lead, "task": task }).to_string();
        status(block, "meta", "rexlead", "idle", Some(&msg))
    }

    const CWD: &str = "/home/u/proj/.worktrees/feat-x";

    #[test]
    fn strip_cwd_drops_a_leading_cd_and_shortens_paths() {
        // Prefix dropped, with `&&` or `;`, with and without `Running `.
        assert_eq!(
            strip_cwd(&format!("Running cd {CWD}; sed -n 1p a.rs"), CWD),
            "Running sed -n 1p a.rs"
        );
        assert_eq!(
            strip_cwd(&format!("cd {CWD} && cargo test"), CWD),
            "cargo test"
        );
        // A path inside the message becomes `.`.
        assert_eq!(
            strip_cwd(&format!("Reading {CWD}/src/main.rs"), CWD),
            "Reading ./src/main.rs"
        );
        assert_eq!(strip_cwd(&format!("ls {CWD} {CWD}/a"), CWD), "ls . ./a");
        assert_eq!(strip_cwd(&format!("cd {CWD}"), CWD), "cd .");
        // A trailing slash on the cwd makes no difference.
        assert_eq!(
            strip_cwd(&format!("ls {CWD}/a"), &format!("{CWD}/")),
            "ls ./a"
        );
    }

    #[test]
    fn strip_cwd_drops_a_cd_with_a_trailing_slash_or_quotes() {
        for cd in [
            format!("cd {CWD}/ && cargo test"),
            format!("cd '{CWD}' && cargo test"),
            format!("cd \"{CWD}\"; cargo test"),
            format!("cd '{CWD}/' && cargo test"),
        ] {
            assert_eq!(strip_cwd(&cd, CWD), "cargo test", "{cd}");
        }
        // Quotes must match.
        assert_eq!(
            strip_cwd(&format!("cd '{CWD}\" && ls"), CWD),
            "cd '.\" && ls"
        );
    }

    #[test]
    fn strip_cwd_shortens_a_path_inside_one_that_ends_oddly() {
        // A cwd whose last character isn't a path character: a copy of it
        // right after a shortened one is a path under the cwd.
        assert_eq!(strip_cwd("ls /a+/a+/x", "/a+"), "ls ./a+/x");
        assert_eq!(strip_cwd("ls /a+ /a+", "/a+"), "ls . .");
        assert_eq!(strip_cwd("/a+/x", "/a+"), "./x");
        // The tail of a longer path is not the cwd, even where it overlaps.
        assert_eq!(strip_cwd("y/x+/x+/x", "/x+/x"), "y/x+/x+/x");
        assert_eq!(strip_cwd("ls /home/a+/a+", "/a+"), "ls /home/a+/a+");
    }

    #[test]
    fn strip_cwd_needs_a_boundary_on_each_side() {
        // A sibling directory named after the cwd is left alone.
        assert_eq!(
            strip_cwd("cat /srv/app+old/x", "/srv/app"),
            "cat /srv/app+old/x"
        );
        assert_eq!(strip_cwd("cat /srv/app,x", "/srv/app"), "cat /srv/app,x");
        assert_eq!(strip_cwd("cat x:/srv/app", "/srv/app"), "cat x:/srv/app");
        // Shell syntax around it is a boundary.
        assert_eq!(
            strip_cwd(
                "(cd /srv/app) && X=/srv/app;ls '/srv/app'|cat </srv/app/x>`/srv/app`",
                "/srv/app"
            ),
            "(cd .) && X=.;ls '.'|cat <./x>`.`"
        );
    }

    #[test]
    fn strip_cwd_matches_whole_segments_only() {
        assert_eq!(
            strip_cwd("ls /a/bc /x/a/b /a/b-c /a/b", "/a/b"),
            "ls /a/bc /x/a/b /a/b-c ."
        );
        assert_eq!(
            strip_cwd(&format!("cd {CWD}x && ls"), CWD),
            format!("cd {CWD}x && ls")
        );
        assert_eq!(strip_cwd("ls /a", "/"), "ls /a");
        assert_eq!(strip_cwd("ls /a", ""), "ls /a");
    }

    #[test]
    fn rows_rewrite_the_cwd_only_when_the_meta_record_has_one() {
        let text = format!("Running cd {CWD}; ls");
        let working = |b: &str| status(b, "", "claude-code", "working", Some(&text));
        let mut m = Model::new(LEAD.into(), None, 0);
        let with = json!({ "lead": LEAD, "task": null, "cwd": CWD }).to_string();
        m.apply(status("block:a", "meta", "rexlead", "idle", Some(&with)), 0);
        m.apply(working("block:a"), 0);
        // An old record has no `cwd`: the message is left alone.
        m.apply(meta("block:b", LEAD, None), 0);
        m.apply(working("block:b"), 0);
        let rows = m.rows(0);
        let msg = |b: &str| rows.iter().find(|r| r.block == b).unwrap().msg.clone();
        assert_eq!(msg("block:a"), "Running ls");
        assert_eq!(msg("block:b"), text);
        // A task that is the fallback message stays equal to it.
        let t = format!("cd {CWD} && cargo test");
        let with = json!({ "lead": LEAD, "task": t, "cwd": CWD }).to_string();
        m.apply(status("block:c", "meta", "rexlead", "idle", Some(&with)), 0);
        let row = m
            .rows(0)
            .into_iter()
            .find(|r| r.block == "block:c")
            .unwrap();
        assert_eq!(row.msg, "cargo test");
        assert_eq!(row.task.as_deref(), Some("cargo test"));
    }

    #[test]
    fn parses_utc_times() {
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc("2026-11-01T11:05:52.28996Z"), Some(T0));
        assert_eq!(parse_utc("2024-02-29T00:00:00+00:00"), Some(1_709_164_800));
        assert_eq!(
            parse_utc("1970-01-01T00:00:01.1234567890123456789Z"),
            Some(1)
        );
        assert_eq!(parse_utc("2026-11-01T11:05:52+01:00"), None);
        assert_eq!(parse_utc("garbage"), None);
    }

    #[test]
    fn parse_utc_edges() {
        // Leap day in a century leap year, the end of a year, a leap second.
        assert_eq!(parse_utc("1972-06-30T23:59:60Z"), Some(78_796_800));
        // A leap second only comes at the end of a UTC day.
        assert_eq!(parse_utc("1970-01-01T00:00:60Z"), None);
        assert_eq!(parse_utc("1972-06-30T23:58:60Z"), None);
        // Lowercase `t` and `z`, and `-00:00`, are UTC too.
        assert_eq!(parse_utc("2026-11-01t11:05:52.28996z"), Some(T0));
        assert_eq!(parse_utc("2026-11-01T11:05:52.28996-00:00"), Some(T0));
        assert_eq!(parse_utc("2000-02-29T00:00:00Z"), Some(951_782_400));
        // A century year is a leap year only when it divides by 400.
        assert_eq!(parse_utc("2100-02-29T00:00:00Z"), None);
        assert_eq!(parse_utc("2100-03-01T00:00:00Z"), Some(4_107_542_400));
        assert_eq!(parse_utc("1999-12-31T23:59:59Z"), Some(946_684_799));
        assert_eq!(parse_utc("2000-01-01T00:00:00Z"), Some(946_684_800));
        // Before the epoch doesn't fit in u64.
        assert_eq!(parse_utc("1969-12-31T23:59:59Z"), None);
        for bad in [
            "2026-11-01 11:05:52Z",
            "2026-11-01T11:05:52",
            "2026T11:05:52Z",
            "2026-11T11:05:52Z",
            "2026-11-01T11Z",
            "2026-11-01T11:05Z",
            "x026-11-01T11:05:52Z",
            "2026-x1-01T11:05:52Z",
            "2026-11-x1T11:05:52Z",
            "2026-11-01Tx1:05:52Z",
            "2026-11-01T11:x5:52Z",
            "2026-11-01T11:05:x2Z",
            "2026-00-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:61Z",
        ] {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
    }

    #[test]
    fn parse_utc_rejects_invalid_fields() {
        for bad in [
            // Signed fields.
            "2026-01-01T-1:00:00Z",
            "2026-01-01T00:-1:00Z",
            "2026-01-01T00:00:-1Z",
            "2026-01-01T+1:00:00Z",
            "2026-+1-01T00:00:00Z",
            // Days the month doesn't have.
            "2026-02-31T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            // Not RFC 3339 widths.
            "2026-1-01T00:00:00Z",
            "2026-01-01T0:00:00Z",
            "02026-01-01T00:00:00Z",
            // A fraction that isn't digits.
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00.5xZ",
        ] {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
    }

    #[test]
    fn invalid_updated_at_is_dropped() {
        let r = Record::from_json(&json!({
            "state": "working",
            "updated_at": "2026-02-31T00:00:00Z",
        }))
        .unwrap();
        assert_eq!(r.updated_at, None);
    }

    #[test]
    fn short_ages() {
        assert_eq!(short_age(5), "5s");
        assert_eq!(short_age(125), "2m");
        assert_eq!(short_age(7300), "2h");
        assert_eq!(short_age(200_000), "2d");
    }

    #[test]
    fn replays_the_recorded_lifecycle() {
        let mut m = Model::new(LEAD.into(), None, T0);
        let mut saw = Vec::new();
        for e in lifecycle() {
            m.apply(e, T0);
            if let Some(row) = m.rows(T0 + 100).first() {
                saw.push(row.state.clone());
            }
        }
        // Listed from the meta record on, through every state.
        for state in ["working", "blocked", "done", "idle"] {
            assert!(saw.iter().any(|s| s == state), "{state} in {saw:?}");
        }
        // The worker closed at the end, so the roster is done.
        assert!(m.rows(T0).is_empty());
        assert!(m.should_exit(T0));
    }

    #[test]
    fn lists_only_its_own_leads_workers() {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, Some("mine")), 0);
        m.apply(meta("block:b", "block:other-lead", Some("theirs")), 0);
        m.apply(status("block:c", "", "claude-code", "working", None), 0);
        m.apply(
            status(
                "block:d",
                "meta",
                "something-else",
                "idle",
                Some("{\"lead\":\"x\"}"),
            ),
            0,
        );
        let rows = m.rows(0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].block, "block:a");
    }

    #[test]
    fn row_shows_state_age_and_msg_falling_back_to_task() {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, Some("fix login")), 0);
        let row = &m.rows(0)[0];
        assert_eq!(row.state, "starting");
        assert_eq!(row.msg, "fix login");
        assert_eq!(row.age, None);

        m.apply(
            status(
                "block:a",
                "",
                "claude-code",
                "working",
                Some("Running tests"),
            ),
            100,
        );
        let row = &m.rows(130)[0];
        assert_eq!(row.state, "working");
        assert_eq!(row.msg, "Running tests");
        assert_eq!(row.age, Some(30));

        // A new message in the same state keeps the clock running.
        m.apply(
            status("block:a", "", "claude-code", "working", Some("Linting")),
            120,
        );
        assert_eq!(m.rows(130)[0].age, Some(30));
        // A new state restarts it.
        m.apply(status("block:a", "", "claude-code", "blocked", None), 125);
        let row = &m.rows(130)[0];
        assert_eq!(row.age, Some(5));
        assert_eq!(row.msg, "fix login");
    }

    #[test]
    fn ignores_its_own_and_the_leads_events() {
        let me = "block:roster";
        let mut m = Model::new(LEAD.into(), Some(me.into()), 0);
        assert_eq!(
            m.apply(Event::BlockCreated(me.into(), None), 0),
            Needs::default()
        );
        assert_eq!(
            m.apply(Event::BlockChanged(LEAD.into()), 0),
            Needs::default()
        );
        m.apply(meta(me, LEAD, None), 0);
        m.apply(meta(LEAD, LEAD, None), 0);
        assert!(m.rows(0).is_empty());
        // Other blocks' structural events still ask for a refresh.
        assert_eq!(
            m.apply(Event::BlockCreated("block:w".into(), None), 0),
            Needs {
                blocks: true,
                view: false
            }
        );
        assert_eq!(
            m.apply(Event::ViewChanged, 0),
            Needs {
                blocks: true,
                view: true
            }
        );
    }

    #[test]
    fn status_events_need_no_calls() {
        let mut m = Model::new(LEAD.into(), None, 0);
        assert_eq!(
            m.apply(status("block:a", "", "claude-code", "working", None), 0),
            Needs::default()
        );
        assert_eq!(
            m.apply(Event::BlockClosed("block:a".into(), None), 0),
            Needs::default()
        );
    }

    #[test]
    fn waits_out_the_startup_grace_when_empty_from_the_start() {
        let m = Model::new(LEAD.into(), None, 1000);
        assert!(!m.should_exit(1000));
        assert!(!m.should_exit(1000 + STARTUP_GRACE_SECS - 1));
        assert!(m.should_exit(1000 + STARTUP_GRACE_SECS));
    }

    #[test]
    fn exits_once_the_last_worker_goes() {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(meta("block:b", LEAD, None), 0);
        m.apply(Event::BlockClosed("block:a".into(), None), 1);
        assert!(!m.should_exit(1));
        m.apply(Event::BlockClosed("block:b".into(), None), 2);
        assert!(m.should_exit(2));
    }

    /// A `session.list_blocks` answer listing `ids`, all detached.
    fn listing(ids: &[&str]) -> serde_json::Value {
        let blocks: Vec<_> = ids
            .iter()
            .map(|id| json!({"block_id": id, "label": id, "placement": "detached"}))
            .collect();
        json!({ "blocks": blocks })
    }

    #[test]
    fn only_blocks_new_since_an_earlier_listing_get_the_startup_grace() {
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:a", "label": "a", "placement": "placed"}]}),
        );
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        // The first listing finds blocks that were already there, in windows.
        assert_eq!(m.blocks["block:a"].created, None);
        rex.on("session.list_blocks", listing(&["block:a", "block:b"]));
        m.refresh(&rex, "s", 20).unwrap();
        assert_eq!(m.blocks["block:a"].created, None);
        assert_eq!(m.blocks["block:b"].created, Some(20));
    }

    #[test]
    fn resync_drops_records_that_are_gone_and_keeps_the_rest() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        let root = json!({"state": "working", "app": "claude-code"});
        let meta = json!({"id": "meta", "state": "idle", "app": "rexlead", "msg": format!("{{\"lead\":\"{LEAD}\"}}")});
        let sub = json!({"id": "sub", "state": "working", "app": "claude-code"});
        rex.on(
            "block:a program_status",
            json!({"records": [root, meta, sub]}),
        );
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        let ids = |m: &Model| {
            let mut ids: Vec<_> = m.blocks["block:a"].records.keys().cloned().collect();
            ids.sort();
            ids
        };
        assert_eq!(ids(&m), ["", "meta", "sub"]);
        let since = m.blocks["block:a"].since;
        rex.on("block:a program_status", json!({"records": [root, meta]}));
        m.resync(&rex, "s", 20).unwrap();
        assert_eq!(ids(&m), ["", "meta"]);
        // Records that didn't change keep the worker's age.
        assert_eq!(m.blocks["block:a"].since, since);
        assert_eq!(since, Some(10));
    }

    #[test]
    fn refresh_keeps_a_record_an_event_brought_but_resync_replaces_it() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        rex.on(
            "block:a program_status",
            json!({"records": [{"state": "idle", "app": "claude-code"}]}),
        );
        let mut m = Model::new(LEAD.into(), None, 0);
        // The event arrives before the listing that first fetches the block.
        m.apply(
            Event::Status {
                block: "block:a".into(),
                id: String::new(),
                record: Record::from_json(&json!({"state": "working", "app": "claude-code"}))
                    .unwrap(),
            },
            5,
        );
        m.refresh(&rex, "s", 10).unwrap();
        assert_eq!(m.blocks["block:a"].records[""].state, "working");
        m.resync(&rex, "s", 20).unwrap();
        assert_eq!(m.blocks["block:a"].records[""].state, "idle");
    }

    #[test]
    fn listing_skips_status_it_cannot_read() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a", "block:b"]));
        rex.fail("block:a program_status");
        // A record without a state isn't one.
        rex.on(
            "block:b program_status",
            json!({"records": [{"id": "x", "app": "claude-code"}, {"state": "idle"}]}),
        );
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        assert!(m.blocks["block:a"].records.is_empty());
        let ids: Vec<_> = m.blocks["block:b"].records.keys().cloned().collect();
        assert_eq!(ids, [""]);
        assert!(m.listed());
    }

    #[test]
    fn a_failed_status_call_is_tried_again_by_retry_and_not_by_every_listing() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        rex.fail("block:a program_status");
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        rex.heal();
        rex.on(
            "block:a program_status",
            json!({"records": [{"state": "working", "app": "claude-code"}]}),
        );
        let asked = || rex.params("block:a program_status").len();
        // A block that always fails mustn't cost a call on every listing.
        m.refresh(&rex, "s", 10 + RETRY_MAX_SECS - 1).unwrap();
        assert!(m.retry(&rex, "s", 10).is_none());
        assert_eq!(asked(), 1);
        assert!(m.blocks["block:a"].records.is_empty());
        assert!(m.retry(&rex, "s", 11).is_none(), "no listing was due");
        assert_eq!(m.blocks["block:a"].records[""].state, "working");
        // Once read, it isn't fetched again.
        m.refresh(&rex, "s", 100).unwrap();
        m.retry(&rex, "s", 100);
        assert_eq!(asked(), 2);
    }

    #[test]
    fn a_listing_reads_a_block_that_nothing_retried() {
        // The roster leaves another source's failed calls to its events.
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        rex.fail("block:a program_status");
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        let mut asked = |now| {
            m.refresh(&rex, "s", now).unwrap();
            rex.params("block:a program_status").len()
        };
        assert_eq!(asked(10 + RETRY_MAX_SECS), 2);
        assert_eq!(asked(10 + 2 * RETRY_MAX_SECS - 1), 2);
        assert_eq!(asked(10 + 2 * RETRY_MAX_SECS), 3);
    }

    #[test]
    fn a_listing_that_still_has_a_closed_block_does_not_bring_it_back() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(Event::BlockClosed("block:a".into(), None), 100);
        rex.fail("block:a program_status");
        m.refresh(&rex, "s", 100).unwrap();
        assert!(m.should_exit(100));
        assert!(rex.params("block:a program_status").is_empty());
        // Nor does an event that comes late.
        m.apply(meta("block:a", LEAD, None), 101);
        assert!(m.rows(101).is_empty());
        // Once the listing drops it, it is forgotten.
        rex.on("session.list_blocks", listing(&[]));
        m.refresh(&rex, "s", 102).unwrap();
        assert!(m.closed.is_empty());
    }

    #[test]
    fn a_read_dates_a_state_only_by_its_record() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        let meta = json!({"id": "meta", "state": "idle", "app": "rexlead", "msg": format!("{{\"lead\":\"{LEAD}\"}}")});
        let changed = |root: &Value, at| {
            let mut m = Model::new(LEAD.into(), None, 0);
            rex.on("block:a program_status", json!({"records": [root, meta]}));
            m.resync(&rex, "s", at).unwrap();
            m.rows(at)[0].changed
        };
        let root = json!({"state": "done", "updated_at": "1970-01-01T00:00:05Z"});
        assert_eq!(changed(&root, 20), Some(5));
        assert_eq!(changed(&json!({"state": "done"}), 20), None);
        // A subagent's record that a resync finds gone went at some time.
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(status("block:a", "", "", "done", None), 6);
        m.apply(status("block:a", "sub", "", "working", None), 7);
        rex.on(
            "block:a program_status",
            json!({"records": [{"state": "done"}, meta]}),
        );
        m.resync(&rex, "s", 20).unwrap();
        assert_eq!(m.rows(20)[0].changed, None);
        // An event is news as it comes, a removal too.
        m.apply(status("block:a", "sub", "", "working", None), 21);
        assert_eq!(m.rows(21)[0].changed, Some(21));
        m.apply(
            Event::StatusRemoved {
                block: "block:a".into(),
                ids: vec!["sub".into()],
                why: Removal::Ended,
            },
            22,
        );
        assert_eq!(m.rows(22)[0].changed, Some(22));
    }

    #[test]
    fn a_slow_listing_counts_from_its_end_and_is_followed_by_a_rest() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a", "block:b"]));
        for block in ["block:a", "block:b"] {
            let status = format!("{block} program_status");
            rex.fail(&status);
            rex.on_call(&status, |_| {
                std::thread::sleep(Duration::from_millis(600));
            });
        }
        let mut m = Model::new(LEAD.into(), None, 0);
        m.resync(&rex, "s", 10).unwrap();
        // The second call failed 1.2 s in.
        assert!(m.blocks["block:b"].retry.unwrap().since >= 11);
        let calls = rex.methods().len();
        assert!(m.retry(&rex, "s", 12).is_none());
        assert_eq!(rex.methods().len(), calls);
        m.retry(&rex, "s", 100);
        assert_eq!(rex.methods().len(), calls + 1);
    }

    #[test]
    fn slow_retries_take_turns_and_leave_time_between_passes() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a", "block:b"]));
        rex.fail("block:a program_status");
        rex.fail("block:b program_status");
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        for block in ["block:a", "block:b"] {
            rex.on_call(&format!("{block} program_status"), |_| {
                std::thread::sleep(RETRY_PASS);
            });
        }
        let mut asked = |now| {
            let before = rex.methods().len();
            m.retry(&rex, "s", now);
            rex.methods().split_off(before)
        };
        // One slow call ends the pass; the next one waits its turn.
        assert_eq!(asked(11), ["block:a program_status"]);
        assert!(asked(12).is_empty());
        assert!(asked(13).is_empty());
        assert_eq!(asked(30), ["block:b program_status"]);
        assert_eq!(asked(60), ["block:a program_status"]);
    }

    #[test]
    fn only_a_model_told_to_looks_for_dialogs() {
        for dialogs in [false, true] {
            let rex = Fake::default();
            rex.on("session.list_blocks", listing(&["block:a"]));
            let msg = json!({ "lead": LEAD }).to_string();
            let meta = json!({"id": "meta", "app": "rexlead", "state": "idle", "msg": msg});
            rex.on("block:a program_status", json!({"records": [meta]}));
            let claude = json!({"pid": 8, "name": "2.1.358", "argv0": "claude"});
            rex.on("block:a process", json!({"foreground": claude}));
            let mut m = Model::new(LEAD.into(), None, 0);
            m.dialogs = dialogs;
            m.refresh(&rex, "s", 10).unwrap();
            let before = rex.methods().len();
            m.retry(&rex, "s", 20);
            let looks = rex.methods().split_off(before);
            assert_eq!(looks[0], "block:a process");
            assert_eq!(looks.len() > 1, dialogs, "{looks:?}");
        }
    }

    #[test]
    fn a_rest_lasts_as_many_times_the_calls_as_asked() {
        let Some(start) = Instant::now().checked_sub(Duration::from_secs(10)) else {
            return; // A monotonic clock this young can't go back that far.
        };
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        let mut m = Model::new(LEAD.into(), None, 0);
        assert!(m.refresh(&rex, "s", 100).is_err());
        m.rest(start, 100, 1);
        assert!((122..=123).contains(&m.retry_from), "{}", m.retry_from);
        m.rest(start, 100, 2);
        assert!((132..=133).contains(&m.retry_from), "{}", m.retry_from);
        // It is never longer than the longest wait for a retry.
        m.rest(start, 100, 5);
        assert!((142..=143).contains(&m.retry_from), "{}", m.retry_from);
        // A shorter one doesn't cut it down.
        let from = m.retry_from;
        m.rest(start, 100, 1);
        assert!(m.retry(&rex, "s", from - 1).is_none());
        assert!(m.retry(&rex, "s", from).is_some());
    }

    #[test]
    fn only_a_wait_too_long_to_be_one_means_the_clock_was_set_back() {
        let mut retry = Retry::after(None, 100);
        for _ in 0..10 {
            retry = Retry::after(Some(retry), retry.at);
        }
        assert_eq!(retry.wait, RETRY_MAX_SECS);
        let failed = retry.at - RETRY_MAX_SECS;
        assert!(!retry.due(failed));
        assert!(retry.due(failed - 1));
        assert!(!retry.due(retry.at - 1));
        assert!(retry.due(retry.at));
        // The same for a rest, which adds 2 s for what rounding cuts off.
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        let mut m = Model::new(LEAD.into(), None, 0);
        assert!(m.refresh(&rex, "s", 100).is_err());
        m.retry_from = 200 + RETRY_MAX_SECS + 2;
        assert!(m.retry(&rex, "s", 200).is_none());
        assert!(m.retry(&rex, "s", 199).is_some());
    }

    #[test]
    fn a_pass_makes_first_retries_first_and_none_for_a_dropped_block() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        rex.fail("block:a program_status");
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        m.retry(&rex, "s", 11);
        rex.fail("session.list_blocks");
        assert!(m.refresh(&rex, "s", 20).is_err());
        rex.heal();
        rex.on("session.list_blocks", listing(&[]));
        let calls = rex.methods().len();
        // block:a has been due for longer, but was retried once already.
        assert!(m.retry(&rex, "s", 21).is_some());
        assert_eq!(rex.methods()[calls..], ["session.list_blocks"]);
    }

    #[test]
    fn a_retry_waits_from_the_end_of_the_call_that_failed() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        let slow = |_: &Fake| std::thread::sleep(Duration::from_millis(1100));
        rex.on_call("block:a program_status", slow);
        rex.fail("block:a program_status");
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        assert!(m.blocks["block:a"].retry.unwrap().at >= 12);
        rex.on_call("session.list_blocks", slow);
        rex.fail("session.list_blocks");
        assert!(m.refresh(&rex, "s", 20).is_err());
        assert!(m.relist.unwrap().at >= 22);
    }

    #[test]
    fn a_block_that_cannot_be_read_holds_the_exit_only_while_it_may_be_a_worker() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        rex.fail("block:a program_status");
        let read = |now| {
            let mut m = Model::new(LEAD.into(), None, 0);
            m.refresh(&rex, "s", now).unwrap();
            m
        };
        let mut m = read(100);
        assert_eq!(m.unsure().collect::<Vec<_>>(), ["block:a"]);
        // Until it is retried it may only be waiting its turn.
        assert!(!m.should_exit(100 + UNTRIED_GRACE_SECS - 1));
        assert!(m.should_exit(100 + UNTRIED_GRACE_SECS));
        m.retry(&rex, "s", 101);
        assert!(!m.should_exit(100 + UNREAD_GRACE_SECS - 1));
        assert!(m.should_exit(100 + UNREAD_GRACE_SECS));
        // Another lead's worker is not ours, whatever else it holds.
        m.apply(meta("block:a", "block:other", None), 101);
        assert_eq!(m.unsure().count(), 0);
        assert!(m.should_exit(101));
        // Nor is one that has gone.
        let mut m = read(100);
        m.apply(Event::BlockClosed("block:a".into(), None), 101);
        assert!(m.should_exit(101));
    }

    #[test]
    fn a_label_from_an_event_does_not_replace_a_listed_one() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        m.apply(
            Event::BlockCreated("block:a".into(), Some("old".into())),
            11,
        );
        assert_eq!(m.blocks["block:a"].label, "block:a");
    }

    #[test]
    fn labels_of_dropped_blocks_go_with_the_block_or_the_next_resync() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a", "block:b"]));
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        rex.on("session.list_blocks", listing(&[]));
        m.refresh(&rex, "s", 11).unwrap();
        assert_eq!(m.dropped.len(), 2);
        m.apply(Event::BlockClosed("block:a".into(), None), 12);
        assert_eq!(m.dropped.len(), 1);
        m.resync(&rex, "s", 13).unwrap();
        assert!(m.dropped.is_empty());
    }

    #[test]
    fn a_read_again_applies_the_blocks_own_events_at_their_times_if_it_worked() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        rex.fail("block:a program_status");
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        let app = "claude-code";
        let since = [
            (meta("block:a", LEAD, None), 11),
            (status("block:a", "", app, "blocked", None), 12),
            (status("block:b", "", app, "blocked", None), 12),
        ];
        // It failed again: they stand as they were applied when they came.
        m.read_again(&rex, "s", "block:a", 20, &since);
        assert!(m.blocks["block:a"].records.is_empty());
        rex.heal();
        rex.on("block:a program_status", json!({"records": []}));
        m.read_again(&rex, "s", "block:a", 30, &since);
        assert_eq!(m.blocks.len(), 1, "another block's");
        let row = &m.rows(30)[0];
        assert_eq!((row.state.as_str(), row.age), ("blocked", Some(18)));
        // An answer for a block that was read meanwhile is an old one.
        let old = json!({"records": [{"id": "sub", "state": "working", "app": app}]});
        rex.on("block:a program_status", old);
        let calls = rex.methods().len();
        m.read_again(&rex, "s", "block:a", 31, &[]);
        assert_eq!(rex.methods().len(), calls);
        assert_eq!(m.blocks["block:a"].records.len(), 2);
    }

    #[test]
    fn a_block_whose_resync_failed_is_resynced_when_fetched_again() {
        let rex = Fake::default();
        rex.on("session.list_blocks", listing(&["block:a"]));
        rex.on(
            "block:a program_status",
            json!({"records": [
                {"state": "working", "app": "claude-code"},
                {"id": "sub", "state": "working", "app": "claude-code"},
            ]}),
        );
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 10).unwrap();
        rex.fail("block:a program_status");
        m.resync(&rex, "s", 20).unwrap();
        // What it had may be stale now, so the retry replaces it.
        rex.heal();
        rex.on(
            "block:a program_status",
            json!({"records": [{"state": "idle", "app": "claude-code"}]}),
        );
        m.retry(&rex, "s", 20 + RETRY_FIRST_SECS);
        let ids: Vec<_> = m.blocks["block:a"].records.keys().cloned().collect();
        assert_eq!(ids, [""]);
        assert_eq!(m.blocks["block:a"].records[""].state, "idle");
    }

    #[test]
    fn refresh_fetches_status_only_for_new_blocks() {
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [
                {"block_id": LEAD, "label": "lead", "placement": "placed"},
                {"block_id": "block:a", "label": "alpha", "placement": "detached"},
            ]}),
        );
        rex.on(
            "block:a program_status",
            json!({"records": [
                {"state": "working", "app": "claude-code", "msg": "Reading", "updated_at": "1970-01-01T00:00:10Z"},
                {"id": "meta", "state": "idle", "app": "rexlead", "msg": format!("{{\"lead\":\"{LEAD}\",\"task\":\"t\"}}")},
            ]}),
        );
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 20).unwrap();
        assert_eq!(
            m.rows(20),
            vec![Row {
                block: "block:a".into(),
                label: "alpha".into(),
                shown: false,
                state: "working".into(),
                age: Some(10),
                changed: Some(10),
                at: Some(10),
                late: true,
                prompts: Vec::new(),
                msg: "Reading".into(),
                task: Some("t".into()),
                host: None,
                meta: Meta {
                    lead: LEAD.into(),
                    task: Some("t".into()),
                    cwd: None,
                    app: Some("claude-code".into()),
                    pid: None,
                },
                exited: None,
                stuck: None,
            }]
        );
        // The lead is never asked for its status.
        assert_eq!(
            rex.methods(),
            ["session.list_blocks", "block:a program_status"]
        );

        // A second refresh (say the block was shown) is a single call.
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:a", "label": "alpha", "placement": "placed"}]}),
        );
        m.refresh(&rex, "s", 30).unwrap();
        assert!(m.rows(30)[0].shown);
        assert_eq!(rex.methods().len(), 3);

        // A block missing from the list is gone.
        rex.on("session.list_blocks", json!({"blocks": []}));
        m.refresh(&rex, "s", 40).unwrap();
        assert!(m.rows(40).is_empty());
        assert!(m.should_exit(40));
    }

    #[test]
    fn replays_five_workers_spawned_and_closed() {
        let lead = "block:lead";
        let roster = "block:roster";
        let mut m = Model::new(lead.into(), Some(roster.into()), T0);
        let mut most = 0;
        let mut last_listed = 0;
        let mut first_exit = None;
        let events: Vec<_> = include_str!("../testdata/five-workers.jsonl")
            .lines()
            .filter_map(events::parse)
            .collect();
        for (i, e) in events.into_iter().enumerate() {
            m.apply(e, T0);
            let n = m.rows(T0).len();
            most = most.max(n);
            if n > 0 {
                last_listed = i;
            }
            if m.should_exit(T0) && first_exit.is_none() {
                first_exit = Some(i);
            }
        }
        assert_eq!(most, 5);
        // It doesn't exit while it still has workers, nor before the first arrives.
        assert_eq!(first_exit, Some(last_listed + 1));
        assert!(m.rows(T0).is_empty());
        assert!(m.should_exit(T0));
    }

    #[test]
    fn stays_open_for_a_spawned_worker_that_has_not_tagged_itself_yet() {
        // A is listed, B is spawned (open sees the roster and
        // returns null), A closes before B's meta lands.
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(Event::BlockCreated("block:b".into(), None), 10);
        m.apply(Event::BlockClosed("block:a".into(), None), 11);
        assert!(!m.should_exit(11));
        m.apply(meta("block:b", LEAD, None), 12);
        assert_eq!(m.rows(12).len(), 1);
    }

    #[test]
    fn an_untagged_new_block_holds_the_roster_only_for_the_grace() {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(Event::BlockCreated("block:shell".into(), None), 10);
        m.apply(Event::BlockClosed("block:a".into(), None), 11);
        assert!(!m.should_exit(10 + STARTUP_GRACE_SECS - 1));
        assert!(m.should_exit(10 + STARTUP_GRACE_SECS));
    }

    #[test]
    fn a_block_first_found_by_a_later_listing_holds_the_roster_for_the_grace() {
        // Its `block_created` event hasn't arrived: say it was spawned while
        // the roster was deciding to exit. Blocks in the first listing were
        // there before the roster, so they don't count.
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:old", "label": "x"}]}),
        );
        let mut m = Model::new(LEAD.into(), None, 0);
        m.refresh(&rex, "s", 0).unwrap();
        assert!(m.should_exit(STARTUP_GRACE_SECS));
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:old", "label": "x"}, {"block_id": "block:new", "label": "w"}]}),
        );
        m.refresh(&rex, "s", STARTUP_GRACE_SECS).unwrap();
        assert!(!m.should_exit(2 * STARTUP_GRACE_SECS - 1));
        assert!(m.should_exit(2 * STARTUP_GRACE_SECS));
    }

    #[test]
    fn a_detached_block_in_the_first_listing_holds_the_exit_until_it_can_be_tagged() {
        let rex = Fake::default();
        let list = |blocks: Value| rex.on("session.list_blocks", json!({ "blocks": blocks }));
        let new = json!({"block_id": "block:b", "label": "b", "placement": "detached"});
        list(json!([new]));
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(Event::BlockClosed("block:a".into(), None), 0);
        m.refresh(&rex, "s", 0).unwrap();
        assert!(!m.should_exit(STARTUP_GRACE_SECS - 1));
        // One that never is, such as a shell of the user's own, not for longer.
        assert!(m.should_exit(STARTUP_GRACE_SECS));
        // Nor one known to be another lead's.
        m.apply(meta("block:b", "block:other", None), 1);
        assert!(m.should_exit(1));
    }

    #[test]
    fn removing_the_root_record_clears_the_age() {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(status("block:a", "", "claude-code", "working", None), 0);
        m.apply(
            Event::StatusRemoved {
                block: "block:a".into(),
                ids: vec![String::new()],
                why: Removal::Ended,
            },
            600,
        );
        let row = &m.rows(600)[0];
        assert_eq!(row.state, "starting");
        assert_eq!(row.age, None);
    }

    fn removed(block: &str, id: &str) -> Event {
        Event::StatusRemoved {
            block: block.into(),
            ids: vec![id.into()],
            why: Removal::Ended,
        }
    }

    /// A worker whose root went idle at 100 with a subagent `sub` working.
    fn idle_with_a_working_subagent() -> Model {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(status("block:a", "", "claude-code", "working", None), 0);
        m.apply(status("block:a", "sub", "claude-code", "working", None), 50);
        m.apply(status("block:a", "", "claude-code", "idle", None), 100);
        m
    }

    #[test]
    fn an_idle_root_with_a_working_subagent_is_working() {
        let m = idle_with_a_working_subagent();
        let row = &m.rows(300)[0];
        assert_eq!(row.state, "working");
        // Working since the root started; it never stopped.
        assert_eq!(row.age, Some(300));
    }

    #[test]
    fn the_idle_time_starts_when_the_last_subagent_finishes() {
        let mut m = idle_with_a_working_subagent();
        m.apply(
            status("block:a", "sub2", "claude-code", "working", None),
            150,
        );
        m.apply(removed("block:a", "sub"), 200);
        assert_eq!(m.rows(250)[0].state, "working");
        m.apply(removed("block:a", "sub2"), 400);
        let row = &m.rows(460)[0];
        assert_eq!(row.state, "idle");
        assert_eq!(row.age, Some(60));
    }

    #[test]
    fn a_done_root_with_a_blocked_subagent_is_blocked() {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(status("block:a", "", "claude-code", "done", None), 0);
        m.apply(status("block:a", "sub", "claude-code", "working", None), 10);
        m.apply(
            status("block:a", "sub2", "claude-code", "blocked", None),
            20,
        );
        let row = &m.rows(30)[0];
        assert_eq!(row.state, "blocked");
        assert_eq!(row.age, Some(10));
        // Which prompts they are doesn't change with the root's message.
        let prompts = |m: &Model| {
            let mut prompts = m.rows(30)[0].prompts.clone();
            prompts.sort();
            prompts
        };
        let app = "claude-code";
        assert_eq!(prompts(&m), ["sub2 "]);
        m.apply(status("block:a", "", app, "done", Some("All done")), 21);
        assert_eq!(prompts(&m), ["sub2 "]);
        let ask = Some("Allow?");
        m.apply(status("block:a", "sub", app, "blocked", ask), 22);
        assert_eq!(prompts(&m), ["sub Allow?", "sub2 "]);
        // Its own is one too, and at work it has none.
        m.apply(status("block:a", "", app, "blocked", Some("Mine?")), 23);
        assert_eq!(prompts(&m), [" Mine?", "sub Allow?", "sub2 "]);
        m.apply(status("block:a", "", app, "working", None), 24);
        assert!(prompts(&m).is_empty());
    }

    #[test]
    fn the_roots_own_state_wins_over_its_subagents() {
        let mut m = Model::new(LEAD.into(), None, 0);
        m.apply(meta("block:a", LEAD, None), 0);
        m.apply(status("block:a", "", "claude-code", "working", None), 0);
        m.apply(status("block:a", "sub", "claude-code", "blocked", None), 10);
        let row = &m.rows(30)[0];
        assert_eq!(row.state, "working");
        assert_eq!(row.age, Some(30));
        m.apply(status("block:a", "", "claude-code", "error", None), 40);
        assert_eq!(m.rows(50)[0].state, "error");
    }

    #[test]
    fn only_subagents_of_the_roots_app_count() {
        let mut m = Model::new(LEAD.into(), None, 0);
        // The meta record is `idle`; give it `working` to show it never counts.
        let msg = json!({ "lead": LEAD }).to_string();
        m.apply(
            status("block:a", "meta", "rexlead", "working", Some(&msg)),
            0,
        );
        m.apply(status("block:a", "", "claude-code", "idle", None), 0);
        m.apply(status("block:a", "x", "other-app", "working", None), 10);
        let row = &m.rows(30)[0];
        assert_eq!(row.state, "idle");
        assert_eq!(row.age, Some(30));
    }

    #[test]
    fn detaches_only_its_own_minimized_workers() {
        let mut m = Model::new("block:lead".into(), Some("block:roster".into()), 0);
        for b in ["block:mini", "block:shown"] {
            m.apply(meta(b, "block:lead", None), 0);
        }
        m.apply(meta("block:theirs", "block:other-lead", None), 0);
        let view: Value =
            serde_json::from_str(include_str!("../testdata/view-minimized.json")).unwrap();
        assert_eq!(m.to_detach(&view, 0), ["block:mini"]);
        // The minimized roster is never detached, even when its own meta
        // record names the lead: its events never reach the model.
        m.apply(meta("block:roster", "block:lead", None), 0);
        assert_eq!(m.to_detach(&view, 0), ["block:mini"]);

        // After the detach the block is in no layer, so the next pass finds nothing.
        let after: Value = serde_json::from_str(
            &include_str!("../testdata/view-minimized.json")
                .replace("\"block:mini\"", "\"block:gone\""),
        )
        .unwrap();
        assert!(m.to_detach(&after, 0).is_empty());
    }
}

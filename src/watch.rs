//! `rexroster watch`: float detached workers that are blocked on a prompt
//! into view, and sink them again when they move on.
//!
//! The work is done by a Lua script built into the binary, run with
//! `rex do -e <script> --all` so it hears every session on the server. The
//! script is passed as an argument rather than through stdin or a temp file:
//! nothing to clean up, nothing on disk for another process to swap, and
//! stdin stays free. It is a few kilobytes, well inside any argument limit.
//!
//! Workers in other sources (sessions on other Rex servers) can't float into
//! a local tab. With `notify = "cases"` the watcher follows each of those
//! sessions itself and opens a case when a worker there turns blocked, as the
//! script does for local ones; otherwise it leaves them alone.
//!
//! One watcher runs per user per Rex server. It holds a lock file for as long
//! as it runs, kept across the exec into `rex do`, and a second watcher that
//! finds the lock taken exits at once. The watcher runs until `rex do` ends:
//! when the Rex server goes away, or when it is killed.

use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::config::Notify;
use crate::events::{self, Event};
use crate::feed::RETRY_SECS;
use crate::lock::{self, Lock};
use crate::model::Record;
use crate::rex::{self, Rex};
use crate::source::Source;

const SCRIPT: &str = include_str!("../lua/blocked-float.lua");

/// The script to run: a line that sets `NOTIFY`, then the built-in script.
pub fn script(notify: Notify) -> String {
    format!("NOTIFY = \"{}\"\n{SCRIPT}", notify)
}

/// The watcher's lock file for the current Rex server.
pub fn lock_path() -> PathBuf {
    lock_path_in(&lock::dir(), &lock::server())
}

fn lock_path_in(dir: &Path, server: &str) -> PathBuf {
    dir.join(format!("watch-{}.lock", lock::key(&[server])))
}

/// `rex do`'s arguments.
fn args(notify: Notify) -> Vec<String> {
    vec!["do".into(), "-e".into(), script(notify), "--all".into()]
}

/// Take the lock and become `rex do`. Returns `Ok(())` straight away if
/// another watcher holds the lock; otherwise returns only if exec fails.
/// With `remotes` and `notify = "cases"`, it runs `rex do` as a child
/// instead, and follows each remote source until that child ends.
pub fn run(mut rex: Command, notify: Notify, remotes: &[Source], lock: &Path) -> Result<()> {
    let Some(held) = Lock::try_acquire(lock)? else {
        return Ok(());
    };
    // --all hears every session; drop the caller's session and block so
    // nothing narrows that.
    rex.args(args(notify))
        .env_remove("REX_SESSION")
        .env_remove("REX_BLOCK");
    if notify == Notify::Cases && !remotes.is_empty() {
        let fd = held.raw_fd();
        // SAFETY: fcntl and prctl are async-signal-safe, as pre_exec needs.
        unsafe {
            rex.pre_exec(move || {
                // `rex do` inherits the lock, so it stays held for as long as
                // `rex do` runs, even if this process is killed first.
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // And on Linux it ends with this process.
        rex::die_with_parent(&mut rex);
        let mut child = rex.spawn().context("running rex do")?;
        // Started after the child, so no process of theirs inherits the lock.
        let streams = Streams::default();
        for source in remotes {
            let (source, streams) = (source.clone(), streams.clone());
            std::thread::spawn(move || follow_remote(&source, &streams));
        }
        let status = child.wait().context("running rex do")?;
        // Where a stream doesn't end with this process, end it now.
        streams.kill_all();
        drop(held);
        anyhow::ensure!(status.success(), "rex do ended: {status}");
        return Ok(());
    }
    held.keep_across_exec()?;
    let err = rex.exec();
    drop(held);
    Err(err).context("running rex do")
}

/// The pids of the remote sources' `rex events` processes, to end when the
/// watcher does. A listed pid is not yet reaped, so it is still that process.
#[derive(Clone, Default)]
struct Streams(std::sync::Arc<std::sync::Mutex<Vec<u32>>>);

impl Streams {
    fn add(&self, pid: u32) {
        if let Ok(mut pids) = self.0.lock() {
            pids.push(pid);
        }
    }

    fn remove(&self, pid: u32) {
        if let Ok(mut pids) = self.0.lock() {
            pids.retain(|p| *p != pid);
        }
    }

    fn kill_all(&self) {
        if let Ok(pids) = self.0.lock() {
            for pid in pids.iter().filter_map(|p| libc::pid_t::try_from(*p).ok()) {
                // SAFETY: kill has no memory effects; the pid is our unreaped child.
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
        }
    }
}

/// Opens and withdraws cases, as the script does with the `cases` CLI.
pub trait Cases {
    /// Open a "stuck" case for `worker`; its id, if it opened.
    fn open(&self, worker: &str, msg: Option<&str>) -> Option<String>;
    fn withdraw(&self, id: &str);
}

/// The `cases` CLI on this machine's `PATH`.
struct CasesCli;

impl Cases for CasesCli {
    fn open(&self, worker: &str, msg: Option<&str>) -> Option<String> {
        let out = Command::new("cases")
            .args(["open", "--json", "--kind", "stuck", "--urgency", "blocking"])
            .args(["--title", &format!("{worker} is waiting on a prompt")])
            .args([
                "--body",
                msg.filter(|m| !m.is_empty())
                    .unwrap_or("Blocked with no message."),
            ])
            .args(["--worker", worker, "--label", "rex-watch"])
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())?;
        let v: Value = serde_json::from_slice(&out.stdout).ok()?;
        v["id"].as_str().map(str::to_owned)
    }

    fn withdraw(&self, id: &str) {
        let _ = Command::new("cases")
            .args(["withdraw", id, "--reason", "No longer blocked"])
            .stdin(Stdio::null())
            .output();
    }
}

#[derive(Default)]
struct Watched {
    label: String,
    /// Whether it carries a rexroster meta record.
    worker: bool,
    /// Its root record's state and message, as last seen.
    root: Option<Record>,
    /// The case opened while it is blocked.
    case: Option<String>,
}

impl Watched {
    /// Take in a record: the meta record marks a worker; the root is kept.
    fn record(&mut self, id: &str, record: Record) {
        if id == "meta" {
            self.worker |= record.app == "rexlead";
        } else if id.is_empty() {
            self.root = Some(record);
        }
    }
}

/// The watcher for one remote source: a case for each worker there whose
/// own record turns `blocked`, withdrawn when it moves on or closes. Only
/// blocks that `rexroster tag` marked are workers. Each (re)connect checks
/// every block afresh, so a worker that blocked while the stream was down,
/// or before the watcher started, gets its case.
pub struct Notifier<'a> {
    source: Source,
    rex: &'a dyn Rex,
    cases: &'a dyn Cases,
    blocks: HashMap<String, Watched>,
}

impl<'a> Notifier<'a> {
    pub fn new(source: Source, rex: &'a dyn Rex, cases: &'a dyn Cases) -> Self {
        Self {
            source,
            rex,
            cases,
            blocks: HashMap::new(),
        }
    }

    /// List the blocks: labels for all, and the records of new ones, or with
    /// `all` (after a reconnect, when events may have been missed) of every
    /// one, settling each against its fresh records.
    pub fn refresh(&mut self, all: bool) -> Result<()> {
        let list = rex::list_blocks(self.rex, &self.source.session)?;
        self.blocks.retain(|id, w| {
            let keep = list.iter().any(|b| &b.id == id);
            if !keep && let Some(case) = w.case.take() {
                self.cases.withdraw(&case);
            }
            keep
        });
        for info in list {
            let known = self.blocks.contains_key(&info.id);
            let w = self.blocks.entry(info.id.clone()).or_default();
            w.label = info.label;
            if known && !all {
                continue;
            }
            let Ok(status) = self
                .rex
                .block_call(&self.source.session, &info.id, "program_status")
            else {
                continue;
            };
            w.root = None;
            for r in status["records"].as_array().into_iter().flatten() {
                if let Some(record) = Record::from_json(r) {
                    w.record(r["id"].as_str().unwrap_or_default(), record);
                }
            }
            if all {
                self.settle(&info.id);
            }
        }
        Ok(())
    }

    pub fn apply(&mut self, event: Event) {
        match event {
            Event::BlockCreated(_) | Event::BlockChanged(_) => {
                let _ = self.refresh(false);
            }
            Event::BlockClosed(block) => {
                if let Some(case) = self.blocks.remove(&block).and_then(|w| w.case) {
                    self.cases.withdraw(&case);
                }
            }
            Event::Status { block, id, record } => {
                self.blocks
                    .entry(block.clone())
                    .or_default()
                    .record(&id, record);
                self.settle(&block);
            }
            Event::StatusRemoved { block, ids } => {
                if ids.iter().any(String::is_empty)
                    && let Some(w) = self.blocks.get_mut(&block)
                {
                    w.root = None;
                }
                self.settle(&block);
            }
            Event::ViewChanged | Event::SessionLabel(_) => {}
        }
    }

    /// Open a case for `block` if it is a worker now blocked without one,
    /// or withdraw its case if it is no longer blocked.
    fn settle(&mut self, block: &str) {
        let name = self.source.name().to_owned();
        let cases = self.cases;
        let Some(w) = self.blocks.get_mut(block) else {
            return;
        };
        let blocked = w.worker && w.root.as_ref().is_some_and(|r| r.state == "blocked");
        match (&w.case, blocked) {
            (None, true) => {
                let msg = w.root.as_ref().and_then(|r| r.msg.as_deref());
                // A case that didn't open is tried again on the next change.
                w.case = cases.open(&crate::source::qualify(&name, &w.label), msg);
            }
            (Some(case), false) => {
                cases.withdraw(case);
                w.case = None;
            }
            _ => {}
        }
    }
}

/// Follow one remote source for good, reconnecting every [`RETRY_SECS`]
/// when its stream ends or can't start.
fn follow_remote(source: &Source, streams: &Streams) {
    let cli = source.cli();
    let mut notifier = Notifier::new(source.clone(), &cli, &CasesCli);
    loop {
        let (tx, rx) = mpsc::channel();
        if let Ok(mut child) = events::spawn(&cli, &source.session, tx, |e| e) {
            streams.add(child.id());
            if notifier.refresh(true).is_ok() {
                while let Ok(Some(event)) = rx.recv() {
                    notifier.apply(event);
                }
            }
            let _ = child.kill();
            // Out of the list before it is reaped, so its pid can't be reused
            // while listed.
            streams.remove(child.id());
            let _ = child.wait();
        }
        std::thread::sleep(Duration::from_secs(RETRY_SECS));
    }
}

/// Start `<exe> watch [args…]` in its own session with no terminal, unless a watcher
/// already holds `lock`. Returns whether it started one. The check is only
/// there to save a process: the new watcher's own lock is what keeps it to one.
pub fn start(exe: &Path, args: &[String], lock: &Path) -> Result<bool> {
    match Lock::try_acquire(lock)? {
        None => return Ok(false),
        Some(probe) => drop(probe),
    }
    let mut cmd = Command::new(exe);
    // From /, so it doesn't hold on to a directory the caller later removes.
    cmd.arg("watch")
        .args(args)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe, as pre_exec needs.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
        .with_context(|| format!("starting {} watch", exe.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{self, Event};

    #[test]
    fn the_preamble_sets_notify() {
        let s = script(Notify::None);
        assert!(
            s.starts_with("NOTIFY = \"none\"\n-- Float detached workers"),
            "{s}"
        );
        assert!(script(Notify::Cases).starts_with("NOTIFY = \"cases\"\n"));
        // The script reads the global and only calls cases when told to.
        assert!(SCRIPT.contains("local NOTIFY = NOTIFY or \"none\""));
        assert!(SCRIPT.contains("if NOTIFY ~= \"cases\" then return nil end"));
        assert_eq!(args(Notify::None)[..2], ["do", "-e"]);
        assert_eq!(args(Notify::None)[3], "--all");
    }

    #[test]
    fn one_lock_per_server() {
        let d = Path::new("/run/x");
        assert_eq!(lock_path_in(d, "a"), lock_path_in(d, "a"));
        assert_ne!(lock_path_in(d, "a"), lock_path_in(d, "b"));
        assert!(lock_path_in(d, "").starts_with("/run/x"));
    }

    #[derive(Default)]
    struct FakeCases {
        log: std::cell::RefCell<Vec<String>>,
    }

    impl Cases for FakeCases {
        fn open(&self, worker: &str, msg: Option<&str>) -> Option<String> {
            let mut log = self.log.borrow_mut();
            log.push(format!("open {worker}: {}", msg.unwrap_or_default()));
            Some(format!("case-{}", log.len()))
        }

        fn withdraw(&self, id: &str) {
            self.log.borrow_mut().push(format!("withdraw {id}"));
        }
    }

    fn root(block: &str, state: &str) -> Event {
        Event::Status {
            block: block.into(),
            id: String::new(),
            record: Record {
                app: "claude-code".into(),
                state: state.into(),
                msg: Some("Allow push?".into()),
                updated_at: None,
            },
        }
    }

    #[test]
    fn a_remote_worker_gets_a_case_while_blocked() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [
                {"block_id": "block:w", "label": "docs", "placement": "detached"},
                {"block_id": "block:sh", "label": "shell", "placement": "placed"},
            ]}),
        );
        rex.on(
            "block:w program_status",
            json!({"records": [{"id": "meta", "app": "rexlead", "state": "idle", "msg": "{}"}]}),
        );
        let cases = FakeCases::default();
        let source = Source::parse("bert:session:away").unwrap();
        let mut n = Notifier::new(source, &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(root("block:w", "blocked"));
        // A block rexroster didn't tag is not a worker.
        n.apply(root("block:sh", "blocked"));
        n.apply(root("block:w", "blocked"));
        n.apply(root("block:w", "working"));
        n.apply(root("block:w", "blocked"));
        n.apply(Event::BlockClosed("block:w".into()));
        assert_eq!(
            *cases.log.borrow(),
            [
                "open bert/docs: Allow push?",
                "withdraw case-1",
                "open bert/docs: Allow push?",
                "withdraw case-3",
            ]
        );
    }

    #[test]
    fn a_reconnect_settles_what_changed_while_the_stream_was_down() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:w", "label": "docs", "placement": "detached"}]}),
        );
        let records = |state: &str| {
            json!({"records": [
                {"id": "meta", "app": "rexlead", "state": "idle", "msg": "{}"},
                {"app": "claude-code", "state": state, "msg": "Allow push?"},
            ]})
        };
        rex.on("block:w program_status", records("working"));
        let cases = FakeCases::default();
        let mut n = Notifier::new(Source::parse("bert:session:away").unwrap(), &rex, &cases);
        n.refresh(true).unwrap();
        assert!(cases.log.borrow().is_empty());
        // The stream drops; the worker blocks meanwhile; it comes back.
        rex.on("block:w program_status", records("blocked"));
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        // And it moves on while down again.
        rex.on("block:w program_status", records("working"));
        n.refresh(true).unwrap();
        assert_eq!(cases.log.borrow()[1], "withdraw case-1");
    }

    #[test]
    fn run_exits_quietly_when_a_watcher_holds_the_lock() {
        let dir = lock::temp_dir("watch-run");
        let path = dir.join("watch.lock");
        let _held = Lock::try_acquire(&path).unwrap().unwrap();
        // The command would fail if it ran; it must not run.
        let rex = Command::new("/nonexistent/rex");
        run(rex, Notify::None, &[], &path).unwrap();
        assert!(!start(Path::new("/nonexistent/rexroster"), &[], &path).unwrap());
    }

    /// Events, as `rex events --json` lines, and what the watcher does with
    /// each: "float", "sink" or "ignore". The first lines were captured from
    /// Rex (testdata/program-status.jsonl); the rest are shapes src/events.rs
    /// reads that Rex has not been seen to send.
    fn parity_cases() -> Vec<(String, &'static str)> {
        let captured = include_str!("../testdata/program-status.jsonl");
        let expected = [
            "float",  // root blocked
            "sink",   // root cleared: ids [""]
            "ignore", // subagent set
            "ignore", // subagent cleared: ids ["sub"]
            "float",  // root blocked
            "ignore", // subagent set
            "sink",   // everything cleared: ids ["", "a"]
            "sink",   // root working
            "sink",   // program exited: ids [""], reason child_exited
            "sink",   // block closed
        ];
        assert_eq!(captured.lines().count(), expected.len());
        let status = |name: &str, payload: &str| {
            format!(
                r#"{{"type":"session_event","payload":{{"session_id":"session:test","event":{{"type":"block_event","payload":{{"block_id":"block:w1","name":"{name}","payload":{payload}}}}}}}}}"#
            )
        };
        let defensive = [
            (status("program_status_cleared", r#"{"ids":[""]}"#), "sink"),
            (status("program_status_cleared", "{}"), "sink"),
            (
                status("program_status_cleared", r#"{"ids":["a"]}"#),
                "ignore",
            ),
            (status("program_status_removed", "{}"), "sink"),
            (
                status("program_status_changed", r#"{"id":"","record":null}"#),
                "sink",
            ),
            (
                status("program_status_changed", r#"{"record":null}"#),
                "sink",
            ),
            (
                status("program_status_changed", r#"{"id":"meta","record":null}"#),
                "ignore",
            ),
            (
                status("program_status_changed", r#"{"id":"","record":{}}"#),
                "sink",
            ),
            (
                status("program_status_removed", r#"{"ids":["a",null]}"#),
                "ignore",
            ),
        ];
        captured
            .lines()
            .map(str::to_owned)
            .zip(expected)
            .chain(defensive)
            .collect()
    }

    /// The watcher's rule, applied to what src/events.rs makes of a line: it
    /// acts only on the root record (id ""), and a removal sinks the block
    /// only if it names the root.
    fn watcher_action(line: &str) -> &'static str {
        match events::parse(line) {
            Some(Event::Status { id, record, .. }) if id.is_empty() => {
                if record.state == "blocked" {
                    "float"
                } else {
                    "sink"
                }
            }
            Some(Event::StatusRemoved { ids, .. }) if ids.iter().any(String::is_empty) => "sink",
            Some(Event::BlockClosed(_)) => "sink",
            _ => "ignore",
        }
    }

    #[test]
    fn events_rs_and_the_watcher_agree_on_status_events() {
        for (line, want) in parity_cases() {
            assert_eq!(watcher_action(&line), want, "{line}");
        }
    }

    /// Runs the real Lua through `rex do -e`, with the rex API stubbed, over
    /// the same cases. Each case runs once from rest (does it float?) and once
    /// after a float (does it sink?).
    #[test]
    #[ignore = "needs rex and a running Rex server: cargo test -- --ignored"]
    fn the_lua_watcher_agrees_with_events_rs() {
        let cases = parity_cases();
        let lines: Vec<_> = cases.iter().map(|(l, _)| l.as_str()).collect();
        let lines = serde_json::to_string(&lines).unwrap();
        assert!(!lines.contains("]==]"));
        let lua = format!(
            r#"
local real, real_print = rex, print
local handlers, log = {{}}, {{}}
local function ok() return {{}} end
rex = setmetatable({{
  on = function(name, f) handlers[name] = f end,
  log = function() end,
  session = {{
    describe_block = function() return {{ block = {{ placement = "detached", label = "w" }} }} end,
    view = function()
      return {{ active_window_id = "w", windows = {{ {{ window_id = "w",
        layers = {{ {{ kind = "tiled", blocks = {{ {{ block_id = "anchor" }} }} }} }} }} }} }}
    end,
    move_block = ok, float_block = ok, detach_block = ok,
  }},
}}, {{ __index = real }})
print = function(s) log[#log + 1] = s end
{script}
local out = {{}}
for _, line in ipairs(rex.json.decode([==[{lines}]==])) do
  local e = rex.json.decode(line).payload.event
  local ctx = {{ session_id = "session:test", block_id = e.payload.block_id }}
  local name, ev = e.type, e.payload
  if name == "block_event" then name, ev = "terminal." .. e.payload.name, e.payload.payload end
  local function after(floated)
    handlers.block_closed(ctx, {{ block_id = ctx.block_id }})
    if floated then
      handlers["terminal.program_status_changed"](ctx, {{ id = "", record = {{ state = "blocked" }} }})
    end
    log = {{}}
    if handlers[name] then handlers[name](ctx, ev) end
    return log[1] or ""
  end
  local action = "ignore"
  if after(false):find("^floated") then action = "float"
  elseif after(true):find("^sank") then action = "sink" end
  out[#out + 1] = action
end
real_print("PARITY " .. rex.json.encode(out))
"#,
            script = script(Notify::None),
        );
        let out = crate::rex::Cli::new()
            .command()
            .args(["do", "-e", &lua])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let got = stdout
            .lines()
            .find_map(|l| l.strip_prefix("PARITY "))
            .unwrap_or_else(|| panic!("no result in {stdout}"));
        let got: Vec<String> = serde_json::from_str(got).unwrap();
        assert_eq!(got.len(), cases.len());
        for ((line, want), got) in cases.iter().zip(&got) {
            assert_eq!(got, want, "{line}");
        }
    }
}

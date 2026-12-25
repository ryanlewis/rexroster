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
//!
//! What it did outlives it, in files beside the lock, so the next watcher
//! picks up from there. The script writes the one for local workers, as
//! `rexroster watch` usually becomes `rex do` and only the script is left to
//! write it; each [`Notifier`] writes one for its source. So each file has one
//! writer.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::config::Notify;
use crate::events::{self, Event, Removal};
use crate::feed::RETRY_SECS;
use crate::lock::{self, Lock};
use crate::model::{self, Record};
use crate::rex::{self, Rex};
use crate::source::Source;

const SCRIPT: &str = include_str!("../lua/blocked-float.lua");

/// How long a block whose records couldn't be read waits before it is read
/// again, so a block that always fails doesn't stall the event stream.
const REREAD_SECS: u64 = 30;

/// How often a case is tried to be withdrawn before the watcher gives up, so
/// that one `cases` no longer takes doesn't go round for ever.
const WITHDRAW_TRIES: u32 = 20;

/// How many records Rex keeps for a block (not documented, but measured).
const RECORDS: usize = 64;

/// No event is handled during a `cases` call. So once calls took this long,
/// `cases` is left alone for [`PAUSE`].
const SLOW: Duration = Duration::from_secs(1);
const PAUSE: Duration = Duration::from_secs(2);

/// The script to run: a line that sets `NOTIFY`, then the built-in script.
pub fn script(notify: Notify) -> String {
    format!("NOTIFY = \"{notify}\"\n{SCRIPT}")
}

/// The watcher's lock files for the current Rex server, one for each of its
/// [`names`]. The watcher needs them all to start, and then keeps the first,
/// which its other files are named after.
pub fn lock_paths() -> Vec<PathBuf> {
    let var = |name| std::env::var_os(name).unwrap_or_default();
    let (rex_dir, runtime) = (var("REX_RUNTIME_DIR"), var("XDG_RUNTIME_DIR"));
    let rex_dir = Some(Path::new(&rex_dir)).filter(|dir| *dir != Path::new(""));
    let runtime = Some(Path::new(&runtime)).filter(|dir| dir.is_dir());
    names(&var("REX_SERVER").to_string_lossy(), rex_dir, runtime)
        .iter()
        .map(|name| lock_path_in(&lock::dir(), name))
        .collect()
}

/// The names of the Rex server that `server`, a `$REX_SERVER`, leads to: its
/// address, the same however a local one is written, then those an older
/// rexroster gave it. With none, Rex's own is in `rex_dir`, or else in
/// `runtime`, if that is known.
fn names(server: &str, rex_dir: Option<&Path>, runtime: Option<&Path>) -> Vec<String> {
    let default = match rex_dir {
        Some(dir) => address(&dir.join("server.sock")),
        None => runtime.and_then(|dir| address(&dir.join("rex/server.sock"))),
    };
    let own = match server {
        "" => default.clone(),
        _ => address(Path::new(server.strip_prefix("unix://").unwrap_or(server))),
    };
    let given = Some(server.to_owned()).filter(|name| !name.is_empty());
    let mut names: Vec<_> = own.iter().cloned().chain(given).collect();
    // An older one had the empty name for every default. It counts only for the
    // usual one, or a server in a `rex_dir` would be taken for that.
    if names.is_empty() || (rex_dir.is_none() && own.is_some() && own == default) {
        names.push(String::new());
    }
    names.dedup();
    names
}

/// The address of the socket at `path`, with no symlinks as far as it exists.
/// `None` if `path` isn't absolute.
fn address(path: &Path) -> Option<String> {
    let path = Some(path).filter(|path| path.is_absolute())?;
    let real = |dir: &Path| Some((dir.canonicalize().ok()?, path.strip_prefix(dir).ok()?));
    let (dir, rest) = path.ancestors().find_map(real)?;
    let path: PathBuf = dir.iter().chain(rest).collect();
    Some(format!("unix://{}", path.to_str()?))
}

/// Take all `locks`, waiting up to `time` for each; `None` if one is still held.
fn hold(locks: &[PathBuf], time: Duration) -> Result<Option<Vec<Lock>>> {
    let held = locks.iter().map(|lock| Lock::acquire_within(lock, time));
    Ok(held.collect::<Result<Vec<_>>>()?.into_iter().collect())
}

fn lock_path_in(dir: &Path, server: &str) -> PathBuf {
    dir.join(format!("watch-{}.lock", lock::key(&[server])))
}

/// The variable that tells the script where its state file is.
const STATE_ENV: &str = "REXROSTER_WATCH_STATE";
/// The variable that tells the script which descriptor holds the lock, so it
/// can start `cases` without it.
const LOCK_FD_ENV: &str = "REXROSTER_WATCH_LOCK_FD";

/// How long [`start`] waits for a watcher to run or to fail. Both take well
/// under 0.1 s, unless the machine is busy.
const STARTING: Duration = Duration::from_secs(2);
/// Much longer than a look at the lock takes.
const LOOK: Duration = Duration::from_millis(200);
const NOT_STARTED: &str = "couldn't start the watcher";
/// What `rex do` prints once it runs.
const RUNNING: &str = "listening";

/// The file that keeps what the watcher holding `lock` did: for the local
/// workers, or for those of one remote `source`.
fn state_path(lock: &Path, source: Option<&Source>) -> PathBuf {
    lock.with_extension(match source {
        None => "json".to_owned(),
        Some(source) => format!("{}.json", lock::key(&[&source.to_string()])),
    })
}

/// `rex do`'s arguments.
fn args(notify: Notify) -> Vec<String> {
    vec!["do".into(), "-e".into(), script(notify), "--all".into()]
}

/// Take the lock and become `rex do`. Returns `Ok(())` straight away if
/// another watcher holds one of `locks`; otherwise returns only if exec fails.
/// With `remotes` and `notify = "cases"`, it runs `rex do` as a child
/// instead, and follows each remote source until that child ends.
pub fn run(rex: Command, notify: Notify, remotes: &[Source], locks: &[PathBuf]) -> Result<()> {
    let path = locks[0].clone();
    run_with(rex, notify, remotes, locks, move |source, streams| {
        follow_remote(source, streams, state_path(&path, Some(source)));
    })
}

/// [`run`], with `follow` run on its own thread for each remote source.
fn run_with<F>(
    mut rex: Command,
    notify: Notify,
    remotes: &[Source],
    locks: &[PathBuf],
    follow: F,
) -> Result<()>
where
    F: Fn(&Source, &Streams) + Clone + Send + 'static,
{
    // A moment, as a `start` that looks whether it is free holds it briefly.
    let Some(mut held) = hold(locks, LOOK)? else {
        return Ok(());
    };
    // Go on from what a watcher of an older rexroster left.
    let (lock, old) = (&locks[0], &locks[1..]);
    for source in std::iter::once(None).chain(remotes.iter().map(Some)) {
        let new = state_path(lock, source);
        for old in old.iter().map(|old| state_path(old, source)) {
            if old.exists()
                && !new.exists()
                && let Err(err) = std::fs::rename(&old, &new)
            {
                eprintln!("rexroster: can't move {}: {err}", old.display());
            }
        }
    }
    held.truncate(1);
    // --all hears every session; drop the caller's session and block so
    // nothing narrows that.
    rex.args(args(notify))
        .env(STATE_ENV, state_path(lock, None))
        .env(LOCK_FD_ENV, held[0].raw_fd().to_string())
        .env_remove("REX_SESSION")
        .env_remove("REX_BLOCK");
    if notify == Notify::Cases && !remotes.is_empty() {
        let fd = held[0].raw_fd();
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
            let (source, streams, follow) = (source.clone(), streams.clone(), follow.clone());
            std::thread::spawn(move || follow(&source, &streams));
        }
        let status = child.wait();
        // Where a stream doesn't end with this process, end it now.
        streams.kill_all();
        drop(held);
        let status = status.context("running rex do")?;
        anyhow::ensure!(status.success(), "rex do ended: {status}");
        return Ok(());
    }
    held[0].keep_across_exec()?;
    let err = rex.exec();
    drop(held);
    Err(err).context("running rex do")
}

/// What the last watcher of a remote source left in its state file.
struct Saved {
    /// The blocks with an open case, and the workers with an evicted record.
    blocks: Vec<(String, Watched)>,
    /// The cases it had still to withdraw.
    owed: Vec<String>,
}

/// Read the state file at `path`. It warns of a case that was being opened: the
/// last watcher may have ended before it learnt the id.
fn saved(path: &Path) -> Result<Saved> {
    let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let state: Value =
        serde_json::from_slice(&text).with_context(|| format!("{} is damaged", path.display()))?;
    let blocks = state["blocks"]
        .as_object()
        .with_context(|| format!("{} has no blocks", path.display()))?;
    let blocks = blocks
        .iter()
        .filter_map(|(id, b)| {
            let case = b["case"].as_str();
            if let (None, Some(name)) = (case, b["asking"].as_str()) {
                eprintln!("rexroster: a case opened earlier for {name} may still be open");
            }
            let ids = b["evicted"].as_array().into_iter().flatten();
            let evicted: Vec<_> = ids.filter_map(|i| i.as_str().map(str::to_owned)).collect();
            if case.is_none() && evicted.is_empty() {
                return None;
            }
            // A worker with a case was blocked on that prompt.
            let prompt = json!({ "state": "blocked", "msg": b["msg"] });
            let root = if case.is_some() && b["root"].is_null() {
                &prompt
            } else {
                &b["root"]
            };
            let w = Watched {
                worker: true,
                root: Record::from_json(root),
                pid: b["pid"].as_u64(),
                evicted,
                case: case.map(str::to_owned),
                msg: b["msg"].as_str().map(str::to_owned),
                restored: true,
                ..Watched::default()
            };
            Some((id.clone(), w))
        })
        .collect();
    let owed = state["withdraw"].as_array().into_iter().flatten();
    Ok(Saved {
        blocks,
        owed: owed.filter_map(|c| c.as_str().map(str::to_owned)).collect(),
    })
}

/// How long the watcher waits, as it stops, for streams being started.
const STOP_WAIT: Duration = Duration::from_secs(2);

/// The pids of the remote sources' `rex events` processes, to end when the
/// watcher does. A listed pid is not yet reaped, so it is still that process.
#[derive(Clone, Default)]
struct Streams(Arc<(Mutex<StreamList>, Condvar)>);

struct StreamList {
    pids: Vec<u32>,
    /// [`Starting`] guards held: by followers starting a stream, or
    /// opening a case.
    starting: usize,
    /// Set once the watcher is stopping: no stream may start after that.
    stopping: bool,
    /// How long [`Streams::kill_all`] waits for streams being started.
    stop_wait: Duration,
}

impl Default for StreamList {
    fn default() -> Self {
        Self {
            pids: Vec::new(),
            starting: 0,
            stopping: false,
            stop_wait: STOP_WAIT,
        }
    }
}

/// A follower's leave to start one stream or open one case, from
/// [`Streams::start`]; [`Streams::kill_all`] waits while it is held. Hand a
/// stream to [`Starting::started`]; dropped unused, it starts none.
struct Starting<'a>(&'a Streams);

impl Starting<'_> {
    /// List the stream's unreaped process `pid`, or end it if the watcher
    /// is stopping (`None` if it didn't start). Whether it was listed: if
    /// not, the follower should reap it and stop.
    fn started(self, pid: Option<u32>) -> bool {
        let mut list = self.0.list();
        let Some(pid) = pid else {
            return false;
        };
        if list.stopping {
            term(pid);
            return false;
        }
        list.pids.push(pid);
        true
    }
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        self.0.list().starting -= 1;
        self.0.0.1.notify_all();
    }
}

impl Streams {
    /// The list, even if a follower panicked holding it: it stays whole.
    fn list(&self) -> MutexGuard<'_, StreamList> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Leave to start a stream, unless the watcher is stopping.
    fn start(&self) -> Option<Starting<'_>> {
        let mut list = self.list();
        if list.stopping {
            return None;
        }
        list.starting += 1;
        Some(Starting(self))
    }

    fn remove(&self, pid: u32) {
        self.list().pids.retain(|p| *p != pid);
    }

    /// Whether the watcher is stopping, so followers should too.
    fn stopping(&self) -> bool {
        self.list().stopping
    }

    /// Wait up to `timeout` for the watcher to stop. Whether it did.
    fn wait_stop(&self, timeout: Duration) -> bool {
        let (list, _) = self
            .0
            .1
            .wait_timeout_while(self.list(), timeout, |list| !list.stopping)
            .unwrap_or_else(PoisonError::into_inner);
        list.stopping
    }

    /// End every listed stream, and any being started, waiting up to
    /// [`STOP_WAIT`] for those and for cases being opened; none may start
    /// after this. A case whose open takes longer than [`STOP_WAIT`] can
    /// still open after the watcher exits: nothing ends that `cases` call
    /// once the watcher has, and nothing withdraws the case.
    fn kill_all(&self) {
        let mut list = self.list();
        list.stopping = true;
        list.pids.iter().copied().for_each(term);
        self.0.1.notify_all();
        let wait = list.stop_wait;
        let _ = self
            .0
            .1
            .wait_timeout_while(list, wait, |list| list.starting > 0);
    }
}

/// Send SIGTERM to `pid`, an unreaped child of ours.
fn term(pid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pid) {
        // SAFETY: kill has no memory effects; the pid is our unreaped child.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
}

/// What came of asking for a case.
#[derive(Debug, Clone, PartialEq)]
pub enum Opened {
    /// It opened, with this id.
    Case(String),
    /// It didn't open, so it can be tried again.
    Failed,
    /// It may have opened. Asked again, one more could open each time.
    Unknown,
}

/// Opens and withdraws cases, as the script does with the `cases` CLI.
pub trait Cases {
    /// Open a "stuck" case for `worker`.
    fn open(&self, worker: &str, msg: Option<&str>) -> Opened;
    /// Withdraw the case. Whether that is settled, so not to be tried again.
    fn withdraw(&self, id: &str) -> bool;
}

/// How long `cases open` may take before the watcher ends it. Long, as
/// one ended late may have opened a case that nothing then withdraws.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// How long `cases withdraw` may take before the watcher ends it.
const WITHDRAW_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to read a `cases` call's output once it has exited.
const READ_GRACE: Duration = Duration::from_secs(1);

/// The `cases` CLI at `bin`: by default, `cases` on this machine's `PATH`.
/// A call that takes longer than its timeout is ended and failed.
struct CasesCli {
    bin: PathBuf,
    open_timeout: Duration,
    withdraw_timeout: Duration,
}

impl Default for CasesCli {
    fn default() -> Self {
        Self {
            bin: "cases".into(),
            open_timeout: OPEN_TIMEOUT,
            withdraw_timeout: WITHDRAW_TIMEOUT,
        }
    }
}

impl Cases for CasesCli {
    fn open(&self, worker: &str, msg: Option<&str>) -> Opened {
        let body = msg.filter(|m| !m.is_empty());
        let body = body.unwrap_or("Blocked with no message.");
        let mut cmd = Command::new(&self.bin);
        // With `=`, a text that starts with a dash isn't taken for a flag.
        cmd.args(["open", "--json", "--kind=stuck", "--urgency=blocking"])
            .arg(format!("--title={worker} is waiting on a prompt"))
            .arg(format!("--body={body}"))
            .arg(format!("--worker={worker}"))
            .arg("--label=rex-watch");
        let why = match run_for(&mut cmd, self.open_timeout) {
            Ran::Out(out) => {
                let v: Value = serde_json::from_slice(&out).unwrap_or_default();
                match v["id"].as_str() {
                    Some(id) => return Opened::Case(id.to_owned()),
                    None => "it gave no id".to_owned(),
                }
            }
            // `cases` says this when a remote store gave it no answer.
            Ran::Failed(_, why) if why.contains("may or may not have been stored") => why,
            Ran::Failed(None, _) => "it was killed".to_owned(),
            Ran::Failed(Some(_), why) => {
                eprintln!("rexroster: cases open failed for {worker}: {why}");
                return Opened::Failed;
            }
            Ran::TimedOut => "it timed out".to_owned(),
        };
        eprintln!("rexroster: cases open: {why}; a case may be left open for {worker}");
        Opened::Unknown
    }

    fn withdraw(&self, id: &str) -> bool {
        let mut cmd = Command::new(&self.bin);
        cmd.args(["withdraw", id, "--reason", "No longer blocked"]);
        // With 3, `cases` says that this case can't be withdrawn any more.
        matches!(
            run_for(&mut cmd, self.withdraw_timeout),
            Ran::Out(_) | Ran::Failed(Some(3), _)
        )
    }
}

/// How a [`run_for`] call ended.
enum Ran {
    /// It exited 0, printing this: nothing if that couldn't be read.
    Out(Vec<u8>),
    /// It exited non-zero with this code, or by a signal with none, saying
    /// this on stderr. One that didn't start has the code 127, as in a shell.
    Failed(Option<i32>, String),
    /// It was still running at the timeout, so it was ended.
    TimedOut,
}

/// Run `cmd` for up to `timeout`, in a process group of its own, with
/// stdin null. One still running then is killed with its group, and reaped.
fn run_for(cmd: &mut Command, timeout: Duration) -> Ran {
    let deadline = Instant::now() + timeout;
    let spawned = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(err) => return Ran::Failed(Some(127), err.to_string()),
    };
    let group = libc::pid_t::try_from(child.id()).ok();
    let kill_group = || {
        if let Some(pid) = group {
            // SAFETY: kill has no memory effects; the group is the child's.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    };
    let (stdout, stderr) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                kill_group();
                let _ = child.wait();
                return Ran::TimedOut;
            }
        }
    };
    // A process it left behind may hold its output open: end it, as the output
    // it gave as it exited is all there is.
    let read = |rx: mpsc::Receiver<Vec<u8>>| {
        let out = rx.recv_timeout(READ_GRACE).or_else(|_| {
            kill_group();
            rx.recv_timeout(READ_GRACE)
        });
        out.unwrap_or_default()
    };
    if status.success() {
        return Ran::Out(read(stdout));
    }
    let why = String::from_utf8_lossy(&read(stderr)).trim().to_owned();
    Ran::Failed(status.code(), why)
}

/// Read `pipe` to its end on a thread, so a full pipe can't stall the child.
fn drain(pipe: Option<impl std::io::Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    rx
}

#[derive(Default)]
struct Watched {
    label: String,
    /// Whether it carries a rexroster meta record.
    worker: bool,
    /// Its root record's state and message, as last seen.
    root: Option<Record>,
    /// The program that set it. Once the meta record is evicted, a root record
    /// of another program is not the worker's.
    pid: Option<u64>,
    /// Which of these two records, by id, Rex dropped to make room for newer
    /// ones. What was known of them holds.
    evicted: Vec<String>,
    /// The case opened while it is blocked.
    case: Option<String>,
    /// The prompt that case is for.
    msg: Option<String>,
    /// Whether the case is the last watcher's, and its prompt is still to be
    /// compared with the one the worker is on now.
    restored: bool,
    /// The name a case was asked for with, until `cases` gives its id or says
    /// that none opened. While it is set, no other is asked for that prompt.
    asking: Option<String>,
    /// When a case that didn't open, or had to wait, may be tried.
    reopen_at: Option<Instant>,
    /// Whether its records have been read since it was listed.
    read: bool,
    /// When a block whose read failed may be read again.
    retry_after: Option<Instant>,
}

impl Watched {
    /// Take in a record: the meta record marks a worker; the root is kept.
    fn record(&mut self, id: &str, record: Record) {
        self.evicted.retain(|e| e != id);
        if id == "meta" {
            self.worker = record.app == "rexlead";
        } else if id.is_empty() {
            if self.is_evicted("meta") && self.pid.is_some() && record.pid.is_some() {
                self.worker = self.pid == record.pid;
            } else {
                self.pid = record.pid;
            }
            self.root = Some(record);
        }
    }

    /// Rex removed the record `id`.
    fn remove(&mut self, id: &str, why: Removal) {
        let ended = why == Removal::Ended && self.is_evicted("");
        if why == Removal::Evicted {
            if matches!(id, "" | "meta") {
                self.evict(id);
            }
        } else if id == "meta" {
            self.worker = false;
        } else if id.is_empty() || ended {
            // No list names an evicted root, but its program can end all the same.
            self.evicted.retain(|e| !e.is_empty());
            self.root = None;
        }
    }

    fn evict(&mut self, id: &str) {
        // One that is no worker has no mark to lose.
        if !self.is_evicted(id) && (id.is_empty() || self.worker) {
            self.evicted.push(id.into());
        }
    }

    fn is_evicted(&self, id: &str) -> bool {
        self.evicted.iter().any(|e| e == id)
    }

    /// What the next watcher can't read from Rex: the worker's evicted records.
    fn held(&self) -> Option<Value> {
        let root = self.root.as_ref();
        let root = root.map(|r| json!({ "state": r.state, "msg": r.msg }));
        (self.worker && !self.evicted.is_empty())
            .then(|| json!({ "evicted": self.evicted, "root": root, "pid": self.pid }))
    }
}

/// A case to withdraw.
struct Owed {
    case: String,
    /// How often that failed.
    tries: u32,
    /// When it may be tried again.
    at: Option<Instant>,
}

impl From<String> for Owed {
    fn from(case: String) -> Self {
        Self {
            case,
            tries: 0,
            at: None,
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
    /// How long a failed read waits before it is tried again, and how long
    /// a block found unlisted is taken to stay so.
    reread_after: Duration,
    /// Blocks found unlisted, until when their events are ignored without
    /// listing the blocks again.
    unlisted: HashMap<String, Instant>,
    /// Blocks that closed, for as long as the listing still has them: a
    /// stale listing doesn't bring them back.
    closed: HashSet<String>,
    /// After a listing failed, when the blocks may be listed again for a
    /// block not known yet.
    relist_at: Option<Instant>,
    /// The watcher's streams: no case opens once it is stopping.
    streams: Option<&'a Streams>,
    /// The file that keeps the open cases for the next watcher.
    state: Option<PathBuf>,
    /// The cases to withdraw, until `cases` did.
    owed: Vec<Owed>,
    /// How long calls to `cases` may take before a pause.
    slow: Duration,
    /// How long that pause is.
    pause: Duration,
    /// How long they took since `cases` was last left alone, and when the
    /// last one ended.
    spent: Duration,
    last_call: Option<Instant>,
    /// After that, until when `cases` is left alone.
    paused: Option<Instant>,
    /// Whether withdrawing goes first after the pause. The two take turns.
    withdraw_first: bool,
}

impl<'a> Notifier<'a> {
    pub fn new(source: Source, rex: &'a dyn Rex, cases: &'a dyn Cases) -> Self {
        Self {
            source,
            rex,
            cases,
            blocks: HashMap::new(),
            reread_after: Duration::from_secs(REREAD_SECS),
            unlisted: HashMap::new(),
            closed: HashSet::new(),
            relist_at: None,
            streams: None,
            state: None,
            owed: Vec::new(),
            slow: SLOW,
            pause: PAUSE,
            spent: Duration::ZERO,
            last_call: None,
            paused: None,
            withdraw_first: false,
        }
    }

    /// Open no case once the watcher is stopping: one that opened then
    /// might outlive the watcher, never to be withdrawn.
    fn with_streams(self, streams: &'a Streams) -> Self {
        Self {
            streams: Some(streams),
            ..self
        }
    }

    /// Keep the open cases in the file at `path`, starting with those the
    /// last watcher left there. Its blocks are read on the first refresh,
    /// which settles their cases like any other's. Those it was withdrawing
    /// are withdrawn now.
    fn with_state(mut self, path: PathBuf) -> Self {
        match saved(&path) {
            Ok(saved) => {
                self.blocks.extend(saved.blocks);
                self.owed = saved.owed.into_iter().map(Owed::from).collect();
            }
            Err(err) => eprintln!("rexroster: starting with no saved cases: {err:#}"),
        }
        self.state = Some(path);
        self.withdraw_owed();
        self
    }

    /// Write the open cases, and those to withdraw, to the state file, whole
    /// or not at all. The watcher goes on without if it can't.
    fn save(&self) {
        let Some(path) = &self.state else { return };
        let blocks: serde_json::Map<_, _> = self
            .blocks
            .iter()
            .filter_map(|(id, w)| {
                let held = w.held();
                if w.case.is_none() && w.asking.is_none() && held.is_none() {
                    return None;
                }
                let mut saved = held.unwrap_or_else(|| json!({}));
                saved["session"] = json!(self.source.session);
                saved["msg"] = json!(w.msg);
                if let Some(case) = &w.case {
                    saved["case"] = json!(case);
                } else if let Some(name) = &w.asking {
                    saved["asking"] = json!(name);
                }
                Some((id.clone(), saved))
            })
            .collect();
        let tmp = path.with_extension("tmp");
        let owed: Vec<_> = self.owed.iter().map(|o| &o.case).collect();
        let state = json!({ "blocks": blocks, "withdraw": owed });
        let written =
            std::fs::write(&tmp, state.to_string()).and_then(|()| std::fs::rename(&tmp, path));
        if let Err(err) = written {
            eprintln!("rexroster: can't write {}: {err}", path.display());
        }
    }

    /// Withdraw `case`, which its block no longer has, and forget it.
    fn withdraw(&mut self, case: String) {
        self.owed.push(case.into());
        self.withdraw_owed();
    }

    /// Withdraw the cases that are owed, until a call is slow, but for those
    /// that failed a short while ago. They are saved as such first: if the
    /// watcher is killed meanwhile, the next one withdraws them, and doesn't
    /// take one for the case of a later prompt.
    fn withdraw_owed(&mut self) {
        let now = Instant::now();
        let due = |o: &Owed| o.at.is_none_or(|at| now >= at);
        if !self.owed.iter().any(due) {
            return;
        }
        self.save();
        // The one that waited longest goes first.
        self.owed.sort_by_key(|o| o.at);
        for mut o in std::mem::take(&mut self.owed) {
            if self.is_paused() || !due(&o) {
                self.owed.push(o);
                continue;
            }
            let start = Instant::now();
            let settled = self.cases.withdraw(&o.case);
            if self.called(start) {
                self.withdraw_first = false;
            }
            if settled {
                continue;
            }
            o.tries += 1;
            o.at = Some(Instant::now() + self.reread_after);
            if o.tries < WITHDRAW_TRIES {
                self.owed.push(o);
            } else {
                eprintln!(
                    "rexroster: cases withdraw keeps failing; case {} may still be open",
                    o.case
                );
            }
        }
        self.save();
    }

    /// List the blocks: labels for all, and the records of new ones and of
    /// any not yet read, or with `all` (after a reconnect, when events may
    /// have been missed) of every one, settling each that was read.
    pub fn refresh(&mut self, all: bool) -> Result<()> {
        let list = match rex::list_blocks(self.rex, &self.source.session) {
            Ok(list) => list,
            // The session was destroyed, and its blocks with it.
            Err(err) if rex::session_gone(&err) => Vec::new(),
            Err(err) => {
                self.relist_at = Some(Instant::now() + self.reread_after);
                return Err(err);
            }
        };
        self.relist_at = None;
        let listed = |id: &String| list.iter().any(|b| &b.id == id);
        self.unlisted.retain(|id, _| !listed(id));
        self.closed.retain(|id| listed(id));
        let owed = &mut self.owed;
        self.blocks.retain(|id, w| {
            let keep = list.iter().any(|b| &b.id == id);
            if !keep {
                owed.extend(w.case.take().map(Owed::from));
            }
            keep
        });
        self.withdraw_owed();
        for info in list {
            if self.closed.contains(&info.id) {
                continue;
            }
            let new = !self.blocks.contains_key(&info.id);
            let due = self.due(&info.id);
            self.blocks.entry(info.id.clone()).or_default().label = info.label;
            if (all || new || due) && self.read(&info.id) {
                self.settle(&info.id);
            }
        }
        Ok(())
    }

    /// Read a listed block's records afresh. Whether they were read; a block
    /// whose records couldn't be read is read again on its first refresh or
    /// status event after [`REREAD_SECS`].
    fn read(&mut self, block: &str) -> bool {
        if !self.blocks.contains_key(block) {
            return false;
        }
        let status = self
            .rex
            .block_call(&self.source.session, block, "program_status");
        let Some(w) = self.blocks.get_mut(block) else {
            return false;
        };
        w.read = status.is_ok();
        let Ok(status) = status else {
            w.retry_after = Some(Instant::now() + self.reread_after);
            return false;
        };
        w.retry_after = None;
        let records = model::status_records(&status);
        self.change(block, |w| {
            // With this many left, one that is gone was evicted too, and the
            // event was missed.
            if records.len() >= RECORDS {
                w.evict("");
                w.evict("meta");
            }
            w.root = w.root.take().filter(|_| w.is_evicted(""));
            w.worker &= w.is_evicted("meta");
            for (id, record) in records {
                w.record(&id, record);
            }
        });
        true
    }

    /// Change what is known of `block`'s records, and save what the next
    /// watcher can't read from Rex.
    fn change(&mut self, block: &str, change: impl FnOnce(&mut Watched)) {
        let Some(w) = self.blocks.get_mut(block) else {
            return;
        };
        let before = w.held();
        change(w);
        if w.held() != before {
            self.save();
        }
    }

    /// Read and settle a listed block whose records haven't been read, if
    /// it is due. Whether it was read now: its records are then fresher than
    /// the event that prompted it.
    fn reread(&mut self, block: &str) -> bool {
        if !self.due(block) || !self.read(block) {
            return false;
        }
        self.settle(block);
        true
    }

    pub fn apply(&mut self, event: Event) {
        match event {
            Event::BlockCreated(..) | Event::BlockChanged(_) => {
                let _ = self.refresh(false);
            }
            Event::BlockClosed(block, _) => self.closed(block),
            Event::Status { block, id, record } => self.status(block, &id, record),
            Event::StatusRemoved { block, ids, why } => self.status_removed(&block, &ids, why),
            Event::ViewChanged | Event::SessionLabel(_) => {}
        }
    }

    /// `block` closed: withdraw its case, and ignore its late events.
    fn closed(&mut self, block: String) {
        if let Some(case) = self.blocks.remove(&block).and_then(|w| w.case) {
            self.withdraw(case);
        }
        self.closed.insert(block);
    }

    /// Record `id` set on `block`. A block missed by the listing is listed
    /// and read now; one the listing doesn't have is left alone for a while,
    /// and one that closed for good.
    fn status(&mut self, block: String, id: &str, record: Record) {
        if !self.blocks.contains_key(&block) {
            let unlisted = self
                .unlisted
                .get(&block)
                .is_some_and(|until| Instant::now() < *until);
            // A failed listing says nothing about the block: it is listed
            // again once the wait after the failure is over.
            let waiting = self.relist_at.is_some_and(|at| Instant::now() < at);
            if self.closed.contains(&block) || unlisted || waiting || self.refresh(false).is_err() {
                return;
            }
            if !self.blocks.contains_key(&block) {
                self.mark_unlisted(block);
                return;
            }
            if self.was_read(&block) {
                return;
            }
        }
        self.change(&block, |w| w.record(id, record));
        if !self.reread(&block) {
            self.settle(&block);
        }
    }

    /// Record `ids` removed from `block`: the root unsets its state, the
    /// meta record its worker mark. One that Rex evicted unsets nothing.
    fn status_removed(&mut self, block: &str, ids: &[String], why: Removal) {
        self.change(block, |w| ids.iter().for_each(|id| w.remove(id, why)));
        if !self.reread(block) {
            self.settle(block);
        }
    }

    /// List the blocks again if the wait after a failed listing is over, and
    /// read and settle every block whose wait after a failed read is over,
    /// for when no event about them comes. Then call `cases` again where that
    /// failed.
    pub fn reread_due(&mut self) {
        if self.relist_at.is_some_and(|at| Instant::now() >= at) {
            let _ = self.refresh(false);
        }
        let due: Vec<String> = self
            .blocks
            .keys()
            .filter(|id| self.due(id))
            .cloned()
            .collect();
        for block in due {
            self.reread(&block);
        }
        let now = Instant::now();
        let unopened = self
            .blocks
            .iter()
            .filter(|(_, w)| w.reopen_at.is_some_and(|at| now >= at));
        let mut unopened: Vec<_> = unopened.map(|(id, w)| (w.reopen_at, id.clone())).collect();
        unopened.sort();
        if self.withdraw_first {
            self.withdraw_owed();
        }
        for (_, block) in unopened {
            self.settle(&block);
        }
        self.withdraw_owed();
    }

    /// Whether `cases` is left alone now. Not once the watcher is stopping:
    /// a case that opened meanwhile has to go.
    fn is_paused(&self) -> bool {
        self.paused.is_some_and(|at| Instant::now() < at)
            && !self.streams.is_some_and(Streams::stopping)
    }

    /// Take note of a call to `cases` made at `start`. Whether `cases` is to
    /// be left alone now.
    fn called(&mut self, start: Instant) -> bool {
        let now = Instant::now();
        if self.last_call.is_none_or(|at| start >= at + self.pause) {
            self.spent = Duration::ZERO;
        }
        self.spent += now - start;
        self.last_call = Some(now);
        let slow = self.spent >= self.slow;
        if slow {
            self.paused = Some(now + self.pause);
        }
        slow
    }

    /// How long to wait for an event before [`Self::reread_due`] has something
    /// to do.
    fn next_due(&self) -> Duration {
        let now = Instant::now();
        let opens = self.blocks.values().filter_map(|w| w.reopen_at);
        let withdraws = self.owed.iter().map(|o| o.at.unwrap_or(now));
        let next = opens.chain(withdraws).min();
        next.map_or(self.reread_after, |at| {
            let at = self.paused.map_or(at, |paused| at.max(paused));
            at.saturating_duration_since(now).min(self.reread_after)
        })
    }

    /// Ignore `block`'s events for a while, forgetting any whose time is up.
    fn mark_unlisted(&mut self, block: String) {
        let now = Instant::now();
        self.unlisted.retain(|_, until| now < *until);
        self.unlisted.insert(block, now + self.reread_after);
    }

    /// Whether `block`'s records have been read since it was listed.
    fn was_read(&self, block: &str) -> bool {
        self.blocks.get(block).is_some_and(|w| w.read)
    }

    /// Whether `block` is listed, unread, and past any wait after a failed read.
    fn due(&self, block: &str) -> bool {
        self.blocks
            .get(block)
            .is_some_and(|w| !w.read && w.retry_after.is_none_or(|t| Instant::now() >= t))
    }

    /// Open a case for `block` if it is a worker now blocked without one,
    /// or withdraw its case if it is no longer blocked. A case the last
    /// watcher opened for another prompt is replaced.
    fn settle(&mut self, block: &str) {
        let name = self.source.name().to_owned();
        let (cases, streams) = (self.cases, self.streams);
        let Some(w) = self.blocks.get_mut(block) else {
            return;
        };
        // Unread, its records say nothing about the case it has.
        if w.case.is_some() && !w.read {
            return;
        }
        let blocked = w.worker && w.root.as_ref().is_some_and(|r| r.state == "blocked");
        let msg = w.root.as_ref().and_then(|r| r.msg.clone());
        if std::mem::take(&mut w.restored)
            && blocked
            && w.msg.as_deref().unwrap_or_default() != msg.as_deref().unwrap_or_default()
            && let Some(case) = w.case.take()
        {
            self.withdraw(case);
        }
        let paused = self.paused.filter(|_| self.is_paused());
        let Some(w) = self.blocks.get_mut(block) else {
            return;
        };
        match (&w.case, blocked) {
            (None, true) => {
                // One that may have opened for this prompt is not asked for
                // again, and one that failed only after a while.
                let waits = w.asking.is_some() || w.reopen_at.is_some_and(|at| Instant::now() < at);
                if waits && w.msg == msg {
                    if w.asking.is_some() {
                        w.reopen_at = None;
                    }
                    return;
                }
                if let Some(at) = paused {
                    // One that is due already keeps its place.
                    w.reopen_at = Some(w.reopen_at.map_or(at, |due| due.min(at)));
                    return;
                }
                // None once the watcher is stopping; it waits for this one,
                // up to STOP_WAIT: an open slower than that is not withdrawn.
                let busy = match streams.map(Streams::start) {
                    Some(None) => return,
                    busy => busy.flatten(),
                };
                let worker = crate::source::qualify(&name, &w.label);
                w.asking = Some(worker.clone());
                w.msg.clone_from(&msg);
                self.save();
                let start = Instant::now();
                let opened = cases.open(&worker, msg.as_deref());
                self.withdraw_first |= self.called(start);
                let reopen_at = Instant::now() + self.reread_after;
                let Some(w) = self.blocks.get_mut(block) else {
                    return;
                };
                w.reopen_at = (opened == Opened::Failed).then_some(reopen_at);
                if opened != Opened::Unknown {
                    w.asking = None;
                }
                if let Opened::Case(case) = opened {
                    w.case = Some(case);
                }
                // Stopped while it opened: take it back before letting go.
                if streams.is_some_and(Streams::stopping)
                    && let Some(case) = w.case.take()
                {
                    self.withdraw(case);
                }
                // Before letting go too, so the next watcher knows of it.
                self.save();
                drop(busy);
            }
            (Some(_), false) => {
                // Holds no guard: kill_all doesn't wait for a withdraw.
                if let Some(case) = w.case.take() {
                    self.withdraw(case);
                }
            }
            (None, false) => {
                w.reopen_at = None;
                if w.asking.take().is_some() {
                    self.save();
                }
            }
            (Some(_), true) => {}
        }
    }
}

/// Follow one remote source until the watcher stops, reconnecting every
/// [`RETRY_SECS`] when its stream ends or can't start.
fn follow_remote(source: &Source, streams: &Streams, state: PathBuf) {
    let (cli, cases) = (source.cli(), CasesCli::default());
    let notifier = Notifier::new(source.clone(), &cli, &cases)
        .with_streams(streams)
        .with_state(state);
    let retry = Duration::from_secs(RETRY_SECS);
    follow_remote_with(streams, &cli, notifier, retry);
}

/// [`follow_remote`], streaming the notifier's source through `cli` into
/// `notifier`, and reconnecting every `retry`.
fn follow_remote_with(streams: &Streams, cli: &rex::Cli, mut notifier: Notifier, retry: Duration) {
    let session = notifier.source.session.clone();
    while let Some(starting) = streams.start() {
        let (tx, rx) = mpsc::channel();
        let spawned = events::spawn(cli, &session, tx, |e| e);
        let listed = starting.started(spawned.as_ref().ok().map(std::process::Child::id));
        if let Ok(mut child) = spawned {
            if !listed {
                // The watcher stopped while this stream started.
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            // No case opens once the watcher is stopping.
            if !streams.stopping() && notifier.refresh(true).is_ok() {
                // A quiet stream still retries what failed.
                loop {
                    let next = rx.recv_timeout(notifier.next_due());
                    if streams.stopping() {
                        break;
                    }
                    match next {
                        Ok(Some(event)) => notifier.apply(event),
                        Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                    notifier.reread_due();
                }
            }
            let _ = child.kill();
            // Out of the list before it is reaped, so its pid can't be reused
            // while listed.
            streams.remove(child.id());
            let _ = child.wait();
        }
        if streams.wait_stop(retry) {
            return;
        }
        // The source may stay away for long; its cases needn't wait for it.
        notifier.withdraw_owed();
    }
}

/// Start `<exe> watch [args…]` in its own session with no terminal, and wait
/// until it runs. If it doesn't, the error says why. False if a watcher already
/// holds one of `locks`, or took it first: that one may be up or not. The check
/// is only there to save a process: the new watcher's own lock is what keeps it
/// to one.
pub fn start(exe: &Path, args: &[String], locks: &[PathBuf]) -> Result<bool> {
    start_within(exe, args, locks, STARTING)
}

/// [`start`], waiting up to `limit`, and twice that for another start.
fn start_within(exe: &Path, args: &[String], locks: &[PathBuf], limit: Duration) -> Result<bool> {
    let lock = &locks[0];
    let taken = || -> Result<bool> {
        let free = hold(locks, Duration::ZERO).context(NOT_STARTED)?;
        Ok(free.is_none())
    };
    if taken()? {
        return Ok(false);
    }
    // One start at a time, so that none clears the log another one reads. Not
    // for ever, as the one that has it may be suspended.
    let starting = lock.with_extension("starting");
    let starting = Lock::acquire_within(&starting, limit * 2).context(NOT_STARTED)?;
    if taken()? {
        return Ok(false);
    }
    anyhow::ensure!(
        starting.is_some(),
        "the watcher isn't up yet; another `open` or `spawn` is still starting it"
    );
    let log_path = lock.with_extension("log");
    let log = clear(&log_path);
    let mut cmd = Command::new(exe);
    // From /, so it doesn't hold on to a directory the caller later removes.
    cmd.arg("watch")
        .args(args)
        // A server ran a moment ago. If it was stopped since, it stays so.
        .env(rex::NO_AUTOSTART.0, rex::NO_AUTOSTART.1)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(match &log {
            Ok(log) => log.try_clone().map_or_else(|_| Stdio::null(), Stdio::from),
            Err(_) => Stdio::null(),
        });
    // SAFETY: setsid is async-signal-safe, as pre_exec needs.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("starting {} watch", exe.display()))
        .context(NOT_STARTED)?;
    log.with_context(|| {
        let path = log_path.display();
        format!("can't tell whether the watcher started: writing {path}")
    })?;
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        let ended = child.try_wait().context(NOT_STARTED)?;
        let log = std::fs::read(&log_path).unwrap_or_default();
        let log = String::from_utf8_lossy(&log);
        if let Some(status) = ended {
            // It ends well when another one took the lock first.
            anyhow::ensure!(
                status.success(),
                "{NOT_STARTED}: {}",
                why_ended(&log, status)
            );
            return Ok(false);
        }
        if log.lines().any(|line| line.starts_with(RUNNING)) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    anyhow::bail!("the watcher isn't up yet; see {}", log_path.display())
}

/// Clear the log at `path` and open it for a new watcher. For appending, as a
/// slow start can leave one behind that still writes to it.
fn clear(path: &Path) -> std::io::Result<File> {
    let mut log = OpenOptions::new().create(true).append(true).open(path)?;
    log.set_len(0)?;
    // Fails if the disk is full, which `rex do` wouldn't tell anyone.
    log.write_all(b"\n")?;
    Ok(log)
}

/// Why a watcher ended, from its `log`: the error of `rex do`, which can have
/// more lines after it, or else the last line. Made fit for a terminal.
fn why_ended(log: &str, status: ExitStatus) -> String {
    log.lines()
        .find_map(|line| line.strip_prefix("Error: "))
        .or_else(|| log.lines().rfind(|line| !line.trim().is_empty()))
        .map_or_else(
            || format!("it ended: {status}"),
            |line| line.chars().filter(|c| !c.is_control()).take(300).collect(),
        )
}

/// The file that says how the last [`start`] for the lead with this `pin` file
/// went wrong. Its roster knows that path whatever its environment.
fn note_path(pin: &Path) -> PathBuf {
    pin.with_extension("watcher")
}

/// Leave word for the roster of how a [`start`] went, unless others could have
/// put something else in the note's place. One that found a watcher there knows
/// nothing new, so it leaves the last note.
pub fn note(pin: &Path, started: &Result<bool>) {
    if !pin.parent().is_some_and(|dir| lock::make_dir(dir).is_ok()) {
        return;
    }
    let _ = match started {
        Ok(true) => std::fs::remove_file(note_path(pin)),
        Ok(false) => Ok(()),
        Err(err) => std::fs::write(note_path(pin), format!("{err:#}")),
    };
}

/// The [`note`] there is, and when it was left.
pub fn noted(pin: &Path) -> Option<(SystemTime, String)> {
    let path = note_path(pin);
    let at = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
    Some((at, std::fs::read_to_string(&path).ok()?))
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use super::*;
    use crate::events::{self, Event};

    /// [`super::start`] with a limit that a busy machine doesn't reach.
    fn start(exe: &Path, args: &[String], locks: &[PathBuf]) -> Result<bool> {
        start_within(exe, args, locks, Duration::from_secs(60))
    }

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
        assert!(SCRIPT.contains("if NOTIFY ~= \"cases\" then return end"));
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

    #[test]
    fn a_local_server_has_one_name_however_it_is_written() {
        let dir = lock::temp_dir("watch-server-names");
        let real = dir.join("real");
        std::fs::create_dir_all(real.join("rex")).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let text = |path: PathBuf| path.to_str().unwrap().to_owned();
        let at = |dir: &Path| text(dir.join("rex/server.sock"));
        let own = format!("unix://{}", at(&real.canonicalize().unwrap()));
        let (path, linked) = (at(&real), format!("unix://{}", at(&link)));
        // With the socket there or not, and the default one or another.
        for runtime in [Some(&*real), Some(&*link), None] {
            for _ in 0..2 {
                let _ = std::fs::remove_file(&path);
                for server in [&own, &path, &linked] {
                    let mut want = vec![&*own, server, ""];
                    want.truncate(if runtime.is_some() { 3 } else { 2 });
                    want.dedup();
                    assert_eq!(names(server, None, runtime), want, "{runtime:?}");
                }
                std::fs::write(&path, "").unwrap();
            }
        }
        assert_eq!(names("", None, Some(&link)), [&own, ""]);
        // Not even the folder is there yet.
        std::fs::remove_dir_all(real.join("rex")).unwrap();
        assert_eq!(names("", None, Some(&link)), [&own, ""]);
        assert_eq!(names("", None, None), [""]);
        // One forwarded from another host is told by its own socket, and the
        // others only by the text.
        let other = text(real.canonicalize().unwrap().join("other.sock"));
        let named = [format!("unix://{other}"), other.clone()];
        assert_eq!(names(&other, None, Some(&real)), named);
        for server in ["ssh://bert", "bert:7297", "unix://", "rex/server.sock"] {
            assert_eq!(names(server, None, Some(&real)), [server]);
        }
        // Another default never goes by the empty name.
        let moved = text(real.canonicalize().unwrap().join("server.sock"));
        let own = format!("unix://{moved}");
        assert_eq!(names("", Some(&link), Some(&real)), [&*own]);
        assert_eq!(names(&own, Some(&link), Some(&real)), [&*own]);
        assert_eq!(names(&moved, Some(&link), Some(&real)), [&*own, &*moved]);
    }

    #[test]
    fn an_old_watcher_is_found_and_its_state_goes_to_the_new_name() {
        let dir = lock::temp_dir("watch-old-names");
        lock::make_dir(&dir).unwrap();
        let locks = ["new", "old", "older"].map(|name| dir.join(name).with_extension("lock"));
        let remotes = [Source::parse("bert:session:away").unwrap()];
        let start = || start(Path::new("/nonexistent/x"), &[], &locks);
        let run = || {
            run(
                Command::new("/nonexistent/rex"),
                Notify::None,
                &remotes,
                &locks,
            )
        };
        let local = |n: usize| state_path(&locks[n], None);
        let remote = |n: usize| state_path(&locks[n], Some(&remotes[0]));
        let read = |path: PathBuf| std::fs::read_to_string(path).ok();
        std::fs::write(local(1), "local").unwrap();
        std::fs::write(remote(2), "remote").unwrap();

        for old in &locks[1..] {
            let _held = Lock::acquire(old).unwrap();
            assert!(!start().unwrap());
            run().unwrap();
            assert_eq!((read(local(0)), read(remote(0))), (None, None));
        }
        // They get as far as the command, which isn't there.
        start().unwrap_err();
        run().unwrap_err();
        assert_eq!(read(local(0)).as_deref(), Some("local"));
        assert_eq!(read(remote(0)).as_deref(), Some("remote"));
        assert_eq!((read(local(1)), read(remote(2))), (None, None));
        // What the new name has already stays.
        std::fs::write(local(1), "late").unwrap();
        run().unwrap_err();
        assert_eq!(read(local(0)).as_deref(), Some("local"));
    }

    #[derive(Default)]
    struct FakeCases {
        log: std::cell::RefCell<Vec<String>>,
        /// What comes of each open, unless it works.
        open: std::cell::RefCell<Option<Opened>>,
        /// Whether withdrawing fails.
        stuck: std::cell::Cell<bool>,
    }

    impl Cases for FakeCases {
        fn open(&self, worker: &str, msg: Option<&str>) -> Opened {
            let mut log = self.log.borrow_mut();
            log.push(format!("open {worker}: {}", msg.unwrap_or_default()));
            let case = Opened::Case(format!("case-{}", log.len()));
            self.open.borrow().clone().unwrap_or(case)
        }

        fn withdraw(&self, id: &str) -> bool {
            self.log.borrow_mut().push(format!("withdraw {id}"));
            !self.stuck.get()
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
                pid: None,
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
        n.apply(Event::BlockClosed("block:w".into(), None));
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
        let mut n = Notifier::new(away(), &rex, &cases);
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
        run(rex, Notify::None, &[], from_ref(&path)).unwrap();
        // Nor does `start` try to, or clear the log of the one that runs.
        let log = path.with_extension("log");
        std::fs::write(&log, "warn: x\n").unwrap();
        // Not even when a suspended one holds the start lock.
        let _starting = Lock::try_acquire(&path.with_extension("starting")).unwrap();
        let began = Instant::now();
        assert!(!start(Path::new("/nonexistent/rexroster"), &[], from_ref(&path)).unwrap());
        assert!(began.elapsed() < Duration::from_secs(1), "waited");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "warn: x\n");
    }

    #[test]
    fn streams_end_only_the_listed_processes() {
        use std::os::unix::process::ExitStatusExt;
        let sleep = || Command::new("sleep").arg("30").spawn().unwrap();
        let (mut kept, mut gone) = (sleep(), sleep());
        let streams = Streams::default();
        add(&streams, kept.id());
        add(&streams, gone.id());
        streams.remove(gone.id());
        streams.kill_all();
        assert_eq!(kept.wait().unwrap().signal(), Some(libc::SIGTERM));
        // Time for a stray SIGTERM to land before this one.
        std::thread::sleep(Duration::from_millis(100));
        gone.kill().unwrap();
        assert_eq!(gone.wait().unwrap().signal(), Some(libc::SIGKILL));
    }

    /// List `pid` as a follower would: start, then started.
    fn add(streams: &Streams, pid: u32) -> bool {
        streams.start().unwrap().started(Some(pid))
    }

    /// Wait up to 10 s for `cond` on the stream list.
    fn until(streams: &Streams, cond: impl Fn(&StreamList) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !cond(&streams.list()) {
            assert!(std::time::Instant::now() < deadline, "timed out");
            std::thread::yield_now();
        }
    }

    #[test]
    fn a_stream_being_started_as_the_watcher_stops_is_ended() {
        use std::os::unix::process::ExitStatusExt;
        let streams = Streams::default();
        // Long enough that only the follower ends kill_all's wait.
        streams.list().stop_wait = Duration::from_secs(600);
        // A follower is starting its stream as `rex do` ends.
        let starting = streams.start().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let stopper = streams.clone();
        std::thread::spawn(move || {
            stopper.kill_all();
            let _ = done_tx.send(());
        });
        until(&streams, |list| list.stopping);
        // kill_all waits for it.
        assert!(done_rx.try_recv().is_err());
        let mut late = Command::new("sleep").arg("5").spawn().unwrap();
        assert!(!starting.started(Some(late.id())));
        assert_eq!(late.wait().unwrap().signal(), Some(libc::SIGTERM));
        done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        // And no stream starts after.
        assert!(streams.start().is_none());
    }

    #[test]
    fn a_follower_that_gives_up_starting_does_not_hold_up_the_stop() {
        let streams = Streams::default();
        streams.list().stop_wait = Duration::from_secs(600);
        drop(streams.start().unwrap());
        // Returns at once: nothing is being started.
        streams.kill_all();
        assert_eq!(streams.list().starting, 0);
    }

    #[test]
    fn streams_still_end_after_a_follower_panicked_holding_the_list() {
        use std::os::unix::process::ExitStatusExt;
        let streams = Streams::default();
        let holder = streams.clone();
        let _ = std::thread::spawn(move || {
            let _list = holder.list();
            panic!("a follower panics");
        })
        .join();
        assert!(streams.0.0.is_poisoned());
        let mut stream = Command::new("sleep").arg("5").spawn().unwrap();
        assert!(add(&streams, stream.id()));
        streams.kill_all();
        assert_eq!(stream.wait().unwrap().signal(), Some(libc::SIGTERM));
    }

    /// The followers' reconnect interval in tests.
    const RETRY: Duration = Duration::from_secs(RETRY_SECS);

    /// A fake `rex` in `dir` running `body` (a `case "$1"` body).
    fn rex_script(dir: &Path, body: &str) -> crate::rex::Cli {
        let bin = dir.join("rex");
        sh_script(&bin, &format!("case \"$1\" in\n{body}\nesac"));
        crate::rex::Cli::with_bin(bin)
    }

    /// Stops the watcher's streams when dropped, so a failed test leaves
    /// no follower or stream running.
    struct StopOnDrop(Streams);

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.kill_all();
        }
    }

    /// [`Cases`] that reports each call on a channel, for a follower on
    /// another thread.
    struct SentCases(mpsc::Sender<String>);

    impl Cases for SentCases {
        fn open(&self, worker: &str, msg: Option<&str>) -> Opened {
            let _ = self
                .0
                .send(format!("open {worker}: {}", msg.unwrap_or_default()));
            Opened::Case("case-1".into())
        }

        fn withdraw(&self, id: &str) -> bool {
            self.0.send(format!("withdraw {id}")).is_ok()
        }
    }

    /// Run a follower of `away()` through `cli` on its own thread, its
    /// cases on the returned channel, and a message on the other when it
    /// returns.
    fn follower(
        streams: &Streams,
        cli: crate::rex::Cli,
        retry: Duration,
        reread_after: Duration,
    ) -> (mpsc::Receiver<String>, mpsc::Receiver<()>) {
        let (cases_tx, cases_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let streams = streams.clone();
        std::thread::spawn(move || {
            let cases = SentCases(cases_tx);
            let mut notifier = Notifier::new(away(), &cli, &cases).with_streams(&streams);
            notifier.reread_after = reread_after;
            follow_remote_with(&streams, &cli, notifier, retry);
            let _ = done_tx.send(());
        });
        (cases_rx, done_rx)
    }

    /// The lines `rex events` was run, as the fake records them in `dir`.
    fn runs(dir: &Path) -> usize {
        std::fs::read_to_string(dir.join("events")).map_or(0, |s| s.lines().count())
    }

    #[test]
    fn a_follower_opens_a_case_from_its_stream() {
        let dir = lock::temp_dir("watch-follower-case");
        lock::make_dir(&dir).unwrap();
        let event = r#"{"type":"session_event","payload":{"session_id":"session:away","event":{"type":"block_event","payload":{"block_id":"block:w","name":"program_status_changed","payload":{"id":"","record":{"app":"claude-code","state":"blocked","msg":"Allow push?"}}}}}}"#;
        let cli = rex_script(
            &dir,
            &format!(
                r#"  events) echo '{event}'; exec sleep 30 ;;
  api) echo '{{"blocks":[{{"block_id":"block:w","label":"docs","placement":"detached"}}]}}' ;;
  block) echo '{{"records":[{{"id":"meta","app":"rexlead","state":"idle","msg":"{{}}"}},{{"app":"claude-code","state":"working"}}]}}' ;;"#
            ),
        );
        let streams = Streams::default();
        let _stop = StopOnDrop(streams.clone());
        let (cases, done) = follower(&streams, cli, RETRY, RETRY);
        let got = cases.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(got, "open bert/docs: Allow push?");
        streams.kill_all();
        done.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    #[test]
    fn a_follower_reconnects_when_its_stream_ends_or_the_listing_fails() {
        let dir = lock::temp_dir("watch-follower-retry");
        lock::make_dir(&dir).unwrap();
        // The first stream ends at once; the second listing fails; the
        // third connection stays up. Each command counts its own runs. A
        // listing waits until its connection's stream has counted itself:
        // the follower kills the stream once the listing fails, which could
        // otherwise be before the stream ran at all.
        let cli = rex_script(
            &dir,
            &format!(
                r#"  events) echo run >> "{dir}/events"
    [ "$(wc -l < "{dir}/events")" -ge 2 ] && exec sleep 30 ;;
  api) echo run >> "{dir}/lists"
    n=$(wc -l < "{dir}/lists"); i=0
    while [ "$(cat "{dir}/events" 2>/dev/null | wc -l)" -lt "$n" ] && [ "$i" -lt 1000 ]; do
      sleep 0.01; i=$((i + 1))
    done
    [ "$i" -lt 1000 ] || : > "{dir}/gave-up"
    [ "$n" -eq 2 ] && exit 1; echo '{{"blocks":[]}}' ;;"#,
                dir = dir.display()
            ),
        );
        let lists = || std::fs::read_to_string(dir.join("lists")).map_or(0, |s| s.lines().count());
        let gave_up = || dir.join("gave-up").exists();
        let streams = Streams::default();
        let _stop = StopOnDrop(streams.clone());
        let (_cases, done) = follower(&streams, cli, Duration::from_millis(10), RETRY);
        until(&streams, |list| {
            assert!(
                !gave_up(),
                "a listing gave up waiting for its stream to run"
            );
            list.pids.len() == 1 && lists() >= 3 && runs(&dir) >= 3
        });
        streams.kill_all();
        done.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!((runs(&dir), lists()), (3, 3));
    }

    #[test]
    fn a_quiet_follower_retries_a_failed_read() {
        let dir = lock::temp_dir("watch-follower-quiet");
        lock::make_dir(&dir).unwrap();
        // The first read of block:w fails; later ones say it is blocked.
        let cli = rex_script(
            &dir,
            &format!(
                r#"  events) exec sleep 30 ;;
  api) echo '{{"blocks":[{{"block_id":"block:w","label":"docs","placement":"detached"}}]}}' ;;
  block) [ -e "{dir}/read" ] || {{ : > "{dir}/read"; exit 1; }}
    echo '{{"records":[{{"id":"meta","app":"rexlead","state":"idle","msg":"{{}}"}},{{"app":"claude-code","state":"blocked","msg":"Allow push?"}}]}}' ;;"#,
                dir = dir.display()
            ),
        );
        let streams = Streams::default();
        let _stop = StopOnDrop(streams.clone());
        let (cases, done) = follower(&streams, cli, RETRY, Duration::from_millis(10));
        // No event comes: the wait for one times out and the read is retried.
        let got = cases.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(got, "open bert/docs: Allow push?");
        streams.kill_all();
        done.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    #[test]
    fn a_follower_whose_stream_cannot_start_returns_when_the_watcher_stops() {
        let dir = lock::temp_dir("watch-follower-nobin");
        let cli = crate::rex::Cli::with_bin(dir.join("missing"));
        let streams = Streams::default();
        let _stop = StopOnDrop(streams.clone());
        let (_cases, done) = follower(&streams, cli, Duration::from_millis(10), RETRY);
        // Time to fail a few starts; what follows holds either way.
        std::thread::sleep(Duration::from_millis(100));
        streams.kill_all();
        done.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    /// A fake `rex` in `dir`: `events` notes it ran and streams nothing
    /// until ended; `api` lists no blocks.
    fn fake_rex(dir: &Path) -> crate::rex::Cli {
        let bin = dir.join("rex");
        sh_script(
            &bin,
            &format!(
                r#"case "$1" in
  events) : > "{dir}/events"; exec sleep 30 ;;
  api) echo '{{"blocks":[]}}' ;;
esac"#,
                dir = dir.display()
            ),
        );
        crate::rex::Cli::with_bin(bin)
    }

    #[test]
    fn a_follower_ends_its_stream_and_returns_when_the_watcher_stops() {
        let dir = lock::temp_dir("watch-follower-stops");
        lock::make_dir(&dir).unwrap();
        let cli = fake_rex(&dir);
        let streams = Streams::default();
        let (done_tx, done_rx) = mpsc::channel();
        let follower = streams.clone();
        std::thread::spawn(move || {
            let cases = FakeCases::default();
            let notifier = Notifier::new(away(), &cli, &cases).with_streams(&follower);
            follow_remote_with(&follower, &cli, notifier, RETRY);
            let _ = done_tx.send(());
        });
        until(&streams, |list| list.pids.len() == 1);
        streams.kill_all();
        // It ends the stream and returns, without waiting out its retry.
        done_rx
            .recv_timeout(Duration::from_secs(RETRY_SECS))
            .unwrap();
        assert!(streams.list().pids.is_empty());
    }

    #[test]
    fn a_follower_started_after_the_watcher_stops_starts_no_stream() {
        let dir = lock::temp_dir("watch-follower-late");
        lock::make_dir(&dir).unwrap();
        let cli = fake_rex(&dir);
        let streams = Streams::default();
        streams.kill_all();
        let cases = FakeCases::default();
        let notifier = Notifier::new(away(), &cli, &cases).with_streams(&streams);
        follow_remote_with(&streams, &cli, notifier, RETRY);
        assert!(!dir.join("events").exists());
    }

    /// An executable `sh` script at `path`. Written by a child process, so no
    /// fork in another test can inherit a write handle and make it busy.
    fn sh_script(path: &Path, body: &str) {
        let ok = Command::new("sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 755 "$1""#,
            ])
            .arg("sh")
            .arg(path)
            .arg(body)
            .status()
            .unwrap()
            .success();
        assert!(ok, "writing {}", path.display());
    }

    /// A follower that reports each source it is started for.
    fn reporter(tx: mpsc::Sender<String>) -> impl Fn(&Source, &Streams) + Clone + Send + 'static {
        move |source: &Source, _: &Streams| {
            let _ = tx.send(source.to_string());
        }
    }

    #[test]
    fn run_with_remotes_fails_when_rex_do_will_not_start() {
        let dir = lock::temp_dir("watch-spawn");
        let path = dir.join("watch.lock");
        let (tx, rx) = mpsc::channel();
        let remotes = [Source::parse("bert:session:away").unwrap()];
        let rex = Command::new("/nonexistent/rex");
        let err =
            run_with(rex, Notify::Cases, &remotes, from_ref(&path), reporter(tx)).unwrap_err();
        assert!(
            format!("{err:#}").starts_with("running rex do: "),
            "{err:#}"
        );
        // No remote is followed without `rex do`.
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        assert!(lock::freed(&path));
    }

    #[test]
    fn run_with_remotes_reports_how_rex_do_ended() {
        let dir = lock::temp_dir("watch-ended");
        let path = dir.join("watch.lock");
        let (tx, rx) = mpsc::channel();
        let remotes = [Source::parse("bert:session:away").unwrap()];
        let mut rex = Command::new("sh");
        rex.args(["-c", "exit 3", "rex"]);
        let err =
            run_with(rex, Notify::Cases, &remotes, from_ref(&path), reporter(tx)).unwrap_err();
        assert_eq!(format!("{err:#}"), "rex do ended: exit status: 3");
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "bert:session:away"
        );
        assert!(lock::freed(&path));
    }

    #[test]
    fn run_with_remotes_follows_each_until_rex_do_ends() {
        use std::os::unix::process::ExitStatusExt;
        let dir = lock::temp_dir("watch-follow");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("watch.lock");
        let remotes = [
            Source::parse("h1:session:a").unwrap(),
            Source::parse("h2:session:b").unwrap(),
        ];
        // `rex do` checks its arguments and environment, then runs until
        // both followers have a stream going.
        let mut rex = Command::new("sh");
        rex.args([
            "-c",
            r#"[ "$1 $2 $4" = "do -e --all" ] || exit 10
               [ -z "${REX_SESSION+x}${REX_BLOCK+x}" ] || exit 11
               [ "$REXROSTER_WATCH_STATE" = "$D/watch.json" ] || exit 13
               [ -e "/dev/fd/${REXROSTER_WATCH_LOCK_FD:-none}" ] || exit 14
               n=0; while [ ! -e "$D/h1" ] || [ ! -e "$D/h2" ]; do
                 n=$((n + 1)); [ $n -lt 1000 ] || exit 12; sleep 0.01; done"#,
            "rex",
        ])
        .env("D", &*dir)
        .env("REX_SESSION", "session:mine")
        .env("REX_BLOCK", "block:mine");
        let (tx, rx) = mpsc::channel();
        let (d, lock) = (dir.to_path_buf(), path.clone());
        let follow = move |source: &Source, streams: &Streams| {
            let held = Lock::try_acquire(&lock).unwrap().is_none();
            let mut stream = Command::new("sleep").arg("30").spawn().unwrap();
            add(streams, stream.id());
            std::fs::write(d.join(source.name()), "").unwrap();
            let signal = stream.wait().unwrap().signal();
            let _ = tx.send((source.name().to_owned(), held, signal));
        };
        run_with(rex, Notify::Cases, &remotes, from_ref(&path), follow).unwrap();
        let mut got: Vec<_> = (0..2)
            .map(|_| rx.recv_timeout(Duration::from_secs(10)).unwrap())
            .collect();
        got.sort();
        // Each stream ran while the lock was held, and was ended with it.
        assert_eq!(
            got,
            [
                ("h1".to_owned(), true, Some(libc::SIGTERM)),
                ("h2".to_owned(), true, Some(libc::SIGTERM)),
            ]
        );
        assert!(lock::freed(&path));
    }

    #[test]
    fn start_reports_an_exe_that_will_not_start() {
        let dir = lock::temp_dir("watch-start-fail");
        let path = dir.join("watch.lock");
        let err = start(Path::new("/nonexistent/rexroster"), &[], from_ref(&path)).unwrap_err();
        assert!(
            format!("{err:#}")
                .starts_with("couldn't start the watcher: starting /nonexistent/rexroster watch: "),
            "{err:#}"
        );
    }

    #[test]
    fn start_says_why_a_watcher_ended_at_once() {
        let dir = lock::temp_dir("watch-start-dies");
        lock::make_dir(&dir).unwrap();
        let (path, exe) = (dir.join("watch.lock"), dir.join("rexroster"));
        let start = || start(&exe, &[], from_ref(&path));
        for (says, why) in [
            ("warn: x\nError: no server\nTo run one, do y\n", "no server"),
            (
                "rexroster: running rex do: gone\n\n",
                "rexroster: running rex do: gone",
            ),
            ("", "it ended: exit status: 4"),
        ] {
            sh_script(&exe, &format!("printf '%s' '{says}' >&2; exit 4"));
            assert_eq!(
                format!("{:#}", start().unwrap_err()),
                format!("couldn't start the watcher: {why}")
            );
        }
        // False if it waits on until this one ends.
        sh_script(&exe, "echo 'listening: 5 handlers' >&2; sleep 5");
        assert!(start().unwrap());
    }

    #[test]
    fn start_gives_up_on_a_watcher_that_neither_runs_nor_ends() {
        // As the README says.
        assert_eq!(STARTING, Duration::from_secs(2));
        let dir = lock::temp_dir("watch-start-slow");
        lock::make_dir(&dir).unwrap();
        let (path, exe) = (dir.join("watch.lock"), dir.join("rexroster"));
        sh_script(&exe, "echo 'warn: slow' >&2; sleep 5");
        let limit = Duration::from_millis(100);
        let began = Instant::now();
        let err = start_within(&exe, &[], from_ref(&path), limit).unwrap_err();
        assert!(began.elapsed() >= limit, "{:?}", began.elapsed());
        let log = path.with_extension("log");
        let want = format!("the watcher isn't up yet; see {}", log.display());
        assert_eq!(format!("{err:#}"), want);
        // It goes on, and what it says is there to see.
        let said = || std::fs::read_to_string(&log).unwrap();
        for _ in 0..1000 {
            if said().ends_with("slow\n") {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(said(), "\nwarn: slow\n");
    }

    #[test]
    fn start_copes_with_a_log_it_cannot_read_as_text() {
        let dir = lock::temp_dir("watch-start-log");
        lock::make_dir(&dir).unwrap();
        let (path, exe) = (dir.join("watch.lock"), dir.join("rexroster"));
        let log = path.with_extension("log");
        let start = || start(&exe, &[], from_ref(&path));
        // Cleared in between, as a later start does when this one is slow.
        let clears = format!(": > '{}'", log.display());
        sh_script(
            &exe,
            &format!(
                "printf 'warn: \\377\\n' >&2; {clears}; printf 'listening \\377\\n' >&2; sleep 5"
            ),
        );
        assert!(start().unwrap());
        assert_eq!(std::fs::read(&log).unwrap(), b"listening \xff\n");
        sh_script(&exe, "printf 'warn: \\377\\nlistening\\n' >&2; sleep 5");
        assert!(start().unwrap());
        let long = "x".repeat(1000);
        sh_script(
            &exe,
            &format!("printf 'Error: a\\377\\033[31mb\\a{long}\\n' >&2; exit 1"),
        );
        let err = format!("{:#}", start().unwrap_err());
        assert!(err.contains(": a\u{fffd}[31mbxxx"), "{err}");
        assert!(err.len() < 400, "{err}");

        // Nor one that can't be written.
        std::fs::remove_file(&log).unwrap();
        std::fs::create_dir(&log).unwrap();
        // No error if it waits on until this one ends.
        sh_script(&exe, "echo 'listening' >&2; sleep 1");
        let err = format!("{:#}", start().unwrap_err());
        assert!(
            err.starts_with("can't tell whether the watcher started: "),
            "{err}"
        );
    }

    #[test]
    fn start_does_not_wait_for_ever_for_another_one() {
        let dir = lock::temp_dir("watch-start-stuck");
        let path = dir.join("watch.lock");
        let _starting = Lock::acquire(&path.with_extension("starting")).unwrap();
        let (exe, limit) = (Path::new("/nonexistent/x"), Duration::from_millis(50));
        let began = Instant::now();
        let err = start_within(exe, &[], from_ref(&path), limit).unwrap_err();
        // Longer than the other one may take.
        assert!(began.elapsed() >= limit * 2, "{:?}", began.elapsed());
        assert!(
            format!("{err:#}").contains("is still starting it"),
            "{err:#}"
        );
    }

    #[test]
    fn start_looks_again_once_another_one_is_done() {
        let dir = lock::temp_dir("watch-start-again");
        let path = dir.join("watch.lock");
        let starting = Lock::acquire(&path.with_extension("starting")).unwrap();
        std::thread::scope(|s| {
            let waits = s.spawn(|| start(Path::new("/nonexistent/x"), &[], from_ref(&path)));
            std::thread::sleep(Duration::from_millis(200));
            let _watcher = Lock::acquire(&path).unwrap();
            drop(starting);
            assert!(!waits.join().unwrap().unwrap());
        });
    }

    #[test]
    fn run_takes_a_lock_that_was_only_looked_at() {
        let dir = lock::temp_dir("watch-looked-at");
        let path = dir.join("watch.lock");
        let held = Lock::acquire(&path).unwrap();
        std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                drop(held);
            });
            let rex = Command::new("/nonexistent/rex");
            run(rex, Notify::None, &[], from_ref(&path)).unwrap_err();
        });
    }

    #[test]
    fn starts_at_the_same_time_each_say_why() {
        let dir = lock::temp_dir("watch-start-many");
        lock::make_dir(&dir).unwrap();
        let (path, exe) = (dir.join("watch.lock"), dir.join("rexroster"));
        // Each says its own number, and ends well after the next one started.
        let ran = dir.join("ran");
        let body = r#"echo x >> "$ran"; echo "Error: no $(wc -l < "$ran" | tr -d ' ')" >&2; sleep 0.4; exit 4"#;
        sh_script(&exe, &format!("ran='{}'; {body}", ran.display()));
        let start = || format!("{:#}", start(&exe, &[], from_ref(&path)).unwrap_err());
        std::thread::scope(|s| {
            let first = s.spawn(start);
            for _ in 0..1000 {
                if ran.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let second = start();
            assert_eq!(first.join().unwrap(), "couldn't start the watcher: no 1");
            assert_eq!(second, "couldn't start the watcher: no 2");
        });
    }

    #[test]
    fn a_note_goes_only_when_a_start_saw_the_watcher_run() {
        let dir = lock::temp_dir("watch-note");
        lock::make_dir(&dir).unwrap();
        let pin = dir.join("pin-1");
        let text = || noted(&pin).map(|(_, text)| text);
        note(&pin, &Err(anyhow::anyhow!("no")));
        note(&pin, &Ok(false));
        assert_eq!(text().as_deref(), Some("no"));
        note(&pin, &Ok(true));
        assert_eq!(text(), None);
        // Not where others can write.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        note(&pin, &Err(anyhow::anyhow!("no")));
        assert_eq!(text(), None);
    }

    #[test]
    fn start_runs_watch_detached_from_root() {
        let dir = lock::temp_dir("watch-start");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("watch.lock");
        let (exe, out) = (dir.join("rexroster"), dir.join("out"));
        sh_script(
            &exe,
            &format!(
                r#"{{ printf '%s\n' "$@"; pwd
                   [ "$(ps -o pgid= -p $$ | tr -d ' ')" = "$$" ] && echo leader
                   read -r line || echo no-stdin
                }} > "{out}.tmp"; mv "{out}.tmp" "{out}""#,
                out = out.display()
            ),
        );
        let args = ["--source".to_owned(), "bert:session:away".to_owned()];
        assert!(!start(&exe, &args, from_ref(&path)).unwrap());
        // The probe is let go: the new watcher takes the lock itself.
        assert!(lock::freed(&path));
        let got = (0..1000)
            .find_map(|_| {
                std::fs::read_to_string(&out).ok().or_else(|| {
                    std::thread::sleep(Duration::from_millis(10));
                    None
                })
            })
            .expect("the watcher ran");
        assert_eq!(
            got,
            "watch\n--source\nbert:session:away\n/\nleader\nno-stdin\n"
        );
    }

    /// The `cases` CLI as a script that records its arguments in `<bin>.args`,
    /// prints `out` and exits with `code`.
    fn fake_cases(dir: &Path, name: &str, out: &str, code: i32) -> CasesCli {
        let bin = dir.join(name);
        let args = bin.with_extension("args");
        sh_script(
            &bin,
            &format!(
                r#"printf '%s\n' "$@" > "{}"
printf '%s' '{out}'
exit {code}"#,
                args.display()
            ),
        );
        CasesCli {
            bin,
            ..CasesCli::default()
        }
    }

    /// The `cases` CLI at `bin`, with both calls timing out after `timeout`.
    fn cases_for(bin: PathBuf, timeout: Duration) -> CasesCli {
        CasesCli {
            bin,
            open_timeout: timeout,
            withdraw_timeout: timeout,
        }
    }

    fn args_of(cases: &CasesCli) -> String {
        std::fs::read_to_string(cases.bin.with_extension("args")).unwrap()
    }

    #[test]
    fn the_cases_cli_opens_a_stuck_case() {
        let dir = lock::temp_dir("watch-cases-open");
        lock::make_dir(&dir).unwrap();
        let cases = fake_cases(&dir, "ok", r#"{"id":"c-1"}"#, 0);
        let opened = Opened::Case("c-1".into());
        // Neither text is taken for a flag.
        assert_eq!(cases.open("-v/docs", Some("--help")), opened);
        assert_eq!(
            args_of(&cases),
            "open\n--json\n--kind=stuck\n--urgency=blocking\n\
             --title=-v/docs is waiting on a prompt\n--body=--help\n\
             --worker=-v/docs\n--label=rex-watch\n"
        );
        for msg in [None, Some("")] {
            assert_eq!(cases.open("w", msg), opened);
            assert!(
                args_of(&cases).contains("\n--body=Blocked with no message.\n"),
                "{msg:?}"
            );
        }
    }

    #[test]
    fn the_cases_cli_tells_a_failed_open_from_one_that_may_have_worked() {
        let dir = lock::temp_dir("watch-cases-fail");
        lock::make_dir(&dir).unwrap();
        for (name, body, want) in [
            ("exit1", "echo '{\"id\":\"c-1\"}'; exit 1", Opened::Failed),
            ("garbage", "echo not json", Opened::Unknown),
            ("noid", "echo '{\"id\":7}'", Opened::Unknown),
            ("killed", "kill -9 $$", Opened::Unknown),
            (
                "noanswer",
                "echo 'Error: gone; the write may or may not have been stored: check' >&2; exit 1",
                Opened::Unknown,
            ),
        ] {
            let bin = dir.join(name);
            sh_script(&bin, body);
            let cases = cases_for(bin, Duration::from_secs(5));
            assert_eq!(cases.open("w", None), want, "{name}");
        }
        let missing = cases_for(dir.join("missing"), Duration::from_secs(5));
        assert_eq!(missing.open("w", None), Opened::Failed);
        assert!(!missing.withdraw("c-1"));
    }

    #[test]
    fn the_cases_cli_withdraws_a_case() {
        let dir = lock::temp_dir("watch-cases-withdraw");
        lock::make_dir(&dir).unwrap();
        // With 3, `cases` says that the case is past withdrawing.
        for (code, settled) in [(0, true), (1, false), (3, true), (4, false)] {
            let cases = fake_cases(&dir, &format!("exit{code}"), "", code);
            assert_eq!(cases.withdraw("c-1"), settled, "{code}");
        }
        let cases = fake_cases(&dir, "withdraw", "", 0);
        cases.withdraw("c-1");
        assert_eq!(
            args_of(&cases),
            "withdraw\nc-1\n--reason\nNo longer blocked\n"
        );
        assert_eq!(CasesCli::default().bin, Path::new("cases"));
        assert_eq!(CasesCli::default().open_timeout, OPEN_TIMEOUT);
        assert_eq!(CasesCli::default().withdraw_timeout, WITHDRAW_TIMEOUT);
    }

    #[test]
    fn a_case_opened_by_a_cases_that_leaves_a_child_keeps_its_id() {
        let dir = lock::temp_dir("watch-cases-child");
        lock::make_dir(&dir).unwrap();
        let bin = dir.join("child");
        // Exits 0 at once, but its child holds stdout open.
        sh_script(&bin, "echo '{\"id\":\"c-9\"}'\nsleep 30 &");
        let cases = cases_for(bin, Duration::from_secs(5));
        let t = Instant::now();
        assert_eq!(cases.open("w", None), Opened::Case("c-9".into()));
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    }

    /// Wait up to 5 s for the pid in `file`, then for no process to have
    /// it. Whether none did.
    fn gone(file: &Path) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Some(pid) = std::fs::read_to_string(file)
                .ok()
                .and_then(|s| s.trim().parse::<libc::pid_t>().ok())
            {
                break pid;
            }
            assert!(Instant::now() < deadline, "no pid in {}", file.display());
            std::thread::sleep(Duration::from_millis(10));
        };
        while Instant::now() < deadline {
            // SAFETY: signal 0 only checks that the process exists.
            if unsafe { libc::kill(pid, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn a_hung_cases_call_is_ended_and_fails() {
        let dir = lock::temp_dir("watch-cases-hung");
        lock::make_dir(&dir).unwrap();
        // A `cases` that hangs, and a wrapper whose child does, holding
        // stdout open.
        for (name, body) in [
            ("hung", "echo $$ > \"$0.$1\"\nexec sleep 30"),
            ("wrapper", "sleep 30 &\necho $! > \"$0.$1\"\nwait"),
        ] {
            sh_script(&dir.join(name), body);
        }
        let ends = |name: &str, call: &str| {
            let bin = dir.join(name);
            let cases = cases_for(bin.clone(), Duration::from_secs(1));
            let t = Instant::now();
            match call {
                "open" => assert_eq!(cases.open("w", None), Opened::Unknown, "{name}"),
                _ => assert!(!cases.withdraw("c-1"), "{name}"),
            }
            let took = t.elapsed();
            assert!(took < Duration::from_secs(3), "{name} {call}: {took:?}");
            // Ended, with its children.
            assert!(gone(&bin.with_extension(call)), "{name} {call}");
        };
        // At the same time, as each takes the whole second.
        std::thread::scope(|s| {
            for name in ["hung", "wrapper"] {
                for call in ["open", "withdraw"] {
                    s.spawn(move || ends(name, call));
                }
            }
        });
    }

    fn away() -> Source {
        Source::parse("bert:session:away").unwrap()
    }

    /// A worker `block:w` labelled `label`, blocked, on a fake server.
    fn blocked_worker(rex: &crate::rex::fake::Fake, label: &str) {
        worker(rex, label, "blocked");
    }

    /// A worker `block:w` labelled `label`, in `state`, on a fake server.
    fn worker(rex: &crate::rex::fake::Fake, label: &str, state: &str) {
        use serde_json::json;
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:w", "label": label, "placement": "detached"}]}),
        );
        rex.on(
            "block:w program_status",
            json!({"records": [
                {"id": "meta", "app": "rexlead", "state": "idle", "msg": "{}"},
                {"app": "claude-code", "state": state, "msg": "Allow push?"},
            ]}),
        );
    }

    fn sub(block: &str) -> Event {
        Event::Status {
            block: block.into(),
            id: "sub".into(),
            record: Record {
                app: "claude-code".into(),
                state: "working".into(),
                msg: None,
                updated_at: None,
                pid: None,
            },
        }
    }

    #[test]
    fn a_created_block_is_read_and_settled() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        blocked_worker(&rex, "docs");
        n.apply(Event::BlockCreated("block:w".into(), None));
        assert_eq!(
            rex.methods(),
            [
                "session.list_blocks",
                "session.list_blocks",
                "block:w program_status"
            ]
        );
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
    }

    #[test]
    fn a_changed_block_keeps_its_records_and_takes_its_new_label() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        worker(&rex, "docs", "working");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(false).unwrap();
        blocked_worker(&rex, "notes");
        n.apply(Event::BlockChanged("block:w".into()));
        assert_eq!(rex.params("block:w program_status").len(), 1);
        assert!(cases.log.borrow().is_empty());
        n.apply(root("block:w", "blocked"));
        assert_eq!(*cases.log.borrow(), ["open bert/notes: Allow push?"]);
    }

    #[test]
    fn a_failed_refresh_leaves_the_blocks_as_they_were() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        rex.fail("session.list_blocks");
        n.apply(Event::BlockCreated("block:x".into(), None));
        n.apply(Event::BlockClosed("block:w".into(), None));
        assert_eq!(
            *cases.log.borrow(),
            ["open bert/docs: Allow push?", "withdraw case-1"]
        );
    }

    #[test]
    fn a_block_whose_records_cannot_be_read_is_read_again_on_its_next_status() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        rex.fail("block:w program_status");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        assert!(cases.log.borrow().is_empty());
        // Its next status reads that block alone, so it is known for a worker.
        rex.heal();
        n.apply(sub("block:w"));
        assert_eq!(
            rex.methods(),
            [
                "session.list_blocks",
                "block:w program_status",
                "block:w program_status"
            ]
        );
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        // Once read, a status doesn't read it again.
        n.apply(sub("block:w"));
        assert_eq!(rex.methods().len(), 3);
    }

    #[test]
    fn a_block_whose_records_cannot_be_read_is_read_again_on_the_next_refresh() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        rex.fail("block:w program_status");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        rex.heal();
        // Any refresh reads it, and settles it on what it read.
        n.apply(Event::BlockChanged("block:x".into()));
        assert_eq!(rex.params("block:w program_status").len(), 2);
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
    }

    #[test]
    fn a_block_that_fails_a_reconnect_read_is_read_again() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        worker(&rex, "docs", "working");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        blocked_worker(&rex, "docs");
        rex.fail("block:w program_status");
        n.refresh(true).unwrap();
        rex.heal();
        n.apply(sub("block:w"));
        assert_eq!(rex.params("block:w program_status").len(), 3);
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
    }

    #[test]
    fn a_status_on_an_unread_block_is_settled_on_its_fresh_records() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        worker(&rex, "docs", "working");
        rex.fail("block:w program_status");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        rex.heal();
        // The read says working, which is newer than the queued event.
        n.apply(root("block:w", "blocked"));
        assert!(cases.log.borrow().is_empty());
    }

    #[test]
    fn a_status_removal_reads_an_unread_block() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        rex.fail("block:w program_status");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        rex.heal();
        n.apply(Event::StatusRemoved {
            block: "block:w".into(),
            ids: vec!["sub".into()],
            why: crate::events::Removal::Ended,
        });
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
    }

    #[test]
    fn a_failed_listing_is_tried_again_with_no_further_event() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        rex.fail("session.list_blocks");
        n.apply(root("block:w", "blocked"));
        rex.heal();
        blocked_worker(&rex, "docs");
        // The worker sends nothing more; the quiet stream's retry lists it.
        n.reread_due();
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        // Once listed, there is nothing left to retry.
        n.reread_due();
        assert_eq!(rex.params("session.list_blocks").len(), 3);
    }

    #[test]
    fn a_failed_listing_waits_before_listing_again() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        rex.fail("session.list_blocks");
        for _ in 0..3 {
            n.apply(root("block:w", "blocked"));
        }
        n.reread_due();
        // One failed attempt; the rest wait out REREAD_SECS.
        assert_eq!(rex.params("session.list_blocks").len(), 2);
    }

    #[test]
    fn a_stale_listing_does_not_revive_a_closed_block() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(Event::BlockClosed("block:w".into(), None));
        // The server still lists block:w for a moment after it closed.
        n.apply(Event::BlockChanged("block:x".into()));
        n.apply(root("block:w", "blocked"));
        n.refresh(true).unwrap();
        assert_eq!(
            *cases.log.borrow(),
            ["open bert/docs: Allow push?", "withdraw case-1"]
        );
        // Once the listing drops it, it is forgotten.
        rex.on("session.list_blocks", serde_json::json!({"blocks": []}));
        n.refresh(true).unwrap();
        assert!(n.closed.is_empty());
    }

    #[test]
    fn a_status_on_an_unlisted_block_is_ignored() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(Event::BlockClosed("block:w".into(), None));
        rex.on("session.list_blocks", json!({"blocks": []}));
        // A late event for the closed block: the listing doesn't have it.
        n.apply(root("block:w", "blocked"));
        n.apply(sub("block:w"));
        assert_eq!(rex.params("block:w program_status").len(), 1);
        assert_eq!(
            *cases.log.borrow(),
            ["open bert/docs: Allow push?", "withdraw case-1"]
        );
    }

    #[test]
    fn a_status_on_a_block_the_listing_missed_reads_it() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let rex = Fake::default();
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        // Its block_created was lost; its status is the first we hear of it.
        blocked_worker(&rex, "docs");
        n.apply(root("block:w", "working"));
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        // It is tracked from then on.
        rex.on("block:w program_status", json!({"records": []}));
        n.apply(root("block:w", "working"));
        assert_eq!(rex.params("block:w program_status").len(), 1);
        assert_eq!(cases.log.borrow()[1..], ["withdraw case-1"]);
    }

    #[test]
    fn a_failed_read_waits_before_it_is_tried_again() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        rex.fail("block:w program_status");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(sub("block:w"));
        n.apply(Event::StatusRemoved {
            block: "block:w".into(),
            ids: vec!["sub".into()],
            why: crate::events::Removal::Ended,
        });
        n.apply(Event::BlockChanged("block:x".into()));
        assert_eq!(rex.params("block:w program_status").len(), 1);
        // A reconnect reads every block regardless.
        n.refresh(true).unwrap();
        assert_eq!(rex.params("block:w program_status").len(), 2);
    }

    #[test]
    fn a_quiet_block_is_not_read_again_before_its_wait_is_over() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        rex.fail("block:w program_status");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        rex.heal();
        // Not yet due: nothing is read.
        n.reread_due();
        assert_eq!(rex.params("block:w program_status").len(), 1);
        assert!(cases.log.borrow().is_empty());
    }

    #[test]
    fn a_quiet_block_is_read_again_once_its_wait_is_over() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        rex.fail("block:w program_status");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        rex.heal();
        // No event about it: it is read and gets its case.
        n.reread_due();
        assert_eq!(rex.params("block:w program_status").len(), 2);
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        // Once read, it isn't read again.
        n.reread_due();
        assert_eq!(rex.params("block:w program_status").len(), 2);
    }

    #[test]
    fn events_for_an_unlisted_block_list_the_blocks_once_a_while() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        let lists = || rex.params("session.list_blocks").len();
        // A closed block's late events list nothing.
        n.apply(Event::BlockClosed("block:gone".into(), None));
        for _ in 0..5 {
            n.apply(root("block:gone", "blocked"));
        }
        assert_eq!(lists(), 0);
        // An unknown block is looked for once, then left alone.
        for _ in 0..5 {
            n.apply(root("block:new", "blocked"));
        }
        assert_eq!(lists(), 1);
        // Once its time is up, it is looked for again.
        n.reread_after = Duration::ZERO;
        n.apply(root("block:x", "blocked"));
        n.apply(root("block:x", "blocked"));
        assert_eq!(lists(), 3);
        assert!(cases.log.borrow().is_empty());
    }

    /// Two blocked workers, `block:a` and `block:b`, on a fake server.
    fn two_blocked_workers(rex: &crate::rex::fake::Fake) {
        use serde_json::json;
        rex.on(
            "session.list_blocks",
            json!({"blocks": [
                {"block_id": "block:a", "label": "a", "placement": "detached"},
                {"block_id": "block:b", "label": "b", "placement": "detached"},
            ]}),
        );
        let blocked = json!({"records": [
            {"id": "meta", "app": "rexlead", "state": "idle", "msg": "{}"},
            {"app": "claude-code", "state": "blocked", "msg": "Allow push?"},
        ]});
        rex.on("block:a program_status", blocked.clone());
        rex.on("block:b program_status", blocked);
    }

    #[test]
    fn no_case_opens_once_the_watcher_is_stopping() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        two_blocked_workers(&rex);
        let streams = Streams::default();
        streams.kill_all();
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases).with_streams(&streams);
        n.refresh(true).unwrap();
        assert!(cases.log.borrow().is_empty());
    }

    /// [`FakeCases`] where the watcher stops while the first case opens.
    struct StopDuringOpen<'a> {
        cases: FakeCases,
        streams: &'a Streams,
    }

    impl Cases for StopDuringOpen<'_> {
        fn open(&self, worker: &str, msg: Option<&str>) -> Opened {
            // kill_all would wait for this open: it is still held.
            assert_eq!(self.streams.list().starting, 1);
            self.streams.list().stopping = true;
            self.cases.open(worker, msg)
        }

        fn withdraw(&self, id: &str) -> bool {
            self.cases.withdraw(id)
        }
    }

    #[test]
    fn a_case_that_opens_as_the_watcher_stops_is_withdrawn() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        two_blocked_workers(&rex);
        let streams = Streams::default();
        let cases = StopDuringOpen {
            cases: FakeCases::default(),
            streams: &streams,
        };
        let mut n = Notifier::new(away(), &rex, &cases).with_streams(&streams);
        // A slow open doesn't keep the withdraw waiting.
        n.slow = Duration::ZERO;
        n.refresh(true).unwrap();
        // Withdrawn before kill_all could return, and block:b never opens.
        assert_eq!(
            *cases.cases.log.borrow(),
            ["open bert/a: Allow push?", "withdraw case-1"]
        );
        assert_eq!(streams.list().starting, 0);
    }

    #[test]
    fn a_hung_case_open_holds_up_the_stop_only_until_it_times_out() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-cases-stop-hung");
        lock::make_dir(&dir).unwrap();
        let bin = dir.join("hung");
        sh_script(&bin, "exec sleep 30");
        let streams = Streams::default();
        // Long enough that only the timed-out open ends kill_all's wait.
        streams.list().stop_wait = Duration::from_secs(600);
        let follower = streams.clone();
        let notifier = std::thread::spawn(move || {
            let rex = Fake::default();
            two_blocked_workers(&rex);
            let cases = cases_for(bin, Duration::from_millis(500));
            let mut n = Notifier::new(away(), &rex, &cases).with_streams(&follower);
            n.refresh(true).unwrap();
        });
        // The first case is opening as the watcher stops.
        until(&streams, |list| list.starting == 1);
        let t = Instant::now();
        streams.kill_all();
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert_eq!(streams.list().starting, 0);
        notifier.join().unwrap();
    }

    /// What one watcher after another does with cases for `rex`'s workers,
    /// keeping its state in `path`: each connects, then `then` runs.
    fn restarted(
        path: &Path,
        rex: &crate::rex::fake::Fake,
        cases: &FakeCases,
        then: impl FnOnce(&mut Notifier),
    ) {
        let mut n = Notifier::new(away(), rex, cases).with_state(path.to_owned());
        n.reread_after = Duration::ZERO;
        let _ = n.refresh(true);
        then(&mut n);
    }

    /// Lets `n`'s waits run out.
    fn wait_is_over(n: &mut Notifier) {
        let earlier = |at: Instant| at.checked_sub(n.reread_after);
        for w in n.blocks.values_mut() {
            w.reopen_at = w.reopen_at.and_then(earlier);
        }
        for o in &mut n.owed {
            o.at = o.at.and_then(earlier);
        }
        n.paused = None;
    }

    #[test]
    fn a_failed_open_is_tried_again_while_the_worker_is_on_that_prompt() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        *cases.open.borrow_mut() = Some(Opened::Failed);
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        let opens = || cases.log.borrow().len();
        // Neither an event nor a reconnect tries it before the wait is over.
        n.apply(root("block:w", "blocked"));
        n.refresh(true).unwrap();
        n.reread_due();
        assert_eq!(opens(), 1);
        wait_is_over(&mut n);
        n.reread_due();
        n.reread_due();
        assert_eq!(opens(), 2);
        // It works, so that was the last one.
        *cases.open.borrow_mut() = None;
        wait_is_over(&mut n);
        n.reread_due();
        wait_is_over(&mut n);
        n.reread_due();
        assert_eq!(opens(), 3);
        // Another prompt doesn't wait for the last one's retry.
        n.apply(root("block:w", "working"));
        *cases.open.borrow_mut() = Some(Opened::Failed);
        n.apply(root("block:w", "blocked"));
        n.apply(root("block:w", "working"));
        n.apply(root("block:w", "blocked"));
        assert_eq!(opens(), 6);
        // Nor is one tried again once the worker moved on.
        n.apply(root("block:w", "working"));
        wait_is_over(&mut n);
        n.reread_due();
        assert_eq!(opens(), 6);
    }

    /// Rex removes `ids` of `block:w`.
    fn removed(ids: &[&str], why: Removal) -> Event {
        Event::StatusRemoved {
            block: "block:w".into(),
            ids: ids.iter().map(|id| (*id).into()).collect(),
            why,
        }
    }

    /// `block:w` has these records, by id and state, and no other.
    fn records(rex: &crate::rex::fake::Fake, records: &[(&str, &str)]) {
        let record = |(id, state): &(&str, &str)| {
            let app = if *id == "meta" {
                "rexlead"
            } else {
                "claude-code"
            };
            json!({"id": id, "app": app, "state": state, "msg": "Allow push?"})
        };
        let records: Vec<_> = records.iter().map(record).collect();
        rex.on("block:w program_status", json!({"records": records}));
    }

    /// `block:w` has as many records as Rex keeps, none of them its own.
    fn full(rex: &crate::rex::fake::Fake) {
        let ids: Vec<_> = (0..RECORDS).map(|i| format!("s{i}")).collect();
        let subs: Vec<_> = ids.iter().map(|id| (id.as_str(), "working")).collect();
        records(rex, &subs);
    }

    const OPENED: &str = "open bert/docs: Allow push?";

    #[test]
    fn an_evicted_record_holds_until_the_program_ends() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(removed(&["meta"], Removal::Evicted));
        // Read before the watcher hears that the next one went too.
        full(&rex);
        n.refresh(true).unwrap();
        n.apply(removed(&[""], Removal::Evicted));
        records(&rex, &[]);
        n.apply(removed(&["sub"], Removal::Cleared));
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), [OPENED]);
        n.apply(removed(&["sub"], Removal::Ended));
        assert_eq!(*cases.log.borrow(), [OPENED, "withdraw case-1"]);
    }

    #[test]
    fn an_evicted_record_holds_only_for_its_own_prompt() {
        use crate::rex::fake::Fake;
        for event in [root("block:w", "working"), removed(&[""], Removal::Cleared)] {
            let (rex, cases) = (Fake::default(), FakeCases::default());
            blocked_worker(&rex, "docs");
            let mut n = Notifier::new(away(), &rex, &cases);
            n.refresh(true).unwrap();
            n.apply(removed(&["meta", ""], Removal::Evicted));
            records(&rex, &[("sub", "working")]);
            n.apply(event);
            assert_eq!(*cases.log.borrow(), [OPENED, "withdraw case-1"]);
        }
    }

    #[test]
    fn a_worker_whose_mark_was_evicted_stays_one() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-evicted-mark");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        worker(&rex, "docs", "working");
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
        n.refresh(true).unwrap();
        n.apply(removed(&["meta"], Removal::Evicted));
        n.apply(root("block:w", "done"));
        n.apply(removed(&[""], Removal::Evicted));
        records(&rex, &[("sub", "done")]);
        n.refresh(true).unwrap();
        // Also for the next watcher.
        drop(n);
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path);
        n.refresh(true).unwrap();
        assert!(cases.log.borrow().is_empty());
        n.apply(root("block:w", "blocked"));
        assert_eq!(*cases.log.borrow(), [OPENED]);
    }

    /// `block:w` blocks on a prompt of the program `pid`.
    fn prompt_of(pid: u64) -> Event {
        let mut event = root("block:w", "blocked");
        if let Event::Status { record, .. } = &mut event {
            record.pid = Some(pid);
        }
        event
    }

    #[test]
    fn another_program_is_no_worker_once_the_mark_was_evicted() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-evicted-other");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        worker(&rex, "docs", "working");
        let start = || {
            let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
            n.refresh(true).unwrap();
            n
        };
        let mut n = start();
        n.apply(prompt_of(2));
        n.apply(removed(&["meta"], Removal::Evicted));
        n.apply(removed(&[""], Removal::Ended));
        let both = [OPENED, "withdraw case-1"];
        assert_eq!(*cases.log.borrow(), both);
        records(&rex, &[]);
        // Also for the next watcher.
        drop(n);
        let mut n = start();
        n.apply(prompt_of(9));
        assert_eq!(*cases.log.borrow(), both);
        // The worker was only suspended.
        n.apply(prompt_of(2));
        assert_eq!(cases.log.borrow().len(), 3);
    }

    #[test]
    fn a_block_with_many_records_is_not_a_worker_for_that() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        worker(&rex, "docs", "working");
        full(&rex);
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(prompt_of(2));
        n.apply(prompt_of(2));
        assert!(cases.log.borrow().is_empty());
    }

    #[test]
    fn a_mark_that_was_taken_back_stays_so_for_the_next_watcher() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-evicted-untagged");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
        n.refresh(true).unwrap();
        n.apply(removed(&[""], Removal::Evicted));
        n.apply(removed(&["meta"], Removal::Cleared));
        drop(n);
        records(&rex, &[("", "blocked")]);
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path);
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), [OPENED, "withdraw case-1"]);
    }

    #[test]
    fn a_mark_that_was_evicted_does_not_hold_a_prompt() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        // Evicted and set again, the root counts like any other.
        n.apply(removed(&["meta", ""], Removal::Evicted));
        n.apply(root("block:w", "blocked"));
        // It is taken back while the stream is down.
        records(&rex, &[("sub", "working")]);
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), [OPENED, "withdraw case-1"]);
    }

    #[test]
    fn a_full_set_of_records_shows_an_eviction_that_was_not_heard() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        full(&rex);
        n.refresh(true).unwrap();
        records(&rex, &[]);
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), [OPENED]);
    }

    #[test]
    fn an_evicted_prompt_whose_case_did_not_open_gets_one_from_the_next_watcher() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-evicted-unopened");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        *cases.open.borrow_mut() = Some(Opened::Failed);
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
        n.refresh(true).unwrap();
        n.apply(removed(&["meta", ""], Removal::Evicted));
        drop(n);
        records(&rex, &[("sub", "working")]);
        *cases.open.borrow_mut() = None;
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path);
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), [OPENED, OPENED]);
    }

    #[test]
    fn a_case_taken_over_holds_when_its_record_goes_before_the_first_read() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-evicted-unread");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        Notifier::new(away(), &rex, &cases)
            .with_state(path.clone())
            .refresh(true)
            .unwrap();
        rex.fail("block:w program_status");
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path);
        n.refresh(true).unwrap();
        n.apply(removed(&["meta", ""], Removal::Evicted));
        rex.heal();
        records(&rex, &[("sub", "working")]);
        n.blocks.get_mut("block:w").unwrap().retry_after = None;
        n.reread_due();
        assert_eq!(*cases.log.borrow(), [OPENED]);
    }

    #[test]
    fn a_pane_that_is_no_worker_is_none_for_the_next_watcher() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-evicted-no-worker");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        records(&rex, &[("", "blocked")]);
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
        n.refresh(true).unwrap();
        n.apply(removed(&[""], Removal::Evicted));
        drop(n);
        rex.fail("block:w program_status");
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path);
        n.refresh(true).unwrap();
        n.apply(root("block:w", "blocked"));
        assert!(cases.log.borrow().is_empty());
    }

    #[test]
    fn a_removal_counts_before_a_late_read() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(removed(&["meta", ""], Removal::Evicted));
        rex.fail("block:w program_status");
        n.refresh(true).unwrap();
        rex.heal();
        records(&rex, &[]);
        n.blocks.get_mut("block:w").unwrap().retry_after = None;
        n.apply(removed(&[""], Removal::Cleared));
        assert_eq!(*cases.log.borrow(), [OPENED, "withdraw case-1"]);
    }

    #[test]
    fn the_next_watcher_knows_of_an_evicted_record() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-evicted-restart");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
        n.refresh(true).unwrap();
        n.apply(removed(&["meta", ""], Removal::Evicted));
        records(&rex, &[("sub", "idle")]);
        for _ in 0..2 {
            drop(n);
            n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
            n.refresh(true).unwrap();
            assert_eq!(*cases.log.borrow(), [OPENED]);
        }
        n.apply(root("block:w", "working"));
        assert_eq!(*cases.log.borrow(), [OPENED, "withdraw case-1"]);
    }

    #[test]
    fn another_prompt_does_not_wait_for_the_last_ones_retry() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        *cases.open.borrow_mut() = Some(Opened::Failed);
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        *cases.open.borrow_mut() = None;
        n.apply(prompt("Allow rm?"));
        assert_eq!(
            *cases.log.borrow(),
            ["open bert/docs: Allow push?", "open bert/docs: Allow rm?"]
        );
    }

    /// `block:w` blocks on `msg`.
    fn prompt(msg: &str) -> Event {
        let mut event = root("block:w", "blocked");
        if let Event::Status { record, .. } = &mut event {
            record.msg = Some(msg.into());
        }
        event
    }

    #[test]
    fn a_slow_cases_gets_one_call_at_a_time() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        let ids = ["a", "b", "c", "d", "e"];
        let list = ids.map(|id| json!({"block_id": format!("block:{id}"), "label": id}));
        rex.on("session.list_blocks", json!({"blocks": list}));
        let blocked = json!({"records": [
            {"id": "meta", "app": "rexlead", "state": "idle", "msg": "{}"},
            {"app": "claude-code", "state": "blocked", "msg": "Allow push?"},
        ]});
        for id in ids {
            rex.on(&format!("block:{id} program_status"), blocked.clone());
        }
        let mut n = Notifier::new(away(), &rex, &cases);
        n.slow = Duration::ZERO;
        let calls = || cases.log.borrow().len();
        n.refresh(true).unwrap();
        assert_eq!(calls(), 1);
        // Events go on, and nothing is called before the pause is over.
        assert!(n.next_due() <= PAUSE);
        n.apply(root("block:a", "working"));
        n.apply(root("block:e", "working"));
        n.reread_due();
        assert_eq!(calls(), 1);
        // From now on all fail. Each gets its turn, and so does withdrawing.
        *cases.open.borrow_mut() = Some(Opened::Failed);
        cases.stuck.set(true);
        for turn in 2..=25 {
            // Two turns take as long as a failed call has to wait.
            for w in n.blocks.values_mut() {
                w.reopen_at = w
                    .reopen_at
                    .and_then(|at| at.checked_sub(Duration::from_secs(REREAD_SECS / 2)));
            }
            for o in &mut n.owed {
                o.at =
                    o.at.and_then(|at| at.checked_sub(Duration::from_secs(REREAD_SECS / 2)));
            }
            n.paused = None;
            n.reread_due();
            assert_eq!(calls(), turn);
        }
        let log = cases.log.borrow();
        let count = |what: &str| log.iter().filter(|l| l.contains(what)).count();
        for what in ["/b:", "/c:", "/d:", "withdraw"] {
            assert!(count(what) >= 3, "{what} in {log:?}");
        }
        assert_eq!(count("/e:"), usize::from(log[0].contains("/e:")));
    }

    #[test]
    fn short_calls_add_up_to_a_slow_cases() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        let mut n = Notifier::new(away(), &rex, &cases);
        let ago = |ms| Instant::now().checked_sub(Duration::from_millis(ms));
        assert!(!n.called(ago(600).unwrap()));
        assert!(n.called(ago(600).unwrap()));
        assert!(n.is_paused());
        // Left alone for a while since: it starts again from nothing.
        n.last_call = ago(5000);
        assert!(!n.called(ago(600).unwrap()));
    }

    #[test]
    fn withdraws_that_fail_take_turns() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        cases.stuck.set(true);
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.slow = Duration::ZERO;
        n.owed = ["case-1", "case-2", "case-3"]
            .map(|c| c.to_owned().into())
            .into();
        for _ in 0..6 {
            n.paused = None;
            n.withdraw_owed();
        }
        let turns = [1, 2, 3, 1, 2, 3].map(|c| format!("withdraw case-{c}"));
        assert_eq!(*cases.log.borrow(), turns);
    }

    #[test]
    fn a_quiet_follower_goes_on_after_the_pause() {
        let dir = lock::temp_dir("watch-follower-pause");
        lock::make_dir(&dir).unwrap();
        let cli = rex_script(
            &dir,
            r#"  events) exec sleep 60 ;;
  api) echo '{"blocks":[{"block_id":"block:a","label":"a","placement":"detached"},{"block_id":"block:b","label":"b","placement":"detached"}]}' ;;
  block) echo '{"records":[{"id":"meta","app":"rexlead","state":"idle","msg":"{}"},{"app":"claude-code","state":"blocked","msg":"Allow push?"}]}' ;;"#,
        );
        let streams = Streams::default();
        let _stop = StopOnDrop(streams.clone());
        let (cases_tx, cases) = mpsc::channel();
        let follower = streams.clone();
        std::thread::spawn(move || {
            let sent = SentCases(cases_tx);
            let mut notifier = Notifier::new(away(), &cli, &sent).with_streams(&follower);
            notifier.slow = Duration::ZERO;
            notifier.pause = Duration::from_millis(100);
            follow_remote_with(&follower, &cli, notifier, RETRY);
        });
        // Long before a failed read would be tried again.
        for _ in 0..2 {
            cases
                .recv_timeout(Duration::from_secs(REREAD_SECS / 2))
                .unwrap();
        }
    }

    #[test]
    fn a_prompt_that_came_and_went_in_a_pause_leaves_nothing_due() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        *cases.open.borrow_mut() = Some(Opened::Unknown);
        let mut n = Notifier::new(away(), &rex, &cases);
        n.slow = Duration::ZERO;
        n.refresh(true).unwrap();
        n.apply(prompt("Allow rm?"));
        assert!(n.next_due() <= PAUSE);
        n.apply(prompt("Allow push?"));
        assert!(n.next_due() > PAUSE);
        assert_eq!(cases.log.borrow().len(), 1);
    }

    #[test]
    fn a_failed_withdraw_is_tried_again_while_the_source_is_away() {
        /// Withdrawing fails once; the second time the watcher is stopped.
        struct Second(std::cell::Cell<bool>, Streams);
        impl Cases for Second {
            fn open(&self, _: &str, _: Option<&str>) -> Opened {
                Opened::Failed
            }
            fn withdraw(&self, _: &str) -> bool {
                if self.0.replace(true) {
                    self.1.kill_all();
                }
                false
            }
        }
        let dir = lock::temp_dir("watch-withdraw-away");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        std::fs::write(&path, r#"{"blocks": {}, "withdraw": ["case-1"]}"#).unwrap();
        let cli = crate::rex::Cli::with_bin(dir.join("missing"));
        let streams = Streams::default();
        let _stop = StopOnDrop(streams.clone());
        let (done_tx, done_rx) = mpsc::channel();
        let follower = streams.clone();
        std::thread::spawn(move || {
            let cases = Second(false.into(), follower.clone());
            let mut notifier = Notifier::new(away(), &cli, &cases).with_streams(&follower);
            notifier.reread_after = Duration::ZERO;
            let notifier = notifier.with_state(path);
            follow_remote_with(&follower, &cli, notifier, Duration::from_millis(1));
            let _ = done_tx.send(());
        });
        done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    #[test]
    fn an_open_that_may_have_worked_is_not_tried_again_for_that_prompt() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        *cases.open.borrow_mut() = Some(Opened::Unknown);
        let mut n = Notifier::new(away(), &rex, &cases);
        n.reread_after = Duration::ZERO;
        n.refresh(true).unwrap();
        n.reread_due();
        n.apply(root("block:w", "blocked"));
        n.refresh(true).unwrap();
        assert_eq!(cases.log.borrow().len(), 1);
        n.apply(root("block:w", "working"));
        n.apply(root("block:w", "blocked"));
        assert_eq!(cases.log.borrow().len(), 2);
    }

    #[test]
    fn a_failed_withdraw_is_tried_again_but_not_for_ever() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-withdraw-again");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        two_blocked_workers(&rex);
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
        n.refresh(true).unwrap();
        let calls = |id: &str| {
            let call = format!("withdraw {id}");
            cases.log.borrow().iter().filter(|c| **c == call).count()
        };
        cases.stuck.set(true);
        n.apply(root("block:a", "working"));
        n.reread_due();
        n.withdraw_owed();
        assert_eq!(calls("case-1"), 1);
        // Another case doesn't hurry it.
        n.apply(root("block:b", "working"));
        assert_eq!((calls("case-1"), calls("case-2")), (1, 1));
        for _ in 0..30 {
            wait_is_over(&mut n);
            n.reread_due();
        }
        let tries = WITHDRAW_TRIES as usize;
        assert_eq!((calls("case-1"), calls("case-2")), (tries, tries));
        assert_eq!(saved(&path).unwrap().owed, Vec::<String>::new());
        // The next watcher takes one over that still fails.
        cases.log.borrow_mut().clear();
        n.apply(root("block:a", "blocked"));
        n.apply(root("block:a", "working"));
        restarted(&path, &rex, &cases, |_| cases.stuck.set(false));
        assert_eq!(calls("case-1"), 2);
        restarted(&path, &rex, &cases, |_| {});
        restarted(&path, &rex, &cases, |_| {});
        assert_eq!(calls("case-1"), 3);
    }

    #[test]
    fn a_root_record_that_went_unheard_is_missed_at_the_next_read() {
        use crate::rex::fake::Fake;
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        let meta = json!({"id": "meta", "app": "rexlead", "state": "idle", "msg": "{}"});
        rex.on("block:w program_status", json!({"records": [meta]}));
        n.refresh(true).unwrap();
        assert_eq!(cases.log.borrow()[1..], ["withdraw case-1"]);
    }

    #[test]
    fn a_case_is_kept_across_a_restart_while_the_worker_is_blocked() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-state-kept");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        restarted(&path, &rex, &cases, |_| {});
        restarted(&path, &rex, &cases, |_| {});
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        // Its records can't be read at first: the case waits for them.
        rex.fail("block:w program_status");
        restarted(&path, &rex, &cases, |n| {
            assert_eq!(cases.log.borrow().len(), 1);
            rex.heal();
            n.reread_due();
            n.apply(root("block:w", "working"));
        });
        assert_eq!(cases.log.borrow()[1..], ["withdraw case-1"]);
        // Withdrawn once; its next prompt is a new case.
        restarted(&path, &rex, &cases, |_| {});
        assert_eq!(cases.log.borrow()[2..], ["open bert/docs: Allow push?"]);
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn a_case_is_withdrawn_after_a_restart_once_the_worker_moved_on_or_went() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        type Change = fn(&Fake);
        let gone: [(&str, Change); 4] = [
            ("working", |rex| worker(rex, "docs", "working")),
            // Closed.
            ("closed", |rex| {
                rex.on("session.list_blocks", json!({"blocks": []}));
            }),
            // Rex restarted: a plain shell, or Claude Code it resumed, which
            // has no meta record.
            ("shell", |rex| {
                rex.on("block:w program_status", json!({"records": []}));
            }),
            ("resumed", |rex| {
                rex.on(
                    "block:w program_status",
                    json!({"records": [{"app": "claude-code", "state": "blocked"}]}),
                );
            }),
        ];
        for (name, change) in gone {
            let dir = lock::temp_dir(&format!("watch-state-{name}"));
            lock::make_dir(&dir).unwrap();
            let path = dir.join("state.json");
            let (rex, cases) = (Fake::default(), FakeCases::default());
            blocked_worker(&rex, "docs");
            restarted(&path, &rex, &cases, |_| {});
            change(&rex);
            // The listing fails at first: that says nothing about the worker.
            rex.fail("session.list_blocks");
            restarted(&path, &rex, &cases, |n| {
                assert_eq!(cases.log.borrow().len(), 1, "{name}");
                rex.heal();
                n.reread_due();
            });
            restarted(&path, &rex, &cases, |_| {});
            assert_eq!(cases.log.borrow()[1..], ["withdraw case-1"], "{name}");
        }
    }

    #[test]
    fn a_saved_case_waits_until_its_worker_can_be_read() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-state-unread");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        restarted(&path, &rex, &cases, |_| {});
        rex.fail("block:w program_status");
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path);
        n.refresh(true).unwrap();
        // Unread, it isn't known for a worker: no event settles its case.
        n.apply(root("block:w", "blocked"));
        n.apply(sub("block:w"));
        n.apply(Event::StatusRemoved {
            block: "block:w".into(),
            ids: vec!["sub".into()],
            why: crate::events::Removal::Ended,
        });
        rex.heal();
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        n.apply(root("block:w", "working"));
        assert_eq!(cases.log.borrow()[1..], ["withdraw case-1"]);
    }

    /// [`FakeCases`] whose watcher is killed (by a panic) in the call that
    /// `dies` names, before or after it took effect.
    struct KilledIn<'a> {
        cases: &'a FakeCases,
        dies: &'a str,
        done: bool,
    }

    impl KilledIn<'_> {
        fn run<T>(&self, call: &str, act: impl FnOnce() -> T) -> T {
            assert!(self.dies != call || self.done, "killed");
            let out = act();
            assert!(self.dies != call, "killed");
            out
        }
    }

    impl Cases for KilledIn<'_> {
        fn open(&self, worker: &str, msg: Option<&str>) -> Opened {
            self.run("open", || self.cases.open(worker, msg))
        }

        fn withdraw(&self, id: &str) -> bool {
            self.run("withdraw", || self.cases.withdraw(id))
        }
    }

    #[test]
    fn a_watcher_killed_while_it_withdraws_a_case_leaves_the_next_one_right() {
        use crate::rex::fake::Fake;
        use std::panic::{AssertUnwindSafe, catch_unwind};
        for done in [false, true] {
            for then in ["blocked", "working"] {
                let dir = lock::temp_dir(&format!("watch-killed-{done}-{then}"));
                lock::make_dir(&dir).unwrap();
                let path = dir.join("state.json");
                let (rex, cases) = (Fake::default(), FakeCases::default());
                blocked_worker(&rex, "docs");
                let killed = KilledIn {
                    cases: &cases,
                    dies: "withdraw",
                    done,
                };
                let mut n = Notifier::new(away(), &rex, &killed).with_state(path.clone());
                n.refresh(true).unwrap();
                let died = catch_unwind(AssertUnwindSafe(|| n.apply(root("block:w", "working"))));
                assert!(died.is_err());
                worker(&rex, "docs", then);
                restarted(&path, &rex, &cases, |_| {});
                let log = cases.log.borrow();
                let mut want = vec!["open bert/docs: Allow push?"];
                want.extend(vec!["withdraw case-1"; 1 + usize::from(done)]);
                if then == "blocked" {
                    want.push("open bert/docs: Allow push?");
                }
                assert_eq!(*log, want, "{done} {then}");
                drop(log);
                // Nothing is left to withdraw.
                let len = cases.log.borrow().len();
                restarted(&path, &rex, &cases, |_| {});
                assert_eq!(cases.log.borrow().len(), len);
            }
        }
    }

    #[test]
    fn cases_left_to_withdraw_survive_a_watcher_killed_at_the_first() {
        use crate::rex::fake::Fake;
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let dir = lock::temp_dir("watch-killed-two");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        two_blocked_workers(&rex);
        restarted(&path, &rex, &cases, |_| {});
        rex.on("session.list_blocks", serde_json::json!({"blocks": []}));
        let killed = KilledIn {
            cases: &cases,
            dies: "withdraw",
            done: false,
        };
        let died = catch_unwind(AssertUnwindSafe(|| {
            let _ = Notifier::new(away(), &rex, &killed)
                .with_state(path.clone())
                .refresh(true);
        }));
        assert!(died.is_err());
        restarted(&path, &rex, &cases, |_| {});
        let mut log = cases.log.borrow()[2..].to_vec();
        log.sort();
        assert_eq!(log, ["withdraw case-1", "withdraw case-2"]);
    }

    #[test]
    fn another_prompt_while_no_watcher_ran_gets_a_new_case() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let dir = lock::temp_dir("watch-state-prompt");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        restarted(&path, &rex, &cases, |_| {});
        rex.on(
            "block:w program_status",
            json!({"records": [
                {"id": "meta", "app": "rexlead", "state": "idle", "msg": "{}"},
                {"app": "claude-code", "state": "blocked", "msg": "Allow deploy?"},
            ]}),
        );
        restarted(&path, &rex, &cases, |_| {});
        restarted(&path, &rex, &cases, |_| {});
        assert_eq!(
            *cases.log.borrow(),
            [
                "open bert/docs: Allow push?",
                "withdraw case-1",
                "open bert/docs: Allow deploy?"
            ]
        );
    }

    /// [`Cases`] that keeps what the state file held while a case opened.
    struct SeesState<'a>(&'a Path, std::cell::RefCell<Vec<Value>>);

    impl Cases for SeesState<'_> {
        fn open(&self, _: &str, _: Option<&str>) -> Opened {
            let text = std::fs::read(self.0).unwrap();
            self.1
                .borrow_mut()
                .push(serde_json::from_slice(&text).unwrap());
            match self.1.borrow().len() {
                1 => Opened::Unknown,
                _ => Opened::Case("case-2".into()),
            }
        }

        fn withdraw(&self, _: &str) -> bool {
            true
        }
    }

    #[test]
    fn a_case_being_opened_is_marked_until_it_has_an_id() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let dir = lock::temp_dir("watch-state-asking");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let saved = || -> Value { serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap() };
        let (rex, cases) = (Fake::default(), SeesState(&path, Default::default()));
        blocked_worker(&rex, "docs");
        let asking = json!({"blocks": {"block:w": {"session": "session:away", "msg": "Allow push?", "asking": "bert/docs"}}, "withdraw": []});
        // The first open gives no id, so the mark stays; the second does.
        for want in [
            &asking,
            &json!({"blocks": {"block:w": {"session": "session:away", "msg": "Allow push?", "case": "case-2"}}, "withdraw": []}),
        ] {
            let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
            n.refresh(true).unwrap();
            assert_eq!(cases.1.borrow().last(), Some(&asking));
            assert_eq!(&saved(), want);
        }
        // Withdrawn, it leaves no mark.
        blocked_worker(&rex, "docs");
        let mut n = Notifier::new(away(), &rex, &cases).with_state(path.clone());
        n.refresh(true).unwrap();
        n.apply(root("block:w", "working"));
        assert_eq!(saved(), json!({"blocks": {}, "withdraw": []}));
        // Nor does one opened and withdrawn by the same watcher.
        n.apply(root("block:w", "blocked"));
        n.apply(root("block:w", "working"));
        assert_eq!(saved(), json!({"blocks": {}, "withdraw": []}));
    }

    #[test]
    fn a_case_is_forgotten_when_its_worker_closes() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-state-closes");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        blocked_worker(&rex, "docs");
        restarted(&path, &rex, &cases, |n| {
            n.apply(Event::BlockClosed("block:w".into(), None));
        });
        assert_eq!(cases.log.borrow().len(), 2);
        rex.on("session.list_blocks", serde_json::json!({"blocks": []}));
        restarted(&path, &rex, &cases, |_| {});
        assert_eq!(cases.log.borrow().len(), 2);
    }

    #[test]
    fn a_case_is_withdrawn_when_its_session_is_gone() {
        let dir = lock::temp_dir("watch-state-session");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        std::fs::write(&path, r#"{"blocks":{"block:w":{"case":"case-7"}}}"#).unwrap();
        // How Rex answers for a session that was destroyed.
        let cli = rex_script(
            &dir,
            "  api) echo 'Error: failed: session session:away not found (status=404 code=session_not_found)' >&2; exit 1 ;;",
        );
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &cli, &cases).with_state(path);
        n.refresh(true).unwrap();
        assert_eq!(*cases.log.borrow(), ["withdraw case-7"]);
    }

    #[test]
    fn a_bad_state_file_is_a_start_with_no_memory() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-state-bad");
        lock::make_dir(&dir).unwrap();
        let path = dir.join("state.json");
        for text in [
            "",
            r#"{"blocks":{"block:w":{"ca"#,
            "null",
            "[]",
            r#"{"blocks":7}"#,
            r#"{"blocks":{"block:w":{"case":7}}}"#,
            r#"{"blocks":{"block:w":null}}"#,
        ] {
            std::fs::write(&path, text).unwrap();
            let (rex, cases) = (Fake::default(), FakeCases::default());
            blocked_worker(&rex, "docs");
            restarted(&path, &rex, &cases, |_| {});
            // And the next watcher has a good one again.
            restarted(&path, &rex, &cases, |_| {});
            assert_eq!(
                *cases.log.borrow(),
                ["open bert/docs: Allow push?"],
                "{text}"
            );
        }
    }

    #[test]
    fn a_state_file_that_cannot_be_written_stops_nothing() {
        use crate::rex::fake::Fake;
        let dir = lock::temp_dir("watch-state-unwritable");
        let (rex, cases) = (Fake::default(), FakeCases::default());
        two_blocked_workers(&rex);
        restarted(&dir.join("missing/state.json"), &rex, &cases, |n| {
            n.apply(root("block:a", "working"));
        });
        assert_eq!(
            *cases.log.borrow(),
            [
                "open bert/a: Allow push?",
                "open bert/b: Allow push?",
                "withdraw case-1"
            ]
        );
    }

    #[test]
    fn each_source_has_a_state_file_beside_the_lock() {
        let lock = Path::new("/run/x/watch-1.lock");
        let (a, b) = (away(), Source::parse("bert:session:other").unwrap());
        assert_eq!(state_path(lock, None), Path::new("/run/x/watch-1.json"));
        let paths = [None, Some(&a), Some(&b)].map(|s| state_path(lock, s));
        assert!(paths.iter().all(|p| p.parent() == lock.parent()));
        assert_ne!(paths[0], paths[1]);
        assert_ne!(paths[1], paths[2]);
        assert_ne!(
            paths[1],
            state_path(Path::new("/run/x/watch-2.lock"), Some(&a))
        );
    }

    #[test]
    fn a_block_untagged_since_it_was_read_is_no_longer_a_worker() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let rex = Fake::default();
        worker(&rex, "docs", "working");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        // Read afresh without its meta record, it is not a worker.
        rex.on(
            "block:w program_status",
            json!({"records": [{"app": "claude-code", "state": "blocked"}]}),
        );
        n.refresh(true).unwrap();
        n.apply(root("block:w", "blocked"));
        assert!(cases.log.borrow().is_empty());
    }

    #[test]
    fn removing_the_meta_record_unmarks_the_worker() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        worker(&rex, "docs", "working");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        n.apply(Event::StatusRemoved {
            block: "block:w".into(),
            ids: vec!["meta".into()],
            why: crate::events::Removal::Ended,
        });
        n.apply(root("block:w", "blocked"));
        assert!(cases.log.borrow().is_empty());
    }

    #[test]
    fn removing_the_root_record_withdraws_the_case() {
        use crate::rex::fake::Fake;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        let removed = |ids: &[&str]| Event::StatusRemoved {
            block: "block:w".into(),
            ids: ids.iter().map(|s| (*s).to_owned()).collect(),
            why: crate::events::Removal::Ended,
        };
        // Other records going doesn't unblock it; unknown blocks are ignored.
        n.apply(removed(&["sub"]));
        n.apply(Event::StatusRemoved {
            block: "block:x".into(),
            ids: vec![String::new()],
            why: crate::events::Removal::Ended,
        });
        n.apply(Event::ViewChanged);
        n.apply(Event::SessionLabel("away".into()));
        assert_eq!(*cases.log.borrow(), ["open bert/docs: Allow push?"]);
        n.apply(removed(&["sub", ""]));
        assert_eq!(cases.log.borrow()[1..], ["withdraw case-1"]);
        // Closed with no case open: nothing to withdraw.
        n.apply(Event::BlockClosed("block:w".into(), None));
        n.apply(Event::BlockClosed("block:x".into(), None));
        assert_eq!(cases.log.borrow().len(), 2);
    }

    #[test]
    fn a_block_gone_from_the_list_has_its_case_withdrawn() {
        use crate::rex::fake::Fake;
        use serde_json::json;
        let rex = Fake::default();
        blocked_worker(&rex, "docs");
        let cases = FakeCases::default();
        let mut n = Notifier::new(away(), &rex, &cases);
        n.refresh(true).unwrap();
        rex.on("session.list_blocks", json!({"blocks": []}));
        n.apply(Event::BlockChanged("block:w".into()));
        assert_eq!(
            *cases.log.borrow(),
            ["open bert/docs: Allow push?", "withdraw case-1"]
        );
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
            // A null id is the root; ids that aren't strings name nothing.
            (
                status(
                    "program_status_changed",
                    r#"{"id":null,"record":{"state":"blocked"}}"#,
                ),
                "float",
            ),
            (status("program_status_removed", r#"{"id":null}"#), "sink"),
            (
                status(
                    "program_status_changed",
                    r#"{"id":5,"record":{"state":"blocked"}}"#,
                ),
                "ignore",
            ),
            (
                status("program_status_changed", r#"{"id":5,"record":null}"#),
                "ignore",
            ),
            (status("program_status_removed", r#"{"id":5}"#), "ignore"),
            (
                status("program_status_removed", r#"{"ids":["a",3]}"#),
                "ignore",
            ),
            (
                status("program_status_removed", r#"{"id":5,"ids":[""]}"#),
                "sink",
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
            Some(Event::BlockClosed(..)) => "sink",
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
        let got = in_world(&format!(
            r#"
local out = {{}}
for _, line in ipairs(json.decode([==[{lines}]==])) do
  local e = json.decode(line).payload.event
  local ctx = {{ session_id = "s1", block_id = e.payload.block_id }}
  local name, ev = e.type, e.payload
  if name == "block_event" then name, ev = "terminal." .. e.payload.name, e.payload.payload end
  local function after(floated)
    fresh()
    watcher()
    block(ctx.block_id, "s1", "working")
    if floated then set(ctx.block_id, "blocked") end
    blocks[ctx.block_id].records = {{ type(ev.record) == "table" and ev.record or nil }}
    if name == "block_closed" then blocks[ctx.block_id] = nil end
    log = {{}}
    if handlers[name] then handlers[name](ctx, ev) end
    return table.concat(log, "|")
  end
  local action = "ignore"
  if after(false):find("floated") then action = "float"
  elseif after(true):find("sank") then action = "sink" end
  out[#out + 1] = action
end
"#
        ));
        assert_eq!(got.len(), cases.len());
        for ((line, want), got) in cases.iter().zip(&got) {
            assert_eq!(got, want, "{line}");
        }
    }

    /// Run `body` through `rex do -e` in the pretend Rex of
    /// testdata/watch-world.lua, where `watcher()` starts the real script,
    /// notifying with `cases`. Returns the strings it leaves in `out`.
    fn in_world(body: &str) -> Vec<String> {
        in_world_with(Notify::Cases, body)
    }

    fn in_world_with(notify: Notify, body: &str) -> Vec<String> {
        static RUNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = lock::temp_dir(&format!("watch-world-{n}"));
        lock::make_dir(&dir).unwrap();
        let lua = format!(
            "{}\nlocal function watcher()\n{}\nend\n{body}\nreal_print(\"OUT \" .. json.encode(out))",
            include_str!("../testdata/watch-world.lua"),
            script(notify)
        );
        let out = crate::rex::Cli::new()
            .command()
            .args(["do", "-e", &lua])
            .env(STATE_ENV, dir.join("state.json"))
            .env(LOCK_FD_ENV, "7")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}{stderr}");
        let line = stdout.lines().find_map(|l| l.strip_prefix("OUT "));
        serde_json::from_str(line.unwrap_or_else(|| panic!("no result in {stdout}{stderr}")))
            .unwrap()
    }

    /// Each scenario: a name, what happens, and what the watchers do. Every
    /// one starts with `fresh()`, and a scan runs at each `tick()`.
    const RESTARTS: &[(&str, &str, &str)] = &[
        (
            "blocked before the watcher starts",
            r#"block("a", "s1", "blocked", "p"); block("b", "s2", "blocked", "q"); block("c", "s1", "working")
               start(); set("a", "working"); where("a"); where("b")"#,
            "floated a: p|floated b: q|open a: p|open b: q|sank a|withdraw case-1|a is detached|b is placed",
        ),
        (
            "still blocked after a restart",
            r#"block("a", "s1", "working"); start(); set("a", "blocked", "p"); start(); set("a", "working"); where("a")"#,
            "floated a: p|open a: p|sank a|withdraw case-1|a is detached",
        ),
        (
            "moved on while no watcher ran",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); set("a", "working"); start(); where("a"); start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1|a is detached",
        ),
        (
            "closed while no watcher ran",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); close("a"); start(); start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "closed while the watcher runs",
            r#"block("a", "s1", "blocked", "p"); start(); close("a"); start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "moved to another session, then on",
            r#"block("a", "s1", "blocked", "p"); start(); transfer("a", "s2"); set("a", "blocked", "p"); set("a", "working"); where("a")"#,
            "floated a: p|open a: p|sank a|withdraw case-1|a is detached",
        ),
        (
            "moved to another session while no watcher ran",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); transfer("a", "s2"); start(); set("a", "working"); where("a")"#,
            "floated a: p|open a: p|sank a|withdraw case-1|a is detached",
        ),
        (
            "Rex restarted: the pane is a shell or a resumed program, and stays",
            r#"block("a", "s1", "blocked", "p"); block("b", "s1", "blocked", "q"); start(); kill()
               run = "run-2"; blocks.a.records = {}; blocks.b.records = { { state = "idle" } }; start()
               set("b", "working"); where("a"); where("b"); start()"#,
            "floated a: p|floated b: q|open a: p|open b: q|withdraw case-1|withdraw case-2|a is placed|b is placed",
        ),
        (
            "only what the watcher floated is hidden",
            r#"block("a", "s1", "blocked", "p"); blocks.a.placement = "placed"; start(); set("a", "working"); where("a")"#,
            "a is placed",
        ),
        (
            "hidden by the user, then another prompt while no watcher ran",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); blocks.a.placement = "detached"; set("a", "blocked", "q"); start(); where("a")"#,
            "floated a: p|open a: p|withdraw case-1|floated a: q|open a: q|a is placed",
        ),
        (
            "still floated, on another prompt since no watcher ran",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); set("a", "blocked", "q"); start(); where("a"); start()"#,
            "floated a: p|open a: p|withdraw case-1|open a: q|a is placed",
        ),
        (
            "a prompt without a message is still the same one",
            r#"block("a", "s1", "blocked"); start(); start(); set("a", "working")"#,
            "floated a: |open a: Blocked with no message.|sank a|withdraw case-1",
        ),
        (
            "an empty message is no message",
            r#"block("a", "s1", "blocked"); start(); blocks.a.records[2].msg = ""; start()"#,
            "floated a: |open a: Blocked with no message.",
        ),
        (
            "no window to float in, then one",
            r#"block("a", "s1", "working"); window("s1", false); start(); set("a", "blocked", "p"); window("s2", true); where("a")
               window("s1", true); where("a"); set("a", "working"); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|a is detached\
             |floated a: p|a is placed|sank a|withdraw case-1|a is detached",
        ),
        (
            "no window to float in, over a restart",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); start(); no_window.s1 = nil; start(); where("a"); start()"#,
            "log: a is blocked, and floats once its session has a window\
             |log: a is blocked, and floats once its session has a window|open a: p|floated a: p|a is placed",
        ),
        (
            "moved on before there was a window",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); set("a", "working"); window("s1", true); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|withdraw case-1|a is detached",
        ),
        (
            "placed by hand once there was a window, so not hidden",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); no_window.s1 = nil; blocks.a.placement = "placed"
               window("s1", true); start(); set("a", "working"); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|withdraw case-1|a is placed",
        ),
        (
            "a window comes, but the pane can't be moved into it at once",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); broken = { ["move a"] = true }; window("s1", true)
               broken = {}; tick(); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|log: looking again in 30 s: move a broke|floated a: p|a is placed",
        ),
        (
            "one that couldn't be moved and was then placed by hand stays as it was placed",
            r#"block("a", "s1", "blocked", "p"); broken = { ["move a"] = true }; start(); kill(); broken = {}
               blocks.a.placement, blocks.a.layer = "placed", "tiled"; start(); note(blocks.a.layer)"#,
            "log: looking again in 30 s: move a broke|open a: p|tiled",
        ),
        (
            "a window comes before it is known whether the worker moved on",
            r#"block("a", "s1", "working"); write_state('{"run":"run-1","blocks":{"a":{"session":"s1","msg":"p","unseen":true}}}')
               broken = { ["target.resolve"] = true }; start(); window("s1", true); broken = {}; tick(); where("a")"#,
            "log: looking again in 30 s: target.resolve broke|a is detached",
        ),
        (
            "moved, but Rex didn't say so in time",
            r#"block("a", "s1", "blocked", "p"); broken = { ["reply to move a"] = true, after_move = true }; start(); broken = {}; tick()
               note(blocks.a.layer); set("a", "working"); where("a")"#,
            "log: looking again in 30 s: reply to move a broke|open a: p|floating|sank a|withdraw case-1|a is detached",
        ),
        (
            "a failed open is tried again, at the scan's pace, until it works",
            r#"block("a", "s1", "blocked", "p"); block("b", "s1", "working"); broken = { cases = true }; start()
               set("b", "blocked", "q"); set("b", "working"); tick(); broken = {}; tick(); tick()"#,
            "floated a: p|open a: p|log: cases open failed for a, trying again within 30 s: cases broke|floated b: q|open b: q|log: cases open failed for b, trying again within 30 s: cases broke|sank b\
             |open a: p|log: cases open failed for a, trying again within 30 s: cases broke|open a: p",
        ),
        (
            "a failed open is not tried again once the worker moved on",
            r#"block("a", "s1", "blocked", "p"); broken = { cases = true }; start(); set("a", "working"); broken = {}; tick(); start()"#,
            "floated a: p|open a: p|log: cases open failed for a, trying again within 30 s: cases broke|sank a",
        ),
        (
            "nor is one that may have worked",
            r#"for i, r in ipairs{ { ok = false, code = -1, stderr = "", timed_out = true }, { ok = true, code = 0, stdout = "?", stderr = "" },
                 { ok = false, code = 1, stderr = "it may or may not have been stored" } } do
                 fresh(); write_state('{"run":"run-1","blocks":{}}'); block("a", "s1", "blocked", "p" .. i)
                 broken = { cases = r, ["list s2"] = true }; start(); broken = { cases = true }; tick()
                 kept = kept or {}; for _, l in ipairs(log) do kept[#kept + 1] = l end
               end; log, kept = kept, nil"#,
            "log: looking again in 30 s: list s2 broke|floated a: p1|open a: p1|log: cases open gave no id, so a case may be open for a: timed out\
             |log: looking again in 30 s: list s2 broke|floated a: p2|open a: p2|log: cases open gave no id, so a case may be open for a: \
             |log: looking again in 30 s: list s2 broke|floated a: p3|open a: p3|log: cases open gave no id, so a case may be open for a: it may or may not have been stored",
        ),
        (
            "a failed withdraw is tried again, also by the next watcher",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { withdraw = { ok = false, code = 1, stderr = "locked" } }
               set("a", "working"); block("b", "s1", "blocked", "q"); set("b", "blocked", "q"); start(); broken = {}; tick(); tick(); start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1|log: cases withdraw failed for case-1, trying again within 30 s: locked\
             |floated b: q|open b: q|withdraw case-1|log: cases withdraw failed for case-1, trying again within 30 s: locked|withdraw case-1",
        ),
        (
            "an evicted record still holds, whatever becomes of the others",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a"); blocks.a.records = {}; remove("a", { "sub" }, "clear"); tick(); tick(); where("a")
               set("a", "working")"#,
            "floated a: p|open a: p|a is placed|sank a|withdraw case-1",
        ),
        (
            "until its program ends",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a"); blocks.a.records = {}; remove("a", { "sub" }, "foreground")
               set("a", "blocked", "p"); evict("a"); blocks.a.records = {}; remove("a", { "sub" }, "child_exited")"#,
            "floated a: p|open a: p|sank a|withdraw case-1|floated a: p|open a: p|sank a|withdraw case-2",
        ),
        (
            "the next watcher knows of an evicted record",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a"); start(); start(); where("a"); set("a", "working")"#,
            "floated a: p|open a: p|a is placed|sank a|withdraw case-1",
        ),
        (
            "one that was evicted once is not held for a later prompt that is over",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a"); set("a", "blocked", "p"); start(); blocks.a.records = {}; remove("a", { "" }, "clear")"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "nor after an event that came before it was evicted again",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a")
               run_handler(handlers["terminal.program_status_changed"], { session_id = "s1", block_id = "a" }, { record = { state = "working" } }); evict("a")"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "nor after a watcher saw it set again",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a"); blocks.a.records = { { state = "blocked", msg = "p" } }; start()
               blocks.a.records = {}; remove("a", { "" }, "clear")"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "nor by a watcher that starts after it was set again and removed",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a"); set("a", "blocked", "p"); kill(); blocks.a.records = {}; start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "nor is one lost that goes before Rex says which run it is in",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["server.status"] = true }; start(); evict("a"); broken = {}; tick(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: server.status broke|a is placed",
        ),
        (
            "nor by one that heard of that before Rex said which run it is in",
            r#"block("a", "s1", "blocked", "p"); start(); evict("a"); broken = { ["server.status"] = true }; start()
               run_handler(handlers["terminal.program_status_changed"], { session_id = "s1", block_id = "a" }, { record = { state = "working" } })
               blocks.a.records = {}; broken = {}; tick()"#,
            "floated a: p|open a: p|log: looking again in 30 s: server.status broke|sank a|withdraw case-1",
        ),
        (
            "nor after it was set again before the watcher heard",
            r#"block("a", "s1", "blocked", "p"); start(); remove("a", { "" }, "evicted"); kill(); blocks.a.records = {}; start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "one that went while no watcher ran shows by how many are left",
            r#"block("a", "s1", "blocked", "p"); start(); kill()
               local subs = {}; for i = 1, 64 do subs[i] = { id = "s" .. i, state = "working" } end; blocks.a.records = subs
               start(); where("a"); blocks.a.records = {}; tick(); where("a")"#,
            "floated a: p|open a: p|a is placed|a is placed",
        ),
        (
            "one that failed to withdraw is kept while another is withdrawn",
            r#"block("a", "s1", "blocked", "p"); block("b", "s1", "blocked", "q"); start(); broken = { withdraw = { ok = false, code = 1, stderr = "locked" } }
               set("a", "working"); broken = {}; set("b", "working"); tick()"#,
            "floated a: p|floated b: q|open a: p|open b: q|sank a|withdraw case-1|log: cases withdraw failed for case-1, trying again within 30 s: locked\
             |sank b|withdraw case-2|withdraw case-1",
        ),
        (
            "a case that is past withdrawing is let go",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { withdraw = { ok = false, code = 3, stderr = "answered" } }
               set("a", "working"); tick(); start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "a failed open, then straight on to another prompt",
            r#"block("a", "s1", "blocked", "p"); broken = { cases = true }; start(); set("a", "blocked", "q"); broken = {}; tick()
               set("a", "blocked", "r"); set("a", "working")"#,
            "floated a: p|open a: p|log: cases open failed for a, trying again within 30 s: cases broke|open a: q|log: cases open failed for a, trying again within 30 s: cases broke|open a: q|sank a|withdraw case-1",
        ),
        (
            "old events don't bring back a prompt that is over, nor ask for a case again",
            r#"block("a", "s1", "blocked", "r"); broken = { cases = { ok = false, code = -1, timed_out = true, stderr = "" } }; start(); broken = {}
               local changed, ctx = handlers["terminal.program_status_changed"], { session_id = "s1", block_id = "a" }
               run_handler(changed, ctx, { record = { state = "blocked", msg = "p" } }); run_handler(changed, ctx, { record = { state = "working" } })
               run_handler(changed, ctx, { record = { state = "blocked", msg = "r" } }); start()"#,
            "floated a: r|open a: r|log: cases open gave no id, so a case may be open for a: timed out|log: a case opened earlier for a may still be open|open a: r",
        ),
        (
            "nor do they float a worker that has moved on",
            r#"block("a", "s1", "working"); start()
               run_handler(handlers["terminal.program_status_changed"], { session_id = "s1", block_id = "a" }, { record = { state = "blocked", msg = "p" } })
               where("a")"#,
            "a is detached",
        ),
        (
            "a prompt that can't be confirmed is floated later",
            r#"block("a", "s1", "working"); start(); broken = { ["status a"] = true }; set("a", "blocked", "p"); broken = {}; tick()"#,
            "log: looking again in 30 s: status a broke|floated a: p|open a: p",
        ),
        (
            "nor do they on a worker that floated on an event",
            r#"block("a", "s1", "working"); start(); set("a", "blocked", "p"); block("b", "s1", "working"); broken = { cases = true }; set("b", "blocked", "p")
               run_handler(handlers["terminal.program_status_changed"], { session_id = "s1", block_id = "b" }, { record = { state = "working" } })
               broken = {}; tick(); where("b")"#,
            "floated a: p|open a: p|floated b: p|open b: p|log: cases open failed for b, trying again within 30 s: cases broke|open b: p|b is placed",
        ),
        (
            "each failure is logged, also when a call to Rex keeps failing",
            r#"block("a", "s1", "blocked", "p"); block("b", "s1", "blocked", "q"); broken = { cases = true, ["list s2"] = true }; start()"#,
            "log: looking again in 30 s: list s2 broke|floated a: p|floated b: q|open a: p|log: cases open failed for a, trying again within 30 s: cases broke\
             |open b: q|log: cases open failed for b, trying again within 30 s: cases broke",
        ),
        (
            "an open that may have worked, then straight on to another prompt",
            r#"block("a", "s1", "blocked", "p"); broken = { cases = { ok = false, code = 1, timed_out = true, stderr = "" } }
               start(); broken = {}; set("a", "blocked", "p"); set("a", "blocked", "q")"#,
            "floated a: p|open a: p|log: cases open gave no id, so a case may be open for a: timed out|open a: q",
        ),
        (
            "another prompt before the last watcher's float is checked",
            r#"block("a", "s1", "blocked", "p"); write_state('{"run":"run-1","blocks":{"a":{"msg":"p"}}}'); broken = { ["target.resolve"] = true }
               start(); set("a", "blocked", "q"); broken = {}; tick()"#,
            "log: looking again in 30 s: target.resolve broke|floated a: q|open a: q",
        ),
        (
            "events from before a float are not taken for news",
            r#"block("a", "s1", "blocked", "p"); block("b", "s1", "idle"); meanwhile = { function()
                 blocks.b.records = { { state = "blocked", msg = "q" } }
               end }; start(); tick()
               local changed, ctx = handlers["terminal.program_status_changed"], { session_id = "s1", block_id = "b" }
               run_handler(changed, ctx, { record = { state = "working" } }); run_handler(changed, ctx, { record = { state = "blocked", msg = "q" } })
               where("b"); set("b", "working")"#,
            "floated a: p|open a: p|floated b: q|open b: q|b is placed|sank b|withdraw case-2",
        ),
        (
            "an open that was killed may have worked too",
            r#"block("a", "s1", "blocked", "p"); broken = { cases = { ok = false, code = -1, signal = 9, stderr = "" } }; start(); tick()"#,
            "floated a: p|open a: p|log: cases open gave no id, so a case may be open for a: ",
        ),
        (
            "moved on, but Rex can't say whether that is old news",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["status a"] = true }; set("a", "working"); where("a")
               broken = {}; tick(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: status a broke|a is placed|sank a|withdraw case-1|a is detached",
        ),
        (
            "on to another prompt before the news of the first one's end is read",
            r#"block("a", "s1", "blocked", "p"); start(); blocks.a.records = { { state = "blocked", msg = "q" } }
               run_handler(handlers["terminal.program_status_changed"], { session_id = "s1", block_id = "a" }, { record = { state = "working" } })
               set("a", "blocked", "q")"#,
            "floated a: p|open a: p|sank a|withdraw case-1|floated a: q|open a: q",
        ),
        (
            "a slow withdraw doesn't hold up the case of the next prompt",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); set("a", "blocked", "q")
               meanwhile = { function() note(open_cases["case-2"] or "nobody was told") end }; start(); tick()"#,
            "floated a: p|open a: p|open a: q|q|withdraw case-1",
        ),
        (
            "others float while cases is slow, and get their cases",
            r#"block("a", "s1", "working"); block("b", "s2", "working"); block("c", "s2", "working"); start()
               meanwhile = { function() blocks.b.records = { { state = "blocked", msg = "q" } } end, function() where("b") end }
               set("a", "blocked", "p"); set("b", "blocked", "q"); tick()
               meanwhile = { function() blocks.c.records = { { state = "blocked", msg = "r" } } end, function() where("c") end }
               set("a", "working"); tick()"#,
            "floated a: p|open a: p|floated b: q|b is placed|open b: q|sank a|withdraw case-1|floated c: r|c is placed|open c: r",
        ),
        (
            "messages and names that start with a dash",
            r#"block("-v", "s1", "blocked", "--help"); start()"#,
            "floated -v: --help|open -v: --help",
        ),
        (
            "placed by hand while no watcher ran, then hidden by hand",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); kill(); blocks.a.placement = "placed"; no_window.s1 = nil
               start(); blocks.a.placement = "detached"; window("s1", true); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|a is detached",
        ),
        (
            "placed by hand while no watcher ran, so not hidden",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); kill(); blocks.a.placement = "placed"; no_window.s1 = nil
               start(); set("a", "working"); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|withdraw case-1|a is placed",
        ),
        (
            "not known to be in view when the watcher was killed, then placed by hand",
            r#"block("a", "s1", "blocked", "p"); write_state('{"run":"run-1","blocks":{"a":{"msg":"p","case":"case-9","moving":true}}}')
               broken = { ["describe a"] = true }; start(); kill(); broken = {}; blocks.a.placement, blocks.a.layer = "placed", "tiled"
               start(); note(blocks.a.layer); set("a", "working"); where("a")"#,
            "log: looking again in 30 s: describe a broke|tiled|withdraw case-9|a is placed",
        ),
        (
            "moved to another session, which then gets a window",
            r#"block("a", "s1", "blocked", "p"); no_window.s1, no_window.s2 = true, true; start(); transfer("a", "s2")
               window("s1", true); where("a"); window("s2", true); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|a is detached|floated a: p|a is placed",
        ),
        (
            "placed and hidden by hand, then on another prompt while no watcher ran",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); blocks.a.placement = "placed"; window("s1", true)
               kill(); blocks.a.placement = "detached"; start(); where("a"); kill(); set("a", "blocked", "q"); start(); set("a", "working"); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|a is detached\
             |withdraw case-1|floated a: q|open a: q|sank a|withdraw case-2|a is detached",
        ),
        (
            "placed by hand before it could float, then hidden by hand",
            r#"block("a", "s1", "blocked", "p"); no_window.s1 = true; start(); blocks.a.placement = "placed"; window("s1", true)
               start(); blocks.a.placement = "detached"; window("s1", true); start(); where("a"); blocks.a.placement = "placed"
               set("a", "working"); where("a")"#,
            "log: a is blocked, and floats once its session has a window|open a: p|a is detached|withdraw case-1|a is placed",
        ),
        (
            "closed, with no other watcher after that",
            r#"block("a", "s1", "blocked", "p"); start(); close("a")"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "its record removed while the watcher runs",
            r#"block("a", "s1", "blocked", "p"); start(); blocks.a.records = {}
               run_handler(handlers["terminal.program_status_removed"], { session_id = "s1", block_id = "a" }, { ids = { "" } })"#,
            "floated a: p|open a: p|sank a|withdraw case-1",
        ),
        (
            "another prompt on a hidden pane is floated later if it can't be now",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); blocks.a.placement = "detached"; set("a", "blocked", "q")
               broken = { ["move a"] = true }; start(); broken = {}; tick(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: move a broke|withdraw case-1|floated a: q|open a: q|a is placed",
        ),
        (
            "a pane that couldn't be moved and was then placed by hand is left there",
            r#"block("a", "s1", "blocked", "p"); broken = { ["move a"] = true }; start(); tick(); kill(); broken = {}
               blocks.a.placement = "placed"; set("a", "working"); start(); where("a")"#,
            "log: looking again in 30 s: move a broke|log: looking again in 30 s: move a broke|open a: p|withdraw case-1|a is placed",
        ),
        (
            "nor is one that was being moved, and then couldn't be read",
            r#"block("a", "s1", "blocked", "p"); write_state('{"run":"run-1","blocks":{"a":{"msg":"p","moving":true}}}')
               broken = { ["describe a"] = true }; start(); kill(); broken = {}
               blocks.a.placement = "placed"; set("a", "working"); start(); where("a")"#,
            "log: looking again in 30 s: describe a broke|open a: p|withdraw case-1|a is placed",
        ),
        (
            "a worker that couldn't be hidden and blocked again gets one new case",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["detach a"] = true }; set("a", "working"); broken = {}
               set("a", "blocked", "p"); tick(); start(); start(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: detach a broke|withdraw case-1|open a: p|a is placed",
        ),
        (
            "one that was being moved is as any other after that",
            r#"block("a", "s1", "blocked", "p"); blocks.a.placement = "placed"
               write_state('{"run":"run-1","blocks":{"a":{"msg":"p","moving":true}}}'); start()
               blocks.a.placement = "detached"; start(); where("a")"#,
            "open a: p|a is detached",
        ),
        (
            "a float the user hid stays hidden",
            r#"block("a", "s1", "blocked", "p"); start(); blocks.a.placement = "detached"; start(); where("a")"#,
            "floated a: p|open a: p|a is detached",
        ),
        (
            "calls that fail skip only their own worker, and are made again",
            r#"block("a", "s1", "blocked", "p"); block("b", "s1", "blocked", "q"); block("c", "s2", "blocked", "r")
               broken = { ["status a"] = true, ["list s2"] = true }; start(); broken = {}; tick(); tick()"#,
            "floated b: q|open b: q|log: looking again in 30 s: status a broke|floated a: p|floated c: r|open a: p|open c: r",
        ),
        (
            "a float that fails at describe a is tried again",
            r#"block("a", "s1", "blocked", "p"); broken = { ["describe a"] = true }; start(); broken = {}; tick(); tick()"#,
            "log: looking again in 30 s: describe a broke|floated a: p|open a: p",
        ),
        (
            "a float that fails at view is tried again",
            r#"block("a", "s1", "blocked", "p"); broken = { ["view"] = true }; start(); broken = {}; tick(); tick()"#,
            "log: looking again in 30 s: view broke|floated a: p|open a: p",
        ),
        (
            "a float that fails at move a is tried again",
            r#"block("a", "s1", "blocked", "p"); broken = { ["move a"] = true }; start(); broken = {}; tick(); tick()"#,
            "log: looking again in 30 s: move a broke|floated a: p|open a: p",
        ),
        (
            "a prompt that comes while Rex fails is floated later",
            r#"block("a", "s1", "working"); start(); broken = { view = true }; set("a", "blocked", "p"); broken = {}; tick()"#,
            "log: looking again in 30 s: view broke|floated a: p|open a: p",
        ),
        (
            "a move whose reply is lost is still the watcher's",
            r#"block("a", "s1", "blocked", "p"); broken = { ["reply to move a"] = true }; start(); broken = {}; set("a", "working"); where("a")"#,
            "floated a: p|open a: p|sank a|withdraw case-1|a is detached",
        ),
        (
            "a worker that can't be hidden is hidden later",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["detach a"] = true }; set("a", "working"); where("a")
               broken = {}; tick(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: detach a broke|a is placed|sank a|withdraw case-1|a is detached",
        ),
        (
            "a worker that can't be hidden and blocks again gets a new case",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["detach a"] = true }; set("a", "working")
               broken = {}; set("a", "blocked", "q"); tick(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: detach a broke|withdraw case-1|open a: q|a is placed",
        ),
        (
            "moved to another session while Rex can't say where to",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["target.resolve"] = true }; transfer("a", "s2")
               broken = {}; tick(); set("a", "working"); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: target.resolve broke|sank a|withdraw case-1|a is detached",
        ),
        (
            "closed while Rex can't say so",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["target.resolve"] = true }; close("a"); broken = {}; tick()"#,
            "floated a: p|open a: p|log: looking again in 30 s: target.resolve broke|sank a|withdraw case-1",
        ),
        (
            "a start that can't tell whether Rex restarted keeps what is saved",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { ["server.status"] = true }; start(); start()
               broken = {}; tick(); set("a", "working"); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: server.status broke|log: looking again in 30 s: server.status broke|sank a|withdraw case-1|a is detached",
        ),
        (
            "nor does it hide a pane, or hold up another worker",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); run = "run-2"; block("b", "s1", "blocked", "q")
               broken = { ["server.status"] = true }; start(); set("a", "working"); where("a"); blocks.a.placement = "detached"; set("a", "blocked", "r")
               broken = {}; tick(); start()"#,
            "floated a: p|open a: p|log: looking again in 30 s: server.status broke|floated b: q|open b: q|a is placed|withdraw case-1|floated a: r|open a: r",
        ),
        (
            "nor does it float again what the user hid",
            r#"block("a", "s1", "blocked", "p"); start(); blocks.a.placement = "detached"
               broken = { ["server.status"] = true }; start(); set("a", "blocked", "p"); where("a"); broken = {}; tick(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: server.status broke|a is detached|a is detached",
        ),
        (
            "nor does it lose what is saved, though killed before it could tell",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); block("b", "s1", "blocked", "q")
               broken = { ["server.status"] = true }; start(); broken = {}; start(); set("a", "working"); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: server.status broke|floated b: q|open b: q|sank a|withdraw case-1|a is detached",
        ),
        (
            "killed while a case opens",
            r#"block("a", "s1", "blocked", "p"); start(); fresh(); block("a", "s1", "blocked", "p"); blocks.a.placement = "placed"
               write_state('{"run":"run-1","blocks":{"a":{"msg":"p","asking":"a"}}}'); start(); start()"#,
            "log: a case opened earlier for a may still be open|open a: p",
        ),
        (
            "a full disk keeps the last good state file",
            r#"block("a", "s1", "blocked", "p"); start(); broken = { close = true }; set("a", "working"); broken = {}; start()"#,
            "floated a: p|open a: p|sank a|withdraw case-1|log: can't write the state file: disk full|log: can't write the state file: disk full|log: can't write the state file: disk full|sank a|withdraw case-1",
        ),
        (
            "a worker that can't be read is read again",
            r#"block("a", "s1", "blocked", "p"); broken = { ["status a"] = true }; start(); broken = {}; tick(); tick()"#,
            "log: looking again in 30 s: status a broke|floated a: p|open a: p",
        ),
        (
            "a saved float without a case gets one once it is checked",
            r#"block("a", "s1", "blocked", "p"); broken = { cases = true }; start()
               broken = { ["target.resolve"] = true }; start(); broken = {}; tick(); set("a", "working")"#,
            "floated a: p|open a: p|log: cases open failed for a, trying again within 30 s: cases broke|log: looking again in 30 s: target.resolve broke|open a: p|sank a|withdraw case-1",
        ),
        (
            "a saved float whose check fails is kept until it can be checked",
            r#"block("a", "s1", "blocked", "p"); start(); kill(); set("a", "working")
               broken = { ["target.resolve"] = true }; start(); broken = { ["status a"] = true }; tick(); where("a"); broken = {}; tick(); where("a")"#,
            "floated a: p|open a: p|log: looking again in 30 s: target.resolve broke|log: looking again in 30 s: status a broke|a is placed|sank a|withdraw case-1|a is detached",
        ),
        (
            "a case that doesn't open holds up nobody, and is asked for again",
            r#"block("a", "s1", "blocked", "p"); block("b", "s1", "blocked", "q"); broken = { cases = true, ["list s2"] = true }
               start(); tick(); where("a"); where("b")"#,
            "floated a: p|floated b: q|log: looking again in 30 s: list s2 broke|log: looking again in 30 s: list s2 broke|a is placed|b is placed\
             |open a: p|log: cases open failed for a, trying again within 30 s: cases broke|open b: q|log: cases open failed for b, trying again within 30 s: cases broke|open a: p|log: cases open failed for a, trying again within 30 s: cases broke|open b: q|log: cases open failed for b, trying again within 30 s: cases broke",
        ),
    ];

    #[test]
    #[ignore = "needs rex and a running Rex server: cargo test -- --ignored"]
    fn the_lua_watcher_picks_up_where_the_last_one_left_off() {
        use std::fmt::Write;
        let mut body =
            "local out = {}\nlocal function start() kill(); watcher(); tick() end\n".to_owned();
        for (_, steps, _) in RESTARTS {
            // A valid empty file: only the first start would log it missing.
            let _ = writeln!(
                body,
                "fresh() write_state('{{\"run\":\"run-1\",\"blocks\":{{}}}}')\n{steps}\nout[#out + 1] = table.concat(log, '|')"
            );
        }
        let mut wrong = String::new();
        for ((name, _, want), got) in RESTARTS.iter().zip(in_world(&body)) {
            // Each table's blocks come in any order, so its cases do too.
            if sorted(&got) != sorted(want) {
                let _ = writeln!(wrong, "{name}\n   got {got}\n  want {want}");
            }
        }
        assert!(wrong.is_empty(), "{wrong}");
    }

    #[test]
    #[ignore = "needs rex and a running Rex server: cargo test -- --ignored"]
    fn a_lua_watcher_without_cases_leaves_the_next_one_right() {
        let body = r#"
local out, n = {}, 0
local function start() kill(); watcher(); tick() end
-- Floated by an event, by a scan, and by the last watcher as it was killed.
for name, begin in pairs{
  event = function() block("a", "s1", "working"); start(); set("a", "blocked", "p") end,
  scan = function() block("a", "s1", "blocked", "p"); start() end,
  killed = function()
    block("a", "s1", "blocked", "p")
    blocks.a.placement = "placed"
    write_state('{"run":"run-1","blocks":{"a":{"msg":"p","moving":true}}}')
    start()
  end,
} do
  fresh(); begin(); where("a")
  blocks.a.placement = "detached"
  start(); where("a"); set("a", "blocked", "p"); where("a")
  for _, line in ipairs(log) do
    if line:find("^a is") then out[#out + 1] = name .. ": " .. line end
    if line:find("case") then out[#out + 1] = name .. ": " .. line end
  end
end
table.sort(out)
"#;
        let got = in_world_with(Notify::None, body).join("|");
        let want = ["event", "killed", "scan"]
            .map(|n| format!("{n}: a is detached|{n}: a is detached|{n}: a is placed"));
        assert_eq!(got, want.join("|"));
    }

    #[test]
    #[ignore = "needs rex and a running Rex server: cargo test -- --ignored"]
    fn the_lua_watcher_gives_up_on_a_case_that_never_goes() {
        let body = r#"
fresh() block("a", "s1", "blocked", "p") watcher() tick()
broken = { withdraw = { ok = false, code = 1, stderr = "no case" } }
set("a", "working")
for _ = 1, 40 do tick() end
local n, last = 0, log[#log]
for _, line in ipairs(log) do if line == "withdraw case-1" then n = n + 1 end end
out = { tostring(n), last }
kill() log = {} watcher() tick()
out[3] = tostring(#log)
"#;
        let tries = WITHDRAW_TRIES.to_string();
        let last = "log: case case-1 may still be open; cases withdraw keeps failing: no case";
        assert_eq!(in_world(body), [tries.as_str(), last, "0"]);
    }

    /// While `cases` is slow, a turn of the script makes one call: no event is
    /// handled during a turn. Every worker and every withdraw gets its turn.
    #[test]
    #[ignore = "needs rex and a running Rex server: cargo test -- --ignored"]
    fn a_slow_cases_gets_one_call_at_a_time_from_the_lua_watcher() {
        let body = r#"
fresh()
for i = 1, 6 do block("w" .. i, "s1", "blocked", "p") end
watcher() tick()
broken = { cases = true, withdraw = { ok = false, code = 1, stderr = "locked" } }
slow_cases = 1.5
for i = 1, 3 do set("w" .. i, "working") end
for i = 7, 9 do block("w" .. i, "s1", "blocked", "p") set("w" .. i, "blocked", "p") end
log = {}
local made, most, opens, withdraws = 0, 0, {}, 0
for turn = 1, 40 do
  local before = #log
  if turn == 20 then set("w7", "working") note(blocks.w7.placement) else tick() end
  local opened, withdrew = 0, 0
  for i = before + 1, #log do
    local w = log[i]:match("^open (w%d)")
    if w then opens[w] = (opens[w] or 0) + 1 opened = opened + 1 end
    if log[i]:find("^withdraw") then withdrew = 1 end
  end
  withdraws = withdraws + withdrew
  most = math.max(most, opened + withdrew)
end
out = { "at most " .. most, opens.w7 > 2 and opens.w8 > 5 and opens.w9 > 5 and "all are asked for" or json.encode(opens),
  withdraws > 5 and "and withdrawn" or tostring(withdraws), blocks.w7.placement }
-- Short calls add up: in one turn, and over the turns of several events.
local function opened()
  local n = 0
  for _, l in ipairs(log) do if l:find("^open") then n = n + 1 end end
  log = {}
  return n
end
fresh()
for i = 1, 9 do block("w" .. i, "s1", "blocked", "p") end
broken.cases, slow_cases = true, 0.4
watcher() tick()
local turns = { opened() }
for i = 2, 4 do tick() turns[i] = opened() end
out[#out + 1] = table.concat(turns, " ")
fresh()
for i = 1, 5 do block("w" .. i, "s1", "working") end
watcher() tick()
broken.cases, slow_cases = true, 0.6
for i = 1, 5 do set("w" .. i, "blocked", "p") end
out[#out + 1] = opened() .. " for five events"
-- A new prompt waits for those that were due before it, and no longer.
fresh()
for i = 1, 3 do block("w" .. i, "s1", "blocked", "p") end
broken.cases, slow_cases = true, 1.5
watcher() for _ = 1, 6 do tick() end
block("new", "s1", "blocked", "p") set("new", "blocked", "p")
local asked
for turn = 1, 4 do
  log = {}
  tick()
  for _, l in ipairs(log) do if l:find("^open new") then asked = asked or turn end end
end
out[#out + 1] = asked and asked > 1 and "in turn" or tostring(asked)
"#;
        assert_eq!(
            in_world(body),
            [
                "at most 1",
                "all are asked for",
                "and withdrawn",
                "detached",
                "3 3 3 3",
                "2 for five events",
                "in turn"
            ]
        );
    }

    /// Kills a watcher before and after each thing it does to Rex, `cases` or
    /// its state file, changes the worker, and starts the next watcher, which
    /// has to leave the pane and the cases as the worker now needs them.
    #[test]
    #[ignore = "needs rex and a running Rex server: cargo test -- --ignored"]
    fn a_lua_watcher_killed_at_any_point_leaves_the_next_one_right() {
        let body = r#"
local out, runs = {}, 0
local function start() kill(); watcher(); tick() end
local function floated(msg) block("a", "s1", "blocked", msg or "p"); start() end
-- What the watcher is doing when it is killed: what came before, and that.
local doing = {
  ["floating"] = { function() block("a", "s1", "working"); start() end, function() set("a", "blocked", "p") end },
  ["starting on a blocked worker"] = { function() block("a", "s1", "blocked", "p") end, start },
  ["hiding"] = { floated, function() set("a", "working") end },
  ["closing"] = { floated, function() close("a") end },
  ["starting on one that moved on"] = { function() floated(); kill(); set("a", "working") end, start },
  ["blocking with no window"] = { function() block("a", "s1", "working"); no_window.s1 = true; start() end,
    function() set("a", "blocked", "p") end },
  ["getting a window"] = { function() no_window.s1 = true; floated() end, function() window("s1", true) end },
  ["moving on with no window"] = { function() no_window.s1 = true; floated() end, function() set("a", "working") end },
  ["failing to open"] = { function() block("a", "s1", "working"); start(); broken.cases = true end,
    function() set("a", "blocked", "p") end },
  ["opening again"] = { function() broken.cases = true; floated(); broken = {} end, tick },
  ["failing to withdraw"] = { function() floated(); broken.withdraw = { ok = false, code = 1, stderr = "" } end,
    function() set("a", "working") end },
  ["withdrawing again"] = { function()
    floated(); broken.withdraw = { ok = false, code = 1, stderr = "" }; set("a", "working"); broken = {}
  end, tick },
  ["moving on after a slow open"] = { function() slow_cases = 1.5; floated() end, function() set("a", "working") end },
  ["withdrawing after the pause"] = { function() slow_cases = 1.5; floated(); set("a", "working") end, tick },
  ["losing its record to others"] = { floated, function() evict("a") end },
  ["starting on another prompt"] = { function() floated("m"); kill(); set("a", "blocked", "o") end, start },
  ["starting on another prompt, hidden"] = { function()
    floated("m"); kill(); set("a", "blocked", "o"); blocks.a.placement, blocks.a.layer = "detached", nil
  end, start },
}
local function now(msg)
  return function() block_now(msg and "blocked" or "working", msg) end
end
function block_now(state, msg)
  if not blocks.a then block("a", "s1", state, msg) blocks.a.new = true end
  blocks.a.records = { { state = state, msg = msg } }
end
local function check(what, want)
  local texts, warned = {}, false
  for _, text in pairs(open_cases) do texts[#texts + 1] = text end
  for _, line in ipairs(log) do warned = warned or line:find("may still be open") ~= nil end
  table.sort(texts)
  local b = blocks.a
  local pane = b and (b.placement .. " " .. (b.layer or "")) or "gone"
  local right = pane == (want and "placed floating" or b and "detached " or "gone")
  -- A case that opened as the watcher was killed is one it can only warn of.
  if warned then
    local has = not want
    for _, text in ipairs(texts) do has = has or text == want end
    right = right and has
  else
    right = right and table.concat(texts, ",") == (want or "")
  end
  if not right then
    out[#out + 1] = what .. ": pane " .. pane .. ", open cases [" .. table.concat(texts, ",") .. "]"
  end
end
for name, d in pairs(doing) do
  for _, want in ipairs{ "p", "q", false } do
    local n = 0
    repeat
      n = n + 1
      fresh() write_state('{"run":"run-1","blocks":{}}')
      d[1]()
      log, die_in = {}, n
      local done, err = pcall(d[2])
      die_in = nil
      if not done and err ~= "killed" then error(err) end
      kill()
      broken, slow_cases = {}, 0
      if blocks.a then block_now(want and "blocked" or "working", want or nil) end
      start()
      window("s1", true)
      if blocks.a or not want then
        runs = runs + 1
        check(name .. ", killed at step " .. n .. ", then " .. (want or "working"), want)
      end
    until done
  end
end
-- After a Rex restart the pane stays where it is, and the case still goes.
local n = 0
repeat
  n = n + 1
  fresh() write_state('{"run":"run-1","blocks":{}}')
  floated() kill()
  run, blocks.a.records, die_in = "run-2", { { state = "idle" } }, n
  local done = pcall(start)
  die_in = nil
  start()
  if blocks.a.placement ~= "placed" or next(open_cases) then
    out[#out + 1] = "Rex restarted, killed at step " .. n .. ": pane " .. blocks.a.placement
      .. ", case " .. (next(open_cases) or "withdrawn")
  end
until done
out[#out + 1] = "runs: " .. runs
"#;
        let mut wrong = in_world(body);
        let runs = wrong.pop().unwrap();
        assert_eq!(wrong, Vec::<String>::new(), "{runs}");
        let runs: u32 = runs.strip_prefix("runs: ").unwrap().parse().unwrap();
        assert!(runs > 100, "only {runs} runs");
    }

    fn sorted(log: &str) -> Vec<&str> {
        let mut lines: Vec<_> = log.split('|').collect();
        lines.sort_unstable();
        lines
    }

    #[test]
    #[ignore = "needs rex and a running Rex server: cargo test -- --ignored"]
    fn a_bad_lua_state_file_is_a_start_with_no_memory() {
        // None is a missing file, and the last a path that can't be written.
        let bad = [
            r#"os.remove(STATE)"#,
            r#"write_state("")"#,
            r#"write_state('{"run":"run-1","blocks":{"a":{"ca')"#,
            r#"write_state("null")"#,
            r#"write_state('{"run":"run-1","blocks":7}')"#,
            r#"os.remove(STATE) assert(os.rename(DIR, DIR .. ".gone"))"#,
        ];
        let mut body = r#"
local out, DIR = {}, STATE:match("^(.*)/")
local function start() kill(); watcher(); tick() end
"#
        .to_owned();
        for text in bad {
            body.push_str("fresh() ");
            body.push_str(text);
            body.push_str(
                r#"
block("a", "s1", "blocked", "p") start() set("a", "working") where("a")
out[#out + 1] = table.concat(log, "|")
"#,
            );
        }
        body.push_str("os.rename(DIR .. '.gone', DIR)");
        for (text, got) in bad.iter().zip(in_world(&body)) {
            let lines: Vec<_> = got.split('|').collect();
            assert!(
                lines[0].starts_with("log: starting with no saved state: "),
                "{text}: {got}"
            );
            let rest: Vec<_> = lines[1..]
                .iter()
                .filter(|l| !l.starts_with("log: can't write the state file: "))
                .copied()
                .collect();
            let want = [
                "floated a: p",
                "open a: p",
                "sank a",
                "withdraw case-1",
                "a is detached",
            ];
            assert_eq!(sorted(&rest.join("|")), sorted(&want.join("|")), "{text}");
        }
    }
}

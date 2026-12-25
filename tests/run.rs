//! Characterisation tests for `main::run`: each subcommand's dispatch, run
//! against a fake `rex` that logs its calls and answers from files.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

const LEAD: &str = "block:0000-lead-a1b2c3";
const ROSTER: &str = "roster-a1b2c3";
const SESSION: &str = "session:test";

/// A fake `rex`. It logs each call to `$FAKE_REX/log`, one line per call:
/// `api <server> <method> <params>` for `rex api call` (`describe.<method>`
/// for `rex api describe`, and either's `--timeout` goes in `timeouts`), otherwise
/// `<subcommand> <server> <last arg> REX_SESSION=<value or unset>`. Each
/// call's `REX_AUTOSTART` goes in `autostart`. The nth
/// call of a method (or subcommand), from 0, prints `<key>.<n>.json` or fails
/// with `<key>.<n>.fail` as stderr, falling back to `<key>.json` and
/// `<key>.fail`, or runs `<key>.sh`; otherwise it exits with `<key>.exit`,
/// or 0.
const FAKE_REX: &str = r#"#!/bin/sh
dir=$FAKE_REX
server=
if [ "$1" = -S ]; then server=$2; shift 4; fi
if [ "$1" = api ]; then
  key=$3
  if [ "$2" = describe ]; then key=describe.$3; fi
  if [ "$5" = --timeout ]; then echo "$key $6" >> "$dir/timeouts"; fi
  printf 'api %s %s %s\n' "$server" "$key" "$4" >> "$dir/log"
else
  key=$1
  eval "last=\${$#}"
  printf '%s %s %s REX_SESSION=%s\n' "$1" "$server" "$last" "${REX_SESSION-unset}" >> "$dir/log"
fi
echo "$key ${REX_AUTOSTART-unset}" >> "$dir/autostart"
n=$(cat "$dir/$key.n" 2>/dev/null || echo 0)
echo $((n + 1)) > "$dir/$key.n"
for f in "$dir/$key.$n" "$dir/$key"; do
  if [ -f "$f.fail" ]; then cat "$f.fail" >&2; exit 1; fi
  if [ -f "$f.json" ]; then cat "$f.json"; exit 0; fi
  if [ -f "$f.sh" ]; then . "$f.sh"; exit 0; fi
done
if [ -f "$dir/$key.exit" ]; then exit "$(cat "$dir/$key.exit")"; fi
exit 0
"#;

/// The directory holding the fake `rex`, under Cargo's scratch directory for
/// integration tests and named by a hash of the script, so test binaries
/// built from different versions of it never run each other's. It is
/// written once, by a rename, so no test execs a file another thread may
/// still have open for writing.
fn fake_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let mut hash = DefaultHasher::new();
        FAKE_REX.hash(&mut hash);
        let dir =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fake-rex-{:016x}", hash.finish()));
        std::fs::create_dir_all(&dir).unwrap();
        let rex = dir.join("rex");
        if !rex.is_file() {
            let tmp = dir.join(format!("rex.{}", std::process::id()));
            std::fs::write(&tmp, FAKE_REX).unwrap();
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::rename(&tmp, &rex).unwrap();
        }
        dir
    })
}

/// One test's world: the fake rex's state, a config directory and a lock
/// directory, all under one folder that is removed when the test ends.
struct Rig {
    root: PathBuf,
}

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Rig {
    fn new(name: &str) -> Rig {
        // Canonical, as `tag` records it: the temp dir may be a symlink.
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rexroster-run-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["fake", "cfg/rexroster", "run", "empty"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        let rig = Rig { root };
        // Most tests don't want a watcher started behind them.
        rig.config("watch = false\n");
        rig
    }

    fn config_path(&self) -> PathBuf {
        self.root.join("cfg/rexroster/config.toml")
    }

    fn config(&self, text: &str) {
        std::fs::write(self.config_path(), text).unwrap();
    }

    fn lock_dir(&self) -> PathBuf {
        self.root.join("run/rexroster")
    }

    fn reply(&self, key: &str, v: &Value) {
        std::fs::write(self.root.join(format!("fake/{key}.json")), v.to_string()).unwrap();
    }

    fn fail(&self, key: &str, msg: &str) {
        std::fs::write(self.root.join(format!("fake/{key}.fail")), msg).unwrap();
    }

    fn exit(&self, key: &str, code: i32) {
        std::fs::write(self.root.join(format!("fake/{key}.exit")), code.to_string()).unwrap();
    }

    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("fake/log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Wait for the watcher, which runs detached, to reach `rex do`.
    fn wait_for_the_watcher(&self) {
        let want = "do  --all REX_SESSION=unset".to_owned();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.log().contains(&want) {
            assert!(Instant::now() < deadline, "{:?}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The files in the lock directory whose names pass `keep`.
    fn lock_files(&self, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
        std::fs::read_dir(self.lock_dir())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(&keep))
            .collect()
    }

    /// The session lists the lead's roster, so `open` has nothing to do.
    fn roster_open(&self) {
        self.reply(
            "session.list_blocks",
            &json!({ "blocks": [{ "block_id": "block:r", "label": ROSTER }] }),
        );
    }

    /// The params of every logged `rex api call <method>`.
    fn calls(&self, method: &str) -> Vec<Value> {
        let prefix = format!("api  {method} ");
        self.log()
            .iter()
            .filter_map(|l| l.strip_prefix(&prefix))
            .map(|p| serde_json::from_str(p).unwrap())
            .collect()
    }

    /// `rexroster <args>` in a clean environment inside a Rex session, with
    /// no controlling terminal.
    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rexroster"));
        cmd.args(args)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", fake_bin().display()))
            .env("HOME", &self.root)
            .env("XDG_CONFIG_HOME", self.root.join("cfg"))
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .env("REX_BIN_DIR", fake_bin())
            .env("FAKE_REX", self.root.join("fake"))
            .env("REX_SESSION", SESSION)
            .current_dir(&self.root)
            .stdin(Stdio::null());
        // Coverage runs need their profile settings to reach the binary.
        for (k, v) in std::env::vars_os() {
            if k.to_str()
                .is_some_and(|k| k.starts_with("LLVM_") || k.starts_with("CARGO_LLVM_COV"))
            {
                cmd.env(k, v);
            }
        }
        // SAFETY: setsid is async-signal-safe, as pre_exec needs.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> Out {
        run(&mut self.cmd(args))
    }

    /// A view with the lead in a floating layer of `window:1`.
    fn view(&self, label: &str) {
        self.reply(
            "session.view",
            &json!({
                "session_id": SESSION,
                "label": label,
                "windows": [{
                    "window_id": "window:1",
                    "layers": [{
                        "layer_id": "layer:lead",
                        "kind": "floating",
                        "bounds": [0.1, 0.1, 0.5, 0.5],
                        "blocks": [{ "block_id": LEAD }],
                    }],
                }],
            }),
        );
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run(cmd: &mut Command) -> Out {
    let out = cmd.output().unwrap();
    Out {
        code: out.status.code(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

// --- Checks before the session -------------------------------------------

#[test]
fn display_flags_before_other_subcommands_are_an_error_even_outside_rex() {
    let rig = Rig::new("display-flags");
    for sub in [&["spawn", LEAD, "w", "--", "true"][..], &["pin", LEAD]] {
        let mut args = vec!["--view", "expanded"];
        args.extend(sub);
        let out = run(rig.cmd(&args).env_remove("REX_SESSION"));
        assert_eq!(out.code, Some(1));
        assert_eq!(
            out.stderr,
            "rexroster: --border and --view only apply to the roster and to open\n"
        );
        assert_eq!(out.stdout, "");
    }
    assert!(rig.log().is_empty());
}

#[test]
fn source_flags_before_other_subcommands_are_an_error_even_outside_rex() {
    let rig = Rig::new("source-flags");
    let out = run(rig
        .cmd(&["--source", "bert:session:1", "tag", LEAD, "--", "true"])
        .env_remove("REX_SESSION"));
    assert_eq!(out.code, Some(1));
    assert_eq!(
        out.stderr,
        "rexroster: --source only applies to the roster, open, events and watch\n"
    );
}

#[test]
fn session_commands_need_rex_session_or_rex_block() {
    let rig = Rig::new("no-session");
    let msg = "rexroster: neither REX_SESSION nor REX_BLOCK is set; run rexroster inside a Rex terminal\n";
    for args in [
        &[][..],
        &["open", LEAD],
        &["spawn", LEAD, "w", "--", "true"],
        &["events", LEAD],
        &["tag", LEAD, "--", "true"],
        &["pin", LEAD],
    ] {
        for session in [None, Some("")] {
            let mut cmd = rig.cmd(args);
            match session {
                None => cmd.env_remove("REX_SESSION"),
                Some(s) => cmd.env("REX_SESSION", s),
            };
            let out = run(&mut cmd);
            assert_eq!(out.code, Some(1), "{args:?}");
            assert_eq!(out.stderr, msg, "{args:?}");
            assert_eq!(out.stdout, "", "{args:?}");
        }
    }
    assert!(rig.log().is_empty());
}

#[test]
fn without_rex_session_the_session_comes_from_rex_block() {
    let rig = Rig::new("session-from-block");
    rig.view("old");
    rig.reply(
        "target.resolve",
        &json!({"results": [{"query": LEAD, "status": "resolved",
            "target": {"kind": "block", "session_id": SESSION, "block_id": LEAD}}]}),
    );
    let from_block = |args: &[&str]| {
        let mut cmd = rig.cmd(args);
        cmd.env_remove("REX_SESSION").env("REX_BLOCK", LEAD);
        run(&mut cmd)
    };
    let out = from_block(&["pin", LEAD, "new"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout, "new\n");
    assert_eq!(
        rig.calls("target.resolve"),
        [json!({"kinds": ["block"], "queries": [LEAD]})]
    );
    assert_eq!(
        rig.calls("session.set_label"),
        [json!({ "session_id": SESSION, "label": "new" })]
    );

    // tag needs no session id, so it asks rex nothing.
    let before = rig.log().len();
    let out = from_block(&["tag", LEAD, "--", "true"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(rig.log().len(), before);

    // An empty REX_SESSION counts as unset.
    let out = run(rig
        .cmd(&["pin", LEAD])
        .env("REX_SESSION", "")
        .env("REX_BLOCK", LEAD));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(rig.calls("target.resolve").len(), 2);

    // REX_SESSION still wins when it is set.
    let out = run(rig.cmd(&["pin", LEAD]).env("REX_BLOCK", LEAD));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(rig.calls("target.resolve").len(), 2);
}

#[test]
fn a_rex_block_in_no_session_is_an_error() {
    let rig = Rig::new("session-from-gone-block");
    rig.reply(
        "target.resolve",
        &json!({"results": [{"query": LEAD, "status": "not_found",
            "reason": "no block matches"}]}),
    );
    let out = run(rig
        .cmd(&["pin", LEAD])
        .env_remove("REX_SESSION")
        .env("REX_BLOCK", LEAD));
    assert_eq!(out.code, Some(1));
    assert_eq!(
        out.stderr,
        format!(
            "rexroster: REX_SESSION is not set, and the session of REX_BLOCK {LEAD} \
             can't be found: no block matches\n"
        )
    );
    assert_eq!(out.stdout, "");
}

// --- The roster ------------------------------------------------------------

#[test]
fn roster_needs_a_lead() {
    let rig = Rig::new("roster-no-lead");
    let out = rig.run(&[]);
    assert_eq!(out.code, Some(1));
    assert_eq!(
        out.stderr,
        "rexroster: no lead: pass --lead <block-id> or set REXROSTER_LEAD\n"
    );
}

#[test]
fn roster_takes_the_lead_from_the_environment_and_starts_rex_events_first() {
    let rig = Rig::new("roster-no-rex");
    // A broken config file is not fatal to the roster: it shows the error.
    rig.config("view = \n");
    let empty = rig.root.join("empty");
    for lead in [rig.cmd(&["--lead", LEAD, "--source", "bert:session:1"]), {
        let mut cmd = rig.cmd(&[]);
        cmd.env("REXROSTER_LEAD", LEAD);
        cmd
    }] {
        let mut cmd = lead;
        cmd.env("REX_BIN_DIR", &empty).env("PATH", &empty);
        let out = run(&mut cmd);
        assert_eq!(out.code, Some(1));
        assert!(
            out.stderr.starts_with("rexroster: starting rex events: "),
            "{}",
            out.stderr
        );
        assert_eq!(out.stdout, "");
    }
}

/// What each call to `rex` was told about starting a server, once each.
fn autostart(rig: &Rig) -> Vec<String> {
    let log = std::fs::read_to_string(rig.root.join("fake/autostart")).unwrap();
    let mut lines: Vec<_> = log.lines().map(str::to_owned).collect();
    lines.sort();
    lines.dedup();
    lines
}

#[test]
fn only_what_a_person_runs_may_start_a_rex_server() {
    let all = |calls: &[&str], told: &str| -> Vec<String> {
        calls.iter().map(|call| format!("{call} {told}")).collect()
    };
    let without_session = |rig: &Rig, args: &[&str]| {
        rig.reply(
            "target.resolve",
            &json!({"results": [{"status": "resolved", "target": {"session_id": SESSION}}]}),
        );
        run(rig
            .cmd(args)
            .env_remove("REX_SESSION")
            .env("REX_BLOCK", "block:r"))
    };
    // The roster's calls as it starts, fails and leaves.
    let rig = Rig::new("autostart-roster");
    std::fs::write(rig.root.join("fake/session.list_blocks.fail"), "gone").unwrap();
    let out = without_session(&rig, &["--lead", LEAD]);
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    let calls = [
        "events",
        "session.list_blocks",
        "session.set_block_label",
        "target.resolve",
    ];
    assert_eq!(autostart(&rig), all(&calls, "false"));

    let rig = Rig::new("autostart-events");
    rig.reply("session.list_blocks", &json!({ "blocks": [] }));
    without_session(&rig, &["events", LEAD, "--source", "bert:session:1"]);
    let calls = ["events", "session.list_blocks", "target.resolve"];
    assert_eq!(autostart(&rig), all(&calls, "false"));

    let rig = Rig::new("autostart-open");
    rig.config("");
    rig.roster_open();
    without_session(&rig, &["open", LEAD]);
    rig.wait_for_the_watcher();
    let mut want = all(&["block", "session.list_blocks", "target.resolve"], "unset");
    want.insert(1, "do false".into());
    assert_eq!(autostart(&rig), want);

    let rig = Rig::new("autostart-watch");
    rig.run(&["watch"]);
    assert_eq!(autostart(&rig), ["do unset"]);
}

// --- watch -----------------------------------------------------------------

#[test]
fn watch_refuses_a_bad_config_file() {
    let rig = Rig::new("watch-bad-config");
    rig.config("notify = \"loud\"\n");
    let out = run(rig.cmd(&["watch"]).env_remove("REX_SESSION"));
    assert_eq!(out.code, Some(1));
    let want = format!(
        "rexroster: config {}: notify must be ",
        rig.config_path().display()
    );
    assert!(out.stderr.starts_with(&want), "{}", out.stderr);
    assert_eq!(out.stderr.lines().count(), 1, "{}", out.stderr);
    assert!(rig.log().is_empty());
}

#[test]
fn watch_becomes_rex_do_on_every_session_and_steps_aside_for_another() {
    let rig = Rig::new("watch-exec");
    rig.config("");
    // A local --source is heard already: with no remote one, `watch` execs
    // `rex do`, so its exit status is rex's own and rexroster says nothing.
    // It is told the lock's descriptor, and can start a command without it.
    let script = r#"n=$REXROSTER_WATCH_LOCK_FD
[ -e "/dev/fd/$n" ] && sh -c "exec $n>&-; [ ! -e /dev/fd/$n ]" && exit 3
exit 9"#;
    std::fs::write(rig.root.join("fake/do.sh"), script).unwrap();
    let out = rig.run(&["watch", "--source", ":session:other"]);
    assert_eq!(out.code, Some(3));
    assert_eq!(out.stderr, "");
    assert_eq!(rig.log(), ["do  --all REX_SESSION=unset"]);
    // A second watcher, while the lock is held, exits quietly.
    let locks = rig.lock_files(|name| name.starts_with("watch-"));
    // The second is what an older rexroster would hold.
    assert_eq!(locks.len(), 2, "{locks:?}");
    let held = std::fs::File::open(&locks[0]).unwrap();
    // Not `lock`: a holder leaked by the first run must fail the test, not hang it.
    held.try_lock().unwrap();
    let out = rig.run(&["watch"]);
    assert_eq!(out.code, Some(0));
    assert_eq!(out.stderr, "");
    assert_eq!(rig.log().len(), 1);
}

#[test]
fn every_name_of_a_rex_server_gives_one_watcher() {
    let rig = Rig::new("watch-names");
    rig.config("");
    rig.roster_open();
    let run_dir = rig.root.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::os::unix::fs::symlink(&run_dir, rig.root.join("link")).unwrap();
    let at = |dir: &str| format!("{}/{dir}/rex/server.sock", rig.root.display());
    let run_as = |server: Option<&str>, args: &[&str]| {
        let mut cmd = rig.cmd(args);
        if let Some(server) = server {
            cmd.env("REX_SERVER", server);
        }
        assert_eq!(run(&mut cmd).code, Some(0));
    };
    let started = || rig.log().iter().filter(|l| l.starts_with("do ")).count();
    let (path, link) = (at("run"), format!("unix://{}", at("link")));
    let same = [None, Some(&*path), Some(&*link)];

    // The first is the lock of a watcher of this build, the second that of an
    // older rexroster with no `REX_SERVER`.
    run_as(None, &["watch"]);
    assert_eq!(started(), 1);
    let locks = rig.lock_files(|name| name.starts_with("watch-") && name.ends_with(".lock"));
    assert_eq!(locks.len(), 2, "{locks:?}");
    for lock in &locks {
        let held = std::fs::File::open(lock).unwrap();
        held.try_lock().unwrap();
        for server in same {
            run_as(server, &["watch"]);
            run_as(server, &["open", LEAD]);
        }
        assert_eq!(started(), 1, "{lock:?}");
        // Closed only, it would stay locked while another test starts a child.
        held.unlock().unwrap();
    }

    // Another server has its own, here and on another host.
    let _held: Vec<_> = locks
        .iter()
        .map(|lock| {
            let lock = std::fs::File::open(lock).unwrap();
            lock.try_lock().unwrap();
            lock
        })
        .collect();
    run_as(Some(&at("other")), &["watch"]);
    run_as(Some("ssh://bert"), &["watch"]);
    assert_eq!(started(), 3);
}

#[test]
fn only_the_usual_default_rex_server_goes_by_the_empty_name() {
    let rig = Rig::new("watch-runtime-dir");
    let empty_name = "watch-af63bd4c8601b7df.lock";
    let watch = |vars: &[(&str, &Path)]| {
        let _ = std::fs::remove_dir_all(rig.lock_dir());
        std::fs::create_dir_all(rig.lock_dir().parent().unwrap()).unwrap();
        let out = run(rig.cmd(&["watch"]).envs(vars.iter().copied()));
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        let empty = rig.lock_files(|name| name == empty_name).len();
        (rig.lock_files(|name| name.ends_with(".lock")).len(), empty)
    };
    assert_eq!(watch(&[]), (2, 1));
    // A second server on the same machine: neither looks at the other's lock.
    assert_eq!(watch(&[("REX_RUNTIME_DIR", &rig.root)]), (1, 0));
    assert_eq!(watch(&[("REX_RUNTIME_DIR", Path::new(""))]), (2, 1));
    // Rex passes over a folder that isn't there.
    let gone = rig.root.join("gone");
    let out = run(rig.cmd(&["watch"]).env("XDG_RUNTIME_DIR", &gone));
    assert_eq!(out.code, Some(0));
    let files = std::fs::read_dir(gone.join("rexroster")).unwrap();
    let files: Vec<_> = files.map(|file| file.unwrap().file_name()).collect();
    assert_eq!(files, [empty_name]);
}

#[test]
fn a_running_watcher_holds_only_the_lock_that_its_files_are_named_after() {
    let rig = Rig::new("watch-one-lock");
    std::fs::create_dir_all(rig.root.join("run")).unwrap();
    let script = r#"i=0; echo "$REXROSTER_WATCH_STATE" > "$FAKE_REX/state.tmp"; mv "$FAKE_REX/state.tmp" "$FAKE_REX/state"
until [ -e "$FAKE_REX/go" ] || [ $i -ge 1000 ]; do i=$((i + 1)); sleep 0.01; done"#;
    std::fs::write(rig.root.join("fake/do.sh"), script).unwrap();
    std::fs::write(rig.root.join("fake/events.sh"), "exec sleep 30").unwrap();
    // As `rex do`, and with it as a child.
    for config in ["", "notify = \"cases\"\nsources = [\"bert:session:1\"]\n"] {
        rig.config(config);
        let (state, go) = (rig.root.join("fake/state"), rig.root.join("fake/go"));
        let _ = (std::fs::remove_file(&state), std::fs::remove_file(&go));
        let mut watcher = rig.cmd(&["watch"]).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !state.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let held = rig.lock_files(|name| {
            let lock = std::fs::File::open(rig.lock_dir().join(name)).unwrap();
            name.ends_with(".lock") && lock.try_lock().is_err()
        });
        std::fs::write(&go, "").unwrap();
        assert!(watcher.wait().unwrap().success());
        let state = std::fs::read_to_string(&state).unwrap();
        assert_eq!(held, [Path::new(state.trim()).with_extension("lock")]);
    }
}

#[test]
fn watch_with_cases_and_a_remote_source_runs_rex_do_as_a_child() {
    let rig = Rig::new("watch-child");
    rig.config("notify = \"cases\"\nsources = [\"bert:session:1\"]\n");
    rig.exit("do", 3);
    let out = rig.run(&["watch"]);
    assert_eq!(out.code, Some(1));
    // Before it, the source's follower may say that it has no saved cases.
    assert!(
        out.stderr
            .ends_with("rexroster: rex do ended: exit status: 3\n"),
        "{}",
        out.stderr
    );
    assert!(
        rig.log()
            .contains(&"do  --all REX_SESSION=unset".to_owned()),
        "{:?}",
        rig.log()
    );
}

#[test]
fn a_second_watcher_withdraws_the_case_the_first_one_opened() {
    let rig = Rig::new("watch-restart");
    rig.config("notify = \"cases\"\nsources = [\"bert:session:1\"]\n");
    let blocks = json!([{ "block_id": "block:w", "label": "w", "placement": "detached" }]);
    rig.reply("session.list_blocks", &json!({ "blocks": blocks }));
    let state = |state: &str| {
        let meta = json!({ "id": "meta", "app": "rexlead", "state": "idle" });
        let root = json!({ "app": "claude-code", "state": state });
        rig.reply("block", &json!({ "records": [meta, root] }));
    };
    let script = |name: &str, text: &str| std::fs::write(rig.root.join(name), text).unwrap();
    script("fake/events.sh", "exec sleep 30");
    // Written by `sh`, so no fork in another test holds it open for writing.
    let cases = r#"printf '#!/bin/sh\necho "$1 $2" >> "$FAKE_REX/cases"\ncat "$FAKE_REX/id"\n' > cases && chmod 755 cases"#;
    assert!(
        run(Command::new("sh")
            .args(["-c", cases])
            .current_dir(&rig.root))
        .code
            == Some(0)
    );
    let path = format!("{}:/usr/bin:/bin", rig.root.display());
    // Runs until the state files pass `until`, or for 10 seconds.
    let watch = |until: &str| {
        let _ = std::fs::remove_file(rig.root.join("fake/cases"));
        let wait = format!(
            r#"i=0; until {until} "$XDG_RUNTIME_DIR"/rexroster/watch-*.*.json || [ $i -ge 1000 ]; do i=$((i + 1)); sleep 0.01; done"#
        );
        script("fake/do.sh", &wait);
        let out = run(rig.cmd(&["watch"]).env("PATH", &path));
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        let cases = std::fs::read_to_string(rig.root.join("fake/cases")).unwrap_or_default();
        (
            cases,
            out.stderr
                .contains("a case opened earlier for bert/w may still be open"),
        )
    };
    let did = |cases: &str, warned| (cases.to_owned(), warned);
    state("blocked");
    // `cases` gives no id, so the next watcher can't tell whether one opened.
    script("fake/id", "");
    assert_eq!(watch("grep -qs asking"), did("open --json\n", false));
    script("fake/id", r#"{"id":"case-1"}"#);
    assert_eq!(watch("grep -qs case-1"), did("open --json\n", true));
    state("working");
    assert_eq!(watch("! grep -qs case-1"), did("withdraw case-1\n", false));
}

// --- open ------------------------------------------------------------------

#[test]
fn open_prints_the_new_layer_and_passes_flags_to_the_roster() {
    let rig = Rig::new("open");
    rig.reply("session.list_blocks", &json!({ "blocks": [] }));
    rig.view("lead");
    rig.reply("session.new_layer", &json!({ "layer_id": "layer:9" }));
    let out = rig.run(&[
        "--border",
        "rounded",
        "--source",
        "bert:session:1",
        "open",
        LEAD,
        "--view",
        "expanded",
    ]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout, "layer:9\n");
    assert_eq!(out.stderr, "");
    let layers = rig.calls("session.new_layer");
    assert_eq!(layers.len(), 1);
    let block = &layers[0]["layout"]["block"];
    assert_eq!(block["label"], ROSTER);
    let command: Vec<&str> = block["options"]["command"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(command[0], env!("CARGO_BIN_EXE_rexroster"));
    assert_eq!(command[1..3], ["--lead", LEAD]);
    assert_eq!(command[3], "--pin-file");
    assert!(
        command[4].starts_with(rig.lock_dir().to_str().unwrap()),
        "{}",
        command[4]
    );
    assert_eq!(
        command[5..],
        [
            "--border",
            "rounded",
            "--view",
            "expanded",
            "--source=bert:session:1"
        ]
    );
}

#[test]
fn open_prints_nothing_when_the_roster_is_open() {
    let rig = Rig::new("open-already");
    rig.roster_open();
    let out = rig.run(&["open", LEAD]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout, "");
    assert!(rig.calls("session.new_layer").is_empty());
}

#[test]
fn open_replaces_a_roster_that_rex_brought_back_as_a_shell() {
    let rig = Rig::new("open-restored");
    let blocks = |label| json!({ "blocks": [{ "block_id": "block:r", "label": label }] });
    rig.reply("session.list_blocks.0", &blocks(ROSTER));
    rig.reply("session.list_blocks", &blocks("shell"));
    rig.view("lead");
    // The user's own shell, not one rexroster knows.
    let mysh = json!({ "name": "mysh" });
    rig.reply("block", &json!({ "child": mysh, "foreground": mysh }));
    rig.reply("session.new_layer", &json!({ "layer_id": "layer:9" }));
    let out = run(rig.cmd(&["open", LEAD]).env("SHELL", "/opt/bin/mysh"));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout, "layer:9\n");
    assert_eq!(out.stderr, "");
    assert_eq!(
        rig.calls("session.set_block_label"),
        [json!({ "session_id": SESSION, "block_id": "block:r", "label": "shell" })]
    );
}

#[test]
fn open_carries_on_when_the_name_cannot_be_pinned() {
    let rig = Rig::new("open-no-pin");
    rig.reply("session.list_blocks", &json!({ "blocks": [] }));
    rig.view("lead");
    rig.reply("session.new_layer", &json!({ "layer_id": "layer:9" }));
    let out = rig.run(&["open", LEAD]);
    assert_eq!(out.stderr, "");
    // A directory in the pin's place, so the pin can't be written.
    let pins = rig.lock_files(|name| name.starts_with("pin-") && !name.contains('.'));
    assert_eq!(pins.len(), 1, "{pins:?}");
    std::fs::remove_file(&pins[0]).unwrap();
    std::fs::create_dir(&pins[0]).unwrap();
    rig.config("");
    let out = rig.run(&["open", LEAD]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout, "layer:9\n");
    let want = format!(
        "rexroster: the roster opened, but the session name isn't pinned: writing {}: ",
        pins[0].display()
    );
    assert!(out.stderr.starts_with(&want), "{}", out.stderr);
    assert_eq!(out.stderr.lines().count(), 1, "{}", out.stderr);
    rig.wait_for_the_watcher();
}

#[test]
fn open_fails_when_the_lead_is_in_no_window() {
    let rig = Rig::new("open-no-window");
    rig.reply("session.list_blocks", &json!({ "blocks": [] }));
    rig.reply("session.view", &json!({ "windows": [] }));
    let out = rig.run(&["open", LEAD]);
    assert_eq!(out.code, Some(1));
    assert_eq!(
        out.stderr,
        format!("rexroster: lead {LEAD} is not in a window of this session\n")
    );
    assert_eq!(out.stdout, "");
}

#[test]
fn open_warns_and_starts_no_watcher_when_the_config_is_bad() {
    let rig = Rig::new("open-bad-config");
    rig.config("watch = \"yes\"\n");
    rig.roster_open();
    let out = rig.run(&["open", LEAD]);
    assert_eq!(out.code, Some(0));
    let want = format!(
        "rexroster: not starting the watcher: config {}: watch must be ",
        rig.config_path().display()
    );
    assert!(out.stderr.starts_with(&want), "{}", out.stderr);
    assert_eq!(out.stderr.lines().count(), 1, "{}", out.stderr);
    assert_eq!(out.stdout, "");
}

#[test]
fn open_starts_the_watcher_with_its_source_flags() {
    let rig = Rig::new("open-watcher");
    rig.config("");
    rig.roster_open();
    let out = rig.run(&["open", LEAD, "--source", ":session:other"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stderr, "");
    rig.wait_for_the_watcher();
}

#[test]
fn open_says_why_the_watcher_ended_and_leaves_the_roster_a_note() {
    let rig = Rig::new("open-watcher-dies");
    rig.config("");
    rig.roster_open();
    let notes = || rig.lock_files(|name| name.starts_with("pin-") && name.ends_with(".watcher"));
    std::fs::write(rig.root.join("fake/do.0.fail"), "Error: no server\n").unwrap();
    let out = rig.run(&["open", LEAD]);
    assert_eq!((out.code, out.stdout.as_str()), (Some(0), ""));
    let why = "couldn't start the watcher: no server";
    assert_eq!(out.stderr, format!("rexroster: {why}\n"));
    assert_eq!(std::fs::read_to_string(&notes()[0]).unwrap(), why);
    // The next one runs.
    std::fs::write(rig.root.join("fake/do.sh"), "echo listening >&2; sleep 1").unwrap();
    let out = rig.run(&["open", LEAD]);
    assert_eq!((out.code, out.stderr.as_str()), (Some(0), ""));
    assert_eq!(notes(), Vec::<PathBuf>::new());
}

// --- spawn -----------------------------------------------------------------

#[test]
fn spawn_prints_the_block_and_layer_and_pins_the_session_name() {
    let rig = Rig::new("spawn");
    rig.config("");
    std::fs::create_dir(rig.root.join("sub")).unwrap();
    rig.reply("session.list_blocks", &json!({ "blocks": [] }));
    rig.view("lead-name");
    rig.reply("session.new_block", &json!({ "block_id": "block:w1" }));
    rig.reply("session.new_layer", &json!({ "layer_id": "layer:9" }));
    let out = rig.run(&[
        "spawn", LEAD, "w1", "--task", "fix it", "--cwd", "sub", "--", "claude", "-p",
    ]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(
        out.stdout,
        "{\"block_id\":\"block:w1\",\"roster_layer_id\":\"layer:9\"}\n"
    );
    assert_eq!(out.stderr, "");
    rig.wait_for_the_watcher();
    let blocks = rig.calls("session.new_block");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0]["label"], "w1");
    let options = &blocks[0]["options"];
    assert_eq!(
        options["command"],
        json!([
            env!("CARGO_BIN_EXE_rexroster"),
            "tag",
            LEAD,
            "--task=fix it",
            "--",
            "claude",
            "-p"
        ])
    );
    assert_eq!(
        options["cwd"],
        rig.root.join("sub").to_str().unwrap(),
        "{options}"
    );
    assert_eq!(
        options["path_prepend"],
        json!([fake_bin().to_str().unwrap(), "/usr/bin", "/bin"])
    );
    // The roster opens with no flags of spawn's.
    let layers = rig.calls("session.new_layer");
    assert_eq!(
        layers[0]["layout"]["block"]["options"]["command"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    let pins = rig.lock_files(|name| name.starts_with("pin-") && !name.contains('.'));
    assert_eq!(pins.len(), 1, "{pins:?}");
    // The one the roster is handed.
    assert_eq!(
        layers[0]["layout"]["block"]["options"]["command"][4],
        pins[0].to_str().unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(&pins[0]).unwrap().trim(),
        "lead-name"
    );
}

#[test]
fn spawn_refuses_a_cwd_the_worker_cannot_start_in() {
    let rig = Rig::new("spawn-bad-cwd");
    std::fs::write(rig.root.join("file"), "").unwrap();
    // Not searchable, so nothing can start in it (unless the tests run as root).
    let shut = rig.root.join("shut");
    std::fs::create_dir(&shut).unwrap();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o600)).unwrap();
    // SAFETY: geteuid has no preconditions and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    for (cwd, why) in [
        ("missing", "No such file or directory"),
        ("file", "Not a directory"),
        ("~/x", "No such file or directory"),
        ("shut", "Permission denied"),
    ] {
        if root && cwd == "shut" {
            continue;
        }
        let out = rig.run(&["spawn", LEAD, "w1", "--cwd", cwd, "--", "true"]);
        assert_eq!(out.code, Some(1), "{cwd}");
        let want = format!(
            "rexroster: --cwd {}: {why} (os error ",
            rig.root.join(cwd).display()
        );
        assert!(out.stderr.starts_with(&want), "{}", out.stderr);
        assert_eq!(out.stdout, "", "{cwd}");
    }
    // Refused before anything was made: no block, roster, pin or lock.
    assert!(rig.log().is_empty(), "{:?}", rig.log());
    assert!(!rig.lock_dir().exists());
}

#[test]
fn a_task_that_starts_with_a_dash_reaches_the_worker() {
    let rig = Rig::new("spawn-dash-task");
    rig.roster_open();
    rig.reply("session.new_block", &json!({ "block_id": "block:w1" }));
    let out = rig.run(&["spawn", LEAD, "w1", "--task=-x fix", "--", "printf", "ran"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    // Run the block's command as Rex would.
    let blocks = rig.calls("session.new_block");
    let command: Vec<&str> = blocks[0]["options"]["command"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    let out = rig.run(&command[1..]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let (meta, rest) = split_meta(&out.stdout);
    assert_eq!(rest, "ran");
    assert_eq!(meta["task"], "-x fix");
}

#[test]
fn spawn_warns_when_the_pin_and_the_roster_fail() {
    let rig = Rig::new("spawn-warnings");
    rig.fail("session.list_blocks", "no listing");
    rig.reply("session.new_block", &json!({ "block_id": "block:w1" }));
    let out = rig.run(&["spawn", LEAD, "w1", "--", "true"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(
        out.stdout,
        "{\"block_id\":\"block:w1\",\"roster_layer_id\":null}\n"
    );
    assert_eq!(
        out.stderr,
        "rexroster: the worker started, but the session name isn't pinned: \
         calling session.list_blocks: rex api failed: no listing\n\
         rexroster: the worker started, but the roster didn't open: \
         calling session.list_blocks: rex api failed: no listing\n"
    );
}

/// What `rex` prints when the reply to a request never comes.
const TIMED_OUT: &str = "Error: session.new_block request timed out after 10s; increase --timeout: context deadline exceeded";

/// What `spawn` prints when it can't tell whether the block was made.
fn may_have_started(why: &str) -> String {
    format!(
        "rexroster: the worker may have started: look for a new block labelled \"w1\" in \
         `rex block ls -s {SESSION} --short=false` before you spawn it again: \
         calling session.new_block: rex api failed: {why}\n"
    )
}

/// A rig whose server says whether it takes an `idempotency_key`.
fn rig_with_key(name: &str, takes_key: bool) -> Rig {
    let rig = Rig::new(name);
    rig.reply("session.list_blocks", &json!({ "blocks": [] }));
    rig.view("lead");
    rig.reply("session.new_layer", &json!({ "layer_id": "layer:9" }));
    let mut properties = json!({ "label": {} });
    if takes_key {
        properties["idempotency_key"] = json!({ "type": "string" });
    }
    rig.reply(
        "describe.session.new_block",
        &json!({ "input_schema": { "properties": properties } }),
    );
    rig
}

#[test]
fn spawn_fails_at_once_when_no_block_was_made() {
    for (code, why) in [
        (1, "bad label (status=400 code=bad_request)"),
        (2, "Error: invalid session_id: invalid session ID UUID"),
        (
            4,
            "Error: REX_SERVER: connecting to Rex server: connection refused",
        ),
    ] {
        let rig = rig_with_key("spawn-refused", true);
        std::fs::write(
            rig.root.join("fake/session.new_block.sh"),
            format!("echo '{why}' >&2; exit {code}"),
        )
        .unwrap();
        let out = rig.run(&["spawn", LEAD, "w1", "--", "true"]);
        assert_eq!(out.code, Some(1));
        assert_eq!(
            out.stderr,
            format!("rexroster: calling session.new_block: rex api failed: {why}\n")
        );
        assert_eq!(out.stdout, "");
        assert_eq!(rig.calls("session.new_block").len(), 1);
    }
}

#[test]
fn spawn_asks_again_with_the_same_key_when_the_reply_is_lost() {
    let rig = rig_with_key("spawn-lost-reply", true);
    rig.fail("session.new_block.0", TIMED_OUT);
    rig.reply("session.new_block", &json!({ "block_id": "block:w1" }));
    let out = rig.run(&["spawn", LEAD, "w1", "--", "true"]);
    assert_eq!((out.code, out.stderr.as_str()), (Some(0), ""));
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(
        v,
        json!({ "block_id": "block:w1", "roster_layer_id": "layer:9" })
    );
    let calls = rig.calls("session.new_block");
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], calls[1]);
    assert!(calls[0]["idempotency_key"].is_string(), "{}", calls[0]);
    // The open lock is held meanwhile, so both extra calls are short.
    assert_eq!(
        std::fs::read_to_string(rig.root.join("fake/timeouts")).unwrap(),
        "describe.session.new_block 5s\nsession.new_block 5s\n"
    );
}

#[test]
fn spawn_says_the_worker_may_have_started_when_no_reply_comes() {
    let rig = rig_with_key("spawn-no-reply", true);
    rig.fail("session.new_block", TIMED_OUT);
    let out = rig.run(&["spawn", LEAD, "w1", "--", "true"]);
    assert_eq!(out.code, Some(1));
    assert_eq!(out.stderr, may_have_started(TIMED_OUT));
    assert_eq!(out.stdout, "");
    assert_eq!(rig.calls("session.new_block").len(), 2);
}

#[test]
fn spawn_asks_only_once_unless_the_server_is_known_to_take_the_key() {
    let old = rig_with_key("spawn-no-key", false);
    let unknown = rig_with_key("spawn-key-unknown", true);
    unknown.fail("describe.session.new_block", "gone");
    for rig in [old, unknown] {
        rig.fail("session.new_block.0", TIMED_OUT);
        rig.reply("session.new_block", &json!({ "block_id": "block:second" }));
        let out = rig.run(&["spawn", LEAD, "w1", "--", "true"]);
        assert_eq!(out.code, Some(1));
        assert_eq!(out.stderr, may_have_started(TIMED_OUT));
        assert_eq!(out.stdout, "");
        assert_eq!(rig.calls("session.new_block").len(), 1);
    }
}

// --- events ----------------------------------------------------------------

#[test]
fn events_prints_a_config_warning_on_stdout_and_carries_on() {
    let rig = Rig::new("events-bad-config");
    rig.config("sources = 3\n");
    let missing = rig.root.join("missing");
    let out = rig.run(&["events", LEAD, "--reports", missing.to_str().unwrap()]);
    assert_eq!(out.code, Some(1));
    // One line, before anything else: the lead's monitor reads it.
    let want = format!(
        "rexroster events: following no sources from the config: config {}: sources must be ",
        rig.config_path().display()
    );
    assert!(out.stdout.starts_with(&want), "{}", out.stdout);
    assert_eq!(out.stdout.lines().count(), 1, "{}", out.stdout);
    assert!(out.stdout.ends_with('\n'));
    assert!(
        out.stderr
            .starts_with(&format!("rexroster: --reports {}: ", missing.display())),
        "{}",
        out.stderr
    );
    // --source flags replace the file, so it isn't read.
    let out = rig.run(&[
        "events",
        LEAD,
        "--source",
        "bert:session:1",
        "--reports",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(out.code, Some(1));
    assert_eq!(out.stdout, "");
    assert!(
        out.stderr
            .starts_with(&format!("rexroster: --reports {}: ", missing.display())),
        "{}",
        out.stderr
    );
}

#[test]
fn events_fails_when_the_event_stream_ends() {
    let rig = Rig::new("events-ends");
    rig.reply("session.list_blocks", &json!({ "blocks": [] }));
    let out = rig.run(&["events", LEAD]);
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert_eq!(out.stdout, "rexroster events: the rex event stream ended\n");
    assert_eq!(out.stderr, "rexroster: the rex event stream ended\n");
}

/// A session whose only worker, `a`, closes. Its event stream then goes on with
/// the shell commands `then`, and Rex lists no blocks any more. On another
/// source, `c` closes, and the first stream ends then if there is a file `drop`.
fn rig_whose_last_worker_closes(name: &str, then: &str) -> Rig {
    let rig = Rig::new(name);
    rig.reply("session.list_blocks.0", &blocks(&["a"]));
    rig.reply("session.list_blocks", &blocks(&[]));
    let meta = json!({ "lead": LEAD }).to_string();
    rig.reply(
        "block",
        &json!({"records": [
            {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
            {"app": "claude-code", "state": "blocked", "msg": "Allow?"},
        ]}),
    );
    let event = json!({"type": "session_event",
        "payload": {"event": {"type": "$1", "payload": {"block_id": "block:$2"}}}});
    let script = format!(
        "event() {{ echo '{event}' | sed \"s/[$]1/$1/; s/[$]2/$2/\"; }}
        until [ -f \"$dir/block.n\" ]; do sleep 0.05; done; sleep 0.3
        if [ \"$server\" ]; then
          event block_closed c
          if [ -f \"$dir/drop\" ]; then rm \"$dir/drop\"; exit 0; fi
          exec sleep 30
        fi
        while [ -f \"$dir/drop\" ]; do sleep 0.05; done; sleep 0.3
        event block_closed a; {then}"
    );
    std::fs::write(rig.root.join("fake/events.sh"), script).unwrap();
    rig
}

fn blocks(names: &[&str]) -> Value {
    let block = |b: &&str| json!({"block_id": format!("block:{b}"), "label": b});
    json!({"blocks": names.iter().map(block).collect::<Vec<_>>()})
}

const B_FOLLOWED: &str = "a blocked: Allow?\na closed\nb blocked: Allow?\n\
    rexroster events: the rex event stream ended\n";

#[test]
fn events_goes_on_for_a_worker_that_exists_when_the_last_one_closes() {
    for (name, then, failures) in [
        ("events-next-queued", "event block_created b; sleep 1", 0),
        // Its event hasn't arrived.
        ("events-next-listed", "sleep 1", 0),
        // A listing that fails doesn't say that there is none.
        ("events-next-unlisted", "sleep 5", 2),
    ] {
        let rig = rig_whose_last_worker_closes(name, then);
        rig.reply("session.list_blocks", &blocks(&["b"]));
        for n in 1..=failures {
            rig.fail(&format!("session.list_blocks.{n}"), "boom");
        }
        let out = rig.run(&["events", LEAD]);
        assert_eq!((out.stdout.as_str(), out.code), (B_FOLLOWED, Some(1)));
    }
}

#[test]
fn events_goes_on_for_a_worker_made_while_it_lists_another_source() {
    let then = r#"until [ -f "$dir/slow" ]; do sleep 0.05; done; event block_created b; sleep 3"#;
    let rig = rig_whose_last_worker_closes("events-next-slow", then);
    // Each source is listed at the start and again before the end.
    rig.reply("session.list_blocks.1", &blocks(&["c"]));
    rig.reply("session.list_blocks.2", &blocks(&[]));
    let slow = format!("touch \"$dir/slow\"; sleep 1; echo '{}'", blocks(&[]));
    std::fs::write(rig.root.join("fake/session.list_blocks.3.sh"), slow).unwrap();
    rig.reply("session.list_blocks", &blocks(&["b"]));
    let out = rig.run(&["events", LEAD, "--source", "bert:session:1"]);
    assert!(
        out.stdout.contains("\nb blocked: Allow?\n"),
        "{}",
        out.stdout
    );
    assert_eq!(out.code, Some(1));
}

#[test]
fn events_ends_quietly_once_nothing_is_left() {
    let gone = "failed: session gone (status=404 code=session_not_found)";
    for (name, then, listing) in [
        ("events-none-left", "exec sleep 30", None),
        // The session went with the worker. The stream may stay open.
        ("events-session-gone", "exec sleep 30", Some(gone)),
        // The stream ended at once, before any listing failed.
        ("events-rex-gone", "", None),
    ] {
        let rig = rig_whose_last_worker_closes(name, then);
        if let Some(err) = listing {
            rig.fail("session.list_blocks", err);
        }
        let start = Instant::now();
        let out = rig.run(&["events", LEAD]);
        assert!(start.elapsed() < Duration::from_secs(15), "{name}");
        assert_eq!(out.stdout, "a blocked: Allow?\na closed\n", "{name}");
        assert_eq!((out.code, out.stderr.as_str()), (Some(0), ""), "{name}");
    }
}

#[test]
fn events_says_that_rex_went_away_before_it_could_list_the_blocks() {
    let rig = rig_whose_last_worker_closes("events-rex-unsure", "sleep 2");
    rig.fail("session.list_blocks", "boom");
    let out = rig.run(&["events", LEAD]);
    assert_eq!(
        out.stdout,
        "a blocked: Allow?\na closed\nrexroster events: the rex event stream ended\n"
    );
    assert_eq!(out.code, Some(1));
}

#[test]
fn events_says_that_rex_went_away_while_another_source_cannot_list() {
    let rig = rig_whose_last_worker_closes("events-other-unsure", "sleep 3");
    rig.reply("session.list_blocks.1", &blocks(&["c"]));
    rig.reply("session.list_blocks.2", &blocks(&[]));
    rig.fail("session.list_blocks", "boom");
    std::fs::remove_file(rig.root.join("fake/session.list_blocks.json")).unwrap();
    let out = rig.run(&["events", LEAD, "--source", "bert:session:1"]);
    let end = "\nrexroster events: the rex event stream ended\n";
    assert!(out.stdout.ends_with(end), "{}", out.stdout);
    assert_eq!(out.code, Some(1));
}

#[test]
fn events_waits_for_a_source_that_is_down_when_the_last_worker_closes() {
    let rig = rig_whose_last_worker_closes("events-other-down", "sleep 8");
    rig.reply("session.list_blocks.1", &blocks(&["c"]));
    // From then on only the other source has one.
    std::fs::remove_file(rig.root.join("fake/session.list_blocks.json")).unwrap();
    let (none, b) = (blocks(&[]), blocks(&["b"]));
    let list = format!("if [ \"$server\" ]; then echo '{b}'; else echo '{none}'; fi");
    std::fs::write(rig.root.join("fake/session.list_blocks.sh"), list).unwrap();
    std::fs::write(rig.root.join("fake/drop"), "").unwrap();
    let out = rig.run(&["events", LEAD, "--source", "bert:session:1"]);
    let back = "\nrexroster events: bert: reconnected\nbert/b blocked: Allow?\n";
    assert!(out.stdout.contains(back), "{}", out.stdout);
    assert_eq!(out.code, Some(1));
}

// --- tag -------------------------------------------------------------------

/// The meta record `tag` wrote after its clear, decoded, and the output after
/// it. Without a terminal, the records go to stdout.
fn split_meta(stdout: &str) -> (Value, &str) {
    let (record, rest) = stdout
        .strip_prefix("\x1b]7501;state=clear\x1b\\")
        .and_then(|s| s.strip_prefix("\x1b]7501;state=idle:id=meta:app=rexlead:msg="))
        .and_then(|s| s.split_once("\x1b\\"))
        .unwrap_or_else(|| panic!("{stdout:?}"));
    let meta = serde_json::from_slice(&STANDARD.decode(record).unwrap()).unwrap();
    (meta, rest)
}

#[test]
fn events_reads_a_worker_again_while_other_events_keep_coming() {
    let rig = Rig::new("events-reread");
    rig.reply(
        "session.list_blocks",
        &json!({"blocks": [{"block_id": "block:w", "label": "fix", "placement": "detached"}]}),
    );
    rig.fail("block.0", "boom");
    let meta = json!({ "lead": LEAD }).to_string();
    rig.reply(
        "block",
        &json!({"records": [
            {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
            {"app": "claude-code", "state": "blocked", "msg": "Allow?"},
        ]}),
    );
    // Another block's status, every 0.2 s: `events` never has a quiet second.
    let record = json!({"app": "claude-code", "state": "working"});
    let status = json!({"block_id": "block:x", "name": "program_status_changed",
        "payload": {"record": record}});
    let line = json!({"type": "session_event",
        "payload": {"event": {"type": "block_event", "payload": status}}});
    std::fs::write(
        rig.root.join("fake/events.sh"),
        format!("for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do echo '{line}'; sleep 0.2; done"),
    )
    .unwrap();
    let out = rig.run(&["events", LEAD]);
    assert_eq!(
        out.stdout,
        "fix blocked: Allow?\nrexroster events: the rex event stream ended\n"
    );
}

#[test]
fn tag_writes_the_meta_record_then_runs_the_command() {
    let rig = Rig::new("tag");
    let out = rig.run(&["tag", LEAD, "--task", "t", "--", "sh", "-c", "printf ran"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let (meta, rest) = split_meta(&out.stdout);
    assert_eq!(rest, "ran");
    assert_eq!(
        meta,
        json!({ "lead": LEAD, "task": "t", "cwd": rig.root.to_str().unwrap() })
    );
}

#[test]
fn tag_fails_when_the_command_cannot_run() {
    let rig = Rig::new("tag-missing");
    let out = rig.run(&["tag", LEAD, "--", "/nonexistent/cmd"]);
    assert_eq!(out.code, Some(1));
    assert!(
        out.stderr
            .starts_with("rexroster: running /nonexistent/cmd: "),
        "{}",
        out.stderr
    );
    // The meta record, then an error record with what stderr says.
    let error = out
        .stdout
        .split("\x1b\\")
        .find_map(|r| r.strip_prefix("\x1b]7501;state=error:app=rexroster:msg="))
        .unwrap_or_else(|| panic!("{:?}", out.stdout));
    assert!(out.stdout.contains("\x1b]7501;state=idle:id=meta:"));
    let error = String::from_utf8(STANDARD.decode(error).unwrap()).unwrap();
    assert_eq!(out.stderr, format!("rexroster: {error}\n"));
}

/// The records a terminal holds after `output`, as id and state: each
/// sequence replaces the record with its id, and a clear with no id removes
/// them all.
fn records_after(output: &str) -> Vec<(String, String)> {
    let mut records = std::collections::BTreeMap::new();
    for seq in output.split("\x1b]7501;").skip(1) {
        let body = seq.split_once("\x1b\\").unwrap().0;
        let field = |key: &str| {
            body.split(':')
                .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))
                .unwrap_or_default()
                .to_owned()
        };
        if field("state") == "clear" {
            assert_eq!(field("id"), "");
            records.clear();
        } else {
            records.insert(field("id"), field("state"));
        }
    }
    records.into_iter().collect()
}

#[test]
fn a_retry_in_the_same_terminal_drops_the_failure() {
    let rig = Rig::new("tag-retry");
    let failed = rig.run(&["tag", LEAD, "--", "/nonexistent/cmd"]).stdout;
    let pair = |id: &str, state: &str| (id.to_owned(), state.to_owned());
    assert_eq!(
        records_after(&failed),
        [pair("", "error"), pair("meta", "idle")]
    );
    let retried = rig.run(&["tag", LEAD, "--", "true"]).stdout;
    assert_eq!(records_after(&(failed + &retried)), [pair("meta", "idle")]);
}

// --- pin -------------------------------------------------------------------

#[test]
fn pin_prints_the_label_it_pinned() {
    let rig = Rig::new("pin");
    rig.view("old");
    let out = rig.run(&["pin", LEAD, "new"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout, "new\n");
    assert_eq!(out.stderr, "");
    assert_eq!(
        rig.calls("session.set_label"),
        [json!({ "session_id": SESSION, "label": "new" })]
    );
    // Without a label, the current one.
    let out = rig.run(&["pin", LEAD]);
    assert_eq!(out.stdout, "old\n");
}

#[test]
fn pin_warns_when_the_rename_is_unknown() {
    let rig = Rig::new("pin-unknown");
    rig.view("old");
    std::fs::rename(
        rig.root.join("fake/session.view.json"),
        rig.root.join("fake/session.view.0.json"),
    )
    .unwrap();
    rig.fail("session.view", "gone");
    rig.fail("session.set_label", "lost");
    let out = rig.run(&["pin", LEAD, "new"]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout, "new\n");
    assert_eq!(
        out.stderr,
        "rexroster: pinned \"new\", but whether the session was renamed to it is unknown: \
         calling session.set_label: rex api failed: lost; \
         reading the label back failed too: calling session.view: rex api failed: gone\n"
    );
}

#[test]
fn pin_refuses_an_empty_label() {
    let rig = Rig::new("pin-empty");
    let out = rig.run(&["pin", LEAD, ""]);
    assert_eq!(out.code, Some(1));
    assert_eq!(out.stderr, "rexroster: the label is empty\n");
    assert!(rig.log().is_empty());
}

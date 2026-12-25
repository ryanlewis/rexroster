//! `rexroster open` and `rexroster spawn`.

use std::ffi::{OsStr, OsString};
use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::lock::Lock;
use crate::pin;
use crate::rex::{self, BlockInfo, Rex, SHELL_FLAVOR};
use crate::size;

/// Where the roster opens when the lead isn't a tiled pane: top right of the
/// lead's tab. Over a tiled lead it opens this size at the pane's top right.
/// About the compact view's width in a wide window, so the first fit moves
/// it little.
pub const ROSTER_BOUNDS: [f64; 4] = [0.84, 0.02, 0.15, 0.12];

/// The roster's block label once it is leaving, so `open` and `spawn` no
/// longer take it for a live roster while its block closes.
pub const LEAVING_LABEL: &str = "roster (closing)";

/// The label Rex gives a plain shell's block, for a pane that was a roster's.
const PLAIN_LABEL: &str = "shell";

/// What macOS starts every terminal's program under.
const LOGIN: &str = "login";

/// Shells Rex may start in a pane it brings back, besides `$SHELL`.
const SHELLS: [&str; 13] = [
    "ash", "bash", "csh", "dash", "elvish", "fish", "ksh", "mksh", "nu", "pwsh", "sh", "tcsh",
    "zsh",
];

/// The roster's block label: `roster-` and the last 6 characters of the lead's id.
pub fn roster_label(lead: &str) -> String {
    let tail: String = lead
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("roster-{tail}")
}

/// The lock that `open` holds while it checks for the roster and creates
/// it, `spawn` while it pins and starts a worker, `pin` while it changes the
/// pin and renames the session, and the roster while it decides to exit and
/// leaves. It sits next to the pin file and is named
/// after it, because the roster is handed the pin file's path and runs in an
/// environment that may name a different lock directory or server.
pub fn open_lock(pin: &Path) -> std::path::PathBuf {
    pin.with_extension("lock")
}

/// Whether the pane of `block`, labelled as a roster, runs something else.
/// After a restart the Rex server brings a roster's pane back with its label
/// but running a shell, by then perhaps with another program in front.
///
/// Only something else seen there counts. A new roster has its label before
/// its process is up, and a second roster is worse than a late one, so no
/// process yet, or no readable answer, is not a dead roster. Nor is a roster
/// that someone started from the shell, nor another shell there, a script
/// say, which may have started one. macOS runs every program under
/// `login`, and a live roster there shows only that, so `login` in front says
/// nothing.
fn is_dead(rex: &dyn Rex, session: &str, block: &str, exe: &Path) -> bool {
    let Ok(process) = rex.block_call(session, block, "process") else {
        return false;
    };
    let (child, front) = (&process["child"], &process["foreground"]);
    let (Some(top), Some(name)) = (child["name"].as_str(), front["name"].as_str()) else {
        return false;
    };
    let roster = name == "rexroster" || front["path"].as_str().is_some_and(|p| Path::new(p) == exe);
    // `open` or `spawn` run from the pane is in front of its shell.
    let us = front["pid"] == std::process::id();
    // At its prompt the pane's own shell is in front; another may be a script.
    let script = is_shell(top) && is_shell(name) && child["pid"] != front["pid"];
    (top == LOGIN || is_shell(top)) && name != LOGIN && !script && (us || !roster)
}

fn is_shell(name: &str) -> bool {
    let own = std::env::var_os("SHELL").map(PathBuf::from);
    SHELLS.contains(&name) || own.is_some_and(|s| s.file_name() == Some(OsStr::new(name)))
}

/// What a session's listing says about the lead's roster. Read once, with
/// the open lock held, so pinning and opening go by the same answer.
struct Listing {
    blocks: Vec<BlockInfo>,
    /// The lead's roster is open.
    open: bool,
    /// Some lead's roster is leaving.
    leaving: bool,
}

/// Read the session's [`Listing`]. A dead roster's pane loses its label, so
/// nothing takes it for a roster again; it stays open, as someone may be
/// using its shell.
fn listing(rex: &dyn Rex, session: &str, lead: &str, exe: &Path) -> Result<Listing> {
    let label = roster_label(lead);
    let blocks = rex::list_blocks(rex, session)?;
    let (mut open, mut leaving) = (false, false);
    for block in &blocks {
        let live = match &block.label {
            l if *l == label => &mut open,
            l if l == LEAVING_LABEL => &mut leaving,
            _ => continue,
        };
        if is_dead(rex, session, &block.id, exe) {
            // If this fails the pane is found dead again next time.
            let _ = rex.call(
                "session.set_block_label",
                json!({ "session_id": session, "block_id": block.id, "label": PLAIN_LABEL }),
            );
        } else {
            *live = true;
        }
    }
    Ok(Listing {
        blocks,
        open,
        leaving,
    })
}

/// Whether any of `blocks` is the lead's worker, by its meta record, or is a
/// terminal that can't be read. Other kinds of block, such as a port forward,
/// have no records to read and are never workers.
fn may_have_workers(rex: &dyn Rex, session: &str, lead: &str, blocks: &[BlockInfo]) -> bool {
    let is_ours = |status: &Value| {
        let records = status["records"].as_array().into_iter().flatten();
        records
            .filter(|r| r["id"] == "meta" && r["app"] == "rexlead")
            .filter_map(|r| serde_json::from_str::<Value>(r["msg"].as_str()?).ok())
            .any(|meta| meta["lead"] == lead)
    };
    let terminal = |b: &BlockInfo| b.flavor.as_deref().is_none_or(|f| f == SHELL_FLAVOR);
    let others = blocks.iter().filter(|b| b.id != lead);
    others.filter(|b| terminal(b)).any(|b| {
        rex.block_call(session, &b.id, "program_status")
            .map_or(true, |status| is_ours(&status))
    })
}

/// What [`open`] did.
#[derive(Debug)]
pub struct Opened {
    /// The new roster's layer, or `None` when one is already open.
    pub layer: Option<String>,
    /// Why the session's label couldn't be pinned. The roster is open
    /// regardless.
    pub pin_error: Option<String>,
}

/// Open the lead's roster unless one is already open. A roster it creates
/// keeps the name the session has now, unless a pin is already held (see
/// [`pin_label`]).
///
/// `flags` are passed on to the roster's command line after `--lead <lead>`
/// and `--pin-file <path>`. A lock in `lock_dir` keeps two opens at once from
/// both creating a roster. The pin file's path goes on the command line
/// because the roster runs in the Rex server's environment, whose temp
/// directory may not be ours.
pub fn open(
    rex: &dyn Rex,
    session: &str,
    lead: &str,
    exe: &Path,
    flags: &[String],
    lock_dir: &Path,
) -> Result<Opened> {
    let _lock = Lock::acquire(&open_lock(&pin::path(lock_dir, session, lead)))?;
    let listing = listing(rex, session, lead, exe)?;
    if listing.open {
        return Ok(Opened {
            layer: None,
            pin_error: None,
        });
    }
    let pin_error = pin_label(rex, session, lead, lock_dir, &listing)
        .err()
        .map(|err| format!("{err:#}"));
    Ok(Opened {
        layer: create(rex, session, lead, exe, flags, lock_dir)?,
        pin_error,
    })
}

/// Create the lead's roster, with the open lock held and none open. Returns
/// the new layer's id.
fn create(
    rex: &dyn Rex,
    session: &str,
    lead: &str,
    exe: &Path,
    flags: &[String],
    lock_dir: &Path,
) -> Result<Option<String>> {
    let label = roster_label(lead);
    let view = rex.call("session.view", json!({ "session_id": session }))?;
    let window = rex::window_of(&view, lead)
        .with_context(|| format!("lead {lead} is not in a window of this session"))?;
    let bounds = match rex::tiled_area_of(&view, lead) {
        Some((w, area)) if w == window => {
            let [_, _, width, height] = ROSTER_BOUNDS;
            let (x, y) = size::corner_place(area, width, height);
            [x, y, width, height]
        }
        _ => ROSTER_BOUNDS,
    };
    let pin = pin::path(lock_dir, session, lead);
    let mut command = vec![
        utf8(exe.as_os_str())?,
        "--lead".to_owned(),
        lead.to_owned(),
        "--pin-file".to_owned(),
        utf8(pin.as_os_str())?,
    ];
    command.extend(flags.iter().cloned());
    let out = rex.call(
        "session.new_layer",
        json!({
            "session_id": session,
            "window_id": window,
            "bounds": bounds,
            "focus": false,
            "layout": { "block": {
                "flavor": SHELL_FLAVOR,
                "label": label,
                "options": { "shell": "none", "command": command },
            }},
        }),
    )?;
    Ok(out["layer_id"].as_str().map(str::to_owned))
}

/// The worker block's command: `<exe> tag <lead> [--task=<task>] -- <cmd...>`.
/// The task is one argument with its flag, as `tag` would take a separate
/// one that starts with `-` for another flag.
pub fn worker_command(
    exe: &Path,
    lead: &str,
    task: Option<&str>,
    cmd: &[OsString],
) -> Result<Vec<String>> {
    let mut argv = vec![utf8(exe.as_os_str())?, "tag".to_owned(), lead.to_owned()];
    if let Some(task) = task {
        argv.push(format!("--task={task}"));
    }
    argv.push("--".to_owned());
    for arg in cmd {
        argv.push(utf8(arg)?);
    }
    Ok(argv)
}

/// `--cwd` as an absolute path, or an error if a worker can't start in it:
/// Rex would start the worker in the home directory and say nothing.
fn worker_cwd(cwd: &Path) -> Result<String> {
    let cwd = std::path::absolute(cwd).context("resolving --cwd")?;
    // Looking up `.` in it needs a directory, and one we may enter.
    std::fs::metadata(cwd.join(".")).with_context(|| format!("--cwd {}", cwd.display()))?;
    utf8(cwd.as_os_str())
}

pub struct Spawn<'a> {
    pub lead: &'a str,
    pub name: &'a str,
    pub task: Option<&'a str>,
    pub cwd: Option<&'a Path>,
    pub cmd: &'a [OsString],
}

pub struct Spawned {
    /// The JSON line spawn prints: `{"block_id":…,"roster_layer_id":…}`.
    pub json: Value,
    /// Why the roster couldn't be opened. The worker is running regardless.
    pub open_error: Option<String>,
    /// Why the session's label couldn't be pinned.
    pub pin_error: Option<String>,
}

/// Pin the session's label for the lead, unless a pin is already held: a pin
/// file, and a live roster to keep it, a roster that gave up its label
/// without getting going (a roster that left normally dropped its pin), or a
/// live worker, which may have renamed the session since. Any other pin is
/// left from an earlier run, so it is replaced. `spawn` runs this before the
/// worker starts, so the label is still the lead's.
fn pin_label(
    rex: &dyn Rex,
    session: &str,
    lead: &str,
    lock_dir: &Path,
    listing: &Listing,
) -> Result<()> {
    let path = pin::path(lock_dir, session, lead);
    if pin::read(&path).is_some()
        && (listing.open
            || listing.leaving
            || may_have_workers(rex, session, lead, &listing.blocks))
    {
        return Ok(());
    }
    match pin::session_label(rex, session)? {
        Some(current) => pin::write(&path, &current),
        None => Ok(()),
    }
}

/// Create the worker's block. Rex can make it and the reply still get lost,
/// so unless the first call surely made nothing, ask once more with the same
/// key: Rex answers a repeat with the block it already made. Once only, as
/// the open lock may be held meanwhile.
fn new_block(rex: &dyn Rex, session: &str, name: &str, options: &Value) -> Result<Value> {
    let method = "session.new_block";
    let params = json!({
        "session_id": session,
        "flavor": SHELL_FLAVOR,
        "label": name,
        "options": options,
        "idempotency_key": unique_key(),
    });
    match rex.call(method, params.clone()) {
        Err(err) if !rex::did_nothing(&err) => rex
            .repeat(method, params)
            .unwrap_or(Err(err))
            .with_context(|| {
                format!(
                    "the worker may have started: look for a new block labelled {name:?} in \
                     `rex block ls -s {session} --short=false` before you spawn it again"
                )
            }),
        done => done,
    }
}

/// A key no other `spawn` uses, on this machine or another: two workers
/// under one key would be one. Rex takes up to 128 bytes.
fn unique_key() -> String {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_nanos());
    // The standard library seeds each process's hashers from the system's
    // random source.
    let random = RandomState::new().hash_one(time);
    format!("rexroster-{}-{time}-{random:016x}", std::process::id())
}

/// Start a detached worker block, then open the roster. A `--cwd` the worker
/// can't start in is refused before anything is made. The open lock is held
/// from there on, so a roster deciding to exit either sees the new worker
/// and stays, or has left before the pin check. A roster that left by
/// giving up its label also dropped the pin, so this spawn pins afresh and
/// opens a new roster; one that gave up its label without getting going kept
/// the pin, so while its block is still listed this spawn keeps the pin and
/// opens a new roster. One that couldn't relabel kept both, so while its
/// block is still listed this spawn keeps the pin and opens none. A roster
/// whose listing kept failing may exit without seeing the new worker if its
/// event hadn't arrived yet.
pub fn spawn(
    rex: &dyn Rex,
    session: &str,
    spec: &Spawn,
    exe: &Path,
    path: Option<&OsString>,
    lock_dir: &Path,
) -> Result<Spawned> {
    let cwd = spec.cwd.map(worker_cwd).transpose()?;
    // Without the lock (say the lock directory is unusable) or the listing
    // the worker still starts, unpinned and with no roster opened for it.
    let listed = Lock::acquire(&open_lock(&pin::path(lock_dir, session, spec.lead)))
        .and_then(|lock| Ok((lock, listing(rex, session, spec.lead, exe)?)));
    let pin_error = match &listed {
        Ok((_, listing)) => pin_label(rex, session, spec.lead, lock_dir, listing)
            .err()
            .map(|err| format!("{err:#}")),
        Err(err) => Some(format!("{err:#}")),
    };
    let mut options = json!({
        // No shell: it would print a prompt, and Rex drops idle records at a
        // new prompt, which would lose the meta record.
        "shell": "none",
        "command": worker_command(exe, spec.lead, spec.task, spec.cmd)?,
    });
    // Without a shell the block gets only the server's minimal PATH, so pass
    // ours on for the worker to find its tools.
    if let Some(path) = path {
        let dirs: Vec<String> = std::env::split_paths(path)
            .filter_map(|p| p.to_str().map(str::to_owned))
            .filter(|p| !p.is_empty())
            .collect();
        options["path_prepend"] = json!(dirs);
    }
    if let Some(cwd) = cwd {
        options["cwd"] = json!(cwd);
    }
    let out = new_block(rex, session, spec.name, &options)?;
    let block = out["block_id"]
        .as_str()
        .context("session.new_block returned no block id")?;
    // The block exists now, so its id must reach the caller even if open fails.
    let opened = listed.and_then(|(_lock, listing)| match listing.open {
        true => Ok(None),
        false => create(rex, session, spec.lead, exe, &[], lock_dir),
    });
    let (layer, open_error) = match opened {
        Ok(layer) => (layer, None),
        Err(err) => (None, Some(format!("{err:#}"))),
    };
    Ok(Spawned {
        json: json!({ "block_id": block, "roster_layer_id": layer }),
        open_error,
        pin_error,
    })
}

fn utf8(s: &std::ffi::OsStr) -> Result<String> {
    s.to_str()
        .map(str::to_owned)
        .with_context(|| format!("{} is not valid UTF-8", s.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::rex::fake::Fake;

    const LEAD: &str = "block:0000-lead-a1b2c3";

    /// A lock directory for one test, removed when the test ends.
    struct Locks(std::path::PathBuf);

    impl std::ops::Deref for Locks {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Locks {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn locks() -> Locks {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Locks(
            std::env::temp_dir().join(format!("rexroster-launch-test-{}-{n}", std::process::id())),
        )
    }

    fn pin_arg(dir: &Path) -> String {
        pin::path(dir, "s", LEAD).to_str().unwrap().to_owned()
    }

    fn view() -> Value {
        json!({"windows": [{"window_id": "window:w", "layers": [
            {"layer_id": "layer:t", "kind": "tiled", "blocks": [{"block_id": LEAD}]}
        ]}]})
    }

    #[test]
    fn open_places_the_roster_at_the_top_right_of_a_tiled_lead() {
        let dir = locks();
        let rex = Fake::default();
        rex.on("session.list_blocks", json!({"blocks": []}));
        rex.on(
            "session.view",
            json!({"windows": [{"window_id": "window:w", "layers": [
                {"layer_id": "layer:t", "kind": "tiled",
                 "layout": {"rect": [0, 0, 1, 1], "children": [
                    {"rect": [0, 0, 0.5, 1], "block_id": LEAD},
                    {"rect": [0.5, 0, 0.5, 1], "block_id": "block:b"}]},
                 "blocks": [{"block_id": LEAD}, {"block_id": "block:b"}]}
            ]}]}),
        );
        rex.on("session.new_layer", json!({"layer_id": "layer:new"}));
        open(&rex, "s", LEAD, Path::new("/bin/rexroster"), &[], &dir).unwrap();
        let b = &rex.params("session.new_layer")[0]["bounds"];
        let b: Vec<f64> = b
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_f64().unwrap())
            .collect();
        let want = [0.34, 0.02, 0.15, 0.12];
        assert!(
            b.iter().zip(want).all(|(x, y)| (x - y).abs() < 1e-9),
            "{b:?}"
        );
    }

    #[test]
    fn label_uses_the_last_six_characters() {
        assert_eq!(roster_label(LEAD), "roster-a1b2c3");
        assert_eq!(roster_label("abc"), "roster-abc");
    }

    #[test]
    fn open_creates_the_layer_top_right_without_focus() {
        let dir = locks();
        let rex = Fake::default();
        rex.on("session.list_blocks", json!({"blocks": []}));
        rex.on("session.view", view());
        rex.on("session.new_layer", json!({"layer_id": "layer:new"}));
        let id = open(&rex, "s", LEAD, Path::new("/bin/rexroster"), &[], &dir)
            .unwrap()
            .layer;
        assert_eq!(id.as_deref(), Some("layer:new"));
        let p = &rex.params("session.new_layer")[0];
        assert_eq!(p["window_id"], "window:w");
        assert_eq!(p["bounds"], json!(ROSTER_BOUNDS));
        assert_eq!(p["focus"], false);
        let block = &p["layout"]["block"];
        assert_eq!(block["label"], "roster-a1b2c3");
        assert_eq!(
            block["options"]["command"],
            json!([
                "/bin/rexroster",
                "--lead",
                LEAD,
                "--pin-file",
                pin_arg(&dir)
            ])
        );
    }

    #[test]
    fn open_is_idempotent() {
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:r", "label": "roster-a1b2c3", "placement": "placed"}]}),
        );
        assert_eq!(
            open(&rex, "s", LEAD, Path::new("/x"), &[], &locks())
                .unwrap()
                .layer,
            None
        );
        assert_eq!(rex.methods(), ["session.list_blocks", "block:r process"]);
    }

    /// A session listing the lead's roster block, with `process` answering
    /// `child` for it, and a view that names the session `lead name`.
    fn with_roster(label: &str, process: Value) -> Fake {
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:r", "label": label}]}),
        );
        rex.on("block:r process", process);
        rex.on(
            "session.view",
            json!({"label": "lead name", "windows": view()["windows"]}),
        );
        rex.on("session.new_block", json!({"block_id": "block:w"}));
        rex.on("session.new_layer", json!({"layer_id": "layer:new"}));
        rex.on_call("session.set_block_label", |rex| {
            if rex.failing.borrow().is_empty() {
                let label = rex.params("session.set_block_label")[0]["label"].clone();
                let blocks = json!([{"block_id": "block:r", "label": label}]);
                rex.on("session.list_blocks", json!({ "blocks": blocks }));
            }
        });
        rex
    }

    /// What Rex says of a pane it brought back after a restart.
    fn a_shell() -> Value {
        let zsh = json!({"pid": 7, "name": "zsh", "path": "/usr/bin/zsh", "argv0": "-zsh"});
        json!({"last_exit": null, "child": zsh, "foreground": zsh})
    }

    /// The status of a block that `tag` marked as a worker of `lead`.
    fn tagged(lead: &str) -> Value {
        let msg = json!({"lead": lead, "task": null}).to_string();
        json!({"records": [
            {"state": "working", "app": "claude-code"},
            {"id": "meta", "state": "idle", "app": "rexlead", "msg": msg}
        ]})
    }

    /// No roster is listed, the pin says `pinned`, a worker has renamed the
    /// session, and the lead's own block and `block:w1` have `status`.
    fn reopening(dir: &Path, status: Value) -> Fake {
        pin::write(&pin::path(dir, "s", LEAD), "pinned").unwrap();
        let rex = with_roster("", Value::Null);
        rex.on(
            "session.list_blocks",
            json!({"blocks": [
                {"block_id": LEAD, "label": "shell"},
                {"block_id": "block:w1", "label": "w1", "placement": "detached"}
            ]}),
        );
        rex.on(&format!("{LEAD} program_status"), tagged(LEAD));
        rex.on("block:w1 program_status", status);
        rex.on(
            "session.view",
            json!({"label": "worker title", "windows": view()["windows"]}),
        );
        rex
    }

    /// The pin after `open`, and after `spawn`, on the session that
    /// `session` makes. Both open a roster.
    fn pins_after(session: impl Fn(&Path) -> Fake) -> [String; 2] {
        let cmd = ["true".into()];
        [false, true].map(|spawning| {
            let dir = locks();
            let rex = session(&dir);
            if spawning {
                spawn(&rex, "s", &worker(&cmd), Path::new("/x"), None, &dir).unwrap();
            } else {
                open(&rex, "s", LEAD, Path::new("/x"), &[], &dir).unwrap();
            }
            assert_eq!(rex.params("session.new_layer").len(), 1);
            pin::read(&pin::path(&dir, "s", LEAD)).unwrap()
        })
    }

    #[test]
    fn a_pin_stays_while_the_lead_has_live_workers() {
        let live = |dir: &Path| reopening(dir, tagged(LEAD));
        assert_eq!(pins_after(live), ["pinned", "pinned"]);
        // Nobody can tell whether this one is the lead's.
        let unknown = |dir: &Path| {
            let rex = reopening(dir, Value::Null);
            rex.fail("block:w1 program_status");
            rex
        };
        assert_eq!(pins_after(unknown), ["pinned", "pinned"]);
    }

    #[test]
    fn a_block_that_is_no_terminal_does_not_keep_a_pin() {
        // A port forward: it has no status, now or ever.
        let forward = |flavor: Value| {
            move |dir: &Path| {
                let rex = reopening(dir, Value::Null);
                rex.fail("block:w1 program_status");
                rex.on(
                    "session.list_blocks",
                    json!({"blocks": [
                        {"block_id": LEAD, "label": "shell", "flavor": SHELL_FLAVOR},
                        {"block_id": "block:w1", "label": "8080", "flavor": flavor}
                    ]}),
                );
                rex
            }
        };
        let tunnel = json!("com.superlogical.tunnel.dial");
        assert_eq!(
            pins_after(forward(tunnel)),
            ["worker title", "worker title"]
        );
        // A terminal, or a block that may be one, can still be a worker.
        for flavor in [json!(SHELL_FLAVOR), Value::Null] {
            assert_eq!(pins_after(forward(flavor)), ["pinned", "pinned"]);
        }
    }

    #[test]
    fn a_pin_is_replaced_when_the_lead_has_no_live_workers() {
        // A worker brought back as a shell has no records.
        let restored = |dir: &Path| reopening(dir, json!({"records": []}));
        assert_eq!(pins_after(restored), ["worker title", "worker title"]);
        // The lead's id in another program's record means nothing.
        let mut other_app = tagged(LEAD);
        other_app["records"][1]["app"] = "other".into();
        let other_program = |dir: &Path| reopening(dir, other_app.clone());
        assert_eq!(pins_after(other_program), ["worker title", "worker title"]);
        let another_leads = |dir: &Path| reopening(dir, tagged("block:other"));
        assert_eq!(pins_after(another_leads), ["worker title", "worker title"]);
    }

    #[test]
    fn a_pane_whose_shell_came_back_is_a_dead_roster() {
        let zsh = &a_shell()["child"];
        let login = json!({"pid": 6, "name": "login", "path": "/usr/bin/login"});
        let me = json!({"pid": std::process::id(), "name": "rexroster", "path": "/x"});
        for process in [
            a_shell(),
            json!({"child": zsh, "foreground": {"pid": 9, "name": "vim"}}),
            // macOS starts the shell under login.
            json!({"child": login, "foreground": zsh, "ancestors": [login]}),
            // This very command, run from that pane.
            json!({"child": zsh, "foreground": me}),
        ] {
            let rex = with_roster("roster-a1b2c3", process.clone());
            open(&rex, "s", LEAD, Path::new("/x"), &[], &locks()).unwrap();
            assert_eq!(rex.params("session.new_layer").len(), 1, "{process}");
            assert_eq!(rex.params("session.set_block_label").len(), 1, "{process}");
        }
    }

    #[test]
    fn spawn_decides_once_whether_a_roster_is_open() {
        let dir = locks();
        let pin = pin::path(&dir, "s", LEAD);
        pin::write(&pin, "pinned").unwrap();
        // The pane's shell is still starting, and is up a moment later.
        let rex = with_roster("roster-a1b2c3", json!({"child": null}));
        rex.on_call("session.new_block", |rex| {
            rex.on("block:r process", a_shell());
        });
        let cmd = ["true".into()];
        let out = spawn(&rex, "s", &worker(&cmd), Path::new("/x"), None, &dir).unwrap();
        // Taken for live, so the pin is kept and no roster enforces it.
        assert_eq!(out.json["roster_layer_id"], Value::Null);
        assert!(rex.params("session.new_layer").is_empty());
        assert_eq!(pin::read(&pin).as_deref(), Some("pinned"));
    }

    fn worker(cmd: &[OsString]) -> Spawn<'_> {
        Spawn {
            lead: LEAD,
            name: "w",
            task: None,
            cwd: None,
            cmd,
        }
    }

    #[test]
    fn open_replaces_a_roster_pane_that_is_now_a_shell() {
        let rex = with_roster("roster-a1b2c3", a_shell());
        let id = open(&rex, "s", LEAD, Path::new("/x"), &[], &locks())
            .unwrap()
            .layer;
        assert_eq!(id.as_deref(), Some("layer:new"));
        // The pane loses the label, and nothing else happens to it.
        assert_eq!(
            rex.params("session.set_block_label"),
            [json!({"session_id": "s", "block_id": "block:r", "label": "shell"})]
        );
        assert!(!rex.methods().iter().any(|m| m == "block.close"));
    }

    #[test]
    fn open_replaces_a_dead_roster_whose_label_stays() {
        let rex = with_roster("roster-a1b2c3", a_shell());
        rex.fail("session.set_block_label");
        let id = open(&rex, "s", LEAD, Path::new("/x"), &[], &locks())
            .unwrap()
            .layer;
        assert_eq!(id.as_deref(), Some("layer:new"));
    }

    #[test]
    fn a_roster_is_live_unless_a_shell_is_seen_in_its_pane() {
        for process in [
            json!({"child": {"name": "rexroster", "argv0": "-rexroster"}}),
            // A binary by another name, and one Rex hasn't exec'd yet.
            json!({"child": {"name": "rr-dev", "argv0": "-rr-dev"}}),
            json!({"child": {"name": "rex"}}),
            json!({"child": null, "last_exit": null}),
            json!({"child": {"name": 3}}),
            json!({"foreground": {"name": "zsh"}}),
            // A roster someone started from the pane's shell.
            json!({"child": {"name": "zsh"}, "foreground": {"pid": 1, "name": "rexroster"}}),
            json!({"child": {"name": "zsh"}, "foreground": {"name": "rr-dev", "path": "/x"}}),
            // On macOS a live roster has login in front, as it runs under it
            // without a shell.
            json!({"child": {"name": "login"}, "foreground": {"name": "login"}}),
            json!({"child": {"name": "login"}, "foreground": null}),
            json!({"child": {"name": "zsh"}}),
            json!({"child": {"name": "zsh"}, "foreground": {"pid": 9}}),
            // A script in the pane's shell, which may have started one.
            json!({"child": {"pid": 7, "name": "zsh"}, "foreground": {"pid": 9, "name": "bash"}}),
            // Rex brings a pane back as a shell, so this is something else.
            json!({"child": {"name": "rr-dev"}, "foreground": {"name": "rr-helper"}}),
            Value::Null,
        ] {
            let rex = with_roster("roster-a1b2c3", process.clone());
            let id = open(&rex, "s", LEAD, Path::new("/x"), &[], &locks())
                .unwrap()
                .layer;
            assert_eq!(id, None, "{process}");
            assert!(
                rex.params("session.set_block_label").is_empty(),
                "{process}"
            );
        }
        let rex = with_roster("roster-a1b2c3", a_shell());
        rex.fail("block:r process");
        let id = open(&rex, "s", LEAD, Path::new("/x"), &[], &locks())
            .unwrap()
            .layer;
        assert_eq!(id, None);
    }

    #[test]
    fn a_live_roster_counts_beside_a_dead_one() {
        for order in [["block:r", "block:live"], ["block:live", "block:r"]] {
            let rex = with_roster("", a_shell());
            rex.on(
                "session.list_blocks",
                json!({"blocks": order.map(|id| json!({"block_id": id, "label": "roster-a1b2c3"}))}),
            );
            let id = open(&rex, "s", LEAD, Path::new("/x"), &[], &locks())
                .unwrap()
                .layer;
            assert_eq!(id, None);
            let relabelled = rex.params("session.set_block_label");
            assert_eq!(relabelled.len(), 1);
            assert_eq!(relabelled[0]["block_id"], "block:r");
        }
    }

    #[test]
    fn spawn_replaces_a_dead_roster_and_its_pin() {
        // Dead as a roster, and dead while it was leaving.
        for label in ["roster-a1b2c3", LEAVING_LABEL] {
            let dir = locks();
            let pin = pin::path(&dir, "s", LEAD);
            pin::write(&pin, "old name").unwrap();
            let rex = with_roster(label, a_shell());
            let cmd = ["true".into()];
            let out = spawn(&rex, "s", &worker(&cmd), Path::new("/x"), None, &dir).unwrap();
            assert_eq!(out.json["roster_layer_id"], "layer:new", "{label}");
            assert_eq!(pin::read(&pin).as_deref(), Some("lead name"), "{label}");
            assert_eq!(
                rex.params("session.set_block_label")[0]["label"],
                "shell",
                "{label}"
            );
        }
    }

    #[test]
    fn open_pins_the_current_name_for_the_roster_it_creates() {
        let dir = locks();
        let pin = pin::path(&dir, "s", LEAD);
        pin::write(&pin, "old name").unwrap();
        let rex = with_roster("other", Value::Null);
        open(&rex, "s", LEAD, Path::new("/x"), &[], &dir).unwrap();
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn open_leaves_the_pin_of_a_roster_that_holds_it() {
        // One that is open, and one that is leaving and kept its pin.
        for label in ["roster-a1b2c3", LEAVING_LABEL] {
            let dir = locks();
            let pin = pin::path(&dir, "s", LEAD);
            pin::write(&pin, "first").unwrap();
            let rex = with_roster(label, json!({"child": {"name": "rexroster"}}));
            open(&rex, "s", LEAD, Path::new("/x"), &[], &dir).unwrap();
            assert_eq!(pin::read(&pin).as_deref(), Some("first"), "{label}");
        }
        // Nor does it pin for an open roster that has none.
        let dir = locks();
        let rex = with_roster("roster-a1b2c3", Value::Null);
        open(&rex, "s", LEAD, Path::new("/x"), &[], &dir).unwrap();
        assert_eq!(pin::read(&pin::path(&dir, "s", LEAD)), None);
    }

    #[test]
    fn spawn_keeps_the_name_from_before_the_worker_started() {
        let dir = locks();
        let rex = with_roster("other", Value::Null);
        rex.on_call("session.new_block", |rex| {
            rex.on(
                "session.view",
                json!({"label": "worker title", "windows": view()["windows"]}),
            );
        });
        let cmd = ["true".into()];
        spawn(&rex, "s", &worker(&cmd), Path::new("/x"), None, &dir).unwrap();
        assert_eq!(rex.params("session.new_layer").len(), 1);
        let pin = pin::path(&dir, "s", LEAD);
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn worker_command_wraps_with_tag() {
        let cmd: Vec<OsString> = vec!["claude".into(), "--flag".into()];
        assert_eq!(
            worker_command(Path::new("/bin/rr"), "L", Some("fix it"), &cmd).unwrap(),
            [
                "/bin/rr",
                "tag",
                "L",
                "--task=fix it",
                "--",
                "claude",
                "--flag"
            ]
        );
        assert_eq!(
            worker_command(Path::new("/bin/rr"), "L", None, &cmd[..1]).unwrap(),
            ["/bin/rr", "tag", "L", "--", "claude"]
        );
    }

    #[test]
    fn keys_differ_and_fit_what_rex_takes() {
        let keys: HashSet<String> = (0..1000).map(|_| unique_key()).collect();
        assert_eq!(keys.len(), 1000);
        assert!(keys.iter().all(|key| key.len() <= 128), "{keys:?}");
    }

    #[test]
    fn spawn_creates_a_detached_block_then_opens() {
        let rex = Fake::default();
        rex.on("session.new_block", json!({"block_id": "block:w"}));
        rex.on("session.list_blocks", json!({"blocks": []}));
        rex.on("session.view", view());
        rex.on("session.new_layer", json!({"layer_id": "layer:r"}));
        let cmd: Vec<OsString> = vec!["sleep".into(), "1".into()];
        let spec = Spawn {
            lead: LEAD,
            name: "w1",
            task: Some("t"),
            cwd: Some(Path::new("/tmp")),
            cmd: &cmd,
        };
        let path = OsString::from("/opt/bin:/usr/bin");
        let out = spawn(
            &rex,
            "s",
            &spec,
            Path::new("/bin/rr"),
            Some(&path),
            &locks(),
        )
        .unwrap()
        .json;
        assert_eq!(
            out,
            json!({"block_id": "block:w", "roster_layer_id": "layer:r"})
        );
        let p = &rex.params("session.new_block")[0];
        assert_eq!(p["flavor"], SHELL_FLAVOR);
        assert_eq!(p["label"], "w1");
        assert_eq!(p["options"]["shell"], "none");
        assert_eq!(p["options"]["cwd"], "/tmp");
        assert_eq!(
            p["options"]["path_prepend"],
            json!(["/opt/bin", "/usr/bin"])
        );
        assert_eq!(
            p["options"]["command"],
            json!(["/bin/rr", "tag", LEAD, "--task=t", "--", "sleep", "1"])
        );
    }

    #[test]
    fn spawn_prints_null_when_the_roster_is_already_open() {
        let rex = Fake::default();
        rex.on("session.new_block", json!({"block_id": "block:w"}));
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:r", "label": "roster-a1b2c3"}]}),
        );
        let spec = Spawn {
            lead: LEAD,
            name: "w",
            task: None,
            cwd: None,
            cmd: &["true".into()],
        };
        let out = spawn(&rex, "s", &spec, Path::new("/bin/rr"), None, &locks()).unwrap();
        assert_eq!(
            out.json,
            json!({"block_id": "block:w", "roster_layer_id": null})
        );
        assert!(out.open_error.is_none());
        assert!(
            rex.params("session.new_block")[0]["options"]
                .get("cwd")
                .is_none()
        );
    }

    #[test]
    fn spawn_still_reports_the_block_when_open_fails() {
        // The lead is not in a window, so open fails after
        // the worker block already exists.
        let rex = Fake::default();
        rex.on("session.new_block", json!({"block_id": "block:w"}));
        rex.on("session.list_blocks", json!({"blocks": []}));
        rex.on("session.view", json!({"windows": []}));
        let spec = Spawn {
            lead: LEAD,
            name: "w",
            task: None,
            cwd: None,
            cmd: &["true".into()],
        };
        let out = spawn(&rex, "s", &spec, Path::new("/bin/rr"), None, &locks()).unwrap();
        assert_eq!(
            out.json,
            json!({"block_id": "block:w", "roster_layer_id": null})
        );
        assert!(out.open_error.unwrap().contains("not in a window"));
    }

    #[test]
    fn open_passes_display_flags_to_the_roster() {
        let dir = locks();
        let rex = Fake::default();
        rex.on("session.list_blocks", json!({"blocks": []}));
        rex.on("session.view", view());
        let flags = ["--border".to_owned(), "rounded".to_owned()];
        open(&rex, "s", LEAD, Path::new("/bin/rr"), &flags, &dir).unwrap();
        assert_eq!(
            rex.params("session.new_layer")[0]["layout"]["block"]["options"]["command"],
            json!([
                "/bin/rr",
                "--lead",
                LEAD,
                "--pin-file",
                pin_arg(&dir),
                "--border",
                "rounded"
            ])
        );
    }

    #[test]
    fn spawn_pins_the_label_before_the_worker_starts() {
        let rex = Fake::default();
        rex.on("session.list_blocks", json!({"blocks": []}));
        rex.on(
            "session.view",
            json!({"label": "lead name", "windows": view()["windows"]}),
        );
        rex.on("session.new_block", json!({"block_id": "block:w"}));
        let dir = locks();
        let spec = Spawn {
            lead: LEAD,
            name: "w",
            task: None,
            cwd: None,
            cmd: &["true".into()],
        };
        let out = spawn(&rex, "s", &spec, Path::new("/bin/rr"), None, &dir).unwrap();
        assert!(out.pin_error.is_none());
        let pin = pin::path(&dir, "s", LEAD);
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));
        let methods = rex.methods();
        let viewed = methods.iter().position(|m| m == "session.view").unwrap();
        let created = methods
            .iter()
            .position(|m| m == "session.new_block")
            .unwrap();
        assert!(viewed < created, "{methods:?}");
    }

    #[test]
    fn a_held_pin_is_kept_and_a_stale_one_replaced() {
        let dir = locks();
        let pin = pin::path(&dir, "s", LEAD);
        pin::write(&pin, "first").unwrap();
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker took it"}));
        let pin_now = || {
            let listing = listing(&rex, "s", LEAD, Path::new("/x")).unwrap();
            pin_label(&rex, "s", LEAD, &dir, &listing).unwrap();
        };
        // A roster is open: the pin is held, so a later spawn keeps it.
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:r", "label": "roster-a1b2c3"}]}),
        );
        pin_now();
        assert_eq!(pin::read(&pin).as_deref(), Some("first"));
        // No roster: the pin is left over, so the current label replaces it.
        rex.on("session.list_blocks", json!({"blocks": []}));
        pin_now();
        assert_eq!(pin::read(&pin).as_deref(), Some("worker took it"));
    }

    #[test]
    fn spawn_keeps_the_pin_of_a_roster_that_gave_up_its_label() {
        // The roster a spawn opened gave up its label without getting going,
        // keeping the pin; then its worker renamed the session.
        let dir = locks();
        let pin = pin::path(&dir, "s", LEAD);
        pin::write(&pin, "lead name").unwrap();
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:r", "label": "roster (closing)"}]}),
        );
        rex.on(
            "session.view",
            json!({"label": "worker title", "windows": view()["windows"]}),
        );
        rex.on("session.new_block", json!({"block_id": "block:w"}));
        rex.on("session.new_layer", json!({"layer_id": "layer:r"}));
        let spec = Spawn {
            lead: LEAD,
            name: "w",
            task: None,
            cwd: None,
            cmd: &["true".into()],
        };
        let out = spawn(&rex, "s", &spec, Path::new("/bin/rr"), None, &dir).unwrap();
        assert!(out.pin_error.is_none());
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));
        // No roster is open, so this spawn opens one, which keeps that label.
        assert_eq!(rex.params("session.new_layer").len(), 1);
    }

    #[test]
    fn spawn_still_starts_the_worker_when_pinning_fails() {
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        rex.on("session.new_block", json!({"block_id": "block:w"}));
        let spec = Spawn {
            lead: LEAD,
            name: "w",
            task: None,
            cwd: None,
            cmd: &["true".into()],
        };
        let out = spawn(&rex, "s", &spec, Path::new("/bin/rr"), None, &locks()).unwrap();
        assert_eq!(out.json["block_id"], "block:w");
        assert!(out.pin_error.unwrap().contains("boom"));
    }

    /// A server whose blocks are shared state, slow to list, so two opens
    /// at once both see "no roster" unless something orders them. The block
    /// `block:dead` runs a shell; what others run isn't known yet.
    #[derive(Default)]
    struct Slow {
        blocks: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl Slow {
        fn labels(&self) -> Vec<String> {
            let blocks = self.blocks.lock().unwrap();
            blocks.iter().map(|(_, l)| l.clone()).collect()
        }
    }

    impl Rex for Slow {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            Ok(match method {
                "session.list_blocks" => {
                    let blocks: Vec<Value> = self
                        .blocks
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(id, l)| json!({"block_id": id, "label": l}))
                        .collect();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    json!({ "blocks": blocks })
                }
                "session.view" => view(),
                "session.new_layer" => {
                    let label = params["layout"]["block"]["label"].as_str().unwrap();
                    let new = ("block:r".to_owned(), label.to_owned());
                    self.blocks.lock().unwrap().push(new);
                    json!({"layer_id": "layer:new"})
                }
                "session.set_block_label" => {
                    for (id, label) in self.blocks.lock().unwrap().iter_mut() {
                        if params["block_id"] == **id {
                            *label = params["label"].as_str().unwrap().to_owned();
                        }
                    }
                    Value::Null
                }
                other => panic!("unexpected {other}"),
            })
        }

        fn block_call(&self, _: &str, block: &str, method: &str) -> Result<Value> {
            assert_eq!(method, "process");
            Ok(match block {
                "block:dead" => a_shell(),
                _ => json!({"child": null}),
            })
        }
    }

    /// How many of two opens at once on `rex` made a roster.
    fn two_opens(rex: &Slow) -> usize {
        let dir = locks();
        let opened: Vec<Option<String>> = std::thread::scope(|s| {
            let a = s.spawn(|| {
                open(rex, "s", LEAD, Path::new("/x"), &[], &dir)
                    .unwrap()
                    .layer
            });
            let b = s.spawn(|| {
                open(rex, "s", LEAD, Path::new("/x"), &[], &dir)
                    .unwrap()
                    .layer
            });
            vec![a.join().unwrap(), b.join().unwrap()]
        });
        opened.iter().filter(|o| o.is_some()).count()
    }

    #[test]
    fn two_opens_at_once_make_one_roster() {
        let rex = Slow::default();
        assert_eq!(two_opens(&rex), 1);
        assert_eq!(rex.labels(), ["roster-a1b2c3"]);
    }

    #[test]
    fn two_opens_at_once_replace_a_dead_roster_once() {
        let rex = Slow::default();
        let dead = ("block:dead".to_owned(), "roster-a1b2c3".to_owned());
        rex.blocks.lock().unwrap().push(dead);
        assert_eq!(two_opens(&rex), 1);
        assert_eq!(rex.labels(), ["shell", "roster-a1b2c3"]);
    }
}

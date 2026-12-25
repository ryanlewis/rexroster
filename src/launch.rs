//! `rexroster open` and `rexroster spawn`.

use std::ffi::OsString;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::lock::Lock;
use crate::pin;
use crate::rex::{self, Rex, SHELL_FLAVOR};
use crate::size;

/// Where the roster opens when the lead isn't a tiled pane: top right of the
/// lead's tab. Over a tiled lead it opens this size at the pane's top right.
/// About the compact view's width in a wide window, so the first fit moves
/// it little.
pub const ROSTER_BOUNDS: [f64; 4] = [0.84, 0.02, 0.15, 0.12];

/// The roster's block label once it is leaving, so `open` and `spawn` no
/// longer take it for a live roster while its block closes.
pub const LEAVING_LABEL: &str = "roster (closing)";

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

/// Open the lead's roster unless one is already open. Returns the new layer's id.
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
) -> Result<Option<String>> {
    let _lock = Lock::acquire(&open_lock(&pin::path(lock_dir, session, lead)))?;
    open_locked(rex, session, lead, exe, flags, lock_dir)
}

/// [`open`], with the open lock already held.
fn open_locked(
    rex: &dyn Rex,
    session: &str,
    lead: &str,
    exe: &Path,
    flags: &[String],
    lock_dir: &Path,
) -> Result<Option<String>> {
    let label = roster_label(lead);
    if rex::list_blocks(rex, session)?
        .iter()
        .any(|b| b.label == label)
    {
        return Ok(None);
    }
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
/// file and a roster to keep it, or a roster that gave up its label without
/// getting going (a roster that left normally dropped its pin). A pin with
/// no roster is left from an earlier run, so it is replaced. This runs
/// before the worker starts, so the label is still the lead's.
pub fn pin_label(rex: &dyn Rex, session: &str, lead: &str, lock_dir: &Path) -> Result<()> {
    let path = pin::path(lock_dir, session, lead);
    let label = roster_label(lead);
    let held = rex::list_blocks(rex, session)?
        .iter()
        .any(|b| b.label == label || b.label == LEAVING_LABEL);
    if held && pin::read(&path).is_some() {
        return Ok(());
    }
    match pin::session_label(rex, session)? {
        Some(current) => pin::write(&path, &current),
        None => Ok(()),
    }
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
    // Without the lock (say the lock directory is unusable) the worker still
    // starts, and pinning and `open` report what is wrong.
    let held = Lock::acquire(&open_lock(&pin::path(lock_dir, session, spec.lead))).ok();
    let pin_error = pin_label(rex, session, spec.lead, lock_dir)
        .err()
        .map(|err| format!("{err:#}"));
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
    let out = rex.call(
        "session.new_block",
        json!({
            "session_id": session,
            "flavor": SHELL_FLAVOR,
            "label": spec.name,
            "options": options,
        }),
    )?;
    let block = out["block_id"]
        .as_str()
        .context("session.new_block returned no block id")?;
    // The block exists now, so its id must reach the caller even if open fails.
    let opened = if held.is_some() {
        open_locked(rex, session, spec.lead, exe, &[], lock_dir)
    } else {
        open(rex, session, spec.lead, exe, &[], lock_dir)
    };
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
        let id = open(&rex, "s", LEAD, Path::new("/bin/rexroster"), &[], &dir).unwrap();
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
            open(&rex, "s", LEAD, Path::new("/x"), &[], &locks()).unwrap(),
            None
        );
        assert_eq!(rex.methods(), ["session.list_blocks"]);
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
        // A roster is open: the pin is held, so a later spawn keeps it.
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:r", "label": "roster-a1b2c3"}]}),
        );
        pin_label(&rex, "s", LEAD, &dir).unwrap();
        assert_eq!(pin::read(&pin).as_deref(), Some("first"));
        // No roster: the pin is left over, so the current label replaces it.
        rex.on("session.list_blocks", json!({"blocks": []}));
        pin_label(&rex, "s", LEAD, &dir).unwrap();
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
    /// at once both see "no roster" unless something orders them.
    #[derive(Default)]
    struct Slow {
        labels: std::sync::Mutex<Vec<String>>,
    }

    impl Rex for Slow {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            Ok(match method {
                "session.list_blocks" => {
                    let blocks: Vec<Value> = self
                        .labels
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|l| json!({"block_id": "block:r", "label": l}))
                        .collect();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    json!({ "blocks": blocks })
                }
                "session.view" => view(),
                "session.new_layer" => {
                    let label = params["layout"]["block"]["label"].as_str().unwrap();
                    self.labels.lock().unwrap().push(label.to_owned());
                    json!({"layer_id": "layer:new"})
                }
                other => panic!("unexpected {other}"),
            })
        }

        fn block_call(&self, _: &str, _: &str, _: &str) -> Result<Value> {
            unreachable!()
        }
    }

    #[test]
    fn two_opens_at_once_make_one_roster() {
        let dir = locks();
        let rex = Slow::default();
        let opened: Vec<Option<String>> = std::thread::scope(|s| {
            let a = s.spawn(|| open(&rex, "s", LEAD, Path::new("/x"), &[], &dir).unwrap());
            let b = s.spawn(|| open(&rex, "s", LEAD, Path::new("/x"), &[], &dir).unwrap());
            vec![a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(*rex.labels.lock().unwrap(), ["roster-a1b2c3"]);
        assert_eq!(opened.iter().filter(|o| o.is_some()).count(), 1);
    }
}

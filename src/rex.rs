//! Talking to Rex. Everything goes through the `rex` CLI: `rex api call` and
//! `rex block call` for one-off requests, `rex events` for the stream.
//!
//! The [`Rex`] trait is the only IO the model and the commands see, so tests
//! can swap in a fake.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

pub const SHELL_FLAVOR: &str = "com.superlogical.terminal.shell";

/// How long `rex` may take to reach another server, or to answer a request
/// there, so a host that hangs holds up its caller only this long.
const REMOTE_TIMEOUT: &str = "5s";

/// Make `cmd`'s process end with this one, on Linux: it gets SIGTERM when
/// the thread that starts it goes (so start it from one that lasts), and it
/// doesn't start at all if this process is already gone. Elsewhere nothing.
pub fn die_with_parent(cmd: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let parent = libc::pid_t::try_from(std::process::id()).unwrap_or(0);
        // SAFETY: prctl and getppid are async-signal-safe, as pre_exec needs.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // The parent may have gone before the line above ran.
                if libc::getppid() != parent {
                    return Err(std::io::Error::other("its parent has gone"));
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cmd;
}

/// How long each part of a [`Rex::repeat`] may take: connecting, and each
/// request.
const REPEAT_TIMEOUT: &str = "5s";

/// A `rex` command that ran and failed.
#[derive(Debug)]
struct Failed {
    code: Option<i32>,
    text: String,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Failed {}

/// Whether the call that failed with `err` surely changed nothing: `rex`
/// didn't start, was misused (it exits 2), couldn't connect (it exits 4), or
/// printed the 4xx status Rex refused the call with. A timeout or a
/// connection lost during the call leaves that open.
pub fn did_nothing(err: &anyhow::Error) -> bool {
    let cause = err.root_cause();
    match cause.downcast_ref::<Failed>() {
        Some(failed) => matches!(failed.code, Some(2 | 4)) || failed.text.contains("(status=4"),
        None => cause.is::<std::io::Error>(),
    }
}

/// Whether the call that failed with `err` named a session Rex doesn't have.
pub fn session_gone(err: &anyhow::Error) -> bool {
    let failed = err.root_cause().downcast_ref::<Failed>();
    failed.is_some_and(|f| f.text.contains("code=session_not_found"))
}

/// One-off requests to the Rex server.
pub trait Rex {
    /// `rex api call <method> <params>`.
    fn call(&self, method: &str, params: Value) -> Result<Value>;
    /// `rex block call -s <session> -b <block> <method> '{}'`.
    fn block_call(&self, session: &str, block: &str, method: &str) -> Result<Value>;
    /// The answers to several such calls, each a method and its arguments, made
    /// at once where that can be.
    fn block_calls(
        &self,
        session: &str,
        block: &str,
        calls: &[(&str, &str)],
    ) -> Vec<Result<Value>> {
        let call = |(method, _): &(&str, &str)| self.block_call(session, block, method);
        calls.iter().map(call).collect()
    }
    /// Make a call again whose first reply was lost, with the same
    /// `idempotency_key` in `params`, so Rex does nothing twice. `None`, and
    /// no call, unless the server is known to take the key for `method`.
    fn repeat(&self, _method: &str, _params: Value) -> Option<Result<Value>> {
        None
    }
}

/// What keeps `rex` from starting a server when none runs. Not the flag, as a
/// `rex` that doesn't know that one would fail.
pub const NO_AUTOSTART: (&str, &str) = ("REX_AUTOSTART", "false");

/// The real `rex` CLI, on the default Rex server or, with a server, on that
/// one: every command then starts `rex -S <server>`.
pub struct Cli {
    bin: PathBuf,
    server: Option<String>,
    /// Whether a command may start a Rex server when none runs.
    autostart: bool,
}

impl Cli {
    /// `$REX_BIN_DIR/rex` when it exists (Rex sets it in every block), else `rex` on `PATH`.
    pub fn new() -> Self {
        let bin = std::env::var_os("REX_BIN_DIR")
            .map(|dir| PathBuf::from(dir).join("rex"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("rex"));
        Self {
            bin,
            server: None,
            autostart: true,
        }
    }

    /// A CLI that runs `bin` in place of `rex`, for tests.
    #[cfg(test)]
    pub fn with_bin(bin: PathBuf) -> Self {
        Self {
            bin,
            server: None,
            autostart: true,
        }
    }

    /// The same CLI on `server`, a host's label or a server address; `None`
    /// is the default server.
    pub fn on(self, server: Option<String>) -> Self {
        Self { server, ..self }
    }

    /// The same CLI for a process that keeps running. It must not bring back a
    /// server that someone stopped, so its commands fail when none runs. That
    /// goes for this machine: `rex` may still start one on a host it reaches
    /// over ssh, where that host's own `$REX_AUTOSTART` seems to decide.
    pub fn no_autostart(self) -> Self {
        Self {
            autostart: false,
            ..self
        }
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.bin);
        if !self.autostart {
            cmd.env(NO_AUTOSTART.0, NO_AUTOSTART.1);
        }
        if let Some(server) = &self.server {
            cmd.args(["-S", server, "--timeout", REMOTE_TIMEOUT]);
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> Result<Value> {
        let out = self
            .command()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("running {}", self.bin.display()))?;
        if !out.status.success() {
            let text = format!(
                "rex {} failed: {}",
                args.first().copied().unwrap_or_default(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let code = out.status.code();
            return Err(Failed { code, text }.into());
        }
        if out.stdout.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&out.stdout).context("parsing rex output")
    }
}

impl Rex for Cli {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.run(&["api", "call", method, &params.to_string()])
            .with_context(|| format!("calling {method}"))
    }

    fn block_call(&self, session: &str, block: &str, method: &str) -> Result<Value> {
        self.run(&["block", "call", "-s", session, "-b", block, method, "{}"])
            .with_context(|| format!("calling {method} on {block}"))
    }

    fn block_calls(
        &self,
        session: &str,
        block: &str,
        calls: &[(&str, &str)],
    ) -> Vec<Result<Value>> {
        let call =
            |method, args| self.run(&["block", "call", "-s", session, "-b", block, method, args]);
        std::thread::scope(|s| {
            let calls = calls
                .iter()
                .map(|&(method, args)| s.spawn(move || call(method, args)));
            let calls: Vec<_> = calls.collect();
            let answers = calls
                .into_iter()
                .map(|c| c.join().expect("a call doesn't panic"));
            answers.collect()
        })
    }

    fn repeat(&self, method: &str, params: Value) -> Option<Result<Value>> {
        let limit = ["--timeout", REPEAT_TIMEOUT];
        // The connected server's own description, not this CLI's.
        let about = self
            .run(&["api", "describe", method, "--json", limit[0], limit[1]])
            .ok()?;
        about.pointer("/input_schema/properties/idempotency_key")?;
        let params = params.to_string();
        Some(
            self.run(&["api", "call", method, &params, limit[0], limit[1]])
                .with_context(|| format!("calling {method}")),
        )
    }
}

/// A block from `session.list_blocks`.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockInfo {
    pub id: String,
    pub label: String,
    /// `placed` blocks are in a window; `detached` ones are not.
    pub placed: bool,
    /// What kind of block it is, such as [`SHELL_FLAVOR`].
    pub flavor: Option<String>,
}

impl BlockInfo {
    /// Whether it may be a terminal. Other kinds of block, such as a port
    /// forward, have no records to read and are never workers.
    pub fn is_terminal(&self) -> bool {
        self.flavor.as_deref().is_none_or(|f| f == SHELL_FLAVOR)
    }
}

/// The session holding `block`, as `target.resolve` finds it. The error is
/// Rex's reason when the block is not found.
pub fn session_of_block(rex: &dyn Rex, block: &str) -> Result<String> {
    let v = rex.call(
        "target.resolve",
        json!({ "kinds": ["block"], "queries": [block] }),
    )?;
    let r = &v["results"][0];
    if r["status"] == "resolved" {
        return r["target"]["session_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .context("rex resolved the block but gave no session_id");
    }
    bail!(
        "{}",
        r["reason"]
            .as_str()
            .or(r["status"].as_str())
            .unwrap_or("rex gave no answer")
    )
}

/// The session's blocks. An answer without a `blocks` array is an error: an
/// empty session has an empty one.
pub fn list_blocks(rex: &dyn Rex, session: &str) -> Result<Vec<BlockInfo>> {
    let v = rex.call("session.list_blocks", json!({ "session_id": session }))?;
    parse_blocks(&v).context("session.list_blocks answered without blocks")
}

fn parse_blocks(v: &Value) -> Option<Vec<BlockInfo>> {
    let blocks = v["blocks"]
        .as_array()?
        .iter()
        .filter_map(|b| {
            Some(BlockInfo {
                id: b["block_id"].as_str()?.to_owned(),
                label: b["label"].as_str().unwrap_or_default().to_owned(),
                placed: b["placement"].as_str() != Some("detached"),
                flavor: b["flavor"].as_str().map(str::to_owned),
            })
        })
        .collect();
    Some(blocks)
}

/// Shells Rex may start in a pane, besides `$SHELL`.
const SHELLS: [&str; 13] = [
    "ash", "bash", "csh", "dash", "elvish", "fish", "ksh", "mksh", "nu", "pwsh", "sh", "tcsh",
    "zsh",
];

pub fn is_shell(name: &str) -> bool {
    let own = std::env::var_os("SHELL").map(PathBuf::from);
    SHELLS.contains(&name) || own.is_some_and(|s| s.file_name() == Some(OsStr::new(name)))
}

/// Whether the program a pane started with is in front, by its `process`
/// answer.
pub fn child_in_front(process: &Value) -> bool {
    process["child"]["pid"] == process["foreground"]["pid"]
}

/// Whether a pane is at the prompt of its own shell, by its `process` answer.
/// Rex starts that as a login shell, named `-zsh` say; a script that a block
/// was made to run is not one.
pub fn at_prompt(process: &Value) -> bool {
    let front = &process["foreground"];
    let is = |key: &str, test: fn(&str) -> bool| front[key].as_str().is_some_and(test);
    child_in_front(process) && is("name", is_shell) && is("argv0", |a| a.starts_with('-'))
}

/// Whether nothing of the program `pid` is left in a pane, by its `process`
/// answer. `pid` is what Rex called the foreground process as the program
/// set a record: the program itself, or the shell script that runs it. One
/// that is not known is gone when the pane is at its own prompt.
pub fn is_gone(process: &Value, pid: Option<u64>) -> bool {
    if process["child"].is_null() {
        // A pane kept open after its command ended.
        return !process["last_exit"].is_null();
    }
    let Some(pid) = pid else {
        return at_prompt(process);
    };
    let front = &process["foreground"];
    let started_by = process["ancestors"].as_array();
    front["name"].as_str().is_some_and(is_shell)
        && front["pid"].as_u64().is_some_and(|front| front != pid)
        && (child_in_front(process)
            || started_by.is_some_and(|a| a.iter().all(|p| p["pid"] != pid)))
}

/// Whether Claude Code is in front in a pane, by its `process` answer. Its
/// executable is named by version, so what it was started as tells. A script
/// doesn't count, whatever its name.
pub fn claude_in_front(process: &Value) -> bool {
    let path = process["foreground"]["argv0"].as_str().map(Path::new);
    path.and_then(Path::file_name) == Some(OsStr::new("claude"))
}

/// What a pane shows.
pub struct Shown {
    /// The text on its screen, without what scrolled off it.
    pub text: String,
    pub title: String,
    title_by: Value,
    modes: Value,
}

/// Look at a pane: its `process` answer and what it shows, all asked at once,
/// so that one can't be from before a change and another from after it.
pub fn look(rex: &dyn Rex, session: &str, block: &str) -> (Option<Value>, Option<Shown>) {
    let screen = r#"{"area":{"from":{"tag":"active","x":0,"y":0}},"trim":true}"#;
    let calls = [
        ("process", "{}"),
        ("modes", "{}"),
        ("title", "{}"),
        ("format", screen),
    ];
    let mut answers = rex.block_calls(session, block, &calls).into_iter();
    let mut next = || answers.next()?.ok();
    let (process, modes, title, screen) = (next(), next(), next(), next());
    let shown = || {
        let title = title?;
        Some(Shown {
            text: screen?["content"].as_str()?.to_owned(),
            title: title["title"].as_str().unwrap_or_default().to_owned(),
            title_by: title["owner"]["pid"].clone(),
            modes: modes?,
        })
    };
    let shown = shown();
    (process, shown)
}

impl Shown {
    /// Whether Claude Code, in front by the pane's `process` answer, has set
    /// the title of its main screen: its own name, or that of a session that
    /// has one, which isn't the title `before`, in its dialog. Its pid alone
    /// doesn't tell: `tag` becomes the program it starts, so Rex may take a
    /// title that the shell set for the command for that program's.
    pub fn claude_titled(&self, process: &Value, before: Option<&str>) -> bool {
        // A symbol before it shows what it does.
        let name = self
            .title
            .trim_start_matches(|c: char| !c.is_alphanumeric());
        let new = name == "Claude Code" || before.is_some_and(|before| before != self.title);
        new && self.title_by == process["foreground"]["pid"]
    }

    /// Whether the program takes input a paste at a time. Claude Code turns
    /// that on with each screen it shows and off in between; while it loads, it
    /// is off.
    pub fn takes_pastes(&self) -> bool {
        let paste = |m: &Value| m["name"] == "bracketed_paste" && m["set"] == true;
        let modes = self.modes["modes"].as_array();
        modes.is_some_and(|m| m.iter().any(paste))
    }
}

/// The window that holds a block, from a `session.view` snapshot.
pub fn window_of(view: &Value, block: &str) -> Option<String> {
    view["windows"].as_array()?.iter().find_map(|w| {
        let holds = w["layers"]
            .as_array()?
            .iter()
            .any(|l| layer_holds(l, block));
        holds.then(|| w["window_id"].as_str().map(str::to_owned))?
    })
}

/// The floating layer that holds a block, with its bounds `[x, y, w, h]`.
pub fn floating_layer_of(view: &Value, block: &str) -> Option<(String, [f64; 4])> {
    view["windows"].as_array()?.iter().find_map(|w| {
        w["layers"].as_array()?.iter().find_map(|l| {
            if l["kind"].as_str() == Some("tiled") || !layer_holds(l, block) {
                return None;
            }
            let b = l["bounds"].as_array()?;
            let mut bounds = [0.0; 4];
            for (slot, v) in bounds.iter_mut().zip(b) {
                *slot = v.as_f64()?;
            }
            Some((l["layer_id"].as_str()?.to_owned(), bounds))
        })
    })
}

/// Every block in a minimized floating layer.
pub fn minimized_blocks(view: &Value) -> Vec<String> {
    let layers = view["windows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|w| w["layers"].as_array())
        .flatten();
    layers
        .filter(|l| l["kind"].as_str() != Some("tiled") && l["state"].as_str() == Some("minimized"))
        .filter_map(|l| l["blocks"].as_array())
        .flatten()
        .filter_map(|b| b["block_id"].as_str().map(str::to_owned))
        .collect()
}

fn layer_holds(layer: &Value, block: &str) -> bool {
    layer["blocks"]
        .as_array()
        .is_some_and(|bs| bs.iter().any(|b| b["block_id"].as_str() == Some(block)))
}

/// The height, as a fraction of the window, of the layout cell showing `block`.
pub fn rect_height_of(view: &Value, block: &str) -> Option<f64> {
    rect_field(view, block, 3)
}

/// The width, as a fraction of the window, of the layout cell showing `block`.
pub fn rect_width_of(view: &Value, block: &str) -> Option<f64> {
    rect_field(view, block, 2)
}

/// Where `block` shows in its window's tiled layout, `[x, y, w, h]` as window
/// fractions, with the window's id. The whole window while it is zoomed.
/// `None` when it isn't tiled, or another block is zoomed over it.
pub fn tiled_area_of(view: &Value, block: &str) -> Option<(String, [f64; 4])> {
    view["windows"].as_array()?.iter().find_map(|w| {
        let layer = w["layers"]
            .as_array()?
            .iter()
            .find(|l| l["kind"].as_str() == Some("tiled") && layer_holds(l, block))?;
        let window = w["window_id"].as_str()?.to_owned();
        match w["zoomed_block_id"].as_str() {
            Some(z) if z == block => return Some((window, [0.0, 0.0, 1.0, 1.0])),
            Some(_) => return None,
            None => {}
        }
        let mut rect = [0.0; 4];
        for (i, slot) in rect.iter_mut().enumerate() {
            *slot = rect_field(&layer["layout"], block, i)?;
        }
        Some((window, rect))
    })
}

/// Whether another block is zoomed over `block` in its window, so its
/// terminal isn't drawn.
pub fn zoomed_over(view: &Value, block: &str) -> bool {
    view["windows"].as_array().into_iter().flatten().any(|w| {
        let tiled_here = w["layers"].as_array().is_some_and(|ls| {
            ls.iter()
                .any(|l| l["kind"].as_str() == Some("tiled") && layer_holds(l, block))
        });
        tiled_here && w["zoomed_block_id"].as_str().is_some_and(|z| z != block)
    })
}

fn rect_field(view: &Value, block: &str, i: usize) -> Option<f64> {
    match view {
        Value::Object(map) => {
            if map.get("block_id").and_then(Value::as_str) == Some(block)
                && let Some(v) = map
                    .get("rect")
                    .and_then(|r| r.get(i))
                    .and_then(Value::as_f64)
            {
                return Some(v);
            }
            map.values().find_map(|v| rect_field(v, block, i))
        }
        Value::Array(items) => items.iter().find_map(|v| rect_field(v, block, i)),
        _ => None,
    }
}

/// A terminal's size from its `size` method. `None` until a client has drawn
/// it: a new pane reports 80×24 before then, which is not its real size.
pub fn drawn_rows(size: &Value) -> Option<u16> {
    let drawn = size["desired"].as_array().is_some_and(|d| !d.is_empty());
    let rows = size["rows"].as_u64()?;
    if drawn {
        u16::try_from(rows).ok()
    } else {
        None
    }
}

/// A terminal's columns from its `size` method, on the same terms as
/// [`drawn_rows`].
pub fn drawn_columns(size: &Value) -> Option<u16> {
    drawn_rows(size)?;
    u16::try_from(size["columns"].as_u64()?).ok()
}

/// A terminal's cell height in pixels from its `size` method: its real
/// height spread over its rows, so less than a full cell when squeezed.
pub fn cell_height_px(size: &Value) -> Option<u32> {
    u32::try_from(size["cell_height_px"].as_u64()?).ok()
}

#[cfg(test)]
pub mod fake {
    //! A [`Rex`] that answers from canned responses and records every call.

    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::*;

    type Effect = Box<dyn Fn(&Fake)>;

    #[derive(Default)]
    pub struct Fake {
        pub responses: RefCell<HashMap<String, Value>>,
        pub calls: RefCell<Vec<(String, Value)>>,
        /// Methods that fail, keyed like `responses`.
        pub failing: RefCell<Vec<String>>,
        /// Side effects run when a method is called, before it answers.
        pub effects: RefCell<HashMap<String, Effect>>,
    }

    impl Fake {
        /// Make `method` fail until [`Fake::heal`].
        pub fn fail(&self, method: &str) {
            self.failing.borrow_mut().push(method.to_owned());
        }

        /// Run `effect` whenever `method` is called, before it answers or
        /// fails: a call that took effect even though its reply was lost.
        pub fn on_call(&self, method: &str, effect: impl Fn(&Fake) + 'static) {
            self.effects
                .borrow_mut()
                .insert(method.to_owned(), Box::new(effect));
        }

        pub fn heal(&self) {
            self.failing.borrow_mut().clear();
        }

        fn answer(&self, key: &str) -> Result<Value> {
            if self.failing.borrow().iter().any(|m| m == key) {
                bail!("{key}: boom");
            }
            let answer = self.responses.borrow().get(key).cloned();
            Ok(answer.unwrap_or_else(|| match key {
                "session.list_blocks" => json!({"blocks": []}),
                _ => Value::Null,
            }))
        }

        pub fn on(&self, method: &str, response: Value) {
            self.responses
                .borrow_mut()
                .insert(method.to_owned(), response);
        }

        pub fn methods(&self) -> Vec<String> {
            self.calls.borrow().iter().map(|(m, _)| m.clone()).collect()
        }

        pub fn params(&self, method: &str) -> Vec<Value> {
            self.calls
                .borrow()
                .iter()
                .filter(|(m, _)| m == method)
                .map(|(_, p)| p.clone())
                .collect()
        }
    }

    impl Rex for Fake {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            self.calls.borrow_mut().push((method.to_owned(), params));
            if let Some(effect) = self.effects.borrow().get(method) {
                effect(self);
            }
            self.answer(method)
        }

        fn block_call(&self, _session: &str, block: &str, method: &str) -> Result<Value> {
            let key = format!("{block} {method}");
            self.calls
                .borrow_mut()
                .push((key.clone(), Value::String(block.to_owned())));
            if let Some(effect) = self.effects.borrow().get(&key) {
                effect(self);
            }
            self.answer(&key)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fake::Fake;

    #[test]
    fn block_calls_are_made_at_once_and_answered_in_order() {
        let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/fake-rex-slow.sh");
        let start = std::time::Instant::now();
        let calls = [("a", "{}"), ("b", "[1]"), ("c", "{}"), ("d", "{}")];
        let answers = Cli::with_bin(bin.into()).block_calls("s", "block:a", &calls);
        // One after the other, they take 1.6 s.
        assert!(start.elapsed().as_millis() < 1200, "{:?}", start.elapsed());
        let answers: Vec<Value> = answers.into_iter().map(Result::unwrap).collect();
        assert_eq!(answers[1], json!({"method": "b", "args": [1]}));
        let methods: Vec<_> = answers.iter().map(|a| a["method"].as_str()).collect();
        assert_eq!(methods, [Some("a"), Some("b"), Some("c"), Some("d")]);
    }

    #[test]
    fn a_call_did_nothing_only_if_rex_refused_it_or_it_was_never_sent() {
        let missing = Cli::with_bin("/nonexistent/rex".into());
        assert!(did_nothing(&missing.call("m", json!({})).unwrap_err()));
        for (code, text, want) in [
            (Some(1), "bad label (status=400 code=bad_request)", true),
            (Some(3), "gone (status=404 code=session_not_found)", true),
            (Some(2), "invalid session_id", true),
            (Some(4), "connection refused", true),
            (Some(1), "broke (status=500 code=internal)", false),
            (Some(1), "m request timed out after 10s", false),
            (None, "", false),
        ] {
            let text = text.to_owned();
            let err = anyhow::Error::from(Failed { code, text }).context("calling m");
            assert_eq!(did_nothing(&err), want, "{err:#}");
        }
    }

    #[test]
    fn a_listing_without_blocks_is_an_error() {
        let rex = Fake::default();
        for answer in [Value::Null, json!({}), json!({"blocks": null})] {
            rex.on("session.list_blocks", answer.clone());
            assert!(list_blocks(&rex, "s").is_err(), "{answer}");
        }
        rex.on("session.list_blocks", json!({"blocks": []}));
        assert_eq!(list_blocks(&rex, "s").unwrap(), []);
    }

    #[test]
    fn finds_the_session_of_a_block() {
        let rex = Fake::default();
        rex.on(
            "target.resolve",
            json!({"results": [{"status": "resolved",
                "target": {"kind": "block", "session_id": "session:s", "block_id": "block:b"}}]}),
        );
        assert_eq!(session_of_block(&rex, "block:b").unwrap(), "session:s");
        assert_eq!(
            rex.params("target.resolve"),
            [json!({"kinds": ["block"], "queries": ["block:b"]})]
        );
        rex.on(
            "target.resolve",
            json!({"results": [{"status": "not_found", "reason": "gone"}]}),
        );
        assert_eq!(
            session_of_block(&rex, "block:b").unwrap_err().to_string(),
            "gone"
        );
        rex.on(
            "target.resolve",
            json!({"results": [{"status": "ambiguous"}]}),
        );
        let err = session_of_block(&rex, "block:b").unwrap_err();
        assert_eq!(err.to_string(), "ambiguous");
        rex.on(
            "target.resolve",
            json!({"results": [{"status": "resolved", "target": {"kind": "block"}}]}),
        );
        let err = session_of_block(&rex, "block:b").unwrap_err();
        assert_eq!(
            err.to_string(),
            "rex resolved the block but gave no session_id"
        );
        rex.on(
            "target.resolve",
            json!({"results": [{"status": "resolved", "target": {"session_id": ""}}]}),
        );
        let err = session_of_block(&rex, "block:b").unwrap_err();
        assert_eq!(
            err.to_string(),
            "rex resolved the block but gave no session_id"
        );
        rex.on("target.resolve", Value::Null);
        let err = session_of_block(&rex, "block:b").unwrap_err();
        assert_eq!(err.to_string(), "rex gave no answer");
    }

    fn view() -> Value {
        serde_json::from_str(include_str!("../testdata/view.json")).unwrap()
    }

    #[test]
    fn finds_the_window_of_a_tiled_block() {
        assert_eq!(
            window_of(&view(), "block:lead").as_deref(),
            Some("window:1")
        );
        assert_eq!(window_of(&view(), "block:nope"), None);
    }

    #[test]
    fn finds_the_floating_layer_of_a_block() {
        let (id, bounds) = floating_layer_of(&view(), "block:roster").unwrap();
        assert_eq!(id, "layer:float");
        assert_eq!(bounds, [0.72, 0.02, 0.27, 0.12]);
        // The lead is only in the tiled layer.
        assert_eq!(floating_layer_of(&view(), "block:lead"), None);
    }

    #[test]
    fn finds_the_rect_height_in_a_nested_layout() {
        assert_eq!(rect_height_of(&view(), "block:lead"), Some(0.5));
    }

    #[test]
    fn finds_the_tiled_area_of_a_block() {
        let mut v = view();
        assert_eq!(
            tiled_area_of(&v, "block:lead"),
            Some(("window:1".to_owned(), [0.0, 0.0, 1.0, 0.5]))
        );
        // Only tiled cells count: the roster floats.
        assert_eq!(tiled_area_of(&v, "block:roster"), None);
        v["windows"][0]["zoomed_block_id"] = json!("block:lead");
        assert_eq!(
            tiled_area_of(&v, "block:lead"),
            Some(("window:1".to_owned(), [0.0, 0.0, 1.0, 1.0]))
        );
        v["windows"][0]["zoomed_block_id"] = json!("block:other");
        assert!(zoomed_over(&v, "block:lead"));
        assert!(!zoomed_over(&v, "block:other"));
        assert!(!zoomed_over(&view(), "block:lead"));
        assert_eq!(tiled_area_of(&v, "block:lead"), None);
    }

    #[test]
    fn undrawn_pane_has_no_rows() {
        let fresh = json!({"columns": 80, "rows": 24, "desired": []});
        assert_eq!(drawn_rows(&fresh), None);
        let drawn = json!({"columns": 187, "rows": 62, "desired": [{"rows": 62}]});
        assert_eq!(drawn_rows(&drawn), Some(62));
    }

    #[test]
    fn a_server_comes_first_on_every_command() {
        let args = |cli: &Cli| {
            let cmd = cli.command();
            cmd.get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert!(args(&Cli::new()).is_empty());
        assert_eq!(
            args(&Cli::new().on(Some("bert".into()))),
            ["-S", "bert", "--timeout", REMOTE_TIMEOUT]
        );
    }

    #[test]
    fn parses_placement() {
        let v = json!({"blocks": [
            {"block_id": "block:a", "label": "a", "placement": "placed"},
            {"block_id": "block:b", "label": "b", "placement": "detached"},
        ]});
        let blocks = parse_blocks(&v).unwrap();
        assert!(blocks[0].placed);
        assert!(!blocks[1].placed);
    }
}

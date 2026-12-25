mod cli;
mod config;
mod events;
mod feed;
mod follow;
mod launch;
mod lock;
mod model;
mod palette;
mod pin;
mod rex;
mod size;
mod source;
mod tag;
mod tui;
mod watch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;

use cli::{Cli, Command, Display};
use source::Source;

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("rexroster: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// The agent guide that `rexroster skill` prints.
const AGENT_GUIDE: &str = include_str!("../docs/agent.md");

fn run(cli: Cli) -> Result<()> {
    // Checked by every command but skill and lua, before the session is found
    // from REX_SESSION or REX_BLOCK.
    let flags = cli
        .subcommand_display()
        .and_then(|display| Ok((display, cli.subcommand_sources()?)));
    // For the commands that keep running.
    let follower = rex::Cli::new().no_autostart();
    match cli.command {
        // These print and need no Rex session, nor the display flags.
        Some(Command::Skill) => {
            print!("{AGENT_GUIDE}");
            Ok(())
        }
        Some(Command::Lua { loader }) => {
            print!("{}", lua(loader));
            Ok(())
        }
        // The watcher hears every session, so it needs no REX_SESSION.
        Some(Command::Watch { .. }) => run_watch(&flags?.1),
        None => {
            let (display, flagged, session) = in_session(flags, &follower)?;
            run_roster(cli.lead, cli.pin_file, session, display, &flagged)
        }
        Some(Command::Open { lead, .. }) => {
            let (display, flagged, session) = in_session(flags, &rex::Cli::new())?;
            run_open(&session, &lead, display, flagged)
        }
        Some(Command::Spawn {
            lead,
            name,
            task,
            cwd,
            cmd,
        }) => {
            let (_, _, session) = in_session(flags, &rex::Cli::new())?;
            let spec = launch::Spawn {
                lead: &lead,
                name: &name,
                task: task.as_deref(),
                cwd: cwd.as_deref(),
                cmd: &cmd,
            };
            run_spawn(&session, &spec)
        }
        Some(Command::Events { lead, reports, .. }) => {
            let (_, flagged, session) = in_session(flags, &follower)?;
            run_events(&session, lead, reports, &flagged)
        }
        Some(Command::Tag { lead, task, cmd }) => {
            // It only records its lead, so it needs no session id.
            flags?;
            rex_env()?;
            tag::run(&lead, task.as_deref(), &cmd)
        }
        Some(Command::Pin { lead, label }) => {
            let (_, _, session) = in_session(flags, &rex::Cli::new())?;
            run_pin(&session, &lead, label.as_deref())
        }
    }
}

/// Where in Rex this runs, from the environment.
enum RexEnv {
    /// `$REX_SESSION`.
    Session(String),
    /// `$REX_BLOCK`, for when `$REX_SESSION` is not set, as in Rex 1.0.2.
    Block(String),
}

fn rex_env() -> Result<RexEnv> {
    let var = |k| std::env::var(k).ok().filter(|s: &String| !s.is_empty());
    var("REX_SESSION")
        .map(RexEnv::Session)
        .or_else(|| var("REX_BLOCK").map(RexEnv::Block))
        .context("neither REX_SESSION nor REX_BLOCK is set; run rexroster inside a Rex terminal")
}

/// A session command's checked flags, and the Rex session it runs in: from
/// `$REX_SESSION`, or else the session holding `$REX_BLOCK`, asked with `cli`.
/// A bad flag is reported before a missing session.
fn in_session(
    flags: Result<(Display, Vec<Source>)>,
    cli: &rex::Cli,
) -> Result<(Display, Vec<Source>, String)> {
    let (display, flagged) = flags?;
    let session = match rex_env()? {
        RexEnv::Session(session) => session,
        RexEnv::Block(block) => rex::session_of_block(cli, &block).with_context(|| {
            format!("REX_SESSION is not set, and the session of REX_BLOCK {block} can't be found")
        })?,
    };
    Ok((display, flagged, session))
}

/// What `rexroster lua` prints: the palette script, or with `loader` a
/// loader for init.lua that fetches it.
fn lua(loader: bool) -> String {
    let own = std::env::current_exe().ok();
    if !loader {
        return palette::script(own.as_deref());
    }
    // Prefer the PATH spelling of this binary (a stable symlink, say) over
    // its own path; any other `rexroster` on PATH is not us.
    let exe = own
        .as_deref()
        .and_then(|own| palette::find_on_path(std::env::var_os("PATH").as_deref(), own))
        .or(own);
    let exe = exe.as_deref().and_then(Path::to_str).unwrap_or("rexroster");
    palette::loader(exe)
}

/// `rexroster watch`.
fn run_watch(flagged: &[Source]) -> Result<()> {
    let path = config::path();
    let (opts, file) = config::load_strict_with_sources(path.as_deref())?;
    // The local server's sessions are heard already.
    let remote: Vec<_> = source::extra("", flagged, &file)
        .into_iter()
        .filter(|s| s.host.is_some())
        .collect();
    watch::run(
        // It may start a Rex server, for whoever runs the watcher by hand or
        // from a supervisor. One that `open` or `spawn` starts may not.
        rex::Cli::new().command(),
        opts.notify,
        &remote,
        &watch::locks(&rex::Cli::new().no_autostart()),
    )
}

/// The roster itself: `rexroster` with no subcommand.
fn run_roster(
    lead: Option<String>,
    pin_file: Option<PathBuf>,
    session: String,
    display: Display,
    flagged: &[Source],
) -> Result<()> {
    let lead = lead.context("no lead: pass --lead <block-id> or set REXROSTER_LEAD")?;
    let path = config::path();
    let (file, file_sources, error) = config::load_with_sources(path.as_deref());
    let opts = file.with_flags(display.border, display.view);
    let sources = source::extra(&session, flagged, &file_sources);
    let pin = pin_file.unwrap_or_else(|| pin::path(&lock::dir(), &session, &lead));
    tui::run(
        lead,
        session,
        tui::Settings {
            opts,
            path,
            error,
            pin,
            sources,
        },
    )
}

/// `rexroster open`: prints the new roster's layer id, if it opened one, and
/// warns on stderr when it couldn't pin the session name.
fn run_open(session: &str, lead: &str, display: Display, flagged: Vec<Source>) -> Result<()> {
    let exe = std::env::current_exe().context("finding rexroster's own path")?;
    let mut flags = display.to_args();
    let source_flags = cli::Sources { list: flagged }.to_args();
    flags.extend(source_flags.iter().cloned());
    let out = launch::open(&rex::Cli::new(), session, lead, &exe, &flags, &lock::dir())?;
    if let Some(layer) = out.layer {
        println!("{layer}");
    }
    if let Some(err) = out.pin_error {
        eprintln!("rexroster: the roster opened, but the session name isn't pinned: {err}");
    }
    start_watcher(&exe, &source_flags, session, lead);
    Ok(())
}

/// `rexroster spawn`: prints the worker's JSON line, and warns on stderr
/// about what went wrong after the worker started.
fn run_spawn(session: &str, spec: &launch::Spawn) -> Result<()> {
    let exe = std::env::current_exe().context("finding rexroster's own path")?;
    let path = std::env::var_os("PATH");
    let out = launch::spawn(
        &rex::Cli::new(),
        session,
        spec,
        &exe,
        path.as_ref(),
        &lock::dir(),
    )?;
    println!("{}", out.json);
    if let Some(err) = out.pin_error {
        eprintln!("rexroster: the worker started, but the session name isn't pinned: {err}");
    }
    if let Some(err) = out.open_error {
        eprintln!("rexroster: the worker started, but the roster didn't open: {err}");
    }
    start_watcher(&exe, &[], session, spec.lead);
    Ok(())
}

/// `rexroster events`.
fn run_events(
    session: &str,
    lead: String,
    reports: Option<PathBuf>,
    flagged: &[Source],
) -> Result<()> {
    let (file, warning) = events_sources(flagged, config::path().as_deref());
    if let Some(warning) = warning {
        // On stdout, where the lead's monitor reads it.
        println!("{warning}");
    }
    let sources = source::extra(session, flagged, &file);
    follow::run(session, lead, reports, sources)
}

/// `rexroster pin`: prints the pinned label, and any warning on stderr.
fn run_pin(session: &str, lead: &str, label: Option<&str>) -> Result<()> {
    let pinned = pin::run(&rex::Cli::new(), session, lead, label, &lock::dir())?;
    println!("{}", pinned.label);
    if let Some(warning) = pinned.warning {
        eprintln!("rexroster: {warning}");
    }
    Ok(())
}

/// The config file's sources for `events`, unless `--source` flags replace
/// them. A config file `events` can't read is no reason to stop following
/// the lead's own workers: it gives a warning line and no sources.
fn events_sources(
    flagged: &[source::Source],
    path: Option<&Path>,
) -> (Vec<source::Source>, Option<String>) {
    if !flagged.is_empty() {
        return (Vec::new(), None);
    }
    match config::load_sources(path) {
        Ok(sources) => (sources, None),
        Err(err) => (
            Vec::new(),
            Some(format!(
                "rexroster events: following no sources from the config: {err:#}"
            )),
        ),
    }
}

/// Start the watcher in the background when the config wants one. A failure
/// is a warning, here and on the lead's roster: the roster and the worker
/// don't depend on it. `args` are passed on to `watch`: `open`'s `--source` flags.
fn start_watcher(exe: &Path, args: &[String], session: &str, lead: &str) {
    let opts = match config::load_strict(config::path().as_deref()) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("rexroster: not starting the watcher: {err:#}");
            return;
        }
    };
    if !opts.watch {
        return;
    }
    let locks = watch::locks(&rex::Cli::new().no_autostart());
    let started = watch::start(exe, args, &locks);
    watch::note(&pin::path(&lock::dir(), session, lead), &started);
    if let Err(err) = started {
        eprintln!("rexroster: {err:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn events_survives_a_bad_config_file() {
        let dir = std::env::temp_dir().join(format!("rexroster-main-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.toml");
        std::fs::write(&file, "view = \n").unwrap();
        let (sources, warning) = events_sources(&[], Some(&file));
        assert!(sources.is_empty());
        let warning = warning.unwrap();
        assert!(
            warning.starts_with("rexroster events: following no sources from the config: "),
            "{warning}"
        );
        assert!(!warning.contains('\n'), "{warning}");
        // With --source, the file isn't read at all.
        let flags = [source::Source::parse("bert:session:1").unwrap()];
        assert_eq!(events_sources(&flags, Some(&file)), (Vec::new(), None));
        std::fs::write(&file, "sources = [\"bert:session:1\"]\n").unwrap();
        assert_eq!(events_sources(&[], Some(&file)).0, flags);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_guide_is_not_empty() {
        assert!(AGENT_GUIDE.trim().len() > 100);
    }

    #[test]
    fn agent_guide_names_every_subcommand() {
        for sub in Cli::command().get_subcommands() {
            let name = format!("rexroster {}", sub.get_name());
            assert!(
                AGENT_GUIDE.contains(&name),
                "the guide never mentions `{name}`"
            );
        }
    }
}

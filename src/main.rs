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

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;

use cli::{Cli, Command};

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
    // These print and need no Rex session, nor the display flags.
    match cli.command {
        Some(Command::Skill) => {
            print!("{AGENT_GUIDE}");
            return Ok(());
        }
        Some(Command::Lua { loader: false }) => {
            let exe = std::env::current_exe().ok();
            print!("{}", palette::script(exe.as_deref()));
            return Ok(());
        }
        Some(Command::Lua { loader: true }) => {
            // Prefer the PATH spelling of this binary (a stable symlink, say)
            // over its own path; any other `rexroster` on PATH is not us.
            let own = std::env::current_exe().ok();
            let exe = own
                .as_deref()
                .and_then(|own| palette::find_on_path(std::env::var_os("PATH").as_deref(), own))
                .or(own);
            let exe = exe.as_deref().and_then(Path::to_str).unwrap_or("rexroster");
            print!("{}", palette::loader(exe));
            return Ok(());
        }
        _ => {}
    }
    let display = cli.subcommand_display()?;
    let flagged = cli.subcommand_sources()?;
    if let Some(Command::Watch { .. }) = cli.command {
        // The watcher hears every session, so it needs no REX_SESSION.
        let path = config::path();
        let (opts, file) = config::load_strict_with_sources(path.as_deref())?;
        // The local server's sessions are heard already.
        let remote: Vec<_> = source::extra("", &flagged, &file)
            .into_iter()
            .filter(|s| s.host.is_some())
            .collect();
        return watch::run(
            rex::Cli::new().command(),
            opts.notify,
            &remote,
            &watch::lock_path(),
        );
    }
    let session = std::env::var("REX_SESSION")
        .ok()
        .filter(|s| !s.is_empty())
        .context("REX_SESSION is not set; run rexroster inside a Rex terminal")?;
    match cli.command {
        None => {
            let lead = cli
                .lead
                .context("no lead: pass --lead <block-id> or set REXROSTER_LEAD")?;
            let path = config::path();
            let (file, file_sources, error) = config::load_with_sources(path.as_deref());
            let opts = file.with_flags(display.border, display.view);
            let sources = source::extra(&session, &flagged, &file_sources);
            let pin = cli
                .pin_file
                .unwrap_or_else(|| pin::path(&lock::dir(), &session, &lead));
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
        Some(Command::Open { lead, .. }) => {
            let exe = std::env::current_exe().context("finding rexroster's own path")?;
            let mut flags = display.to_args();
            let source_flags = cli::Sources { list: flagged }.to_args();
            flags.extend(source_flags.iter().cloned());
            let layer = launch::open(
                &rex::Cli::new(),
                &session,
                &lead,
                &exe,
                &flags,
                &lock::dir(),
            )?;
            if let Some(layer) = layer {
                println!("{layer}");
            }
            start_watcher(&exe, &source_flags);
            Ok(())
        }
        Some(Command::Spawn {
            lead,
            name,
            task,
            cwd,
            cmd,
        }) => {
            let exe = std::env::current_exe().context("finding rexroster's own path")?;
            let spec = launch::Spawn {
                lead: &lead,
                name: &name,
                task: task.as_deref(),
                cwd: cwd.as_deref(),
                cmd: &cmd,
            };
            let path = std::env::var_os("PATH");
            let out = launch::spawn(
                &rex::Cli::new(),
                &session,
                &spec,
                &exe,
                path.as_ref(),
                &lock::dir(),
            )?;
            println!("{}", out.json);
            if let Some(err) = out.pin_error {
                eprintln!(
                    "rexroster: the worker started, but the session name isn't pinned: {err}"
                );
            }
            if let Some(err) = out.open_error {
                eprintln!("rexroster: the worker started, but the roster didn't open: {err}");
            }
            start_watcher(&exe, &[]);
            Ok(())
        }
        Some(Command::Events { lead, reports, .. }) => {
            let (file, warning) = events_sources(&flagged, config::path().as_deref());
            if let Some(warning) = warning {
                // On stdout, where the lead's monitor reads it.
                println!("{warning}");
            }
            let sources = source::extra(&session, &flagged, &file);
            follow::run(&session, lead, reports, sources)
        }
        Some(Command::Tag { lead, task, cmd }) => tag::run(&lead, task.as_deref(), &cmd),
        Some(Command::Pin { lead, label }) => {
            let pinned = pin::run(
                &rex::Cli::new(),
                &session,
                &lead,
                label.as_deref(),
                &lock::dir(),
            )?;
            println!("{}", pinned.label);
            if let Some(warning) = pinned.warning {
                eprintln!("rexroster: {warning}");
            }
            Ok(())
        }
        Some(Command::Watch { .. } | Command::Skill | Command::Lua { .. }) => {
            unreachable!("handled above")
        }
    }
}

/// Start the watcher in the background when the config wants one. A failure
/// is a warning: the roster and the worker don't depend on it.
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

/// `args` are passed on to `watch`: `open`'s `--source` flags.
fn start_watcher(exe: &std::path::Path, args: &[String]) {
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
    if let Err(err) = watch::start(exe, args, &watch::lock_path()) {
        eprintln!("rexroster: couldn't start the watcher: {err:#}");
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

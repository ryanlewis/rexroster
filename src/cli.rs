//! Command-line interface. Arguments follow the contract in the README.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::config::{Border, View};
use crate::source::Source;

/// More sessions to follow, besides the lead's own.
#[derive(Debug, Clone, Default, Args)]
pub struct Sources {
    /// Also follow the lead's workers in this session, usually on another
    /// Rex server: `<host>:<session_id>`, where `<host>` is what `rex -S`
    /// takes, or empty for the local server. Repeatable. Replaces the config
    /// file's `sources`.
    #[arg(long = "source", value_name = "HOST:SESSION_ID", value_parser = Source::parse)]
    pub list: Vec<Source>,
}

impl Sources {
    /// The flags again, to pass on to another rexroster command. Each is one
    /// argument, as a separate value that starts with `-` would be refused.
    pub fn to_args(&self) -> Vec<String> {
        self.list.iter().map(|s| format!("--source={s}")).collect()
    }
}

/// Display options. They override the config file for this run.
#[derive(Debug, Clone, Copy, Default, Args)]
pub struct Display {
    /// The frame: none or rounded.
    #[arg(long, value_enum)]
    pub border: Option<Border>,
    /// The view to start in: compact or expanded.
    #[arg(long, value_enum)]
    pub view: Option<View>,
}

impl Display {
    /// These flags, falling back to `other` for any not given.
    pub fn or(self, other: Display) -> Display {
        Display {
            border: self.border.or(other.border),
            view: self.view.or(other.view),
        }
    }

    fn is_empty(self) -> bool {
        self.border.is_none() && self.view.is_none()
    }

    /// The flags again, to pass on to another rexroster command.
    pub fn to_args(self) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(b) = self.border {
            args.extend(["--border".to_owned(), b.to_string()]);
        }
        if let Some(v) = self.view {
            args.extend(["--view".to_owned(), v.to_string()]);
        }
        args
    }
}

#[derive(Debug, Parser)]
#[command(version, about = "Lists a Rex lead's detached worker sessions")]
pub struct Cli {
    /// The lead's block id. Defaults to $REXROSTER_LEAD.
    #[arg(long, env = "REXROSTER_LEAD")]
    pub lead: Option<String>,

    /// The lead's pin file, from `open`. Defaults to the one in this
    /// process's lock directory.
    #[arg(long, hide = true)]
    pub pin_file: Option<PathBuf>,

    #[command(flatten)]
    pub display: Display,

    #[command(flatten)]
    pub sources: Sources,

    #[command(subcommand)]
    pub command: Option<Command>,
}

impl Cli {
    /// The display flags for a subcommand. Flags given before `open` apply
    /// to it (its own win); before `spawn` or `tag` they have no meaning, so
    /// they are an error rather than silently ignored.
    pub fn subcommand_display(&self) -> anyhow::Result<Display> {
        match &self.command {
            Some(Command::Open { display, .. }) => Ok(display.or(self.display)),
            Some(_) if !self.display.is_empty() => {
                anyhow::bail!("--border and --view only apply to the roster and to open")
            }
            _ => Ok(self.display),
        }
    }

    /// The `--source` flags for a subcommand, on the same terms as
    /// [`Cli::subcommand_display`]: before `open`, `events` or `watch` they
    /// apply to it unless it has its own, and before any other they are an
    /// error.
    pub fn subcommand_sources(&self) -> anyhow::Result<Vec<Source>> {
        let own = match &self.command {
            None => return Ok(self.sources.list.clone()),
            Some(
                Command::Open { sources, .. }
                | Command::Events { sources, .. }
                | Command::Watch { sources },
            ) => sources,
            Some(_) if !self.sources.list.is_empty() => {
                anyhow::bail!("--source only applies to the roster, open, events and watch")
            }
            Some(_) => return Ok(Vec::new()),
        };
        Ok(if own.list.is_empty() {
            self.sources.list.clone()
        } else {
            own.list.clone()
        })
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Open the roster in a floating layer in the lead's tab, unless one is
    /// already open. A roster already open keeps its own sources.
    Open {
        /// The lead's block id.
        lead: String,
        #[command(flatten)]
        display: Display,
        #[command(flatten)]
        sources: Sources,
    },
    /// Start a detached worker block for a lead, then open its roster.
    Spawn {
        /// The lead's block id.
        lead: String,
        /// The worker's block label.
        name: String,
        /// What the worker is doing, shown in the roster.
        #[arg(long)]
        task: Option<String>,
        /// Working directory for the worker.
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// The command to run, after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<OsString>,
    },
    /// Float detached workers that are blocked on a prompt into view, and
    /// sink them when they move on. One runs per user per Rex server; open
    /// and spawn start it. Workers in other sources can't float here: with
    /// notify = "cases" they get a case, otherwise nothing.
    Watch {
        #[command(flatten)]
        sources: Sources,
    },
    /// Print one line per change in a lead's workers that the lead must act
    /// on: ready, stopped (with this turn's report), blocked, error, exited,
    /// closed. Starting work prints nothing. For an agent's background
    /// monitor; exits once the lead has no workers left.
    Events {
        /// The lead's block id.
        lead: String,
        /// Where workers write `<name>#<n>.md` reports. A stop then carries
        /// the first line of the report written during that turn.
        #[arg(long)]
        reports: Option<PathBuf>,
        #[command(flatten)]
        sources: Sources,
    },
    /// Tag this terminal as a lead's worker, then exec the command.
    Tag {
        /// The lead's block id.
        lead: String,
        /// What the worker is doing, shown in the roster.
        #[arg(long)]
        task: Option<String>,
        /// The command to run, after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<OsString>,
    },
    /// Pin the session's name for a lead's run, so the roster puts it back
    /// when a worker renames the session. With a label, also rename the
    /// session to it; without one, pin the current name. Prints the pin.
    Pin {
        /// The lead's block id.
        lead: String,
        /// The name to pin.
        label: Option<String>,
    },
    /// Print a guide for AI agents: how a lead agent uses rexroster to run
    /// worker sessions. Needs no Rex session.
    Skill,
    /// Print a Lua snippet that adds rexroster's actions to Rex's command
    /// palette, for Rex's init.lua to load (or, with --loader, a loader that
    /// fetches it). Needs no Rex session.
    Lua {
        /// Print a loader for init.lua instead: it runs `rexroster lua` at
        /// config load, so the actions follow the installed binary.
        #[arg(long)]
        loader: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn tag_takes_the_command_after_double_dash() {
        let cli = Cli::try_parse_from([
            "rexroster",
            "tag",
            "L",
            "--task",
            "t",
            "--",
            "printf",
            "--x",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Tag { lead, task, cmd }) => {
                assert_eq!(lead, "L");
                assert_eq!(task.as_deref(), Some("t"));
                assert_eq!(cmd, ["printf", "--x"]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn watch_takes_no_arguments() {
        let cli = Cli::try_parse_from(["rexroster", "watch"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Watch { .. })));
        assert!(Cli::try_parse_from(["rexroster", "watch", "x"]).is_err());
    }

    #[test]
    fn tag_needs_a_command() {
        assert!(Cli::try_parse_from(["rexroster", "tag", "L"]).is_err());
    }

    #[test]
    fn display_flags_on_the_roster_and_open() {
        let cli = Cli::try_parse_from(["rexroster", "--lead", "L", "--border", "rounded"]).unwrap();
        assert_eq!(cli.display.border, Some(Border::Rounded));
        assert_eq!(cli.display.view, None);
        let cli = Cli::try_parse_from(["rexroster", "open", "L", "--view", "expanded"]).unwrap();
        match cli.command {
            Some(Command::Open { lead, display, .. }) => {
                assert_eq!(lead, "L");
                assert_eq!(display.to_args(), ["--view", "expanded"]);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(Cli::try_parse_from(["rexroster", "--border", "square"]).is_err());
    }

    #[test]
    fn top_level_display_flags_reach_open_or_are_refused() {
        // `rexroster --view expanded open L` must not ignore the flag.
        let cli = Cli::try_parse_from(["rexroster", "--view", "expanded", "open", "L"]).unwrap();
        let flags = cli.subcommand_display().unwrap();
        assert_eq!(flags.to_args(), ["--view", "expanded"]);
        let cli = Cli::try_parse_from([
            "rexroster",
            "--border",
            "none",
            "open",
            "L",
            "--border",
            "rounded",
        ])
        .unwrap();
        assert_eq!(
            cli.subcommand_display().unwrap().to_args(),
            ["--border", "rounded"]
        );
        let cli = Cli::try_parse_from(["rexroster", "--border", "rounded", "tag", "L", "--", "x"])
            .unwrap();
        assert!(cli.subcommand_display().is_err());
    }

    #[test]
    fn a_source_that_starts_with_a_dash_can_be_passed_on() {
        let given = ["--source=-h:session:1"];
        let parse = |args: &[String]| {
            Cli::try_parse_from(["rexroster".to_owned()].iter().chain(args)).unwrap()
        };
        let cli = parse(&given.map(str::to_owned));
        assert_eq!(cli.sources.to_args(), given);
        assert_eq!(parse(&cli.sources.to_args()).sources.list, cli.sources.list);
    }

    #[test]
    fn sources_repeat_and_reach_their_subcommand() {
        let cli = Cli::try_parse_from([
            "rexroster",
            "events",
            "L",
            "--source",
            "bert:session:1",
            "--source",
            ":session:2",
        ])
        .unwrap();
        let sources = cli.subcommand_sources().unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].host.as_deref(), Some("bert"));
        assert_eq!(sources[1].host, None);
        let cli =
            Cli::try_parse_from(["rexroster", "--source", "b:session:1", "open", "L"]).unwrap();
        let sources = cli.subcommand_sources().unwrap();
        assert_eq!(
            Sources { list: sources }.to_args(),
            ["--source=b:session:1"]
        );
        let cli = Cli::try_parse_from(["rexroster", "watch", "--source", "b:session:1"]).unwrap();
        assert_eq!(cli.subcommand_sources().unwrap().len(), 1);
        let cli =
            Cli::try_parse_from(["rexroster", "--source", "b:session:1", "pin", "L"]).unwrap();
        assert!(cli.subcommand_sources().is_err());
        assert!(Cli::try_parse_from(["rexroster", "events", "L", "--source", "bert"]).is_err());
    }
}

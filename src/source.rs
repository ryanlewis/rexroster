//! Sources: the Rex sessions whose blocks the roster, `events` and `watch`
//! look at. The lead's own session on the local server is always one; each
//! `--source <host>:<session_id>` (or `sources` entry in the config file)
//! adds another, usually a session on another Rex server.

use std::fmt;

use anyhow::{Result, bail};

use crate::rex;

/// The name shown for a source on the local server.
pub const LOCAL: &str = "local";

/// One session on one Rex server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// What `rex -S` is given: a host's label or a server address. `None` is
    /// the server `rex` reaches by default, the local one.
    pub host: Option<String>,
    pub session: String,
}

impl Source {
    pub fn local(session: &str) -> Self {
        Self {
            host: None,
            session: session.to_owned(),
        }
    }

    /// Parse `<host>:<session_id>`. Session ids have a colon of their own
    /// (`session:…`), so the split is before `:session:` when there is one,
    /// else at the last colon. An empty host means the local server.
    pub fn parse(s: &str) -> Result<Self> {
        // `session:abc` alone would read as host `session`.
        if s.starts_with("session:") {
            bail!("source {s:?}: no host; for the local server write :{s}");
        }
        let (host, session) = match s.find(":session:") {
            Some(i) => (&s[..i], &s[i + 1..]),
            None => match s.rsplit_once(':') {
                Some(split) => split,
                None => bail!("source {s:?}: expected <host>:<session_id>"),
            },
        };
        if session.is_empty() || session == "session:" {
            bail!("source {s:?}: no session id after the host");
        }
        Ok(Self {
            host: (!host.is_empty()).then(|| host.to_owned()),
            session: session.to_owned(),
        })
    }

    /// The name lines and the roster show for the source's workers.
    pub fn name(&self) -> &str {
        self.host.as_deref().unwrap_or(LOCAL)
    }

    /// The `rex` CLI pointed at this source's server, for following it.
    pub fn cli(&self) -> rex::Cli {
        rex::Cli::new().on(self.host.clone()).without_autostart()
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}:{}",
            self.host.as_deref().unwrap_or_default(),
            self.session
        )
    }
}

/// How `id` (a worker's label or block id) in the source named `name` is
/// named outside it: `<name>/<id>`.
pub fn qualify(name: &str, id: &str) -> String {
    format!("{name}/{id}")
}

/// The sources to follow besides the local session `session`: the ones given
/// on the command line, or, when none are, the config file's. A source that
/// is the local session itself, or repeats an earlier one, is left out.
pub fn extra(session: &str, flags: &[Source], config: &[Source]) -> Vec<Source> {
    let given = if flags.is_empty() { config } else { flags };
    let home = Source::local(session);
    let mut out: Vec<Source> = Vec::new();
    for s in given {
        if *s != home && !out.contains(s) {
            out.push(s.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_and_session() {
        let s = Source::parse("bert:session:01a2").unwrap();
        assert_eq!(s.host.as_deref(), Some("bert"));
        assert_eq!(s.session, "session:01a2");
        assert_eq!(s.name(), "bert");
        assert_eq!(s.to_string(), "bert:session:01a2");
    }

    #[test]
    fn an_empty_host_is_the_local_server() {
        let s = Source::parse(":session:01a2").unwrap();
        assert_eq!(s.host, None);
        assert_eq!(s.name(), LOCAL);
        assert_eq!(s.to_string(), ":session:01a2");
    }

    #[test]
    fn an_address_keeps_its_colons() {
        let s = Source::parse("unix:///run/rex/server.sock:session:01a2").unwrap();
        assert_eq!(s.host.as_deref(), Some("unix:///run/rex/server.sock"));
        assert_eq!(s.session, "session:01a2");
        let s = Source::parse("10.0.0.2:7000:build").unwrap();
        assert_eq!(s.host.as_deref(), Some("10.0.0.2:7000"));
        assert_eq!(s.session, "build");
    }

    #[test]
    fn refuses_a_source_without_a_session() {
        assert!(Source::parse("bert").is_err());
        assert!(Source::parse("bert:").is_err());
        assert!(Source::parse("session:01a2").is_err());
        assert!(Source::parse("bert:session:").is_err());
    }

    #[test]
    fn flags_replace_the_config_and_repeats_go() {
        let a = Source::parse("a:session:1").unwrap();
        let b = Source::parse("b:session:2").unwrap();
        let home = Source::local("session:me");
        let one = |s: &Source| vec![s.clone()];
        assert_eq!(extra("session:me", &[], &one(&a)), one(&a));
        assert_eq!(extra("session:me", &one(&b), &one(&a)), one(&b));
        let repeated = [b.clone(), home, b.clone()];
        assert_eq!(extra("session:me", &repeated, &[]), one(&b));
    }
}

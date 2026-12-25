//! Parsing `rex events -s <session> --json`.
//!
//! Each line is `{"type":"session_event","payload":{"session_id":…,"event":E}}`.
//! `E` is `{"type":…,"payload":…}`. For block events, `E.type` is
//! `block_event` and the block's own event name is in `E.payload.name`.

use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::sync::mpsc::Sender;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::model::Record;
use crate::rex;

/// Why program-status records were removed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Removal {
    /// Rex saw that their program had ended, or was suspended.
    Ended,
    /// Rex keeps so many for a block, and these were the oldest.
    Evicted,
    /// The program cleared them or the terminal was reset, or some reason we
    /// don't know. It may run on.
    Cleared,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A block was made, with its label when Rex gives one.
    BlockCreated(String, Option<String>),
    /// A block is gone, with its label when Rex gives one.
    BlockClosed(String, Option<String>),
    /// A block's label changed, or something else about it that `list_blocks` reports.
    BlockChanged(String),
    /// A program-status record was set. `id` is empty for the root record.
    Status {
        block: String,
        id: String,
        record: Record,
    },
    /// Program-status records were removed.
    StatusRemoved {
        block: String,
        ids: Vec<String>,
        why: Removal,
    },
    /// Windows, layers or placement changed.
    ViewChanged,
    /// The session was renamed. The event doesn't say by whom.
    SessionLabel(String),
}

impl Event {
    /// The block the event is about, if any.
    pub fn block(&self) -> Option<&str> {
        match self {
            Event::BlockCreated(b, _)
            | Event::BlockClosed(b, _)
            | Event::BlockChanged(b)
            | Event::Status { block: b, .. }
            | Event::StatusRemoved { block: b, .. } => Some(b),
            Event::ViewChanged | Event::SessionLabel(_) => None,
        }
    }
}

/// Parse one line. Lines that don't matter to the roster give `None`.
pub fn parse(line: &str) -> Option<Event> {
    let v: Value = serde_json::from_str(line).ok()?;
    if v["type"].as_str()? != "session_event" {
        return None;
    }
    let event = &v["payload"]["event"];
    let payload = &event["payload"];
    let block = || payload["block_id"].as_str().map(str::to_owned);
    let label = || {
        let label = payload["label"].as_str().filter(|l| !l.is_empty());
        label.map(str::to_owned)
    };
    match event["type"].as_str()? {
        "block_created" => Some(Event::BlockCreated(block()?, label())),
        "block_closed" => Some(Event::BlockClosed(block()?, label())),
        "session_view_changed" => Some(Event::ViewChanged),
        // A cleared name may come with no label at all; it is still a change.
        "session_label_changed" => Some(Event::SessionLabel(
            payload["label"].as_str().unwrap_or_default().to_owned(),
        )),
        "block_event" => block_event(block()?, payload),
        t if t.starts_with("block_label") => Some(Event::BlockChanged(block()?)),
        _ => None,
    }
}

fn block_event(block: String, payload: &Value) -> Option<Event> {
    let inner = &payload["payload"];
    // No id is the root record; one that isn't a string names nothing, so
    // an event that needs it is ignored.
    let why = match inner["reason"].as_str() {
        Some("foreground" | "child_exited") => Removal::Ended,
        Some("evicted") => Removal::Evicted,
        _ => Removal::Cleared,
    };
    let id = || match &inner["id"] {
        Value::Null => Some(String::new()),
        id => id.as_str().map(str::to_owned),
    };
    match payload["name"].as_str()? {
        "program_status_changed" => match Record::from_json(&inner["record"]) {
            Some(record) => Some(Event::Status {
                block,
                id: id()?,
                record,
            }),
            None => Some(Event::StatusRemoved {
                block,
                ids: vec![id()?],
                why,
            }),
        },
        // A removal names its records in `ids`; a null `ids` is the root.
        // A null inside `ids` names nothing: the watcher's Lua never sees it,
        // as rex.json drops nulls from arrays. Any other non-string names
        // nothing too.
        "program_status_removed" | "program_status_cleared" => {
            let ids = match inner["ids"].as_array() {
                Some(ids) => ids
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                None => vec![id()?],
            };
            Some(Event::StatusRemoved { block, ids, why })
        }
        _ => None,
    }
}

/// Start `rex events` and send each parsed event through `wrap`, then `None`
/// when the stream ends.
pub fn spawn<T>(
    cli: &rex::Cli,
    session: &str,
    tx: Sender<T>,
    wrap: impl Fn(Option<Event>) -> T + Send + 'static,
) -> Result<Child>
where
    T: Send + 'static,
{
    let mut cmd = cli.command();
    cmd.args(["events", "-s", session, "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // A stream on a quiet session would otherwise outlive a killed caller.
    rex::die_with_parent(&mut cmd);
    let mut child = cmd.spawn().context("starting rex events")?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("rex events has no stdout");
    };
    let reader = std::thread::Builder::new().spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Some(event) = parse(&line)
                && tx.send(wrap(Some(event))).is_err()
            {
                return;
            }
        }
        let _ = tx.send(wrap(None));
    });
    if let Err(err) = reader {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err).context("reading rex events");
    }
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<Event> {
        let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter_map(parse)
            .collect()
    }

    const CREATED: &str = r#"{"type":"session_event","payload":{"event":{"type":"block_created","payload":{"block_id":"b1"}}}}"#;
    const CLOSED: &str = r#"{"type":"session_event","payload":{"event":{"type":"block_closed","payload":{"block_id":"b1"}}}}"#;

    /// A fake `rex` in `dir` that records its arguments in `args` there and
    /// prints `out`. It links to a script in testdata rather than writing
    /// one: exec'ing a file just written can fail with ETXTBSY while other
    /// tests start processes.
    fn fake_rex(dir: &std::path::Path, out: &[u8]) -> std::path::PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("out"), out).unwrap();
        let bin = dir.join("rex");
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/fake-rex-events.sh");
        std::os::unix::fs::symlink(script, &bin).unwrap();
        bin
    }

    /// Everything `spawn` sends from `cli`, up to and including the end of
    /// the stream, once `rex events` has exited.
    fn received(cli: &rex::Cli) -> Vec<Option<Event>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut child = spawn(cli, "session:s", tx, |e| e).unwrap();
        let mut got = Vec::new();
        while got.last() != Some(&None) {
            got.push(rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap());
        }
        child.wait().unwrap();
        got
    }

    #[test]
    fn spawn_sends_each_event_then_none_at_the_end() {
        let dir = crate::lock::temp_dir("events-spawn");
        let out = format!("noise\n{CREATED}\n{CLOSED}\n");
        let cli = rex::Cli::with_bin(fake_rex(&dir, out.as_bytes()));
        assert_eq!(
            received(&cli),
            [
                Some(Event::BlockCreated("b1".into(), None)),
                Some(Event::BlockClosed("b1".into(), None)),
                None
            ]
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("args")).unwrap(),
            "events -s session:s --json\n"
        );
    }

    #[test]
    fn spawn_asks_another_server_with_a_timeout() {
        let dir = crate::lock::temp_dir("events-spawn-server");
        let cli = rex::Cli::with_bin(fake_rex(&dir, b"")).on(Some("bert".into()));
        assert_eq!(received(&cli), [None]);
        assert_eq!(
            std::fs::read_to_string(dir.join("args")).unwrap(),
            "-S bert --timeout 5s events -s session:s --json\n"
        );
    }

    #[test]
    fn spawn_stops_reading_at_a_line_that_is_not_utf8() {
        let dir = crate::lock::temp_dir("events-spawn-utf8");
        let out = [CREATED.as_bytes(), b"\n\xff\n", CLOSED.as_bytes(), b"\n"].concat();
        let cli = rex::Cli::with_bin(fake_rex(&dir, &out));
        assert_eq!(
            received(&cli),
            [Some(Event::BlockCreated("b1".into(), None)), None]
        );
    }

    #[test]
    fn spawn_fails_when_rex_cannot_start() {
        let dir = crate::lock::temp_dir("events-spawn-missing");
        let cli = rex::Cli::with_bin(dir.join("rex"));
        let (tx, _rx) = std::sync::mpsc::channel::<Option<Event>>();
        let err = spawn(&cli, "session:s", tx, |e| e).unwrap_err();
        assert!(
            format!("{err:#}").starts_with("starting rex events: "),
            "{err:#}"
        );
    }

    #[test]
    fn parses_a_worker_lifecycle() {
        let events = fixture("lifecycle.jsonl");
        let worker = "block:w1";
        assert_eq!(
            events.first(),
            Some(&Event::BlockCreated(worker.into(), None))
        );
        assert!(events.contains(&Event::BlockClosed(worker.into(), None)));

        let meta = events
            .iter()
            .find_map(|e| match e {
                Event::Status { id, record, .. } if id == "meta" => Some(record),
                _ => None,
            })
            .expect("a meta record");
        assert_eq!(meta.app, "rexlead");
        assert!(meta.msg.as_deref().unwrap().contains("\"lead\""));

        let root_states: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::Status { id, record, .. } if id.is_empty() => Some(record.state.as_str()),
                _ => None,
            })
            .collect();
        for state in ["working", "blocked", "done"] {
            assert!(root_states.contains(&state), "{state} in {root_states:?}");
        }
        assert!(events.contains(&Event::ViewChanged));
        assert!(events.contains(&Event::SessionLabel("worker-renamed-me".into())));
    }

    #[test]
    fn a_cleared_session_label_is_an_empty_label() {
        for payload in [r#"{"label":""}"#, r#"{"label":null}"#, "{}"] {
            let line = format!(
                r#"{{"type":"session_event","payload":{{"event":{{"type":"session_label_changed","payload":{payload}}}}}}}"#
            );
            assert_eq!(parse(&line), Some(Event::SessionLabel(String::new())));
        }
    }

    #[test]
    fn ignores_noise() {
        assert_eq!(parse("not json"), None);
        assert_eq!(
            parse(
                r#"{"type":"session_event","payload":{"event":{"type":"client_connected","payload":{}}}}"#
            ),
            None
        );
        assert_eq!(
            parse(
                r#"{"type":"session_event","payload":{"event":{"type":"block_event","payload":{"block_id":"b","name":"process_changed","payload":{}}}}}"#
            ),
            None
        );
    }

    /// A session event line of `kind` with `payload`.
    fn line(kind: &str, payload: &str) -> String {
        format!(
            r#"{{"type":"session_event","payload":{{"event":{{"type":"{kind}","payload":{payload}}}}}}}"#
        )
    }

    /// A `block_event` line on block `b` named `name`, with inner `payload`.
    fn block_line(name: &str, payload: &str) -> String {
        line(
            "block_event",
            &format!(r#"{{"block_id":"b","name":"{name}","payload":{payload}}}"#),
        )
    }

    #[test]
    fn any_block_label_event_is_a_block_change() {
        for kind in ["block_label_changed", "block_label", "block_labels_set"] {
            assert_eq!(
                parse(&line(kind, r#"{"block_id":"b"}"#)),
                Some(Event::BlockChanged("b".into())),
                "{kind}"
            );
            assert_eq!(parse(&line(kind, "{}")), None, "{kind}");
        }
        // Other block events change nothing listed: `block_owner_changed` is in
        // the fixtures; the other two are made up.
        for kind in ["block_owner_changed", "block_moved", "label_changed"] {
            assert_eq!(parse(&line(kind, r#"{"block_id":"b"}"#)), None, "{kind}");
        }
    }

    #[test]
    fn simple_events_and_what_they_need() {
        let with_block = r#"{"block_id":"b"}"#;
        assert_eq!(
            parse(&line("block_created", with_block)),
            Some(Event::BlockCreated("b".into(), None))
        );
        assert_eq!(
            parse(&line("block_closed", with_block)),
            Some(Event::BlockClosed("b".into(), None))
        );
        assert_eq!(
            parse(&line("session_view_changed", "{}")),
            Some(Event::ViewChanged)
        );
        assert_eq!(
            parse(&line("session_label_changed", r#"{"label":"lead"}"#)),
            Some(Event::SessionLabel("lead".into()))
        );
        // A block event without a block id is noise.
        for kind in ["block_created", "block_closed", "block_event"] {
            assert_eq!(parse(&line(kind, "{}")), None, "{kind}");
            assert_eq!(parse(&line(kind, r#"{"block_id":7}"#)), None, "{kind}");
        }
    }

    #[test]
    fn lines_that_are_not_session_events_are_noise() {
        for text in [
            "",
            "[]",
            "{}",
            r#"{"type":7}"#,
            r#"{"type":"client_event","payload":{"event":{"type":"block_created","payload":{"block_id":"b"}}}}"#,
            r#"{"type":"session_event"}"#,
            r#"{"type":"session_event","payload":{"event":{}}}"#,
            r#"{"type":"session_event","payload":{"event":{"type":3,"payload":{}}}}"#,
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_block_event_needs_a_name() {
        assert_eq!(
            parse(&line("block_event", r#"{"block_id":"b","payload":{}}"#)),
            None
        );
    }

    #[test]
    fn a_status_record_keeps_its_id() {
        let rec = r#"{"state":"working","app":"claude"}"#;
        let Some(Event::Status { block, id, record }) = parse(&block_line(
            "program_status_changed",
            &format!(r#"{{"id":"sub1","record":{rec}}}"#),
        )) else {
            panic!("not a status");
        };
        assert_eq!((block.as_str(), id.as_str()), ("b", "sub1"));
        assert_eq!(record.state, "working");
        // No id, or a null one, is the root record.
        for inner in [
            format!(r#"{{"record":{rec}}}"#),
            format!(r#"{{"id":null,"record":{rec}}}"#),
        ] {
            let Some(Event::Status { id, .. }) =
                parse(&block_line("program_status_changed", &inner))
            else {
                panic!("not a status: {inner}");
            };
            assert_eq!(id, "", "{inner}");
        }
        // An id that isn't a string names no record we know: the event is
        // ignored, whether it sets a record or removes one.
        for inner in [
            format!(r#"{{"id":5,"record":{rec}}}"#),
            r#"{"id":5,"record":null}"#.to_owned(),
        ] {
            assert_eq!(
                parse(&block_line("program_status_changed", &inner)),
                None,
                "{inner}"
            );
        }
    }

    #[test]
    fn removals_and_clears_name_their_records() {
        let removed = |ids: &[&str]| {
            Some(Event::StatusRemoved {
                block: "b".into(),
                ids: ids.iter().map(|&i| i.to_owned()).collect(),
                why: Removal::Cleared,
            })
        };
        for name in ["program_status_removed", "program_status_cleared"] {
            // No `ids`, or a null one: the record named by `id`, else the root.
            assert_eq!(parse(&block_line(name, r#"{"id":"m"}"#)), removed(&["m"]));
            assert_eq!(parse(&block_line(name, r#"{"ids":null}"#)), removed(&[""]));
            assert_eq!(parse(&block_line(name, "{}")), removed(&[""]));
            // Nulls and other non-strings name nothing.
            assert_eq!(
                parse(&block_line(name, r#"{"id":"m","ids":["a",null,3]}"#)),
                removed(&["a"])
            );
            assert_eq!(parse(&block_line(name, r#"{"ids":[3]}"#)), removed(&[]));
            // With no `ids`, an `id` that isn't a string: ignored. With
            // `ids`, the `id` doesn't matter.
            assert_eq!(parse(&block_line(name, r#"{"id":5}"#)), None);
            assert_eq!(
                parse(&block_line(name, r#"{"id":5,"ids":["a"]}"#)),
                removed(&["a"])
            );
            assert_eq!(parse(&block_line(name, r#"{"ids":[]}"#)), removed(&[]));
        }
        // Any other block event is noise.
        assert_eq!(parse(&block_line("process_changed", "{}")), None);
    }

    #[test]
    fn a_status_without_a_record_is_a_removal() {
        let line = r#"{"type":"session_event","payload":{"event":{"type":"block_event","payload":{"block_id":"b","name":"program_status_changed","payload":{"id":"meta","record":null,"reason":"clear"}}}}}"#;
        assert_eq!(
            parse(line),
            Some(Event::StatusRemoved {
                block: "b".into(),
                ids: vec!["meta".into()],
                why: Removal::Cleared,
            })
        );
    }

    #[test]
    fn a_removal_names_its_records_in_ids() {
        // As recorded when a Claude Code subagent finished.
        let line = r#"{"type":"session_event","payload":{"session_id":"s","event":{"type":"block_event","payload":{"block_id":"b","creator_name":"com.superlogical.terminal","name":"program_status_removed","payload":{"ids":["a3467379b2f7b231a"],"reason":"clear"}}}}}"#;
        assert_eq!(
            parse(line),
            Some(Event::StatusRemoved {
                block: "b".into(),
                ids: vec!["a3467379b2f7b231a".into()],
                why: Removal::Cleared,
            })
        );
    }
}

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

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    BlockCreated(String),
    BlockClosed(String),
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
            Event::BlockCreated(b)
            | Event::BlockClosed(b)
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
    match event["type"].as_str()? {
        "block_created" => Some(Event::BlockCreated(block()?)),
        "block_closed" => Some(Event::BlockClosed(block()?)),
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
    let id = inner["id"].as_str().unwrap_or_default().to_owned();
    match payload["name"].as_str()? {
        "program_status_changed" => match Record::from_json(&inner["record"]) {
            Some(record) => Some(Event::Status { block, id, record }),
            None => Some(Event::StatusRemoved {
                block,
                ids: vec![id],
            }),
        },
        // A removal names its records in `ids`; a null `ids` is the root.
        // A null inside `ids` names nothing: the watcher's Lua never sees it,
        // as rex.json drops nulls from arrays.
        "program_status_removed" | "program_status_cleared" => {
            let ids = match inner["ids"].as_array() {
                Some(ids) => ids
                    .iter()
                    .filter(|i| !i.is_null())
                    .map(|i| i.as_str().unwrap_or_default().to_owned())
                    .collect(),
                None => vec![id],
            };
            Some(Event::StatusRemoved { block, ids })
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
    let stdout = child.stdout.take().context("rex events has no stdout")?;
    std::thread::spawn(move || {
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

    /// A fake `rex` that records its arguments in `args` and prints `out`.
    fn fake_rex(dir: &std::path::Path, out: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        let bin = dir.join("rex");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nprintf '{out}'\n",
            dir.join("args").display()
        );
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    /// Everything `spawn` sends, up to and including the end of the stream.
    fn received(rx: &std::sync::mpsc::Receiver<Option<Event>>) -> Vec<Option<Event>> {
        let mut got = Vec::new();
        loop {
            let msg = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            let end = msg.is_none();
            got.push(msg);
            if end {
                return got;
            }
        }
    }

    #[test]
    fn spawn_sends_each_event_then_none_at_the_end() {
        let dir = crate::lock::temp_dir("events-spawn");
        let out = format!("noise\n{CREATED}\n{CLOSED}\n");
        let cli = rex::Cli::with_bin(fake_rex(&dir, &out));
        let (tx, rx) = std::sync::mpsc::channel();
        let mut child = spawn(&cli, "session:s", tx, |e| e).unwrap();
        assert_eq!(
            received(&rx),
            [
                Some(Event::BlockCreated("b1".into())),
                Some(Event::BlockClosed("b1".into())),
                None
            ]
        );
        child.wait().unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("args")).unwrap(),
            "events -s session:s --json\n"
        );
    }

    #[test]
    fn spawn_asks_another_server_with_a_timeout() {
        let dir = crate::lock::temp_dir("events-spawn-server");
        let cli = rex::Cli::with_bin(fake_rex(&dir, "")).on(Some("bert".into()));
        let (tx, rx) = std::sync::mpsc::channel();
        let mut child = spawn(&cli, "session:s", tx, |e| e).unwrap();
        assert_eq!(received(&rx), [None]);
        child.wait().unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("args")).unwrap(),
            "-S bert --timeout 5s events -s session:s --json\n"
        );
    }

    #[test]
    fn spawn_stops_reading_at_a_line_that_is_not_utf8() {
        let dir = crate::lock::temp_dir("events-spawn-utf8");
        let out = format!("{CREATED}\n\\377\n{CLOSED}\n");
        let cli = rex::Cli::with_bin(fake_rex(&dir, &out));
        let (tx, rx) = std::sync::mpsc::channel();
        let mut child = spawn(&cli, "session:s", tx, |e| e).unwrap();
        assert_eq!(
            received(&rx),
            [Some(Event::BlockCreated("b1".into())), None]
        );
        child.wait().unwrap();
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
        assert_eq!(events.first(), Some(&Event::BlockCreated(worker.into())));
        assert!(events.contains(&Event::BlockClosed(worker.into())));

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

    #[test]
    fn a_status_without_a_record_is_a_removal() {
        let line = r#"{"type":"session_event","payload":{"event":{"type":"block_event","payload":{"block_id":"b","name":"program_status_changed","payload":{"id":"meta","record":null,"reason":"clear"}}}}}"#;
        assert_eq!(
            parse(line),
            Some(Event::StatusRemoved {
                block: "b".into(),
                ids: vec!["meta".into()]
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
                ids: vec!["a3467379b2f7b231a".into()]
            })
        );
    }
}

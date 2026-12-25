//! `rexroster tag`: mark this terminal as a lead's worker, then run the command.
//!
//! The mark is a program-status sub-record sent with OSC 7501. Only the
//! program in a block can set records on it, so the worker's launcher sends it.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// The most bytes Rex takes in a record's message, before base64. It drops a
/// record with a longer one, or with a control character in it, and says
/// nothing.
const MAX_MSG: usize = 2048;

/// Ends a text that was cut to fit.
const CUT: char = '…';

/// Removes every record on the terminal. An error record outlives the program
/// that wrote it, so without this a worker started where another failed would
/// show the old failure. Rex can't remove the root record alone.
const CLEAR: &[u8] = b"\x1b]7501;state=clear\x1b\\";

/// The OSC 7501 sequence that records `{lead, task, cwd}` as the block's `meta`
/// record. `cwd` is left out when unknown.
///
/// Uses `idle` so the record never changes the block's visible state.
pub fn meta_record(lead: &str, task: Option<&str>, cwd: Option<&str>) -> Vec<u8> {
    record("idle:id=meta:app=rexlead", &meta_msg(lead, task, cwd))
}

/// The meta record's message, made to fit: the lead (a block id, so short)
/// always stays whole, a `cwd` that would take more than half of it is left
/// out, and then the task is cut.
fn meta_msg(lead: &str, task: Option<&str>, cwd: Option<&str>) -> String {
    let json = |task: Option<&str>, cwd: Option<&str>| {
        let mut v = serde_json::json!({ "lead": lead, "task": task });
        if let Some(cwd) = cwd {
            v["cwd"] = cwd.into();
        }
        escape_json(&v.to_string())
    };
    let whole = json(task, cwd);
    if whole.len() <= MAX_MSG {
        return whole;
    }
    let cwd = cwd.filter(|cwd| json_len(cwd) <= MAX_MSG / 2);
    let room = MAX_MSG.saturating_sub(json(Some(""), cwd).len());
    let task = task.map(|task| cut(task, room, |c| json_len(c.encode_utf8(&mut [0; 4]))));
    json(task.as_deref(), cwd)
}

/// `json` with DEL and the C1 controls escaped, which JSON allows raw. The
/// other controls are escaped already.
fn escape_json(json: &str) -> String {
    escape_controls(json, |c| format!("\\u{:04x}", u32::from(c)))
}

fn escape_controls(text: &str, escape: impl Fn(char) -> String) -> String {
    text.chars()
        .map(|c| match c.is_control() {
            true => escape(c),
            false => c.into(),
        })
        .collect()
}

/// How many bytes `s` takes inside a JSON string in the message.
fn json_len(s: &str) -> usize {
    escape_json(&serde_json::Value::from(s).to_string()).len() - "\"\"".len()
}

/// `text`, or if its characters add up to more than `room` by `width`, as
/// many as fit with [`CUT`] after them.
fn cut(text: &str, room: usize, width: impl Fn(char) -> usize) -> String {
    let mut used = 0;
    // Where to cut, should the text turn out too long.
    let mut end = 0;
    for (i, c) in text.char_indices() {
        if used + width(CUT) <= room {
            end = i;
        }
        used += width(c);
        if used > room {
            return format!("{}{CUT}", &text[..end]);
        }
    }
    text.to_owned()
}

/// The sequence that gives the block an error record of its own, with no id,
/// so the roster and `events` show the worker as failed. Control characters
/// in `msg` are written as escapes.
fn error_record(msg: &str) -> Vec<u8> {
    let msg = escape_controls(msg, |c| c.escape_default().to_string());
    record("error:app=rexroster", &cut(&msg, MAX_MSG, char::len_utf8))
}

/// An OSC 7501 sequence, ended by ST (`ESC \`).
fn record(fields: &str, msg: &str) -> Vec<u8> {
    let msg = STANDARD.encode(msg);
    format!("\x1b]7501;state={fields}:msg={msg}\x1b\\").into_bytes()
}

/// Clear the terminal's records and write the meta record to it, then replace
/// this process with `cmd`.
/// Returns only when `cmd` can't be run, after an error record that says so:
/// no other program is left to report on the block.
///
/// The records go to `/dev/tty` when it can be opened, so they never end up in
/// a redirected stdout, and to stdout otherwise. Writing them is best-effort:
/// the command runs whether or not the tag landed.
pub fn run(lead: &str, task: Option<&str>, cmd: &[OsString]) -> Result<()> {
    run_on(Path::new("/dev/tty"), lead, task, cmd)
}

/// [`run`], with the records going to `tty` in place of `/dev/tty`.
fn run_on(tty: &Path, lead: &str, task: Option<&str>, cmd: &[OsString]) -> Result<()> {
    let Some((program, args)) = cmd.split_first() else {
        bail!("tag needs a command after --");
    };
    // Absolute and canonical, so it matches the paths the worker's tools print.
    let cwd = std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .ok()
        .and_then(|d| d.to_str().map(str::to_owned));
    // In one write, so the block is without its meta record only briefly.
    let meta = meta_record(lead, task, cwd.as_deref());
    send(tty, &[CLEAR, &meta].concat());
    let err = Command::new(program).args(args).exec();
    let err = anyhow::Error::new(err).context(format!("running {}", program.to_string_lossy()));
    send(tty, &error_record(&format!("{err:#}")));
    Err(err)
}

/// Write `records` to `tty`, or to stdout if that fails.
fn send(tty: &Path, records: &[u8]) {
    let wrote = OpenOptions::new()
        .append(true)
        .open(tty)
        .and_then(|mut tty| tty.write_all(records).and_then(|()| tty.flush()));
    if wrote.is_err() {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(records).and_then(|()| out.flush());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(record: &[u8]) -> serde_json::Value {
        let s = std::str::from_utf8(record).unwrap();
        let msg = s
            .strip_prefix("\x1b]7501;state=idle:id=meta:app=rexlead:msg=")
            .and_then(|s| s.strip_suffix("\x1b\\"))
            .expect("framing");
        serde_json::from_str(&accepted(msg)).unwrap()
    }

    /// The text of a base64 message, checked against what Rex accepts.
    fn accepted(msg: &str) -> String {
        let text = String::from_utf8(STANDARD.decode(msg).unwrap()).unwrap();
        assert!(text.len() <= 2048, "{} bytes", text.len());
        assert!(!text.contains(char::is_control), "{text:?}");
        text
    }

    /// The text of an error record.
    fn decode_error(record: &str) -> String {
        accepted(
            record
                .strip_prefix("\x1b]7501;state=error:app=rexroster:msg=")
                .and_then(|s| s.strip_suffix("\x1b\\"))
                .expect("framing"),
        )
    }

    /// What `run_on` writes after the clear for a command that can't run,
    /// split into the meta record and the error record, and the error it
    /// returns.
    fn run_failing(name: &str, program: &str) -> (Vec<u8>, String, String) {
        let dir = crate::lock::temp_dir(name);
        std::fs::create_dir_all(&dir).unwrap();
        let tty = dir.join("tty");
        std::fs::write(&tty, "").unwrap();
        // A command that can't run returns, so the test process survives.
        let err = run_on(&tty, "L", Some("t"), &[program.into()]).unwrap_err();
        let wrote = std::fs::read_to_string(&tty).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let records = wrote
            .strip_prefix("\x1b]7501;state=clear\x1b\\")
            .expect("a clear first");
        let split = records[1..].find("\x1b]7501;").expect("two records") + 1;
        let (meta, error) = records.split_at(split);
        (meta.into(), error.to_owned(), format!("{err:#}"))
    }

    #[test]
    fn needs_a_command() {
        let err = run("L", None, &[]).unwrap_err();
        assert_eq!(err.to_string(), "tag needs a command after --");
    }

    #[test]
    fn writes_the_record_to_the_tty_then_runs_the_command() {
        let (meta, error, err) = run_failing("tag-tty", "/nonexistent/cmd");
        assert!(err.starts_with("running /nonexistent/cmd: "), "{err}");
        let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(meta, meta_record("L", Some("t"), cwd.to_str()));
        // The command never ran, so the block's own record says why.
        assert_eq!(decode_error(&error), err);
    }

    #[test]
    fn an_error_rex_would_refuse_is_made_to_fit() {
        let program = format!("/nonexistent/a\n\u{9b}{}", "漢".repeat(1000));
        let (_, error, err) = run_failing("tag-long-error", &program);
        assert!(err.starts_with(&format!("running {program}: ")), "{err}");
        let msg = decode_error(&error);
        assert!(
            msg.starts_with("running /nonexistent/a\\n\\u{9b}漢"),
            "{msg}"
        );
        assert!(msg.ends_with("漢…"), "{msg}");
    }

    #[test]
    fn exact_bytes() {
        // base64 of {"lead":"L","task":"t"}
        assert_eq!(
            meta_record("L", Some("t"), None),
            b"\x1b]7501;state=idle:id=meta:app=rexlead:msg=eyJsZWFkIjoiTCIsInRhc2siOiJ0In0=\x1b\\"
        );
    }

    #[test]
    fn task_is_null_when_absent() {
        assert_eq!(
            decode(&meta_record("block:1", None, None)),
            serde_json::json!({ "lead": "block:1", "task": null })
        );
    }

    #[test]
    fn quotes_newlines_and_colons_survive() {
        let task = "fix \"login\"\nredirect: a=b; c";
        let v = decode(&meta_record("block:01a1", Some(task), None));
        assert_eq!(v["task"], task);
        assert_eq!(v["lead"], "block:01a1");
    }

    #[test]
    fn cwd_round_trips_and_is_left_out_when_unknown() {
        let v = decode(&meta_record("L", Some("t"), Some("/home/u/proj")));
        assert_eq!(v["cwd"], "/home/u/proj");
        assert!(decode(&meta_record("L", None, None)).get("cwd").is_none());
    }

    /// The JSON length of a record for lead `L` and no cwd, less the task.
    const FRAME: usize = r#"{"lead":"L","task":""}"#.len();

    #[test]
    fn a_task_is_cut_only_when_the_record_is_too_long() {
        let fits = "z".repeat(2048 - FRAME);
        assert_eq!(decode(&meta_record("L", Some(&fits), None))["task"], fits);
        // One more byte: cut to the same length, with the mark in it.
        let v = decode(&meta_record("L", Some(&format!("{fits}z")), None));
        let cut = format!("{}…", "z".repeat(2048 - FRAME - "…".len()));
        assert_eq!(v["task"], cut);
        assert_eq!(v["lead"], "L");
    }

    #[test]
    fn a_text_that_just_fits_is_not_cut() {
        assert_eq!(cut("abcd", 4, char::len_utf8), "abcd");
        assert_eq!(cut("abcde", 4, char::len_utf8), "a…");
        assert_eq!(cut("", 0, char::len_utf8), "");
    }

    #[test]
    fn a_long_task_is_cut_between_characters_by_its_escaped_length() {
        let lead = "block:01a2b3c4-0000-7000-8000-00000000abcd";
        for c in ["漢", "\"", "\n", "\x1b", "\u{7f}", "\u{9b}", "🎉"] {
            let v = decode(&meta_record(lead, Some(&c.repeat(3000)), Some("/w")));
            assert_eq!(v["lead"], lead);
            assert_eq!(v["cwd"], "/w");
            let kept = v["task"].as_str().unwrap().strip_suffix('…').expect("mark");
            assert!(kept.len() > c.len() * 100, "{c:?}: {} bytes", kept.len());
            assert_eq!(kept, c.repeat(kept.chars().count()));
        }
    }

    #[test]
    fn characters_rex_refuses_survive() {
        let all: String = (0..=0xa0u8).map(char::from).collect();
        let v = decode(&meta_record(&all, Some(&all), Some(&all)));
        assert_eq!(v, serde_json::json!({"lead": all, "task": all, "cwd": all}));
    }

    #[test]
    fn a_cwd_that_leaves_no_room_is_left_out() {
        let deep = format!("/{}", "d".repeat(2040));
        assert_eq!(
            decode(&meta_record("L", Some("t"), Some(&deep))),
            serde_json::json!({ "lead": "L", "task": "t" })
        );
        assert_eq!(
            decode(&meta_record("L", None, Some(&deep))),
            serde_json::json!({ "lead": "L", "task": null })
        );
        // With the cwd gone a task may still be too long.
        let v = decode(&meta_record("L", Some(&"z".repeat(3000)), Some(&deep)));
        assert!(v.get("cwd").is_none());
        assert!(v["task"].as_str().unwrap().ends_with("z…"));
        // One that takes up to half the record stays, and the task is cut.
        let half = format!("/{}", "d".repeat(1023));
        let v = decode(&meta_record("L", Some(&"z".repeat(3000)), Some(&half)));
        assert_eq!(v["cwd"], half);
        assert!(v["task"].as_str().unwrap().len() > 900);
        let v = decode(&meta_record(
            "L",
            Some(&"z".repeat(3000)),
            Some(&format!("{half}d")),
        ));
        assert!(v.get("cwd").is_none());
        // A long one stays when all of it fits.
        let long = format!("/{}", "d".repeat(1900));
        assert_eq!(
            decode(&meta_record("L", Some("t"), Some(&long)))["cwd"],
            long
        );
    }
}

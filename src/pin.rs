//! Keeping the lead's session name while its workers run.
//!
//! Workers are blocks in the lead's session, so a worker that renames "its"
//! session renames the lead's. `spawn` pins the session's label before the
//! first worker starts, and the roster puts it back when it changes. The pin
//! is a file next to the lock files, one per session and lead; the roster
//! removes it when its workers are gone, so a later rename sticks.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::json;

use crate::lock;
use crate::rex::Rex;

/// The most renames the roster reverts in [`WINDOW_SECS`]. Past that,
/// someone is renaming on purpose, so it stops fighting until things settle.
pub const MAX_REVERTS: usize = 5;
pub const WINDOW_SECS: u64 = 60;

/// The pin file for a lead's session.
pub fn path(dir: &Path, session: &str, lead: &str) -> PathBuf {
    dir.join(format!(
        "pin-{}",
        lock::key(&[&lock::server(), session, lead])
    ))
}

/// The pinned label, if there is one.
pub fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().filter(|s| !s.is_empty())
}

/// Write the pin to a temp file beside it and rename it into place, so a
/// reader sees the old label or the new one, never part of one.
pub fn write(path: &Path, label: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        lock::make_dir(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let res = std::fs::write(&tmp, label)
        .and_then(|()| std::fs::rename(&tmp, path))
        .with_context(|| format!("writing {}", path.display()));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Drop the pin. A missing file is fine.
pub fn release(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// The session's current label, from `session.view`.
pub fn session_label(rex: &dyn Rex, session: &str) -> Result<Option<String>> {
    let view = rex.call("session.view", json!({ "session_id": session }))?;
    Ok(view["label"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned))
}

pub fn rename(rex: &dyn Rex, session: &str, label: &str) -> Result<()> {
    rex.call(
        "session.set_label",
        json!({ "session_id": session, "label": label }),
    )?;
    Ok(())
}

/// What to do about a new session label.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Leave it: no pin, no live workers, or it is the pinned label (which
    /// is also what our own revert fires).
    Keep,
    /// Rename the session back to this.
    Revert(String),
    /// Too many reverts lately; leave this one and say so.
    GiveUp,
}

/// Decides reverts, and counts them so it never fights a person for long.
#[derive(Debug, Default)]
pub struct Guard {
    reverts: VecDeque<u64>,
}

impl Guard {
    pub fn decide(&mut self, label: &str, pin: Option<&str>, workers: bool, now: u64) -> Decision {
        let Some(pin) = pin.filter(|p| workers && *p != label) else {
            return Decision::Keep;
        };
        while self
            .reverts
            .front()
            .is_some_and(|&t| now.saturating_sub(t) >= WINDOW_SECS)
        {
            self.reverts.pop_front();
        }
        if self.reverts.len() >= MAX_REVERTS {
            return Decision::GiveUp;
        }
        self.reverts.push_back(now);
        Decision::Revert(pin.to_owned())
    }

    /// Don't count the last revert: it failed, so nobody was fought.
    pub fn forget_last(&mut self) {
        self.reverts.pop_back();
    }
}

/// How many times [`run`] reads the label to learn whether a rename whose
/// reply failed landed, and how long it waits between tries.
const RECHECK_TRIES: usize = 3;
const RECHECK_DELAY: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 250 });

/// What [`run`] pinned.
#[derive(Debug)]
pub struct Pinned {
    pub label: String,
    /// Set when the rename's reply failed and re-reading the label failed
    /// too, so nobody knows whether the session has the new name. The new
    /// pin is kept, so a rename that landed isn't reverted. One that didn't
    /// land leaves the session on its old name until someone renames it.
    pub warning: Option<String>,
}

/// `rexroster pin`: pin `label`, renaming the session to it, or with no
/// label pin the session's current one.
pub fn run(
    rex: &dyn Rex,
    session: &str,
    lead: &str,
    label: Option<&str>,
    dir: &Path,
) -> Result<Pinned> {
    if label == Some("") {
        anyhow::bail!("the label is empty");
    }
    // The open lock, held to the end, keeps spawn, the roster's leave and
    // other pins from writing the pin between our write and any restore.
    // It is taken before the label is read, so a rename while we wait for
    // it is the one we pin.
    let pin = path(dir, session, lead);
    let _lock = lock::Lock::acquire(&crate::launch::open_lock(&pin))?;
    let label = match label {
        Some(l) => l.to_owned(),
        None => session_label(rex, session)?.context("the session has no label to pin")?,
    };
    // Pin first, so the roster sees our rename as the pinned label.
    let before = read(&pin);
    write(&pin, &label)?;
    match apply(rex, session, &label) {
        Ok(warning) => Ok(Pinned { label, warning }),
        Err(err) => Err(restore(&pin, &label, before, err)),
    }
}

/// The rename to `label` failed with `err`, so the session keeps its old
/// name, and it keeps its old pin too: put back `before`, the pin as it
/// was. Not if the pin was written since by a writer that couldn't take
/// the lock, such as a roster leaving without it. Returns the error to
/// report.
fn restore(pin: &Path, label: &str, before: Option<String>, err: anyhow::Error) -> anyhow::Error {
    if read(pin).as_deref() != Some(label) {
        return err;
    }
    match before {
        Some(b) => match write(pin, &b) {
            Ok(()) => err,
            Err(e) => err.context(format!(
                "renaming the session failed, and putting the old pin back failed too: {e:#}"
            )),
        },
        None => {
            release(pin);
            err
        }
    }
}

/// Rename the session to `label` unless it already has it. `Ok(None)` when
/// the session has the label, `Ok(Some(warning))` when whether the rename
/// landed is unknown, and `Err` when the session keeps its old name.
fn apply(rex: &dyn Rex, session: &str, label: &str) -> Result<Option<String>> {
    // An error here means no rename was sent, so the session keeps its old
    // name.
    if session_label(rex, session)?.as_deref() == Some(label) {
        return Ok(None);
    }
    let Err(err) = rename(rex, session, label) else {
        return Ok(None);
    };
    // The rename may have landed and only its reply got lost. Then the
    // session has the new name, and putting the old pin back would have the
    // roster rename it back.
    match recheck(rex, session) {
        Ok(c) if c.as_deref() == Some(label) => Ok(None),
        Ok(_) => Err(err),
        Err(e) => Ok(Some(format!(
            "pinned {label:?}, but whether the session was renamed to it is unknown: {err:#}; reading the label back failed too: {e:#}"
        ))),
    }
}

/// The session's label, retrying a failed read a few times.
fn recheck(rex: &dyn Rex, session: &str) -> Result<Option<String>> {
    for _ in 1..RECHECK_TRIES {
        if let Ok(label) = session_label(rex, session) {
            return Ok(label);
        }
        std::thread::sleep(RECHECK_DELAY);
    }
    session_label(rex, session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rex::fake::Fake;

    #[test]
    fn reverts_a_different_label_while_workers_run() {
        let mut g = Guard::default();
        assert_eq!(
            g.decide("worker-name", Some("lead"), true, 0),
            Decision::Revert("lead".into())
        );
    }

    #[test]
    fn keeps_the_pinned_label_so_its_own_revert_does_not_loop() {
        let mut g = Guard::default();
        assert_eq!(g.decide("lead", Some("lead"), true, 0), Decision::Keep);
    }

    #[test]
    fn keeps_any_label_without_live_workers_or_a_pin() {
        let mut g = Guard::default();
        assert_eq!(g.decide("x", Some("lead"), false, 0), Decision::Keep);
        assert_eq!(g.decide("x", None, true, 0), Decision::Keep);
    }

    #[test]
    fn gives_up_after_too_many_reverts_then_recovers() {
        let mut g = Guard::default();
        for i in 0..MAX_REVERTS {
            assert_eq!(
                g.decide("x", Some("lead"), true, i as u64),
                Decision::Revert("lead".into())
            );
        }
        assert_eq!(g.decide("x", Some("lead"), true, 10), Decision::GiveUp);
        // Matching labels never count.
        assert_eq!(g.decide("lead", Some("lead"), true, 10), Decision::Keep);
        // Once the first revert is a window old, one more is allowed.
        assert_eq!(
            g.decide("x", Some("lead"), true, WINDOW_SECS),
            Decision::Revert("lead".into())
        );
        assert_eq!(
            g.decide("x", Some("lead"), true, WINDOW_SECS),
            Decision::GiveUp
        );
    }

    #[test]
    fn pin_files_round_trip_and_release() {
        let dir = lock::temp_dir("pin");
        let p = path(&dir, "s", "L");
        assert_ne!(p, path(&dir, "s", "M"));
        assert_eq!(read(&p), None);
        write(&p, "my lead").unwrap();
        assert_eq!(read(&p).as_deref(), Some("my lead"));
        write(&p, "new").unwrap();
        assert_eq!(read(&p).as_deref(), Some("new"));
        // The temp file was renamed into place, not left beside it.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        release(&p);
        assert_eq!(read(&p), None);
    }

    #[test]
    fn pin_with_a_label_renames_and_without_adopts_the_current_one() {
        let dir = lock::temp_dir("pin-run");
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        assert_eq!(
            run(&rex, "s", "L", Some("mine"), &dir).unwrap().label,
            "mine"
        );
        assert_eq!(read(&path(&dir, "s", "L")).as_deref(), Some("mine"));
        assert_eq!(
            rex.params("session.set_label"),
            [json!({"session_id": "s", "label": "mine"})]
        );
        assert_eq!(
            run(&rex, "s", "L", None, &dir).unwrap().label,
            "worker-name"
        );
        assert_eq!(read(&path(&dir, "s", "L")).as_deref(), Some("worker-name"));
        // Already that label: no second rename.
        assert_eq!(rex.params("session.set_label").len(), 1);
    }

    #[test]
    fn pin_without_a_label_fails_when_the_session_has_none_to_read() {
        let dir = lock::temp_dir("pin-no-label");
        let rex = Fake::default();
        rex.on("session.view", json!({"label": ""}));
        let err = run(&rex, "s", "L", None, &dir).unwrap_err();
        assert_eq!(format!("{err:#}"), "the session has no label to pin");
        rex.fail("session.view");
        let err = run(&rex, "s", "L", None, &dir).unwrap_err();
        assert!(format!("{err:#}").contains("session.view: boom"), "{err:#}");
        // Nothing was pinned or renamed.
        assert_eq!(read(&path(&dir, "s", "L")), None);
        assert!(rex.params("session.set_label").is_empty());
    }

    #[test]
    fn a_pin_that_cannot_be_written_renames_nothing() {
        let dir = lock::temp_dir("pin-unwritable");
        let p = path(&dir, "s", "L");
        // A non-empty directory where the pin goes: the rename into place fails.
        lock::make_dir(&dir).unwrap();
        std::fs::create_dir_all(p.join("x")).unwrap();
        let rex = Fake::default();
        let err = run(&rex, "s", "L", Some("mine"), &dir).unwrap_err();
        assert!(format!("{err:#}").starts_with("writing "), "{err:#}");
        assert!(rex.methods().is_empty());
    }

    #[test]
    fn pin_fails_when_its_lock_cannot_be_taken() {
        let tmp = lock::temp_dir("pin-no-lock");
        lock::make_dir(&tmp).unwrap();
        // A file where the lock directory should be.
        let dir = tmp.join("pins");
        std::fs::write(&dir, "").unwrap();
        let rex = Fake::default();
        let err = run(&rex, "s", "L", Some("mine"), &dir).unwrap_err();
        assert!(format!("{err:#}").starts_with("creating "), "{err:#}");
        assert!(rex.methods().is_empty());
    }

    #[test]
    fn a_failed_rename_puts_the_old_pin_back() {
        let dir = lock::temp_dir("pin-run-fail");
        let p = path(&dir, "s", "L");
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        rex.fail("session.set_label");
        let err = run(&rex, "s", "L", Some("mine"), &dir).unwrap_err();
        // The exact message `rexroster pin` prints.
        assert_eq!(format!("{err:#}"), "session.set_label: boom");
        assert_eq!(read(&p), None);
        write(&p, "old").unwrap();
        let err = run(&rex, "s", "L", Some("mine"), &dir).unwrap_err();
        assert_eq!(format!("{err:#}"), "session.set_label: boom");
        assert_eq!(read(&p).as_deref(), Some("old"));
    }

    #[test]
    fn a_rename_whose_reply_was_lost_keeps_the_new_pin() {
        let dir = lock::temp_dir("pin-run-lost-reply");
        let p = path(&dir, "s", "L");
        write(&p, "old").unwrap();
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        // The rename lands, then its reply fails.
        rex.on_call("session.set_label", |f| {
            f.on("session.view", json!({"label": "mine"}))
        });
        rex.fail("session.set_label");
        assert_eq!(
            run(&rex, "s", "L", Some("mine"), &dir).unwrap().label,
            "mine"
        );
        assert_eq!(read(&p).as_deref(), Some("mine"));
    }

    #[test]
    fn a_failed_rename_leaves_a_pin_someone_else_wrote() {
        let dir = lock::temp_dir("pin-run-concurrent");
        let p = path(&dir, "s", "L");
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        // Another pin or a spawn writes the pin while our rename is out.
        let q = p.clone();
        rex.on_call("session.set_label", move |_| write(&q, "theirs").unwrap());
        rex.fail("session.set_label");
        assert!(run(&rex, "s", "L", Some("mine"), &dir).is_err());
        assert_eq!(read(&p).as_deref(), Some("theirs"));
        write(&p, "old").unwrap();
        assert!(run(&rex, "s", "L", Some("mine"), &dir).is_err());
        assert_eq!(read(&p).as_deref(), Some("theirs"));
    }

    #[test]
    fn pin_holds_the_open_lock_while_it_renames_and_restores() {
        let dir = lock::temp_dir("pin-run-lock");
        let p = path(&dir, "s", "L");
        write(&p, "old").unwrap();
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        let held = std::rc::Rc::new(std::cell::Cell::new(false));
        let (h, l) = (held.clone(), crate::launch::open_lock(&p));
        rex.on_call("session.set_label", move |_| {
            h.set(lock::Lock::try_acquire(&l).unwrap().is_none())
        });
        rex.fail("session.set_label");
        assert!(run(&rex, "s", "L", Some("mine"), &dir).is_err());
        assert!(held.get(), "renamed without the open lock");
        assert_eq!(read(&p).as_deref(), Some("old"));
        // Released once run returns.
        assert!(lock::freed(&crate::launch::open_lock(&p)));
    }

    #[test]
    fn pin_without_a_label_reads_it_under_the_open_lock() {
        // Read before the lock, a rename while pin waits for it would be
        // undone by pin renaming the session back to the stale label.
        let dir = lock::temp_dir("pin-run-adopt-lock");
        let p = path(&dir, "s", "L");
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "current"}));
        let held = std::rc::Rc::new(std::cell::Cell::new(true));
        let (h, l) = (held.clone(), crate::launch::open_lock(&p));
        rex.on_call("session.view", move |_| {
            h.set(h.get() && lock::Lock::try_acquire(&l).unwrap().is_none())
        });
        assert_eq!(run(&rex, "s", "L", None, &dir).unwrap().label, "current");
        assert!(held.get(), "read the label without the open lock");
    }

    #[test]
    fn a_failed_restore_keeps_the_rename_error() {
        let dir = lock::temp_dir("pin-run-restore-fails");
        let p = path(&dir, "s", "L");
        write(&p, "old").unwrap();
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        // A non-empty directory where the restore's temp file goes makes
        // writing the old pin back fail, even as root.
        let mut tmp = p.as_os_str().to_owned();
        tmp.push(format!(".tmp-{}", std::process::id()));
        let tmp = PathBuf::from(tmp);
        rex.on_call("session.set_label", move |_| {
            std::fs::create_dir_all(tmp.join("x")).unwrap()
        });
        rex.fail("session.set_label");
        let err = run(&rex, "s", "L", Some("mine"), &dir).unwrap_err();
        assert_eq!(err.root_cause().to_string(), "session.set_label: boom");
        // The exact message `rexroster pin` prints.
        let eisdir = std::io::Error::from_raw_os_error(libc::EISDIR);
        assert_eq!(
            format!("{err:#}"),
            format!(
                "renaming the session failed, and putting the old pin back failed too: \
                 writing {}: {eisdir}: session.set_label: boom",
                p.display()
            )
        );
    }

    #[test]
    fn a_rename_whose_outcome_is_unknown_keeps_the_new_pin() {
        let dir = lock::temp_dir("pin-run-unknown");
        let p = path(&dir, "s", "L");
        write(&p, "old").unwrap();
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        // The rename's reply is lost, and every re-check fails.
        rex.on_call("session.set_label", |f| f.fail("session.view"));
        rex.fail("session.set_label");
        let pinned = run(&rex, "s", "L", Some("mine"), &dir).unwrap();
        assert_eq!(pinned.label, "mine");
        let warning = pinned.warning.expect("no warning");
        assert!(warning.contains("unknown"), "{warning}");
        assert_eq!(read(&p).as_deref(), Some("mine"));
        assert_eq!(rex.params("session.view").len(), 1 + RECHECK_TRIES);
    }

    #[test]
    fn a_lost_rename_reply_is_found_by_retrying_the_check() {
        let dir = lock::temp_dir("pin-run-recheck-retry");
        let p = path(&dir, "s", "L");
        write(&p, "old").unwrap();
        let rex = Fake::default();
        rex.on("session.view", json!({"label": "worker-name"}));
        // The rename lands and its reply is lost.
        rex.on_call("session.set_label", |f| {
            f.on("session.view", json!({"label": "mine"}))
        });
        rex.fail("session.set_label");
        // The first re-check (the second view) fails, the next one works.
        let views = std::cell::Cell::new(0);
        rex.on_call("session.view", move |f| {
            views.set(views.get() + 1);
            match views.get() {
                2 => f.fail("session.view"),
                3 => f.heal(),
                _ => {}
            }
        });
        let pinned = run(&rex, "s", "L", Some("mine"), &dir).unwrap();
        assert_eq!(pinned.label, "mine");
        assert_eq!(pinned.warning, None);
        assert_eq!(read(&p).as_deref(), Some("mine"));
    }
}

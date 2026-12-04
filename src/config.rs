//! Options, kept in `$XDG_CONFIG_HOME/rexroster/config.toml`
//! (`~/.config/rexroster/config.toml` when that is unset).
//!
//! ```toml
//! border = "rounded"   # or "none" (the default)
//! view = "expanded"    # or "compact" (the default)
//! watch = false        # or true (the default): open and spawn start the watcher
//! notify = "cases"     # or "none" (the default): what the watcher does besides floating
//! sources = ["bert:session:…"]  # more sessions to follow; see `crate::source`
//! ```
//!
//! A missing file or key means the default, and unknown keys are ignored.
//! The options panel saves back only the keys it changed, keeping the rest
//! of the file, comments included.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use toml_edit::{DocumentMut, value};

use crate::source::Source;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum Border {
    #[default]
    None,
    Rounded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum View {
    #[default]
    Compact,
    Expanded,
}

/// What the watcher does besides floating a blocked worker into view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum Notify {
    #[default]
    None,
    /// Open a case with the `cases` CLI, and withdraw it when the worker moves on.
    Cases,
}

/// The value named `s`, if any.
fn parse_name<T: ValueEnum>(s: &str) -> Option<T> {
    T::from_str(s, false).ok()
}

/// The next (or previous) value, wrapping round.
fn step<T: ValueEnum + PartialEq + Copy>(v: T, by: isize) -> T {
    let all = T::value_variants();
    let i = all.iter().position(|x| *x == v).unwrap_or(0);
    let len = isize::try_from(all.len()).unwrap_or(1);
    let j = (isize::try_from(i).unwrap_or(0) + by).rem_euclid(len);
    all[usize::try_from(j).unwrap_or(0)]
}

macro_rules! display_by_name {
    ($($t:ty),*) => {$(
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(self.to_possible_value().expect("no value is skipped").get_name())
            }
        }
    )*};
}

display_by_name!(Border, View, Notify);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub border: Border,
    /// The view the roster starts in.
    pub view: View,
    /// Whether `open` and `spawn` start the watcher.
    pub watch: bool,
    pub notify: Notify,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            border: Border::default(),
            view: View::default(),
            watch: true,
            notify: Notify::default(),
        }
    }
}

/// One option, as listed in the options panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Border,
    View,
    Watch,
    Notify,
}

impl Key {
    pub const ALL: [Key; 4] = [Key::Border, Key::View, Key::Watch, Key::Notify];

    pub fn name(self) -> &'static str {
        match self {
            Key::Border => "border",
            Key::View => "view",
            Key::Watch => "watch",
            Key::Notify => "notify",
        }
    }
}

impl Options {
    /// Flags win over the file.
    pub fn with_flags(self, border: Option<Border>, view: Option<View>) -> Self {
        Self {
            border: border.unwrap_or(self.border),
            view: view.unwrap_or(self.view),
            ..self
        }
    }

    pub fn value(&self, key: Key) -> String {
        match key {
            Key::Border => self.border.to_string(),
            Key::View => self.view.to_string(),
            Key::Watch => self.watch.to_string(),
            Key::Notify => self.notify.to_string(),
        }
    }

    /// `key`'s value as written in the file: `watch` is a boolean, the rest strings.
    fn toml_value(&self, key: Key) -> toml_edit::Item {
        match key {
            Key::Watch => value(self.watch),
            _ => value(self.value(key)),
        }
    }

    /// Move `key` to its next (or previous) value.
    pub fn cycle(&mut self, key: Key, by: isize) {
        match key {
            Key::Border => self.border = step(self.border, by),
            Key::View => self.view = step(self.view, by),
            Key::Watch => self.watch = !self.watch,
            Key::Notify => self.notify = step(self.notify, by),
        }
    }
}

/// Parse the file's text. Missing keys are defaults; unknown keys are ignored.
#[cfg(test)]
pub fn parse(text: &str) -> Result<Options> {
    parse_with_sources(text).map(|(opts, _)| opts)
}

/// [`parse`], with the `sources` list.
fn parse_with_sources(text: &str) -> Result<(Options, Vec<Source>)> {
    let doc = parse_doc(text)?;
    let mut opts = Options::default();
    if let Some(item) = doc.get("border") {
        let s = item.as_str().unwrap_or_default();
        opts.border = parse_name(s)
            .with_context(|| format!("border must be \"none\" or \"rounded\", not {item}"))?;
    }
    if let Some(item) = doc.get("view") {
        let s = item.as_str().unwrap_or_default();
        opts.view = parse_name(s)
            .with_context(|| format!("view must be \"compact\" or \"expanded\", not {item}"))?;
    }
    if let Some(item) = doc.get("watch") {
        opts.watch = item
            .as_bool()
            .with_context(|| format!("watch must be true or false, not {item}"))?;
    }
    if let Some(item) = doc.get("notify") {
        let s = item.as_str().unwrap_or_default();
        opts.notify = parse_name(s)
            .with_context(|| format!("notify must be \"none\" or \"cases\", not {item}"))?;
    }
    let sources = sources_in(&doc)?;
    Ok((opts, sources))
}

fn parse_doc(text: &str) -> Result<DocumentMut> {
    text.parse().map_err(|e: toml_edit::TomlError| {
        anyhow::anyhow!("{}", e.message().lines().next().unwrap_or("invalid TOML"))
    })
}

/// The `sources` list: `"<host>:<session_id>"` strings. Missing means none.
fn sources_in(doc: &DocumentMut) -> Result<Vec<Source>> {
    let Some(item) = doc.get("sources") else {
        return Ok(Vec::new());
    };
    let list = item.as_array().with_context(|| {
        format!("sources must be a list of \"<host>:<session_id>\", not {item}")
    })?;
    list.iter()
        .map(|v| {
            let s = v
                .as_str()
                .with_context(|| format!("sources: {v} is not a string"))?;
            Source::parse(s)
        })
        .collect()
}

/// Only the config file's `sources`, for `events`, which needs nothing else:
/// a mistake in another key doesn't stop it. A missing file has none; one
/// that can't be read, isn't TOML, or has a bad `sources` is an error.
pub fn load_sources(path: Option<&Path>) -> Result<Vec<Source>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("config {}", path.display())),
    };
    parse_doc(&text)
        .and_then(|doc| sources_in(&doc))
        .with_context(|| format!("config {}", path.display()))
}

/// The config file's path, if a config directory can be found.
pub fn path() -> Option<PathBuf> {
    path_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

fn path_from(xdg: Option<std::ffi::OsString>, home: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let base = xdg
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| home.map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("rexroster").join("config.toml"))
}

/// Load the options. A missing file gives the defaults with no error; an
/// unreadable or malformed one gives the defaults and a one-line error.
#[cfg(test)]
pub fn load(path: Option<&Path>) -> (Options, Option<String>) {
    let (opts, _, err) = load_with_sources(path);
    (opts, err)
}

/// [`load`], with the `sources` list, which is empty when the file is.
pub fn load_with_sources(path: Option<&Path>) -> (Options, Vec<Source>, Option<String>) {
    let Some(path) = path else {
        return (Options::default(), Vec::new(), None);
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (Options::default(), Vec::new(), None);
        }
        Err(e) => return (Options::default(), Vec::new(), Some(format!("config: {e}"))),
    };
    match parse_with_sources(&text) {
        Ok((opts, sources)) => (opts, sources, None),
        Err(e) => (
            Options::default(),
            Vec::new(),
            Some(format!("config {}: {e:#}", path.display())),
        ),
    }
}

/// Load the options, or an error if the file can't be read or parsed. A
/// missing file gives the defaults. For the watcher, where falling back to
/// the defaults could turn on what the file turned off.
pub fn load_strict(path: Option<&Path>) -> Result<Options> {
    load_strict_with_sources(path).map(|(opts, _)| opts)
}

/// [`load_strict`], with the `sources` list.
pub fn load_strict_with_sources(path: Option<&Path>) -> Result<(Options, Vec<Source>)> {
    match load_with_sources(path) {
        (opts, sources, None) => Ok((opts, sources)),
        (_, _, Some(err)) => bail!("{err}"),
    }
}

/// Write `keys` from `opts` into the file at `path`, keeping everything else
/// in it. Creates the directory if needed and replaces the file atomically.
pub fn save(path: &Path, opts: &Options, keys: &[Key]) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let Ok(mut doc) = text.parse::<DocumentMut>() else {
        bail!("{} is not valid TOML, so it was not saved", path.display());
    };
    for key in keys {
        let mut new = opts.toml_value(*key);
        // Keep any comment or spacing around the old value.
        if let (Some(old), Some(v)) = (
            doc.get(key.name()).and_then(|i| i.as_value()),
            new.as_value_mut(),
        ) {
            *v.decor_mut() = old.decor().clone();
        }
        doc[key.name()] = new;
    }
    let dir = path.parent().context("config path has no directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = dir.join(format!(".config.toml.{}.tmp", std::process::id()));
    std::fs::write(&tmp, doc.to_string()).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rexroster-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn parses_full_partial_and_empty_files() {
        assert_eq!(parse("").unwrap(), Options::default());
        assert_eq!(
            parse("border = \"rounded\"\n").unwrap(),
            Options {
                border: Border::Rounded,
                view: View::Compact,
                ..Options::default()
            }
        );
        assert_eq!(
            parse("border = \"none\"\nview = \"expanded\"\n").unwrap(),
            Options {
                border: Border::None,
                view: View::Expanded,
                ..Options::default()
            }
        );
    }

    #[test]
    fn ignores_unknown_keys() {
        let opts = parse("colour = \"teal\"\nview = \"expanded\"\n[extra]\nx = 1\n").unwrap();
        assert_eq!(opts.view, View::Expanded);
    }

    #[test]
    fn malformed_files_are_errors() {
        assert!(parse("border = ").is_err());
        assert!(parse("border = \"square\"").is_err());
        assert!(parse("view = 3").is_err());
    }

    #[test]
    fn load_falls_back_to_defaults_with_one_line_errors() {
        let dir = temp_dir("load");
        let file = dir.join("config.toml");
        assert_eq!(load(Some(&file)), (Options::default(), None));
        assert_eq!(load(None), (Options::default(), None));

        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, "border = [oops\n").unwrap();
        let (opts, err) = load(Some(&file));
        assert_eq!(opts, Options::default());
        let err = err.unwrap();
        assert!(!err.contains('\n'), "{err}");
        assert!(err.starts_with("config "), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn flags_win_over_the_file() {
        let file = Options {
            border: Border::Rounded,
            view: View::Expanded,
            ..Options::default()
        };
        assert_eq!(file.with_flags(None, None), file);
        assert_eq!(
            file.with_flags(Some(Border::None), None),
            Options {
                border: Border::None,
                view: View::Expanded,
                ..Options::default()
            }
        );
        assert_eq!(
            file.with_flags(None, Some(View::Compact)).view,
            View::Compact
        );
    }

    #[test]
    fn cycles_wrap_both_ways() {
        let mut o = Options::default();
        o.cycle(Key::Border, 1);
        assert_eq!(o.border, Border::Rounded);
        o.cycle(Key::Border, 1);
        assert_eq!(o.border, Border::None);
        o.cycle(Key::View, -1);
        assert_eq!(o.view, View::Expanded);
    }

    #[test]
    fn save_round_trips_and_keeps_other_content() {
        let dir = temp_dir("save");
        let file = dir.join("nested").join("config.toml");
        let opts = Options {
            border: Border::Rounded,
            view: View::Expanded,
            ..Options::default()
        };
        // Creates the directory; writes only the keys asked for.
        save(&file, &opts, &[Key::Border]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "border = \"rounded\"\n"
        );
        assert_eq!(
            parse(&std::fs::read_to_string(&file).unwrap())
                .unwrap()
                .view,
            View::Compact
        );

        let original = "# my roster\ncolour = \"teal\" # unknown, kept\nborder = \"none\"\n";
        std::fs::write(&file, original).unwrap();
        save(&file, &opts, &[Key::Border, Key::View]).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            text.starts_with("# my roster\ncolour = \"teal\" # unknown, kept\n"),
            "{text}"
        );
        assert_eq!(parse(&text).unwrap(), opts);
        // No temp files left behind.
        let names: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["config.toml"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_refuses_to_overwrite_a_malformed_file() {
        let dir = temp_dir("bad");
        let file = dir.join("config.toml");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, "border = [oops").unwrap();
        assert!(save(&file, &Options::default(), &[Key::Border]).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "border = [oops");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn path_prefers_xdg_config_home() {
        let p = |x: Option<&str>, h: Option<&str>| path_from(x.map(Into::into), h.map(Into::into));
        assert_eq!(
            p(Some("/x"), Some("/home/u")),
            Some(PathBuf::from("/x/rexroster/config.toml"))
        );
        // A relative XDG_CONFIG_HOME is ignored, as the spec says.
        assert_eq!(
            p(Some("rel"), Some("/home/u")),
            Some(PathBuf::from("/home/u/.config/rexroster/config.toml"))
        );
        assert_eq!(p(None, None), None);
    }

    #[test]
    fn save_keeps_a_comment_on_the_changed_key() {
        // A trailing comment on the changed line is kept.
        let dir = temp_dir("comment");
        let file = dir.join("config.toml");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, "border = \"none\"  # keep it clean\n").unwrap();
        let opts = Options {
            border: Border::Rounded,
            ..Options::default()
        };
        save(&file, &opts, &[Key::Border]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "border = \"rounded\"  # keep it clean\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parses_watch_and_notify() {
        let d = parse("").unwrap();
        assert!(d.watch);
        assert_eq!(d.notify, Notify::None);
        let o = parse("watch = false\nnotify = \"cases\"\n").unwrap();
        assert!(!o.watch);
        assert_eq!(o.notify, Notify::Cases);
        assert!(parse("watch = \"no\"").is_err());
        assert!(parse("notify = \"email\"").is_err());
        // Flags change only the display options.
        assert_eq!(
            o.with_flags(Some(Border::Rounded), None).notify,
            Notify::Cases
        );
    }

    #[test]
    fn cycles_and_saves_watch_as_a_boolean() {
        let dir = temp_dir("watch");
        let file = dir.join("config.toml");
        let mut o = Options::default();
        o.cycle(Key::Watch, 1);
        assert!(!o.watch);
        assert_eq!(o.value(Key::Watch), "false");
        o.cycle(Key::Notify, -1);
        assert_eq!(o.notify, Notify::Cases);
        save(&file, &o, &[Key::Watch, Key::Notify]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "watch = false\nnotify = \"cases\"\n"
        );
        assert_eq!(parse(&std::fs::read_to_string(&file).unwrap()).unwrap(), o);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parses_sources() {
        let dir = temp_dir("sources");
        let file = dir.join("config.toml");
        let sources = |f: &Path| load_strict_with_sources(Some(f)).map(|(_, s)| s);
        assert!(sources(&file).unwrap().is_empty());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            &file,
            "view = \"expanded\"\nsources = [\"bert:session:1\"]\n",
        )
        .unwrap();
        assert_eq!(
            sources(&file).unwrap(),
            [Source::parse("bert:session:1").unwrap()]
        );
        assert_eq!(load(Some(&file)).0.view, View::Expanded);
        // `events` reads only the sources, so another key's mistake is no
        // reason for it to fail.
        std::fs::write(
            &file,
            "view = \"sideways\"\nsources = [\"bert:session:1\"]\n",
        )
        .unwrap();
        assert_eq!(load_sources(Some(&file)).unwrap().len(), 1);
        assert!(sources(&file).is_err());
        for bad in [
            "sources = \"bert:session:1\"",
            "sources = [1]",
            "sources = [\"bert\"]",
        ] {
            std::fs::write(&file, bad).unwrap();
            assert!(sources(&file).is_err(), "{bad}");
            assert!(load_sources(Some(&file)).is_err(), "{bad}");
            assert!(parse(bad).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_strict_refuses_a_bad_file() {
        // `watch = false` beside a typo must not fall back to watch = true.
        let dir = temp_dir("strict");
        let file = dir.join("config.toml");
        assert!(load_strict(Some(&file)).unwrap().watch);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, "watch = false\nview = \"expandd\"\n").unwrap();
        assert!(load_strict(Some(&file)).is_err());
        std::fs::write(&file, "watch = false\n").unwrap();
        assert!(!load_strict(Some(&file)).unwrap().watch);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! The roster TUI: the lead's session's `rex events` stream feeds the model,
//! and each other source's stream feeds its own; rows are redrawn in place
//! (ratatui only writes the cells that changed).

use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use ratatui::backend::Backend;
use ratatui::crossterm::event::{
    self, DisableFocusChange, DisableMouseCapture, EnableFocusChange, EnableMouseCapture,
    Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph};
use ratatui::{DefaultTerminal, Terminal};
use serde_json::{Value, json};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::config::{self, Border, Key, Options, View};
use crate::events::{self, Event};
use crate::feed::{Answers, Connect, Feed, Message, Streams};
use crate::launch::{self, LEAVING_LABEL};
use crate::lock::Lock;
use crate::model::{Model, Needs, Row, short_age};
use crate::pin::{self, Decision};
use crate::rex::{self, Rex};
use crate::size;
use crate::source::{self, Source};
use crate::watch;

/// Where a shown worker floats: centred, most of the tab.
pub(crate) const SHOWN_BOUNDS: [f64; 4] = [0.1, 0.08, 0.8, 0.84];
/// Two clicks on the same worker within this time are a double-click.
const DOUBLE_CLICK: Duration = Duration::from_millis(400);
/// Resizes allowed for one row count before giving up, so the layer can't bounce.
const MAX_FITS: u8 = 4;
/// A terminal resize this long after our own counts as the user's, and gets fresh attempts.
const OWN_RESIZE_WINDOW: Duration = Duration::from_secs(2);

/// What [`App::measure`] finds: the new height and new `(x, width)` when
/// they need to change.
type Measured = (Option<f64>, Option<(f64, f64)>);
/// The reset control, shown while the roster has been dragged.
const RESET: &str = "↺ reset";
/// The reset control where there is little room.
const RESET_SHORT: &str = "↺";

/// Key hints, shown on the last line while the roster has focus.
pub const FOOTER: &str = "⏎ show · v view · o options · l lead · q quit";
/// The widest idle time `short_age` gives under 100 days, such as `59m`.
const AGE_WIDTH: usize = 3;
/// The columns the workers off screen may always take beside an error:
/// enough for ` +12 more ◐1`.
const OFF_SCREEN_WIDTH: usize = 12;
/// The key hints where the full ones don't fit.
pub const FOOTER_SHORT: &str = "⏎ v o l r q";
/// Hints on the options panel's last line.
pub const PANEL_HINTS: &str = "⏎ change · esc save and close";
/// Lines the options panel takes: a heading, one per option, the hints.
pub const PANEL_LINES: usize = Key::ALL.len() + 2;
/// Expanded view: the most lines a message wraps to.
pub const MSG_LINES: usize = 3;
/// Expanded view: continuation lines start under the label.
const INDENT: usize = 4;
/// The label column's width follows the longest label, within these bounds.
pub const LABEL_MIN: usize = 6;
pub const LABEL_MAX: usize = 20;
/// How long every refresh that would confirm a pending exit may fail before
/// the roster exits without one.
const EXIT_UNCONFIRMED_AFTER: Duration = Duration::from_secs(30);

/// How long a roster that never got going waits for the open lock to give
/// up its label, so a lock held by a hung spawn can't keep it from exiting.
const UNSTARTED_LOCK_WAIT: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 2000 });

/// What wakes the loop: an event from Rex (`None` when the stream ends) or
/// terminal input. Both arrive on one channel, so either wakes it at once.
enum Msg {
    Rex(Option<Event>),
    /// From another source's stream.
    Feed(Message),
    /// Whether another source's server answered a probe, by index.
    Reachable(usize, Result<(), String>),
    /// What another source's server answered to calls made again, by index.
    Answers(usize, Answers),
    Term(TermEvent),
}

/// Forward terminal input to the loop's channel.
fn spawn_input(tx: Sender<Msg>) {
    forward_input(event::read, tx);
}

/// Forward what `read` gives to `tx`, off this thread, until `read` fails
/// or the loop is gone.
fn forward_input(
    mut read: impl FnMut() -> std::io::Result<TermEvent> + Send + 'static,
    tx: Sender<Msg>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while let Ok(ev) = read() {
            if tx.send(Msg::Term(ev)).is_err() {
                return;
            }
        }
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Starts a check, off the loop's thread, that a remote's server answers.
type Probe<'a> = dyn FnMut(usize, &Source) + 'a;

/// Makes failed calls to a remote's server again, off the loop's thread:
/// called with its index, its source, the stream's generation and the calls.
type Fetch<'a> = dyn FnMut(usize, &Source, u64, Vec<Option<String>>) + 'a;

struct App<'a> {
    rex: &'a dyn Rex,
    session: String,
    model: Model,
    /// The other sources, whose workers are listed but can't be shown here.
    remotes: Vec<Feed<'a>>,
    /// Starts a remote's event stream.
    connect: Box<Connect<'a>>,
    /// Checks, off this thread, whether a remote's server answers; the
    /// answer comes back as [`Msg::Reachable`]. A remote is only connected
    /// once it has, so a host that is down never stalls the roster.
    probe: Box<Probe<'a>>,
    /// The answers come back as [`Msg::Answers`].
    fetch: Box<Fetch<'a>>,
    /// The remotes with a probe out.
    probing: Vec<bool>,
    /// Each remote's current problem, for the footer.
    remote_errors: Vec<Option<String>>,
    selected: Option<String>,
    /// Where the rows were drawn, how many lines were scrolled off the top,
    /// and which worker each drawn line belongs to.
    list_area: Rect,
    offset: usize,
    line_owner: Vec<usize>,
    /// The pane's width when last drawn; the expanded view wraps to it.
    width: u16,
    /// Whether the pane has focus; the key hints show only then.
    focused: bool,
    /// The worker last clicked, and when, to spot a double-click.
    last_click: Option<(String, Instant)>,
    /// The last Rex error. It goes on the next key press, and on the next
    /// refresh or action that works.
    error: Option<String>,
    /// What the last listing failed with, to tell its error from others.
    listing_error: Option<String>,
    /// A problem loading or saving the config file. It goes on the next key
    /// press only, so an unrelated refresh can't hide it.
    config_error: Option<String>,
    /// A revert that failed, or giving up on reverts. Like `config_error`, it
    /// goes on the next key press only.
    pin_error: Option<String>,
    /// Why `open` or `spawn` couldn't start the watcher. Like `config_error`,
    /// it goes on the next key press only.
    watch_error: Option<String>,
    /// Their notes up to then are old news.
    watch_seen: SystemTime,
    fit: Fit,
    row_scale: size::RowScale,
    /// The `session.view` this pass fetched, so a fit in the same pass
    /// needn't fetch it again. Dropped before the loop waits.
    view: Option<Value>,
    /// When the spinner started; its frame is a function of the time since.
    spin_start: Instant,
    /// Display options in effect, and the file the options panel saves to.
    opts: Options,
    config_path: Option<PathBuf>,
    /// The options panel, while it is open, and where its options were drawn.
    panel: Option<Panel>,
    panel_area: Rect,
    /// The lead's pinned session label, and the guard that decides reverts.
    pin: PathBuf,
    guard: pin::Guard,
    /// The open lock, held from deciding to exit until the roster has left.
    leaving: Option<Lock>,
    /// When the refreshes confirming a pending exit started failing, if the
    /// last one failed.
    confirm_failing_since: Option<Instant>,
    /// Messages taken off the channel before an unconfirmed exit that the
    /// loop still has to handle, and what the events applied then need.
    held: Vec<Msg>,
    held_needs: Needs,
    follow: Follow,
    /// Where the reset control was drawn; empty while it isn't shown.
    reset_area: Rect,
}

/// Following the lead's pane: the layer's top right corner goes to the top
/// right of the lead's pane whenever the layout changes, until the user
/// moves that corner.
#[derive(Default)]
struct Follow {
    /// The user moved the layer, so it stays where they put it.
    dragged: bool,
    /// The bounds the roster last gave the layer, or found it at first, to
    /// tell its own moves from the user's.
    set: Option<[f64; 4]>,
    /// One column's and one row's share of the window, once measured, so a
    /// corner off by less than a cell isn't taken for a drag.
    cell: [f64; 2],
    /// The user set the layer's width, so it is never narrowed.
    user_width: bool,
}

/// What `rexroster` starts the TUI with.
pub struct Settings {
    pub opts: Options,
    pub path: Option<PathBuf>,
    /// A problem loading the config file, shown on the footer line.
    pub error: Option<String>,
    /// The lead's pin file.
    pub pin: PathBuf,
    /// Sources besides the lead's own session.
    pub sources: Vec<Source>,
}

/// The options panel: which option the cursor is on, and the options as they
/// were when it opened, so closing saves only what changed.
#[derive(Debug, Clone, PartialEq)]
pub struct Panel {
    pub cursor: usize,
    pub start: Options,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PanelAction {
    Stay,
    Close,
}

impl Panel {
    pub fn new(opts: Options) -> Self {
        Self {
            cursor: 0,
            start: opts,
        }
    }

    /// Handle a key: move, cycle the option under the cursor, or close.
    pub fn key(&mut self, code: KeyCode, opts: &mut Options) -> PanelAction {
        let last = Key::ALL.len() - 1;
        match code {
            KeyCode::Char('j') | KeyCode::Down => self.cursor = (self.cursor + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right => {
                opts.cycle(Key::ALL[self.cursor], 1);
            }
            KeyCode::Left => opts.cycle(Key::ALL[self.cursor], -1),
            KeyCode::Esc | KeyCode::Char('o') => return PanelAction::Close,
            _ => {}
        }
        PanelAction::Stay
    }

    /// A click on option `index` moves the cursor there and cycles it.
    pub fn click(&mut self, index: usize, opts: &mut Options) {
        if let Some(key) = Key::ALL.get(index) {
            self.cursor = index;
            opts.cycle(*key, 1);
        }
    }

    /// The options that differ from when the panel opened.
    pub fn changed(&self, opts: Options) -> Vec<Key> {
        Key::ALL
            .into_iter()
            .filter(|k| opts.value(*k) != self.start.value(*k))
            .collect()
    }
}

/// How a fit pass ended: landed, measuring the layer if it was to be
/// sized, or to be retried, sizing it again if `size`.
enum Pass {
    Landed { measured: bool },
    Retry { size: bool },
}

#[derive(Default)]
struct Fit {
    dirty: bool,
    want: u16,
    attempts: u8,
    last_resize: Option<Instant>,
    /// A fit failed (say no client has drawn the pane yet, or Rex refused
    /// the resize): retries used so far, when to try again, and whether
    /// the retry sizes the layer as well as placing it.
    retries: u32,
    retry_at: Option<Instant>,
    retry_size: bool,
    /// The error of a resize Rex refused, cleared once one is taken.
    refused: Option<String>,
    /// A fresh view to place the layer by: the layout may have changed.
    place: bool,
    /// The columns the roster's terminal should have; 0 until noted.
    want_cols: u16,
    /// A fit waiting for the lead to show again: another pane was zoomed
    /// over it, so its rows couldn't be measured.
    hidden: bool,
}

pub fn run(lead: String, session: String, settings: Settings) -> Result<()> {
    let cli = rex::Cli::new().no_autostart();
    let events = |session: &str, tx| -> Result<Undo> {
        let mut child = events::spawn(&cli, session, tx, Msg::Rex)?;
        Ok(Box::new(move || {
            let _ = child.kill();
            let _ = child.wait();
        }))
    };
    let terminal = |tx| -> (DefaultTerminal, Undo, Undo) {
        let terminal = ratatui::init();
        install_panic_hook();
        let _ = execute!(std::io::stdout(), EnableMouseCapture, EnableFocusChange);
        spawn_input(tx);
        let restore = Box::new(|| {
            let _ = restore_input(&mut std::io::stdout());
            ratatui::restore();
        });
        // After a panic the hook has already left raw mode and the
        // alternate screen and printed the panic; restoring the screen again
        // would move the cursor back over that. Input reporting goes off
        // again (the hook turns it off too, so this is idempotent).
        let after_panic = Box::new(|| {
            let _ = restore_input(&mut std::io::stdout());
        });
        (terminal, restore, after_panic)
    };
    let me = std::env::var("REX_BLOCK").ok().filter(|s| !s.is_empty());
    run_in(&cli, events, terminal, lead, session, me, settings)
}

/// Hands something back when the roster is done with it.
type Undo = Box<dyn FnOnce()>;

/// [`run`], with what it takes from the world outside the roster passed
/// in, so tests can supply their own: the Rex client, `events` to start
/// the session's event stream into a sender (giving back what stops it),
/// `terminal` to take over the terminal and send its input on (giving back
/// the terminal, what hands it back, and what to do instead after a panic,
/// once the panic hook has handed most of it back), and `me`, the roster's
/// own block.
fn run_in<B: Backend>(
    rex: &dyn Rex,
    events: impl FnOnce(&str, Sender<Msg>) -> Result<Undo>,
    terminal: impl FnOnce(Sender<Msg>) -> (Terminal<B>, Undo, Undo),
    lead: String,
    session: String,
    me: Option<String>,
    settings: Settings,
) -> Result<()>
where
    B::Error: Send + Sync + 'static,
{
    let (tx, rx) = mpsc::channel();
    let input_tx = tx.clone();
    let clis: Vec<rex::Cli> = settings.sources.iter().map(Source::cli).collect();
    let mut app = App::new(rex, &clis, tx.clone(), lead, session, me, settings);
    // Subscribe before the first refresh so nothing falls between them.
    let stop_events = match events(&app.session, tx) {
        Ok(stop) => stop,
        Err(err) => return Err(app.unstarted(err)),
    };
    let result = app.run_guarded(terminal, input_tx, &rx);
    // Stop the event stream however the roster ends.
    stop_events();
    result.unwrap_or_else(|panic| resume_unwind(panic))
}

impl<'a> App<'a> {
    /// A roster for `lead` in `session`, its remote feeds read through
    /// `clis`; what they stream, and the answers when a remote is checked,
    /// go to `tx`.
    fn new(
        rex: &'a dyn Rex,
        clis: &'a [rex::Cli],
        tx: Sender<Msg>,
        lead: String,
        session: String,
        me: Option<String>,
        settings: Settings,
    ) -> Self {
        let mut streams = Streams::new(tx.clone(), Msg::Feed);
        let count = settings.sources.len();
        let answers_tx = tx.clone();
        let remotes = settings
            .sources
            .into_iter()
            .zip(clis)
            .map(|(source, cli)| Feed::new(source, cli, Model::new(lead.clone(), None, now())))
            .collect();
        App {
            rex,
            session,
            model: Model::new(lead, me, now()),
            remotes,
            connect: Box::new(move |i, source: &Source, generation| {
                streams.connect(i, source, generation)
            }),
            probe: Box::new(move |i, source: &Source| {
                let (source, tx) = (source.clone(), tx.clone());
                std::thread::spawn(move || {
                    let res = rex::list_blocks(&source.cli(), &source.session)
                        .map(drop)
                        .map_err(|err| format!("{err:#}"));
                    let _ = tx.send(Msg::Reachable(i, res));
                });
            }),
            fetch: Box::new(move |i, source: &Source, generation, due| {
                let (source, tx) = (source.clone(), answers_tx.clone());
                std::thread::spawn(move || {
                    let answers = Answers::fetch(&source.cli(), &source.session, generation, due);
                    let _ = tx.send(Msg::Answers(i, answers));
                });
            }),
            probing: vec![false; count],
            remote_errors: vec![None; count],
            selected: None,
            list_area: Rect::default(),
            offset: 0,
            line_owner: Vec::new(),
            width: 0,
            focused: false,
            last_click: None,
            error: None,
            listing_error: None,
            config_error: settings.error,
            pin_error: None,
            watch_error: None,
            // `open` starts the watcher while the roster it opened starts.
            watch_seen: SystemTime::now() - Duration::from_secs(2),
            fit: Fit::default(),
            row_scale: size::RowScale::default(),
            view: None,
            spin_start: Instant::now(),
            opts: settings.opts,
            config_path: settings.path,
            panel: None,
            panel_area: Rect::default(),
            pin: settings.pin,
            guard: pin::Guard::default(),
            leaving: None,
            confirm_failing_since: None,
            held: Vec::new(),
            held_needs: Needs::default(),
            follow: Follow::default(),
            reset_area: Rect::default(),
        }
    }

    /// Refresh, take over the terminal and run, then leave and hand the
    /// terminal back. A panic is caught only to clean up as any other
    /// ending would, and is given back to go on. If cleaning up panics too,
    /// the first panic is the one that goes on.
    fn run_guarded<B: Backend>(
        &mut self,
        terminal: impl FnOnce(Sender<Msg>) -> (Terminal<B>, Undo, Undo),
        input_tx: Sender<Msg>,
        rx: &Receiver<Msg>,
    ) -> std::thread::Result<Result<()>>
    where
        B::Error: Send + Sync + 'static,
    {
        match catch_unwind(AssertUnwindSafe(|| {
            self.model.refresh(self.rex, &self.session, now())
        })) {
            Ok(Ok(())) => match catch_unwind(AssertUnwindSafe(|| terminal(input_tx))) {
                Ok((mut terminal, restore, after_panic)) => {
                    self.run_then_leave(&mut terminal, rx, restore, after_panic)
                }
                Err(panic) => {
                    let _ = catch_unwind(AssertUnwindSafe(|| self.leave()));
                    Err(panic)
                }
            },
            Ok(Err(err)) => Ok(Err(self.unstarted(err))),
            panicked => {
                // As `unstarted`, for a panic.
                let _ = catch_unwind(AssertUnwindSafe(|| self.give_up_label()));
                panicked
            }
        }
    }

    /// Run on `terminal`, then leave, then hand the terminal back with
    /// `restore`, or with `after_panic` if either panicked.
    fn run_then_leave<B: Backend>(
        &mut self,
        terminal: &mut Terminal<B>,
        rx: &Receiver<Msg>,
        restore: Undo,
        after_panic: Undo,
    ) -> std::thread::Result<Result<()>>
    where
        B::Error: Send + Sync + 'static,
    {
        let run = catch_unwind(AssertUnwindSafe(|| {
            self.reconnect(now());
            // A worker minimized before the roster started gets no view event.
            self.sync(Needs {
                view: true,
                blocks: false,
            });
            self.run(terminal, rx)
        }));
        // Nothing reverts once the roster is gone, so leave however the
        // roster ends. The pin goes only if the roster's label did.
        let left = catch_unwind(AssertUnwindSafe(|| self.leave()));
        if run.is_ok() && left.is_ok() {
            restore();
        } else {
            after_panic();
        }
        run.and_then(|res| left.map(|()| res))
    }
}

/// Turn off the mouse capture and focus reports that `run` turns on.
fn restore_input(w: &mut impl Write) -> std::io::Result<()> {
    execute!(w, DisableFocusChange, DisableMouseCapture)
}

/// On a panic, also turn off mouse capture and focus reports, then run the
/// hook already set: ratatui's, which leaves raw mode and the alternate
/// screen and then prints the panic.
fn install_panic_hook() {
    let next = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = restore_input(&mut std::io::stdout());
        next(info);
    }));
}

/// The roster's drawn rows, from its `size`; `None` until it is drawn. A
/// layer squeezed below a row still reports one, so only full rows count,
/// by the lead's cell height when both report one.
fn full_rows(my_size: &Value, lead_size: &Value) -> Option<u16> {
    let rows = rex::drawn_rows(my_size)?;
    Some(
        match (rex::cell_height_px(my_size), rex::cell_height_px(lead_size)) {
            (Some(mine), Some(full)) => size::full_rows(rows, mine, full),
            _ => rows,
        },
    )
}

/// How much of the window one of the lead's columns takes: its area as
/// `shown`, else its layout cell, over its drawn columns.
fn column_width(
    view: &Value,
    lead: &str,
    shown: Option<[f64; 4]>,
    lead_size: &Value,
) -> Option<f64> {
    let lead_w = match shown {
        Some(area) => area[2],
        None => rex::rect_width_of(view, lead)?,
    };
    Some(lead_w / f64::from(rex::drawn_columns(lead_size)?))
}

impl App<'_> {
    /// The event loop. Generic over the backend so tests can drive it.
    fn run<B: Backend>(&mut self, terminal: &mut Terminal<B>, rx: &Receiver<Msg>) -> Result<()>
    where
        B::Error: Send + Sync + 'static,
    {
        loop {
            let mut rows = self.rows(now());
            if !self.done(now()) {
                self.confirm_failing_since = None;
            } else if self.confirm_exit(Instant::now(), rx) {
                return Ok(());
            } else {
                // The check refreshed the model, or took events off the
                // channel: the rows may have changed.
                rows = self.rows(now());
            }
            self.pass(terminal, &rows)?;
            let (held, first, mut needs) = self.wait(&rows, rx)?;
            for msg in held.into_iter().chain(first).chain(rx.try_iter()) {
                if self.handle(msg, &rows, &mut needs)? {
                    return Ok(());
                }
            }
            self.sync(needs);
            self.reconnect(now());
            self.retry(now());
            self.check_watcher();
        }
    }

    /// Size the layer for `rows`, then draw them.
    fn pass<B: Backend>(&mut self, terminal: &mut Terminal<B>, rows: &[Row]) -> Result<()>
    where
        B::Error: Send + Sync + 'static,
    {
        let lines = if self.panel.is_some() {
            PANEL_LINES
        } else {
            total_lines(rows, self.width, self.expanded())
        };
        self.note_rows(lines);
        self.note_columns(self.wanted_columns(rows));
        self.fit_if_due();
        terminal.draw(|f| self.draw(f, rows))?;
        Ok(())
    }

    /// The messages `confirm_exit` held, else the first to arrive, and what
    /// they already need fetched. Held ones come without waiting; otherwise
    /// sleep until a message arrives, the tick is due or a fit is to be
    /// retried.
    fn wait(&mut self, rows: &[Row], rx: &Receiver<Msg>) -> Result<(Vec<Msg>, Option<Msg>, Needs)> {
        let wait = self.fit.retry_at.map_or(tick(rows), |t| {
            tick(rows).min(t.saturating_duration_since(Instant::now()))
        });
        let held = std::mem::take(&mut self.held);
        let needs = std::mem::take(&mut self.held_needs);
        let first = if !held.is_empty() || needs != Needs::default() {
            None
        } else {
            match rx.recv_timeout(wait) {
                Ok(msg) => Some(msg),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => bail!("rex events stopped"),
            }
        };
        Ok((held, first, needs))
    }

    /// Handle one message, adding what it needs fetched to `needs`. True
    /// when the roster should quit.
    fn handle(&mut self, msg: Msg, rows: &[Row], needs: &mut Needs) -> Result<bool> {
        match msg {
            Msg::Rex(Some(Event::SessionLabel(label))) => self.on_label(&label),
            Msg::Rex(Some(event)) => *needs = needs.or(self.model.apply(event, now())),
            Msg::Rex(None) => bail!("rex events stopped"),
            Msg::Feed(message) => self.on_feed(message),
            Msg::Reachable(i, res) => self.on_reachable(i, res, now()),
            Msg::Answers(i, answers) => {
                if let Some(feed) = self.remotes.get_mut(i) {
                    feed.take_answers(&answers, now());
                }
            }
            Msg::Term(ev) => return Ok(self.on_terminal_event(&ev, rows)),
        }
        Ok(false)
    }

    /// Every worker: the lead's own session's, then each other source's.
    fn rows(&self, now: u64) -> Vec<Row> {
        let mut rows = self.model.rows(now);
        for feed in &self.remotes {
            rows.extend(feed.rows(now, false));
        }
        rows
    }

    /// Whether the roster is done: no source has workers left.
    fn done(&self, now: u64) -> bool {
        self.model.should_exit(now) && self.remotes.iter().all(|f| f.done(now))
    }

    /// An event from another source. Its session's renames are not ours to
    /// revert. A stream that ends is said on the footer and retried.
    fn on_feed(&mut self, (i, generation, event): Message) {
        if let Some(feed) = self.remotes.get_mut(i)
            && feed.take(generation, event, now())
        {
            self.remote_errors[i] = Some(format!(
                "{}: rex event stream ended; reconnecting",
                feed.source.name()
            ));
        }
    }

    /// Probe the other sources that are down and due a try.
    fn reconnect(&mut self, now: u64) {
        for (i, feed) in self.remotes.iter().enumerate() {
            if feed.due(now) && !self.probing[i] {
                self.probing[i] = true;
                (self.probe)(i, &feed.source);
            }
        }
    }

    /// Say once that a watcher couldn't be started, until one is.
    fn check_watcher(&mut self) {
        match watch::noted(&self.pin) {
            None => self.watch_error = None,
            Some((at, note)) if at > self.watch_seen && !note.is_empty() => {
                self.watch_seen = at;
                self.watch_error = Some(note);
            }
            Some(_) => {}
        }
    }

    /// Make the calls that failed in the lead's own session again, once due.
    /// A listing's error goes when it works, and hides no other. Another
    /// source's calls are made off this thread: its server may hang, and
    /// would keep the roster from drawing.
    fn retry(&mut self, now: u64) {
        for (i, feed) in self.remotes.iter_mut().enumerate() {
            if let Some(due) = feed.start_fetch(now) {
                (self.fetch)(i, &feed.source, feed.generation, due);
            }
        }
        let Some(listed) = self.model.retry(self.rex, &self.session, now) else {
            return;
        };
        let last = self.listing_error.take();
        self.listing_error = listed.err().map(|err| format!("{err:#}"));
        if self.error.is_none() || self.error == last {
            self.error.clone_from(&self.listing_error);
        }
    }

    /// List the blocks of the lead's own session, noting why if it fails.
    fn list(&mut self) -> Result<()> {
        let res = self.model.refresh(self.rex, &self.session, now());
        self.listing_error = res.as_ref().err().map(|err| format!("{err:#}"));
        res
    }

    /// A probe's answer: connect a source that answered; say why one didn't
    /// on the footer and try again in [`crate::feed::RETRY_SECS`].
    fn on_reachable(&mut self, i: usize, res: Result<(), String>, now: u64) {
        let Some(feed) = self.remotes.get_mut(i) else {
            return;
        };
        self.probing[i] = false;
        let res = res
            .map_err(anyhow::Error::msg)
            .and_then(|()| feed.connect(i, &mut *self.connect, now));
        match res {
            Ok(()) => self.remote_errors[i] = None,
            Err(err) => {
                feed.retry_at = now + crate::feed::RETRY_SECS;
                self.remote_errors[i] = Some(format!("{}: {err:#}", feed.source.name()));
            }
        }
    }

    /// Called while the model says the roster is done. Under the open lock,
    /// refresh the listing and exit only if the roster is still done: a
    /// worker spawned since the last event keeps it. If the refresh fails,
    /// stay and show the error, unless every refresh since the first failed
    /// one (`at` is now) has failed for [`EXIT_UNCONFIRMED_AFTER`]. Then it
    /// first takes the events waiting in `rx` into the model, since a worker
    /// spawned just now may be among them, and exits anyway only if the
    /// model still says so; if not, the wait starts over. A refresh that
    /// works restarts that wait too. On exit the lock stays held until
    /// [`App::leave`], so no spawn runs in between. Without the lock it
    /// exits all the same.
    fn confirm_exit(&mut self, at: Instant, rx: &Receiver<Msg>) -> bool {
        let lock = Lock::acquire(&launch::open_lock(&self.pin));
        let res = self.list();
        let confirmed = if res.is_ok() {
            self.confirm_failing_since = None;
            true
        } else {
            let since = *self.confirm_failing_since.get_or_insert(at);
            let due = at.saturating_duration_since(since) >= EXIT_UNCONFIRMED_AFTER;
            if due {
                self.take_pending(rx);
                if !self.done(now()) {
                    self.confirm_failing_since = None;
                }
            }
            due
        };
        let exit = confirmed && self.done(now());
        self.report(res);
        if exit {
            self.leaving = lock.ok();
        }
        exit
    }

    /// Handle the Rex events waiting in `rx`, in order, as the loop would,
    /// keeping what they need fetched. Terminal input and the end of the
    /// stream are kept for the loop. If the roster exits anyway, those go.
    fn take_pending(&mut self, rx: &Receiver<Msg>) {
        for msg in rx.try_iter() {
            match msg {
                Msg::Rex(Some(Event::SessionLabel(label))) => self.on_label(&label),
                Msg::Rex(Some(event)) => {
                    self.held_needs = self.held_needs.or(self.model.apply(event, now()));
                }
                other => self.held.push(other),
            }
        }
    }

    /// Leave for good, under the open lock: give up the roster's label, so a
    /// spawn after this finds no roster, pins afresh and opens a new one,
    /// then drop the pin. If the label can't be given up (Rex fails, or the
    /// roster doesn't know its block), the pin stays: a spawn still sees
    /// this roster and keeps the pin, and replaces it once the block is gone.
    fn leave(&mut self) {
        let held = self.leaving.take();
        let Some(me) = self.model.me.clone() else {
            return;
        };
        let _lock = held.or_else(|| Lock::acquire(&launch::open_lock(&self.pin)).ok());
        if self.relabel_leaving(&me) {
            pin::release(&self.pin);
        }
    }

    /// `err`, from a roster that never got going, once its label is given
    /// up: spawn set it before the roster started. That can't hide `err`:
    /// a panic in it is dropped, and why it couldn't goes on as context.
    fn unstarted(&mut self, err: anyhow::Error) -> anyhow::Error {
        match catch_unwind(AssertUnwindSafe(|| self.give_up_label())) {
            Ok(Err(why)) => err.context(why),
            _ => err,
        }
    }

    /// Give up the label of a roster that never got going. The pin stays:
    /// the spawn that opened this roster pinned the label for a worker that
    /// may be running, and a spawn that finds this block leaving keeps that
    /// pin. Waits
    /// [`UNSTARTED_LOCK_WAIT`] at most for the open lock, else gives up
    /// nothing; without a lock to wait for, as [`App::leave`], it goes on.
    fn give_up_label(&mut self) -> Result<(), &'static str> {
        let Some(me) = self.model.me.clone() else {
            return Ok(());
        };
        let path = launch::open_lock(&self.pin);
        let deadline = Instant::now() + UNSTARTED_LOCK_WAIT;
        let _lock = loop {
            match Lock::try_acquire(&path) {
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => return Err("couldn't take the open lock to leave"),
                Ok(lock) => break lock,
                Err(_) => break None,
            }
        };
        self.relabel_leaving(&me);
        Ok(())
    }

    /// Label the roster's block as leaving; whether Rex took it.
    fn relabel_leaving(&self, me: &str) -> bool {
        self.rex
            .call(
                "session.set_block_label",
                json!({ "session_id": self.session, "block_id": me, "label": LEAVING_LABEL }),
            )
            .is_ok()
    }

    /// Put the pinned label back if a worker renamed the session.
    fn on_label(&mut self, label: &str) {
        let pinned = pin::read(&self.pin);
        match self.guard.decide(
            label,
            pinned.as_deref(),
            self.model.has_workers(now()),
            now(),
        ) {
            Decision::Keep => {}
            Decision::Revert(to) => {
                if let Err(err) = pin::rename(self.rex, &self.session, &to) {
                    self.guard.forget_last();
                    self.pin_error = Some(format!("{err:#}"));
                }
            }
            Decision::GiveUp => {
                self.pin_error = Some(format!(
                    "renamed {} times in {}s; leaving it as {label}. rexroster pin keeps a new name",
                    pin::MAX_REVERTS,
                    pin::WINDOW_SECS
                ));
            }
        }
    }

    fn expanded(&self) -> bool {
        self.opts.view == View::Expanded
    }

    /// Fetch what the events need: the view, to hide minimized workers (kept
    /// for a fit in this pass), and the blocks. Shows the first error, or
    /// clears the last one when everything worked.
    fn sync(&mut self, needs: Needs) {
        if !needs.view && !needs.blocks {
            return;
        }
        let mut res = Ok(());
        if needs.view {
            res = self
                .rex
                .call("session.view", json!({ "session_id": self.session }))
                .and_then(|view| {
                    let hidden = self.hide_minimized(&view);
                    self.view = Some(view);
                    self.fit.place = true;
                    hidden
                });
        }
        if needs.blocks {
            res = res.and(self.list());
        }
        self.report(res);
    }

    /// Show an action's error, or clear the last one when it worked.
    fn report<T>(&mut self, res: Result<T>) {
        self.error = res.err().map(|err| format!("{err:#}"));
    }

    /// The error on the footer line, if any.
    fn shown_error(&self) -> Option<&str> {
        self.error
            .as_deref()
            .or(self.config_error.as_deref())
            .or(self.pin_error.as_deref())
            .or(self.watch_error.as_deref())
            .or_else(|| {
                self.remote_errors
                    .iter()
                    .flatten()
                    .next()
                    .map(String::as_str)
            })
    }

    /// The last line shows key hints while focused, and an error whenever
    /// there is one. The options panel has its own hints line instead.
    fn footer_shown(&self) -> bool {
        self.panel.is_none() && (self.focused || self.shown_error().is_some())
    }

    /// Note the rows the pane needs: the workers' lines, plus the footer while focused.
    fn note_rows(&mut self, lines: usize) {
        let want = size::wanted_rows(lines, self.footer_shown(), self.opts.border);
        if want != self.fit.want {
            self.fit = Fit {
                dirty: true,
                want,
                last_resize: self.fit.last_resize,
                place: self.fit.place,
                want_cols: self.fit.want_cols,
                refused: self.fit.refused.take(),
                ..Fit::default()
            };
        }
    }

    /// Note the columns the pane needs, on the terms of [`Self::note_rows`].
    fn note_columns(&mut self, cols: u16) {
        if cols != self.fit.want_cols {
            self.fit = Fit {
                dirty: true,
                want: self.fit.want,
                last_resize: self.fit.last_resize,
                place: self.fit.place,
                want_cols: cols,
                refused: self.fit.refused.take(),
                ..Fit::default()
            };
        }
    }

    /// The columns the pane needs. Compact: the widest row and a column to
    /// spare, at least `COMPACT_MIN_COLUMNS`. Rows are measured with the
    /// idle time at its widest, so the width holds as times tick over and
    /// workers start and stop working. Expanded: `MIN_COLUMNS`, for
    /// the messages. The options panel, while open, needs `PANEL_COLUMNS`.
    fn wanted_columns(&self, rows: &[Row]) -> u16 {
        let chrome = 2 * u16::from(self.opts.border == Border::Rounded);
        let view = if self.expanded() {
            size::MIN_COLUMNS
        } else {
            let cols = Columns {
                age: AGE_WIDTH,
                ..Columns::for_rows(rows)
            };
            let widest = rows
                .iter()
                .map(|r| row_line(r, false, cols, Duration::ZERO).width())
                .max()
                .unwrap_or(0);
            let widest = u16::try_from(widest).unwrap_or(u16::MAX);
            (widest.saturating_add(1 + chrome)).max(size::COMPACT_MIN_COLUMNS)
        };
        if self.panel.is_some() {
            view.max(size::PANEL_COLUMNS + chrome)
        } else {
            view
        }
    }

    /// Fit the layer if something asked for it or a retry is due. Drops this
    /// pass's view either way, so the next pass fetches a fresh one.
    fn fit_if_due(&mut self) {
        if self.fit.retry_at.is_some_and(|t| t <= Instant::now()) {
            self.fit.retry_at = None;
            self.fit.dirty |= std::mem::take(&mut self.fit.retry_size);
            self.fit.place = true;
        }
        if self.fit.dirty || self.fit.place {
            self.fit_layer();
        }
        self.view = None;
    }

    /// Resize the layer towards the wanted rows, at most `MAX_FITS` times per
    /// row count. Until the pane has been drawn it can't be measured, so it
    /// tries again later, backing off, for up to `size::RETRY_TOTAL`. In the
    /// same call, move it to the lead's pane while it follows the lead.
    fn fit_layer(&mut self) {
        // Without its own block the request waits until the block is known.
        let Some(me) = self.model.me.clone() else {
            return;
        };
        let sizing = std::mem::take(&mut self.fit.dirty) && self.fit.attempts < MAX_FITS;
        let placing = std::mem::take(&mut self.fit.place);
        if !sizing && !placing {
            return;
        }
        match self.fit_pass(&me, sizing) {
            Pass::Retry { size } => self.retry_fit(size),
            Pass::Landed { measured } => {
                // What landed needs no retry. A fit that landed gets fresh
                // retries; one that failed keeps counting, so a resize Rex
                // keeps refusing stops being retried.
                self.fit.retry_size &= !measured;
                if !self.fit.retry_size {
                    self.fit.retries = 0;
                    self.fit.retry_at = None;
                }
            }
        }
    }

    /// Size the layer if `sizing`, and place it.
    fn fit_pass(&mut self, me: &str, sizing: bool) -> Pass {
        let view = self.fetch_view();
        let found = view
            .as_ref()
            .and_then(|v| Some((v, rex::floating_layer_of(v, me)?)));
        let Some((view, (layer, bounds))) = found else {
            return Pass::Retry { size: sizing };
        };
        let sizing = self.sizing_now(view, sizing);
        self.note_user_width(bounds);
        let mut target = bounds;
        let measured = sizing
            .then(|| self.size_target(me, view, bounds, &mut target))
            .flatten();
        let sized = measured == Some(true);
        self.place(view, me, bounds, &mut target);
        let resized = (!sized && target == bounds) || self.resize_layer(&layer, target, sized);
        let size_left = sizing && measured.is_none() || sized && !resized;
        if size_left || !resized {
            return Pass::Retry { size: size_left };
        }
        Pass::Landed {
            measured: measured.is_some(),
        }
    }

    /// This pass's view, or a fresh one; `None` if Rex can't give one.
    fn fetch_view(&mut self) -> Option<Value> {
        match self.view.take() {
            Some(view) => Some(view),
            None => self
                .rex
                .call("session.view", json!({ "session_id": self.session }))
                .ok(),
        }
    }

    /// Whether to size the layer in `view`, given whether this pass asked to.
    /// While another pane is zoomed over the lead there is nothing to
    /// measure by; the fit waits for a view that shows the lead again.
    fn sizing_now(&mut self, view: &Value, sizing: bool) -> bool {
        if rex::zoomed_over(view, &self.model.lead) {
            self.fit.hidden |= sizing;
            false
        } else if std::mem::take(&mut self.fit.hidden) {
            self.fit.attempts < MAX_FITS
        } else {
            sizing
        }
    }

    /// A width other than the roster last set is the user's.
    fn note_user_width(&mut self, bounds: [f64; 4]) {
        if let Some(set) = self.follow.set
            && size::off_by_cells(set[2], bounds[2], self.follow.cell[0])
        {
            self.follow.user_width = true;
        }
    }

    /// Measure the layer and put the size it should have in `target`.
    /// Whether that is a new size; `None` if it can't be measured yet.
    fn size_target(
        &mut self,
        me: &str,
        view: &Value,
        bounds: [f64; 4],
        target: &mut [f64; 4],
    ) -> Option<bool> {
        let (height, width) = self.measure(me, view, bounds)?;
        if let Some((x, w)) = width {
            (target[0], target[2]) = (x, w);
        }
        if let Some(h) = height {
            target[3] = h;
        }
        Some(height.is_some() || width.is_some())
    }

    /// Resize `layer` to `target`; `sized` if that is a new size, not a
    /// move alone. Whether Rex took it; if not, its error shows until it
    /// does.
    fn resize_layer(&mut self, layer: &str, target: [f64; 4], sized: bool) -> bool {
        let res = self.rex.call(
            "session.resize_layer",
            json!({
                "session_id": self.session,
                "layer_id": layer,
                "bounds": target,
            }),
        );
        if let Err(err) = res {
            let err = format!("{err:#}");
            self.error = Some(err.clone());
            self.fit.refused = Some(err);
            return false;
        }
        if let Some(err) = self.fit.refused.take()
            && self.error.as_ref() == Some(&err)
        {
            self.error = None;
        }
        self.follow.set = Some(target);
        if sized {
            self.fit.attempts += 1;
            // Only a new size resizes the terminal; a move alone doesn't.
            self.fit.last_resize = Some(Instant::now());
        }
        true
    }

    /// A fit pass failed: try again later, while retries are left. The
    /// retry places the layer, and sizes it too if `size`.
    fn retry_fit(&mut self, size: bool) {
        if let Some(delay) = size::retry_delay(self.fit.retries) {
            self.fit.retries += 1;
            self.fit.retry_at = Some(Instant::now() + delay);
            self.fit.retry_size |= size;
        }
    }

    /// Move `target`'s top right corner to the lead pane's, unless the user
    /// has moved the layer since the roster last did, or the lead isn't a
    /// tiled pane in the roster's window. A corner somewhere the roster didn't
    /// put it means the user moved the layer: from then on it stays.
    fn place(&mut self, view: &Value, me: &str, bounds: [f64; 4], target: &mut [f64; 4]) {
        // Until the roster moves it, where it is now is where it was put.
        let set = *self.follow.set.get_or_insert(bounds);
        if size::corner_moved(set, bounds, self.follow.cell) {
            self.follow.dragged = true;
        }
        if self.follow.dragged {
            return;
        }
        let Some((window, area)) = rex::tiled_area_of(view, &self.model.lead) else {
            return;
        };
        if rex::window_of(view, me).as_deref() != Some(window.as_str()) {
            return;
        }
        let (x, y) = size::corner_place(area, target[2], target[3]);
        if (x - target[0]).abs() > 1e-6 || (y - target[1]).abs() > 1e-6 {
            (target[0], target[1]) = (x, y);
        }
    }

    /// Follow the lead's pane again, moving back to it now.
    fn reset_follow(&mut self) {
        self.follow = Follow {
            cell: self.follow.cell,
            ..Follow::default()
        };
        self.fit.place = true;
        // A width the user set is let go too, so the width fits again.
        self.fit.dirty = true;
    }

    /// If the layer doesn't fit, the height and the left edge and width it
    /// should have. `None` when the panes can't be measured yet.
    fn measure(&mut self, me: &str, view: &Value, bounds: [f64; 4]) -> Option<Measured> {
        let lead = &self.model.lead;
        // Zoomed, the lead fills more than its layout cell says.
        let shown = rex::tiled_area_of(view, lead).map(|(_, area)| area);
        let lead_h = match shown {
            Some(area) => area[3],
            None => rex::rect_height_of(view, lead)?,
        };
        let lead_size = self.rex.block_call(&self.session, lead, "size").ok()?;
        let my_size = self.rex.block_call(&self.session, me, "size").ok()?;
        let lead_rows = rex::drawn_rows(&lead_size)?;
        let rows = full_rows(&my_size, &lead_size)?;
        let per_row = self
            .row_scale
            .observe(bounds[3], rows, lead_h / f64::from(lead_rows));
        let new_h = size::new_height(self.fit.want, rows, per_row, bounds[1], bounds[3]);
        // Older Rex servers may not report columns; then only the height fits.
        let per_col = column_width(view, lead, shown, &lead_size);
        self.follow.cell = [per_col.unwrap_or(0.0), per_row];
        let new_w = per_col.and_then(|per_col| self.new_width(&my_size, per_col, bounds));
        Some((new_h, new_w))
    }

    /// The left edge and width the layer should have for the columns wanted,
    /// at `per_col` of the window a column; `None` while none are wanted.
    fn new_width(&self, my_size: &Value, per_col: f64, bounds: [f64; 4]) -> Option<(f64, f64)> {
        let want = self.fit.want_cols;
        if want == 0 {
            return None;
        }
        let cols = rex::drawn_columns(my_size)?;
        let narrow = !self.follow.user_width;
        size::new_width(cols, want, per_col, bounds[0], bounds[2], narrow)
    }

    fn selected_index(&self, rows: &[Row]) -> Option<usize> {
        let sel = self.selected.as_deref();
        rows.iter()
            .position(|r| Some(r.block.as_str()) == sel)
            .or((!rows.is_empty()).then_some(0))
    }

    /// Handle one terminal event. True when the roster should quit.
    fn on_terminal_event(&mut self, ev: &TermEvent, rows: &[Row]) -> bool {
        match ev {
            TermEvent::Key(k) if k.kind == KeyEventKind::Press => return self.on_key(k, rows),
            TermEvent::Mouse(m) if m.kind == MouseEventKind::Down(MouseButton::Left) => {
                self.on_click(m.column, m.row, rows);
            }
            TermEvent::FocusGained => self.focused = true,
            TermEvent::FocusLost => self.focused = false,
            TermEvent::Resize(..) => self.on_resize(),
            _ => {}
        }
        false
    }

    /// A key press clears the errors, then goes to the panel while it is
    /// open, else to the list. Ctrl+C always quits; q quits from the list;
    /// other Ctrl, Super, Hyper and Meta chords do nothing.
    fn on_key(&mut self, k: &KeyEvent, rows: &[Row]) -> bool {
        self.error = None;
        self.config_error = None;
        self.pin_error = None;
        self.watch_error = None;
        if k.modifiers.contains(KeyModifiers::CONTROL) && matches!(k.code, KeyCode::Char('c' | 'C'))
        {
            return true;
        }
        // No other chord is bound: Ctrl+L is not l. Alt is let through, as a
        // quick Esc then a key arrives as Alt+key.
        let chord =
            KeyModifiers::CONTROL | KeyModifiers::SUPER | KeyModifiers::HYPER | KeyModifiers::META;
        if k.modifiers.intersects(chord) {
            return false;
        }
        if self.panel.is_some() {
            self.panel_key(k.code);
            return false;
        }
        if k.code == KeyCode::Char('q') {
            return true;
        }
        self.list_key(k.code, rows);
        false
    }

    fn panel_key(&mut self, code: KeyCode) {
        let Some(panel) = &mut self.panel else {
            return;
        };
        let border = self.opts.border;
        let action = panel.key(code, &mut self.opts);
        // The list was forgotten when the panel opened, so only a
        // border change, which moves the panel's lines, matters.
        if self.opts.border != border {
            self.forget_hit_areas();
        }
        if action == PanelAction::Close {
            self.close_panel();
        }
    }

    fn list_key(&mut self, code: KeyCode, rows: &[Row]) {
        match code {
            KeyCode::Char('j') | KeyCode::Down => self.step(rows, 1),
            KeyCode::Char('k') | KeyCode::Up => self.step(rows, -1),
            KeyCode::Enter => {
                if let Some(i) = self.selected_index(rows) {
                    self.toggle(&rows[i].block);
                }
            }
            KeyCode::Char('l') => self.focus_lead(),
            KeyCode::Char('r') => self.reset_follow(),
            KeyCode::Char('v') => {
                self.opts.view = match self.opts.view {
                    View::Compact => View::Expanded,
                    View::Expanded => View::Compact,
                };
                self.forget_hit_areas();
            }
            KeyCode::Char('o') => {
                self.panel = Some(Panel::new(self.opts));
                self.forget_hit_areas();
            }
            _ => {}
        }
    }

    /// A left click: on the reset control, else in the panel while it is
    /// open, else on the list.
    fn on_click(&mut self, column: u16, row: u16, rows: &[Row]) {
        if self.reset_area.contains((column, row).into()) {
            self.reset_follow();
        } else if self.panel.is_some() {
            self.panel_click(column, row);
        } else {
            self.list_click(column, row, rows);
        }
    }

    fn panel_click(&mut self, column: u16, row: u16) {
        let a = self.panel_area;
        if a.contains((column, row).into())
            && let Some(panel) = &mut self.panel
        {
            let border = self.opts.border;
            panel.click(usize::from(row - a.y), &mut self.opts);
            if self.opts.border != border {
                self.forget_hit_areas();
            }
        }
    }

    /// Select the worker clicked; a second click on it soon after toggles it.
    fn list_click(&mut self, column: u16, row: u16, rows: &[Row]) {
        let Some(i) = self.row_at(column, row).filter(|&i| i < rows.len()) else {
            return;
        };
        let block = rows[i].block.clone();
        self.selected = Some(block.clone());
        // By block, not row: the rows may have moved in between.
        let double = self
            .last_click
            .as_ref()
            .is_some_and(|(b, t)| *b == block && t.elapsed() <= DOUBLE_CLICK);
        if double {
            self.last_click = None;
            self.toggle(&block);
        } else {
            self.last_click = Some((block, Instant::now()));
        }
    }

    /// The terminal changed size: fit again. A resize the roster didn't
    /// cause itself gets a fresh set of fit attempts.
    fn on_resize(&mut self) {
        self.forget_hit_areas();
        self.fit.dirty = true;
        let ours = self
            .fit
            .last_resize
            .is_some_and(|t| t.elapsed() < OWN_RESIZE_WINDOW);
        if !ours {
            self.fit.attempts = 0;
        }
        // A new client may not have drawn the pane yet.
        self.fit.retries = 0;
    }

    /// The layout is about to change: ignore clicks until the next draw lays
    /// it out again, rather than hit-test them against the old one.
    fn forget_hit_areas(&mut self) {
        self.list_area = Rect::default();
        self.panel_area = Rect::default();
        self.reset_area = Rect::default();
    }

    /// Close the options panel and save what changed in it.
    fn close_panel(&mut self) {
        let Some(panel) = self.panel.take() else {
            return;
        };
        let keys = panel.changed(self.opts);
        if keys.is_empty() {
            return;
        }
        let res = match &self.config_path {
            Some(path) => config::save(path, self.opts, &keys),
            None => Err(anyhow::anyhow!(
                "no config directory: set HOME or XDG_CONFIG_HOME"
            )),
        };
        self.config_error = res.err().map(|err| format!("{err:#}"));
    }

    fn step(&mut self, rows: &[Row], by: isize) {
        if rows.is_empty() {
            return;
        }
        let i = self.selected_index(rows).unwrap_or(0);
        let j = i.saturating_add_signed(by).min(rows.len() - 1);
        self.selected = Some(rows[j].block.clone());
    }

    /// The worker drawn at a screen position, on any of its lines.
    fn row_at(&self, column: u16, row: u16) -> Option<usize> {
        let a = self.list_area;
        if column < a.x || column >= a.right() || row < a.y || row >= a.bottom() {
            return None;
        }
        self.line_owner
            .get(usize::from(row - a.y) + self.offset)
            .copied()
    }

    /// Show a detached worker as a centred float beside the lead, or hide a shown one.
    fn toggle(&mut self, block: &str) {
        if let Some(feed) = self.remotes.iter().find(|f| f.model.holds(block, now())) {
            self.error = Some(format!(
                "this worker runs on {}; show it there",
                feed.source.name()
            ));
            return;
        }
        // Gone since the rows were drawn, as when it closed earlier in the
        // same batch of events: nothing to show or hide.
        if !self.model.holds(block, now()) {
            return;
        }
        let s = &self.session;
        let res = if self.model.is_shown(block) {
            self.rex.call(
                "session.detach_block",
                json!({ "session_id": s, "block_id": block }),
            )
        } else {
            self.rex
                .call(
                    "session.move_block",
                    json!({ "session_id": s, "block_id": block, "anchor_block_id": self.model.lead }),
                )
                .and_then(|_| {
                    self.rex.call(
                        "session.float_block",
                        json!({ "session_id": s, "block_id": block, "bounds": SHOWN_BOUNDS }),
                    )
                })
                .and_then(|_| {
                    self.rex.call(
                        "session.focus_block",
                        json!({ "session_id": s, "block_id": block }),
                    )
                })
        };
        self.report(res);
    }

    /// Treat Rex's minimize as hide: detach any of our workers whose layer
    /// is minimized in `view`. The detach changes the view again, and that
    /// pass finds nothing left to do. Returns the first error.
    fn hide_minimized(&self, view: &Value) -> Result<()> {
        let mut res = Ok(());
        for block in self.model.to_detach(view, now()) {
            let detached = self.rex.call(
                "session.detach_block",
                json!({ "session_id": self.session, "block_id": block }),
            );
            res = res.and(detached.map(drop));
        }
        res
    }

    fn focus_lead(&mut self) {
        let res = self.rex.call(
            "session.focus_block",
            json!({ "session_id": self.session, "block_id": self.model.lead }),
        );
        self.report(res);
    }

    fn draw(&mut self, f: &mut ratatui::Frame, rows: &[Row]) {
        let area = f.area();
        // While dragged, the top right shows a control to follow the lead again.
        let reset =
            self.follow
                .dragged
                .then_some(if area.width >= 40 { RESET } else { RESET_SHORT });
        let gray = Style::new().fg(Color::Gray);
        self.reset_area = Rect::default();
        let inner = match self.opts.border {
            Border::None => area,
            Border::Rounded => {
                let title = if self.panel.is_some() {
                    " options "
                } else {
                    " workers "
                };
                let mut block = Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(Style::new().fg(Color::DarkGray))
                    .title(Line::styled(title, gray));
                if let Some(reset) = reset {
                    let w = u16::try_from(reset.width()).unwrap_or(0) + 2;
                    block = block.title(Line::styled(format!(" {reset} "), gray).right_aligned());
                    self.reset_area = right_end(area, w, 1);
                }
                let inner = block.inner(area);
                f.render_widget(block, area);
                inner
            }
        };
        self.width = inner.width;
        // With no border the control sits on the first line, so that line
        // is cut short to leave it room, with a space before it.
        let reset = reset.filter(|_| self.opts.border == Border::None);
        let mut reserve = 0;
        if let Some(reset) = reset {
            let w = u16::try_from(reset.width()).unwrap_or(0);
            self.reset_area = right_end(area, w, 0);
            reserve = self.reset_area.width + u16::from(self.reset_area.width > 0);
        }
        if self.panel.is_some() {
            self.draw_panel(f, inner);
        } else {
            // The footer sits on the bottom border, or takes the last line.
            let last = |r: Rect| Rect {
                y: r.bottom().saturating_sub(1),
                height: r.height.min(1),
                ..r
            };
            let (list, footer) = match self.opts.border {
                Border::Rounded => (inner, Some(last(area).inner(Margin::new(1, 0)))),
                Border::None if self.footer_shown() => {
                    let height = inner.height.saturating_sub(1);
                    (Rect { height, ..inner }, Some(last(inner)))
                }
                Border::None => (inner, None),
            };
            self.draw_list(f, list, rows, footer, reserve);
        }
        if let Some(reset) = reset {
            f.render_widget(Line::styled(reset, gray), self.reset_area);
        }
    }

    /// The workers off screen, if any, then the error when there is one or
    /// the key hints while focused, in `width` columns. Hints that don't fit
    /// beside the workers are left out; an error is cut.
    fn footer_line(&self, hidden: &[&Row], width: usize) -> Line<'static> {
        let err = self.shown_error();
        let room = match err {
            Some(_) => width.min(OFF_SCREEN_WIDTH.max(width / 2)),
            None => width,
        };
        let mut line = Line::default();
        if !hidden.is_empty() {
            line = off_screen_line(hidden, room);
            line.push_span(" ");
        }
        let left = width.saturating_sub(line.width());
        if let Some(err) = err {
            line.push_span(Span::styled(cut(err, left), Style::new().fg(Color::Red)));
        } else if self.focused {
            let fits = [FOOTER, FOOTER_SHORT]
                .into_iter()
                .find(|hints| hints.width() <= left);
            let hints = match fits {
                Some(hints) => hints.to_owned(),
                None if hidden.is_empty() => cut(FOOTER_SHORT, left),
                None => String::new(),
            };
            line.push_span(Span::styled(
                hints,
                Style::new().add_modifier(Modifier::DIM),
            ));
        }
        line
    }

    fn draw_panel(&mut self, f: &mut ratatui::Frame, area: Rect) {
        let Some(panel) = &self.panel else { return };
        let width = usize::from(area.width);
        let mut lines = vec![Line::styled(
            cut("Options", width),
            Style::new().add_modifier(Modifier::BOLD),
        )];
        for (i, key) in Key::ALL.into_iter().enumerate() {
            let selected = i == panel.cursor;
            let text = format!(
                "{}{:<7} {}",
                if selected { "›" } else { " " },
                key.name(),
                self.opts.value(key)
            );
            let style = if selected {
                Style::new().add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            lines.push(Line::styled(cut(&text, width), style));
        }
        lines.push(match self.shown_error() {
            Some(err) => Line::styled(cut(err, width), Style::new().fg(Color::Red)),
            None => Line::styled(
                cut(PANEL_HINTS, width),
                Style::new().add_modifier(Modifier::DIM),
            ),
        });
        // Clicks land on the option lines, under the heading.
        self.panel_area = Rect {
            y: area.y.saturating_add(1),
            height: area
                .height
                .saturating_sub(1)
                .min(u16::try_from(Key::ALL.len()).unwrap_or(0)),
            ..area
        };
        f.render_widget(Paragraph::new(lines), area);
    }

    /// Draw the workers in `list`, and what [`Self::footer_line`] says in
    /// `footer`. Without one, workers off screen take the last line of
    /// `list` to say so, unless it is the only one.
    fn draw_list(
        &mut self,
        f: &mut ratatui::Frame,
        mut list: Rect,
        rows: &[Row],
        mut footer: Option<Rect>,
        reserve: u16,
    ) {
        let sel = self.selected_index(rows);
        // The selection only matters to keys and clicks, so mark it only
        // while the roster has focus. It still decides the scroll below.
        let marked = sel.filter(|_| self.focused);
        let elapsed = self.spin_start.elapsed();
        let laid = layout(rows, marked, list.width, elapsed, self.expanded());
        let owners: Vec<usize> = laid.iter().map(|(o, _)| *o).collect();
        let mut hidden = off_screen(&owners, sel, usize::from(list.height));
        if footer.is_none() && list.height > 1 && !hidden.is_empty() {
            list.height -= 1;
            hidden = off_screen(&owners, sel, usize::from(list.height));
            footer = Some(Rect {
                y: list.bottom(),
                height: 1,
                ..list
            });
        }
        self.list_area = list;
        let visible = usize::from(list.height);
        self.offset = scroll_offset(&owners, sel, visible);
        let first_row = row_starting_at(&owners, self.offset);
        self.line_owner = owners;
        let mut lines: Vec<Line> = laid
            .into_iter()
            .skip(self.offset)
            .take(visible)
            .map(|(_, l)| l)
            .collect();
        // The first line gives up its right `reserve` columns. A row line
        // gives them up from its label, so the idle time stays whole.
        if reserve > 0
            && let (Some(i), Some(first)) = (first_row, lines.first_mut())
        {
            let room = usize::from(list.width.saturating_sub(reserve));
            let mut cols = Columns::for_rows(rows);
            cols.label = cols
                .label
                .saturating_sub(first.width().saturating_sub(room));
            *first = row_line(&rows[i], marked == Some(i), cols, elapsed);
        }
        render_lines(f, list, lines, reserve);
        if let Some(at) = footer {
            let hidden: Vec<&Row> = hidden.into_iter().map(|i| &rows[i]).collect();
            f.render_widget(self.footer_line(&hidden, usize::from(at.width)), at);
        }
    }
}

/// The last `w` columns of `area`'s top line, `gap` columns in from its
/// right edge. Empty when they don't fit.
fn right_end(area: Rect, w: u16, gap: u16) -> Rect {
    if area.height == 0 || w + gap > area.width {
        return Rect::default();
    }
    Rect {
        x: area.right() - gap - w,
        y: area.y,
        width: w,
        height: 1,
    }
}

/// Column widths shared by every row.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Columns {
    pub label: usize,
    /// The source column, 0 when every worker is in the lead's own session.
    pub host: usize,
    pub age: usize,
}

impl Columns {
    /// The label column fits the longest label, between `LABEL_MIN` and
    /// `LABEL_MAX`; the age column fits the longest idle time.
    pub fn for_rows(rows: &[Row]) -> Self {
        let longest = rows.iter().map(|r| r.label.width()).max().unwrap_or(0);
        let age = rows
            .iter()
            .filter_map(|r| idle_age(r).map(|a| short_age(a).len()))
            .max()
            .unwrap_or(0);
        let host = if rows.iter().any(|r| r.host.is_some()) {
            rows.iter().map(|r| host_of(r).width()).max().unwrap_or(0)
        } else {
            0
        };
        Self {
            label: longest.clamp(LABEL_MIN, LABEL_MAX),
            host: host.min(LABEL_MAX),
            age,
        }
    }
}

/// The source a row's worker runs in, for the source column.
fn host_of(r: &Row) -> &str {
    r.host.as_deref().unwrap_or(source::LOCAL)
}

/// How long a worker has sat in its state, or `None` while it is working:
/// the roster only counts the time a worker spends not working.
fn idle_age(r: &Row) -> Option<u64> {
    r.age.filter(|_| r.state != "working")
}

/// `s` cut to `width` display columns, ending in `…` when anything was cut.
pub fn cut(s: &str, width: usize) -> String {
    if s.width() <= width {
        return s.to_owned();
    }
    let Some(room) = width.checked_sub(1) else {
        return String::new();
    };
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let w = c.width().unwrap_or(0);
        if used + w > room {
            break;
        }
        used += w;
        out.push(c);
    }
    // Don't leave a space before the ellipsis.
    let mut out = out.trim_end().to_owned();
    out.push('…');
    out
}

/// `s` cut to `width` and padded with spaces to exactly `width` columns.
fn pad(s: &str, width: usize) -> String {
    let s = cut(s, width);
    let fill = width.saturating_sub(s.width());
    format!("{s}{}", " ".repeat(fill))
}

/// One row: `›` when selected, the glyph, `▸` when shown, a space, the
/// label, the source when any worker is in another one, then the idle time
/// right-aligned. No message: the expanded view
/// puts that on the lines below.
pub fn row_line(r: &Row, selected: bool, cols: Columns, elapsed: Duration) -> Line<'static> {
    let (g, style) = glyph(&r.state, elapsed);
    let dim = Style::new().add_modifier(Modifier::DIM);
    let strong = if selected {
        Style::new().add_modifier(Modifier::BOLD)
    } else {
        Style::new()
    };
    let mut spans = vec![
        Span::styled(if selected { "›" } else { " " }, strong),
        Span::styled(g, style),
        Span::raw(if r.shown { "▸ " } else { "  " }),
        Span::styled(pad(&r.label, cols.label), strong),
    ];
    if cols.host > 0 {
        spans.push(Span::styled(
            format!(" {}", pad(host_of(r), cols.host)),
            dim,
        ));
    }
    if cols.age > 0 {
        let age = idle_age(r).map(short_age).unwrap_or_default();
        spans.push(Span::styled(format!(" {age:>w$}", w = cols.age), dim));
    }
    Line::from(spans)
}

/// Where the list starts, by the row owning each line, to keep the selected
/// row on screen in `visible` lines; a row taller than that shows from its
/// first line down.
fn scroll_offset(owners: &[usize], sel: Option<usize>, visible: usize) -> usize {
    let start = sel
        .and_then(|i| owners.iter().position(|&o| o == i))
        .unwrap_or(0);
    let end = sel.map_or(0, |i| {
        owners.iter().rposition(|&o| o == i).map_or(0, |l| l + 1)
    });
    end.saturating_sub(visible).min(start)
}

/// The rows whose first line, where their state and name are, is off screen
/// in `visible` lines, by the row owning each line.
fn off_screen(owners: &[usize], sel: Option<usize>, visible: usize) -> Vec<usize> {
    let offset = scroll_offset(owners, sel, visible);
    (0..owners.len())
        .filter(|line| !(offset..offset + visible).contains(line))
        .filter_map(|line| row_starting_at(owners, line))
        .collect()
}

/// How many workers are off screen and in which states, the most pressing
/// first. Working ones only count in the total, and states that don't fit
/// in `width` are left out.
fn off_screen_line(hidden: &[&Row], width: usize) -> Line<'static> {
    let dim = Style::new().add_modifier(Modifier::DIM);
    let total = format!(" +{} more", hidden.len());
    let mut line = Line::from(Span::styled(cut(&total, width), dim));
    for state in ["blocked", "error", "done", "idle", "starting"] {
        let (mark, style) = glyph(state, Duration::ZERO);
        // By glyph, so a state the roster doesn't know counts as it is drawn.
        let same = |r: &&&Row| glyph(&r.state, Duration::ZERO).0 == mark;
        let count = hidden.iter().filter(same).count();
        if count == 0 {
            continue;
        }
        let text = format!(" {mark}{count}");
        // Stop here, so a count shown never hides that a worse one isn't.
        if line.width() + text.width() > width {
            break;
        }
        line.push_span(Span::styled(text, style));
    }
    line
}

/// The row whose first line, where its name and idle time are, is at
/// `line`, by the row owning each line.
fn row_starting_at(owners: &[usize], line: usize) -> Option<usize> {
    owners
        .get(line)
        .copied()
        .filter(|&o| line == 0 || owners[line - 1] != o)
}

/// Draw `lines` in `area`, the first one `reserve` columns short.
fn render_lines(f: &mut ratatui::Frame, area: Rect, mut lines: Vec<Line>, reserve: u16) {
    if reserve == 0 || lines.is_empty() {
        f.render_widget(Paragraph::new(lines), area);
        return;
    }
    let first = Rect {
        width: area.width.saturating_sub(reserve),
        height: 1,
        ..area
    };
    f.render_widget(Paragraph::new(lines.remove(0)), first);
    let rest = Rect {
        y: area.y + 1,
        height: area.height.saturating_sub(1),
        ..area
    };
    f.render_widget(Paragraph::new(lines), rest);
}

/// Word-wrap `text` to `width` columns, in at most `max` lines. When it
/// needs more, the last line ends in `…`.
pub fn wrap(text: &str, width: usize, max: usize) -> Vec<String> {
    if width == 0 || max == 0 {
        return Vec::new();
    }
    // A message that already ends in a word of its own, `…`, would wrap onto a
    // line by itself. Take it off and put it back on the last line after.
    let body = text.trim_end();
    let (body, open) = match body.strip_suffix('…') {
        Some(b) if b.ends_with(char::is_whitespace) && !b.trim().is_empty() => (b, true),
        _ => (text, false),
    };
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in body.split_whitespace() {
        let mut word = word.to_owned();
        loop {
            let need = if line.is_empty() {
                word.width()
            } else {
                line.width() + 1 + word.width()
            };
            if need <= width {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push_str(&word);
                break;
            }
            if !line.is_empty() {
                lines.push(std::mem::take(&mut line));
                continue;
            }
            // A word longer than the line: break it.
            let (head, tail) = split_at_width(&word, width);
            lines.push(head);
            word = tail;
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    if lines.len() > max {
        // Greedy wrapping means the remaining lines can't share one line,
        // so joining them always overflows and `cut` adds the ellipsis.
        let rest = lines.split_off(max - 1).join(" ");
        lines.push(cut(&rest, width));
    }
    if open && let Some(last) = lines.last_mut() {
        // Ends the last text line, replacing its final character if it is full.
        if !last.ends_with('…') {
            *last = cut(&format!("{last}…"), width);
        }
    }
    lines
}

fn split_at_width(s: &str, width: usize) -> (String, String) {
    let mut used = 0;
    for (i, c) in s.char_indices() {
        let w = c.width().unwrap_or(0);
        if used + w > width && i > 0 {
            return (s[..i].to_owned(), s[i..].to_owned());
        }
        used += w;
    }
    (s.to_owned(), String::new())
}

/// The task line in the expanded view, when there is a task that isn't
/// already the message.
fn task_line(r: &Row) -> Option<&str> {
    r.task.as_deref().filter(|t| *t != r.msg)
}

/// How many lines a worker takes at `width`.
pub fn worker_height(r: &Row, width: u16, expanded: bool) -> usize {
    if !expanded {
        return 1;
    }
    let room = usize::from(width).saturating_sub(INDENT);
    1 + wrap(&r.msg, room, MSG_LINES).len() + usize::from(task_line(r).is_some())
}

/// The lines all workers take at `width`.
pub fn total_lines(rows: &[Row], width: u16, expanded: bool) -> usize {
    rows.iter().map(|r| worker_height(r, width, expanded)).sum()
}

/// Every drawn line, with the index of the worker it belongs to.
pub fn layout(
    rows: &[Row],
    sel: Option<usize>,
    width: u16,
    elapsed: Duration,
    expanded: bool,
) -> Vec<(usize, Line<'static>)> {
    let cols = Columns::for_rows(rows);
    let mut out = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        let selected = sel == Some(i);
        out.push((i, row_line(r, selected, cols, elapsed)));
        if !expanded {
            continue;
        }
        let bold = if selected {
            Style::new().add_modifier(Modifier::BOLD)
        } else {
            Style::new()
        };
        let indent = " ".repeat(INDENT);
        let room = usize::from(width).saturating_sub(INDENT);
        for text in wrap(&r.msg, room, MSG_LINES) {
            out.push((i, Line::styled(format!("{indent}{text}"), bold)));
        }
        if let Some(task) = task_line(r) {
            let dim = bold.add_modifier(Modifier::DIM);
            out.push((i, Line::styled(format!("{indent}{}", cut(task, room)), dim)));
        }
    }
    out
}

/// The `working` glyph: braille dots turning clockwise, one frame per `SPIN_TICK`.
pub const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
pub const SPIN_TICK: Duration = Duration::from_millis(100);
/// How often an idle roster wakes, to keep the time-in-state column current.
pub const IDLE_TICK: Duration = Duration::from_secs(1);

/// The spinner frame for a time since the spinner started.
pub fn spinner_frame(elapsed: Duration) -> &'static str {
    let step = elapsed.as_millis() / SPIN_TICK.as_millis();
    // `% len` keeps the index small, so the conversion can't fail.
    let i = usize::try_from(step % SPINNER.len() as u128).unwrap_or(0);
    SPINNER[i]
}

/// How long the loop waits for input before redrawing: the spinner's tick
/// while any worker is working, otherwise the slow idle tick.
pub fn tick(rows: &[Row]) -> Duration {
    if rows.iter().any(|r| r.state == "working") {
        SPIN_TICK
    } else {
        IDLE_TICK
    }
}

/// A state's glyph and colour. `elapsed` drives the `working` spinner.
pub fn glyph(state: &str, elapsed: Duration) -> (&'static str, Style) {
    match state {
        "working" => (spinner_frame(elapsed), Style::new().fg(Color::Yellow)),
        "blocked" => ("◐", Style::new().fg(Color::Red)),
        "done" => ("✓", Style::new().fg(Color::Green)),
        "error" => ("✗", Style::new().fg(Color::Red)),
        "idle" => ("○", Style::new().add_modifier(Modifier::DIM)),
        _ => ("·", Style::new().add_modifier(Modifier::DIM)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Meta, Row};
    use crate::rex::fake::Fake;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::path::Path;

    fn row(block: &str, label: &str, state: &str, shown: bool) -> Row {
        Row {
            block: block.into(),
            label: label.into(),
            shown,
            state: state.into(),
            age: Some(75),
            changed: None,
            at: None,
            late: false,
            prompts: Vec::new(),
            msg: "Running tests".into(),
            task: None,
            host: None,
            meta: Meta::default(),
            exited: None,
            stuck: None,
        }
    }

    fn key(code: KeyCode) -> TermEvent {
        TermEvent::Key(code.into())
    }

    fn press(c: char) -> TermEvent {
        key(KeyCode::Char(c))
    }

    thread_local! {
        /// The directories `own_dir` made on this test's thread, removed
        /// when the thread ends. libtest runs each test on its own thread,
        /// so that is when the test ends; with --test-threads=1 tests share
        /// the main thread, and the directories stay until the run ends.
        static OWN_DIRS: std::cell::RefCell<Vec<crate::lock::TempDir>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// A directory no other test shares, kept until this test ends.
    fn own_dir() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = crate::lock::temp_dir(&format!("tui-app-{n}"));
        let path = dir.to_path_buf();
        OWN_DIRS.with(|dirs| dirs.borrow_mut().push(dir));
        path
    }

    #[test]
    fn input_is_forwarded_until_reading_fails() {
        let mut keys = vec![key(KeyCode::Char('a')), key(KeyCode::Char('b'))].into_iter();
        let mut failed = false;
        let (tx, rx) = mpsc::channel();
        // A read after the failure panics, failing the join, not hanging.
        forward_input(
            move || {
                assert!(!failed, "read again after reading failed");
                keys.next().ok_or_else(|| {
                    failed = true;
                    std::io::Error::other("closed")
                })
            },
            tx,
        )
        .join()
        .unwrap();
        let got: Vec<_> = rx
            .try_iter()
            .map(|m| match m {
                Msg::Term(ev) => ev,
                _ => panic!("not input"),
            })
            .collect();
        assert_eq!(got, [key(KeyCode::Char('a')), key(KeyCode::Char('b'))]);
    }

    #[test]
    fn input_stops_when_the_loop_is_gone() {
        let mut reads = 0;
        let (tx, rx) = mpsc::channel();
        drop(rx);
        // A second read panics, failing the join, not hanging.
        forward_input(
            move || {
                reads += 1;
                assert_eq!(reads, 1, "read again after the loop was gone");
                Ok(key(KeyCode::Char('a')))
            },
            tx,
        )
        .join()
        .unwrap();
    }

    #[test]
    fn each_app_has_its_own_pin() {
        let rex = Fake::default();
        assert_ne!(app(&rex).pin, app(&rex).pin);
        // A dir lasts while its thread runs, through later calls, and goes
        // with the thread.
        let dir = std::thread::spawn(|| {
            let dir = own_dir();
            std::fs::create_dir_all(&dir).unwrap();
            own_dir();
            assert!(dir.is_dir());
            dir
        })
        .join()
        .unwrap();
        assert!(!dir.exists(), "{}", dir.display());
    }

    fn app(rex: &dyn Rex) -> App<'_> {
        App {
            rex,
            session: "s".into(),
            model: Model::new("block:lead".into(), Some("block:me".into()), 0),
            remotes: Vec::new(),
            connect: Box::new(|_, _, _| Ok(())),
            probe: Box::new(|_, _| {}),
            fetch: Box::new(|_, _, _, _| {}),
            probing: Vec::new(),
            remote_errors: Vec::new(),
            selected: None,
            list_area: Rect::default(),
            offset: 0,
            line_owner: Vec::new(),
            width: 0,
            focused: false,
            last_click: None,
            error: None,
            listing_error: None,
            config_error: None,
            pin_error: None,
            watch_error: None,
            watch_seen: UNIX_EPOCH,
            fit: Fit::default(),
            row_scale: size::RowScale::default(),
            view: None,
            spin_start: Instant::now(),
            opts: Options::default(),
            config_path: None,
            panel: None,
            panel_area: Rect::default(),
            pin: own_dir().join("pin"),
            guard: pin::Guard::default(),
            leaving: None,
            confirm_failing_since: None,
            held: Vec::new(),
            held_needs: Needs::default(),
            follow: Follow::default(),
            reset_area: Rect::default(),
        }
    }

    #[test]
    fn puts_the_pinned_label_back_only_while_a_worker_is_live() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let dir = crate::lock::temp_dir("tui-on-label");
        a.pin = dir.join("pin");
        pin::write(&a.pin, "lead name").unwrap();
        // No workers yet: a rename sticks.
        a.on_label("worker-1");
        assert!(rex.params("session.set_label").is_empty());
        let meta = crate::model::Record {
            app: "rexlead".into(),
            state: "idle".into(),
            msg: Some(r#"{"lead":"block:lead"}"#.into()),
            updated_at: None,
            pid: None,
        };
        a.model.apply(
            Event::Status {
                block: "block:w".into(),
                id: "meta".into(),
                record: meta,
            },
            0,
        );
        a.on_label("worker-1");
        assert_eq!(
            rex.params("session.set_label"),
            [json!({"session_id": "s", "label": "lead name"})]
        );
        // Our own rename comes back as the pinned label: nothing more.
        a.on_label("lead name");
        assert_eq!(rex.params("session.set_label").len(), 1);
    }

    fn live_worker(a: &mut App) {
        let meta = crate::model::Record {
            app: "rexlead".into(),
            state: "idle".into(),
            msg: Some(r#"{"lead":"block:lead"}"#.into()),
            updated_at: None,
            pid: None,
        };
        a.model.apply(
            Event::Status {
                block: "block:w".into(),
                id: "meta".into(),
                record: meta,
            },
            0,
        );
    }

    #[test]
    fn the_give_up_notice_survives_a_refresh_in_the_same_pass() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let dir = crate::lock::temp_dir("tui-give-up");
        a.pin = dir.join("pin");
        pin::write(&a.pin, "lead name").unwrap();
        live_worker(&mut a);
        for _ in 0..=pin::MAX_REVERTS {
            a.on_label("someone");
        }
        a.sync(Needs {
            blocks: true,
            view: false,
        });
        assert!(
            a.shown_error()
                .is_some_and(|e| e.contains("leaving it as someone"))
        );
    }

    #[test]
    fn failed_reverts_do_not_count_towards_giving_up() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let dir = crate::lock::temp_dir("tui-failed-revert");
        a.pin = dir.join("pin");
        pin::write(&a.pin, "lead name").unwrap();
        live_worker(&mut a);
        rex.fail("session.set_label");
        for _ in 0..pin::MAX_REVERTS {
            a.on_label("worker");
        }
        rex.heal();
        a.on_label("worker");
        assert_eq!(rex.params("session.set_label").len(), pin::MAX_REVERTS + 1);
    }

    /// A server whose blocks and session label are shared state, so a
    /// roster and a spawn can run against it at once. `session.new_block`
    /// can be held at a gate, to stop a spawn part way.
    #[derive(Default)]
    struct Server {
        blocks: std::sync::Mutex<Vec<(String, String)>>,
        layers: std::sync::Mutex<usize>,
        /// Told when a spawn reaches `new_block`, which then waits for `gate`.
        reached: std::sync::Mutex<Option<mpsc::Sender<()>>>,
        gate: std::sync::Mutex<Option<Receiver<()>>>,
        /// The open lock, which must be held when the roster relabels itself.
        lock: std::sync::Mutex<Option<PathBuf>>,
    }

    impl Server {
        fn label_of(&self, id: &str) -> Option<String> {
            let blocks = self.blocks.lock().unwrap();
            blocks.iter().find(|(b, _)| b == id).map(|(_, l)| l.clone())
        }
    }

    impl Rex for Server {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            Ok(match method {
                "session.list_blocks" => {
                    let blocks = self.blocks.lock().unwrap();
                    let list: Vec<Value> = blocks
                        .iter()
                        .map(|(id, l)| json!({"block_id": id, "label": l, "placement": "detached"}))
                        .collect();
                    json!({ "blocks": list })
                }
                "session.view" => json!({"label": "lead name", "windows": [
                    {"window_id": "window:w", "layers": [
                        {"layer_id": "layer:t", "kind": "tiled", "blocks": [{"block_id": "block:lead"}]}
                    ]}
                ]}),
                "session.new_block" => {
                    if let Some(tx) = self.reached.lock().unwrap().take() {
                        tx.send(()).unwrap();
                    }
                    if let Some(rx) = self.gate.lock().unwrap().take() {
                        rx.recv().unwrap();
                    }
                    let label = params["label"].as_str().unwrap().to_owned();
                    self.blocks.lock().unwrap().push(("block:w2".into(), label));
                    json!({"block_id": "block:w2"})
                }
                "session.new_layer" => {
                    *self.layers.lock().unwrap() += 1;
                    let label = params["layout"]["block"]["label"].as_str().unwrap();
                    self.blocks
                        .lock()
                        .unwrap()
                        .push(("block:r2".into(), label.into()));
                    json!({"layer_id": "layer:r2"})
                }
                "session.set_block_label" => {
                    if let Some(lock) = &*self.lock.lock().unwrap() {
                        assert!(
                            Lock::try_acquire(lock).unwrap().is_none(),
                            "relabelled unlocked"
                        );
                    }
                    let id = params["block_id"].as_str().unwrap();
                    for (b, l) in self.blocks.lock().unwrap().iter_mut() {
                        if b == id {
                            *l = params["label"].as_str().unwrap().to_owned();
                        }
                    }
                    Value::Null
                }
                other => panic!("unexpected {other}"),
            })
        }

        fn block_call(&self, _: &str, _: &str, _: &str) -> Result<Value> {
            Ok(json!({"records": []}))
        }
    }

    /// A roster whose only worker has just closed, with the lead's name
    /// pinned: it has decided to exit.
    fn roster_whose_last_worker_closed<'a>(server: &'a Server, dir: &Path) -> App<'a> {
        server
            .blocks
            .lock()
            .unwrap()
            .push(("block:me".into(), launch::roster_label("block:lead")));
        last_worker_closed(server, pin::path(dir, "s", "block:lead"))
    }

    /// A roster on `rex`, whose listing the caller has seeded, with the
    /// lead's name pinned at `pin` and its only worker just closed.
    fn last_worker_closed(rex: &dyn Rex, pin: PathBuf) -> App<'_> {
        let mut a = app(rex);
        a.pin = pin;
        pin::write(&a.pin, "lead name").unwrap();
        a.model.refresh(rex, "s", now()).unwrap();
        live_worker(&mut a);
        a.model
            .apply(Event::BlockClosed("block:w".into(), None), now());
        assert!(a.model.should_exit(now()));
        a
    }

    fn spawn_worker(server: &Server, dir: &Path) -> launch::Spawned {
        let spec = launch::Spawn {
            lead: "block:lead",
            name: "w2",
            task: None,
            cwd: None,
            cmd: &["true".into()],
        };
        launch::spawn(server, "s", &spec, Path::new("/bin/rr"), None, dir).unwrap()
    }

    #[test]
    fn a_worker_spawned_as_the_roster_decides_to_exit_keeps_it() {
        // The spawn has seen the roster and its pin, so it won't pin or open
        // one, and is about to start the worker when the roster decides its
        // last worker is gone. No `block_created` event reaches the roster.
        let dir = crate::lock::temp_dir("tui-exit-race");
        let server = Server::default();
        let mut a = roster_whose_last_worker_closed(&server, &dir);
        let (reached, at_new_block) = mpsc::channel();
        let (open_gate, gate) = mpsc::channel();
        *server.reached.lock().unwrap() = Some(reached);
        *server.gate.lock().unwrap() = Some(gate);
        let exit = std::thread::scope(|s| {
            let spawned = s.spawn(|| spawn_worker(&server, &dir));
            at_new_block.recv().unwrap();
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                open_gate.send(()).unwrap();
            });
            let exit = a.confirm_exit(Instant::now(), &mpsc::channel().1);
            if exit {
                a.leave();
            }
            let out = spawned.join().unwrap();
            assert!(out.pin_error.is_none() && out.open_error.is_none());
            exit
        });
        // The roster waited for the spawn, saw the new block and stayed,
        // keeping the pin and its label for the worker.
        assert!(!exit);
        assert_eq!(pin::read(&a.pin).as_deref(), Some("lead name"));
        assert_eq!(
            server.label_of("block:me"),
            Some(launch::roster_label("block:lead"))
        );
        assert_eq!(*server.layers.lock().unwrap(), 0);
    }

    #[test]
    fn a_worker_spawned_just_after_the_roster_leaves_gets_a_new_one_and_a_pin() {
        // The roster's block is still listed while it closes, but under its
        // old label it would pass for a live roster.
        let dir = crate::lock::temp_dir("tui-exit-race-after");
        let server = Server::default();
        let mut a = roster_whose_last_worker_closed(&server, &dir);
        assert!(a.confirm_exit(Instant::now(), &mpsc::channel().1));
        // No spawn can slip in between deciding to exit and leaving.
        let lock = launch::open_lock(&a.pin);
        *server.lock.lock().unwrap() = Some(lock.clone());
        assert!(Lock::try_acquire(&lock).unwrap().is_none());
        a.leave();
        assert!(crate::lock::freed(&lock));
        assert_eq!(pin::read(&a.pin), None);
        assert_eq!(server.label_of("block:me").as_deref(), Some(LEAVING_LABEL));
        let out = spawn_worker(&server, &dir);
        assert_eq!(out.json["roster_layer_id"], "layer:r2");
        assert_eq!(pin::read(&a.pin).as_deref(), Some("lead name"));
    }

    /// A roster on a fake Rex whose only worker has closed, with the lead's
    /// name pinned: the model says exit.
    fn fake_roster_done<'a>(rex: &'a Fake, dir: &Path) -> App<'a> {
        rex.on("session.list_blocks", json!({"blocks": []}));
        last_worker_closed(rex, dir.join("pin"))
    }

    #[test]
    fn leaving_drops_the_pin_once_the_roster_is_relabelled() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-leave-ok");
        let mut a = fake_roster_done(&rex, &dir);
        a.leave();
        assert_eq!(
            rex.params("session.set_block_label"),
            [json!({"session_id": "s", "block_id": "block:me", "label": LEAVING_LABEL})]
        );
        assert_eq!(pin::read(&a.pin), None);
    }

    #[test]
    fn leaving_keeps_the_pin_when_the_relabel_fails() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-leave-fail");
        let mut a = fake_roster_done(&rex, &dir);
        rex.fail("session.set_block_label");
        a.leave();
        assert_eq!(rex.params("session.set_block_label").len(), 1);
        assert_eq!(pin::read(&a.pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn leaving_without_its_own_block_keeps_the_pin() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-leave-no-me");
        let mut a = fake_roster_done(&rex, &dir);
        a.model.me = None;
        a.leave();
        assert!(rex.params("session.set_block_label").is_empty());
        assert_eq!(pin::read(&a.pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn a_listing_that_keeps_failing_exits_after_the_window_and_keeps_the_pin() {
        let rex = Fake::default();
        let (_tx, rx) = mpsc::channel();
        let dir = crate::lock::temp_dir("tui-exit-failing");
        let mut a = fake_roster_done(&rex, &dir);
        rex.fail("session.list_blocks");
        let t0 = Instant::now();
        assert!(!a.confirm_exit(t0, &rx));
        assert!(a.error.is_some());
        assert!(!a.confirm_exit(t0 + EXIT_UNCONFIRMED_AFTER - Duration::from_secs(1), &rx));
        assert!(a.confirm_exit(t0 + EXIT_UNCONFIRMED_AFTER, &rx));
        // Rex is no better at relabelling: the pin stays for the next spawn.
        rex.fail("session.set_block_label");
        a.leave();
        assert_eq!(pin::read(&a.pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn a_worker_queued_before_an_unconfirmed_exit_keeps_the_roster() {
        let rex = Fake::default();
        let (tx, rx) = mpsc::channel();
        let dir = crate::lock::temp_dir("tui-exit-queued");
        let mut a = fake_roster_done(&rex, &dir);
        rex.fail("session.list_blocks");
        let t0 = Instant::now();
        assert!(!a.confirm_exit(t0, &rx));
        // A spawn made a block whose event hasn't been handled yet.
        tx.send(Msg::Rex(Some(Event::BlockCreated("block:w2".into(), None))))
            .unwrap();
        tx.send(Msg::Term(TermEvent::FocusGained)).unwrap();
        assert!(!a.confirm_exit(t0 + EXIT_UNCONFIRMED_AFTER, &rx));
        assert!(a.leaving.is_none());
        // The wait starts over, and the loop still gets what it didn't apply.
        assert!(!a.confirm_exit(t0 + EXIT_UNCONFIRMED_AFTER * 2, &rx));
        assert!(matches!(
            a.held.as_slice(),
            [Msg::Term(TermEvent::FocusGained)]
        ));
        assert!(a.held_needs.blocks);
    }

    #[test]
    fn a_rename_queued_before_an_unconfirmed_exit_is_judged_in_order() {
        let rex = Fake::default();
        let (tx, rx) = mpsc::channel();
        let dir = crate::lock::temp_dir("tui-exit-order");
        let mut a = fake_roster_done(&rex, &dir);
        rex.fail("session.list_blocks");
        let t0 = Instant::now();
        assert!(!a.confirm_exit(t0, &rx));
        // The session is renamed while no worker is live, then one starts.
        tx.send(Msg::Rex(Some(Event::SessionLabel("renamed".into()))))
            .unwrap();
        let meta = crate::model::Record {
            app: "rexlead".into(),
            state: "idle".into(),
            msg: Some(r#"{"lead":"block:lead"}"#.into()),
            updated_at: None,
            pid: None,
        };
        tx.send(Msg::Rex(Some(Event::Status {
            block: "block:w2".into(),
            id: "meta".into(),
            record: meta,
        })))
        .unwrap();
        assert!(!a.confirm_exit(t0 + EXIT_UNCONFIRMED_AFTER, &rx));
        // Handle what was held as the loop would.
        let mut needs = Needs::default();
        for msg in std::mem::take(&mut a.held) {
            a.handle(msg, &[], &mut needs).unwrap();
        }
        // The rename came before the worker, so it stands.
        assert!(rex.params("session.set_label").is_empty());
    }

    #[test]
    fn a_listing_that_works_restarts_the_wait() {
        let rex = Fake::default();
        let (_tx, rx) = mpsc::channel();
        let dir = crate::lock::temp_dir("tui-exit-reset");
        let mut a = fake_roster_done(&rex, &dir);
        rex.fail("session.list_blocks");
        let t0 = Instant::now();
        assert!(!a.confirm_exit(t0, &rx));
        // The listing works again and shows a new worker, which keeps the roster.
        rex.heal();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:w2", "label": "w2", "placement": "detached"}]}),
        );
        rex.on(
            "block:w2 program_status",
            json!({"records": [{"id": "meta", "app": "rexlead", "state": "idle",
                "msg": r#"{"lead":"block:lead"}"#}]}),
        );
        assert!(!a.confirm_exit(t0 + Duration::from_secs(20), &rx));
        // It closes and the listing fails again: the wait starts over.
        a.model
            .apply(Event::BlockClosed("block:w2".into(), None), now());
        assert!(a.model.should_exit(now()));
        rex.fail("session.list_blocks");
        let t1 = t0 + EXIT_UNCONFIRMED_AFTER + Duration::from_secs(1);
        assert!(!a.confirm_exit(t1, &rx));
        assert!(a.confirm_exit(t1 + EXIT_UNCONFIRMED_AFTER, &rx));
    }

    fn render(app: &mut App, rows: &[Row]) -> String {
        render_at(app, rows, 52, 5)
    }

    fn render_at(app: &mut App, rows: &[Row], width: u16, height: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(width, height)).unwrap();
        t.draw(|f| app.draw(f, rows)).unwrap();
        screen(&t)
    }

    /// What a test terminal shows, one line per row.
    fn screen(t: &Terminal<TestBackend>) -> String {
        let buf = t.backend().buffer();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn worker(label: &str, state: &str, shown: bool, age: Option<u64>, msg: &str) -> Row {
        Row {
            block: format!("block:{label}"),
            label: label.into(),
            shown,
            state: state.into(),
            age,
            changed: None,
            at: None,
            late: false,
            prompts: Vec::new(),
            msg: msg.into(),
            task: None,
            host: None,
            meta: Meta::default(),
            exited: None,
            stuck: None,
        }
    }

    /// A roster whose lead has `fix` at home and `docs` in a session on bert.
    fn with_remote<'a>(local: &'a Fake, bert: &'a Fake) -> App<'a> {
        let meta = json!({"lead": "block:lead", "task": "t"}).to_string();
        for (rex, block, label) in [(local, "block:a", "fix"), (bert, "block:b", "docs")] {
            rex.on(
                "session.list_blocks",
                json!({"blocks": [{"block_id": block, "label": label, "placement": "detached"}]}),
            );
            rex.on(
                &format!("{block} program_status"),
                json!({"records": [
                    {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
                    {"app": "claude-code", "state": "done"},
                ]}),
            );
        }
        let mut a = app(local);
        a.model.refresh(local, "s", 0).unwrap();
        let source = Source::parse("bert:session:away").unwrap();
        a.remotes = vec![Feed::new(
            source,
            bert,
            Model::new("block:lead".into(), None, 0),
        )];
        a.probing = vec![false];
        a.remote_errors = vec![None];
        a.reconnect(0);
        assert!(a.probing[0]);
        a.on_reachable(0, Ok(()), 0);
        a
    }

    #[test]
    fn workers_in_another_source_get_a_host_column() {
        let (local, bert) = (Fake::default(), Fake::default());
        let mut a = with_remote(&local, &bert);
        let rows = a.rows(0);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].host.as_deref(), Some("bert"));
        assert_eq!(
            render_at(&mut a, &rows, 30, 3),
            [
                " ✓  fix    local 0s           ",
                " ✓  docs   bert  0s           ",
                "                              ",
            ]
            .join("\n")
        );
        // With no other source, no column.
        assert_eq!(Columns::for_rows(&a.model.rows(0)).host, 0);
    }

    #[test]
    fn a_remote_worker_is_not_moved_into_this_session() {
        let (local, bert) = (Fake::default(), Fake::default());
        let mut a = with_remote(&local, &bert);
        a.toggle("block:b");
        assert!(local.params("session.move_block").is_empty());
        assert!(bert.params("session.move_block").is_empty());
        assert_eq!(
            a.error.as_deref(),
            Some("this worker runs on bert; show it there")
        );
    }

    #[test]
    fn a_remote_that_drops_out_keeps_its_rows_and_is_retried() {
        let (local, bert) = (Fake::default(), Fake::default());
        let mut a = with_remote(&local, &bert);
        assert_eq!(a.remotes[0].generation, 1);
        a.on_feed((0, 1, None));
        assert_eq!(
            a.shown_error(),
            Some("bert: rex event stream ended; reconnecting")
        );
        // A local action that works doesn't hide it.
        a.report(Ok(()));
        assert!(a.shown_error().is_some());
        assert_eq!(a.rows(now()).len(), 2);
        // The local worker closing doesn't end the roster while bert's lives.
        a.model
            .apply(Event::BlockClosed("block:a".into(), None), now());
        assert!(!a.done(now()));
        // Not probed again before RETRY_SECS; an unanswered probe waits.
        a.reconnect(now());
        assert!(!a.probing[0]);
        let later = now() + crate::feed::RETRY_SECS;
        a.reconnect(later);
        assert!(a.probing[0]);
        a.on_reachable(0, Err("no route".into()), later);
        assert_eq!(a.shown_error(), Some("bert: no route"));
        assert!(!a.remotes[0].live);
        a.reconnect(later + crate::feed::RETRY_SECS);
        a.on_reachable(0, Ok(()), later + crate::feed::RETRY_SECS);
        assert!(a.remotes[0].live);
        assert_eq!(a.shown_error(), None);
        assert_eq!(a.remotes[0].generation, 2);
        a.on_feed((0, 2, Some(Event::BlockClosed("block:b".into(), None))));
        assert!(a.done(now()));
    }

    #[test]
    fn a_worker_that_clears_its_records_keeps_its_row_and_the_roster() {
        let (local, bert) = (Fake::default(), Fake::default());
        let mut a = with_remote(&local, &bert);
        a.on_feed((0, 1, Some(Event::BlockClosed("block:b".into(), None))));
        let line = json!({"type": "session_event", "payload": {"event": {
            "type": "block_event", "payload": {
                "block_id": "block:a", "name": "program_status_removed",
                "payload": {"ids": ["", "meta"], "reason": "clear"}}}}});
        let cleared = crate::events::parse(&line.to_string());
        a.handle(Msg::Rex(cleared), &[], &mut Needs::default())
            .unwrap();
        assert!(!a.done(now()));
        let rows = a.rows(now());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "starting");
        assert_eq!(rows[0].task.as_deref(), Some("t"));
        a.model.refresh(&local, "s", now()).unwrap();
        assert!(!a.done(now()));
        // It goes once Rex says that its program is gone.
        a.model.retry(&local, "s", now() + 11);
        assert!(!a.done(now() + 11));
        let shell = json!({"pid": 7, "name": "zsh", "argv0": "-zsh"});
        local.on(
            "block:a process",
            json!({"child": shell, "foreground": shell}),
        );
        a.model.retry(&local, "s", now() + 42);
        assert!(a.rows(now() + 42).is_empty());
        assert!(a.done(now() + 42));
    }

    #[test]
    fn a_retry_calls_no_other_source_as_its_server_may_hang() {
        let (local, bert) = (Fake::default(), Fake::default());
        let mut a = with_remote(&local, &bert);
        bert.fail("block:c program_status");
        let listing = json!({"blocks": [{"block_id": "block:c", "label": "new"}]});
        bert.on("session.list_blocks", listing);
        a.on_feed((0, 1, Some(Event::ViewChanged)));
        let calls = bert.methods().len();
        let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let log = asked.clone();
        a.fetch = Box::new(move |i, _, generation, due| {
            log.borrow_mut().push((i, generation, due));
        });
        a.retry(now() + 100);
        assert_eq!(bert.methods().len(), calls);
        // Another thread makes them, and the loop takes the answers.
        let (i, generation, due) = asked.borrow_mut().pop().unwrap();
        assert_eq!(due, [Some("block:c".to_owned())]);
        bert.heal();
        let meta = json!({"lead": "block:lead"}).to_string();
        bert.on(
            "block:c program_status",
            json!({"records": [
                {"id": "meta", "app": "rexlead", "state": "idle", "msg": meta},
                {"app": "claude-code", "state": "blocked"},
            ]}),
        );
        let answers = Answers::fetch(&bert, "session:away", generation, due);
        a.handle(Msg::Answers(i, answers), &[], &mut Needs::default())
            .unwrap();
        let rows = a.rows(now());
        let new = rows.iter().find(|r| r.label == "new").unwrap();
        assert_eq!(new.state, "blocked");
    }

    #[test]
    fn a_listing_retried_clears_only_its_own_error() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let failing = |a: &mut App, view| {
            rex.fail("session.list_blocks");
            a.sync(Needs { blocks: true, view });
            rex.heal();
        };
        failing(&mut a, false);
        a.retry(now() + 100);
        assert_eq!(a.error, None);
        // An action failed since.
        failing(&mut a, false);
        a.error = Some("can't show it".into());
        a.retry(now() + 200);
        assert_eq!(a.error.as_deref(), Some("can't show it"));
        // Nor does a retry that fails too take its place.
        failing(&mut a, false);
        a.error = Some("can't show it".into());
        rex.fail("session.list_blocks");
        a.retry(now() + 300);
        assert_eq!(a.error.as_deref(), Some("can't show it"));
        // The view failed as well, and isn't read again.
        rex.fail("session.view");
        failing(&mut a, true);
        a.retry(now() + 400);
        assert!(a.error.as_deref().unwrap().contains("session.view"));
        // One that goes on failing shows again after a key press.
        rex.fail("session.list_blocks");
        a.error = None;
        a.sync(Needs {
            blocks: true,
            view: false,
        });
        a.error = None;
        a.retry(now() + 500);
        assert!(a.error.is_some());
        rex.heal();
        a.retry(now() + 600);
        assert_eq!(a.error, None);
    }

    #[test]
    fn draws_compact_rows_with_no_frame() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [
            worker("alpha", "working", true, Some(75), "Running tests"),
            worker("beta", "done", false, Some(5), "PR raised"),
            worker(
                "gamma-long",
                "blocked",
                false,
                Some(4000),
                "Allow git push to the remote?",
            ),
        ];
        // Rendered within the first spinner tick, so frame 0. Unfocused: no
        // footer. No messages, and no time for the working worker.
        assert_eq!(
            render_at(&mut a, &rows, 40, 4),
            [
                " ⠋▸ alpha                               ",
                " ✓  beta       5s                       ",
                " ◐  gamma-long 1h                       ",
                "                                        ",
            ]
            .join("\n")
        );
    }

    #[test]
    fn label_width_follows_the_longest_label_within_bounds() {
        let r = |l: &str| worker(l, "idle", false, None, "");
        assert_eq!(
            Columns::for_rows(&[r("ab")]),
            Columns {
                label: LABEL_MIN,
                host: 0,
                age: 0
            }
        );
        assert_eq!(Columns::for_rows(&[r("ab"), r("a-twelve-chr")]).label, 12);
        assert_eq!(Columns::for_rows(&[r(&"x".repeat(40))]).label, LABEL_MAX);
        let aged = [
            worker("a", "idle", false, Some(5), ""),
            worker("b", "idle", false, Some(700), ""),
        ];
        assert_eq!(Columns::for_rows(&aged).age, 3);
        // A working worker's time doesn't count towards the column.
        let busy = [
            worker("a", "idle", false, Some(5), ""),
            worker("b", "working", false, Some(700), ""),
        ];
        assert_eq!(Columns::for_rows(&busy).age, 2);
    }

    #[test]
    fn cuts_with_an_ellipsis() {
        assert_eq!(cut("hello", 5), "hello");
        assert_eq!(cut("hello", 4), "hel…");
        assert_eq!(cut("hello", 1), "…");
        assert_eq!(cut("hello", 0), "");
        // Wide characters count as two columns.
        assert_eq!(cut("日本語", 4), "日…");
        assert_eq!(cut("to the remote", 8), "to the…");
    }

    #[test]
    fn long_labels_are_cut_at_the_cap() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [worker(
            "a-very-long-worker-label-indeed",
            "idle",
            false,
            None,
            "hi",
        )];
        let line = render_at(&mut a, &rows, 30, 1);
        assert_eq!(line, " ○  a-very-long-worker-…      ");
    }

    #[test]
    fn footer_shows_only_while_focused() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [worker("alpha", "idle", false, Some(5), "hi")];
        assert!(!render_at(&mut a, &rows, 40, 2).contains("l lead"));
        a.on_terminal_event(&TermEvent::FocusGained, &rows);
        let screen = render_at(&mut a, &rows, 40, 2);
        assert_eq!(
            screen.lines().nth(1),
            Some("⏎ v o l r q                             ")
        );
        // Where the full hints fit, they show.
        let screen = render_at(&mut a, &rows, 50, 2);
        assert_eq!(screen.lines().nth(1).map(str::trim_end), Some(FOOTER));
        a.on_terminal_event(&TermEvent::FocusLost, &rows);
        assert!(!render_at(&mut a, &rows, 40, 2).contains("l lead"));
    }

    #[test]
    fn chevron_shows_only_while_focused() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [worker("alpha", "idle", false, Some(5), "hi")];
        assert!(render_at(&mut a, &rows, 30, 1).starts_with(" ○  alpha"));
        a.on_terminal_event(&TermEvent::FocusGained, &rows);
        let screen = render_at(&mut a, &rows, 30, 2);
        assert!(screen.starts_with("›○  alpha"), "{screen}");
        a.on_terminal_event(&TermEvent::FocusLost, &rows);
        assert!(render_at(&mut a, &rows, 30, 1).starts_with(" ○  alpha"));
    }

    #[test]
    fn scrolls_to_keep_the_selection_visible() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows: Vec<Row> = ["a1", "a2", "a3"]
            .iter()
            .map(|l| worker(l, "idle", false, None, ""))
            .collect();
        a.selected = Some("block:a3".into());
        let screen = render_at(&mut a, &rows, 12, 2);
        assert!(
            screen.lines().next().unwrap().starts_with(" ○  a3"),
            "{screen}"
        );
        assert_eq!(a.offset, 2);
    }

    /// Eight workers, of which `w7` is blocked, `w8` done and the rest working.
    fn eight() -> Vec<Row> {
        let state = |i| match i {
            7 => "blocked",
            8 => "done",
            _ => "working",
        };
        (1..=8)
            .map(|i| worker(&format!("w{i}"), state(i), false, None, ""))
            .collect()
    }

    #[test]
    fn says_which_workers_are_off_screen() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = eight();
        let screen = render_at(&mut a, &rows, 22, 5);
        let lines: Vec<&str> = screen.lines().map(str::trim_end).collect();
        assert!(lines[3].ends_with("w4"), "{screen}");
        assert_eq!(lines[4], " +4 more ◐1 ✓1");
        // The line is no worker's: a click on it does nothing.
        a.on_terminal_event(&left_click(5, 4), &rows);
        assert_eq!(a.selected, None);
        // Scrolled to the end, those above are off screen.
        a.selected = Some("block:w8".into());
        let screen = render_at(&mut a, &rows, 22, 5);
        let lines: Vec<&str> = screen.lines().map(str::trim_end).collect();
        assert!(lines[3].ends_with("w8"), "{screen}");
        assert_eq!(lines[4], " +4 more");
    }

    #[test]
    fn says_nothing_of_workers_off_screen_when_all_show() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let screen = render_at(&mut a, &eight(), 22, 8);
        assert!(!screen.contains("more"), "{screen}");
        assert!(screen.lines().last().unwrap().contains("w8"), "{screen}");
        // Expanded, a message cut short hides no worker's state.
        a.opts.view = View::Expanded;
        let rows = [
            tasked("alpha", "one", None),
            tasked("beta", &"word ".repeat(40), Some("task")),
        ];
        let screen = render_at(&mut a, &rows, 24, 4);
        assert!(!screen.contains("more"), "{screen}");
        assert!(screen.lines().last().unwrap().contains("word"), "{screen}");
        // Its name below the last line does.
        let screen = render_at(&mut a, &rows, 24, 2);
        assert!(screen.lines().nth(1).unwrap().starts_with(" +1 more ◐1"));
    }

    /// Five workers in a pane of five lines, which can't grow.
    fn five() -> Vec<Row> {
        (1..=5)
            .map(|i| worker(&format!("w{i}"), "blocked", false, None, ""))
            .collect()
    }

    #[test]
    fn a_click_that_brings_focus_to_a_full_pane_picks_the_worker_under_it() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = five();
        assert!(!render_at(&mut a, &rows, 30, 5).contains("more"));
        a.on_terminal_event(&TermEvent::FocusGained, &rows);
        // Drawn before the click is handled.
        let screen = render_at(&mut a, &rows, 30, 5);
        let last = screen.lines().last().unwrap();
        assert_eq!(last.trim_end(), format!(" +1 more ◐1 {FOOTER_SHORT}"));
        a.on_terminal_event(&left_click(5, 3), &rows);
        assert_eq!(a.selected.as_deref(), Some("block:w4"));
    }

    #[test]
    fn a_double_click_that_brings_focus_to_a_full_pane_shows_the_worker() {
        let rex = Fake::default();
        let mut a = app(&rex);
        hold(&mut a, &["block:w4"]);
        let rows = five();
        render_at(&mut a, &rows, 30, 5);
        a.on_terminal_event(&TermEvent::FocusGained, &rows);
        a.on_terminal_event(&left_click(5, 3), &rows);
        render_at(&mut a, &rows, 30, 5);
        a.on_terminal_event(&left_click(5, 3), &rows);
        assert_eq!(rex.params("session.move_block")[0]["block_id"], "block:w4");
    }

    #[test]
    fn a_list_that_overflows_keeps_its_height_when_the_focus_changes() {
        let rex = Fake::default();
        for border in [Border::None, Border::Rounded] {
            let mut a = app(&rex);
            a.opts.border = border;
            let mut heights = Vec::new();
            for (focused, error) in [(false, None), (true, None), (false, Some("oops"))] {
                a.focused = focused;
                a.error = error.map(str::to_owned);
                let screen = render_at(&mut a, &eight(), 30, 6);
                assert!(screen.contains(" more ◐1 ✓1"), "{screen}");
                assert_eq!(screen.contains("oops"), error.is_some(), "{screen}");
                heights.push(a.list_area.height);
                // The last line is no worker's.
                a.on_terminal_event(&left_click(5, 5), &eight());
                assert_eq!(a.selected, None);
            }
            let height = if border == Border::None { 5 } else { 4 };
            assert_eq!(heights, [height; 3]);
        }
    }

    #[test]
    fn a_narrow_footer_drops_the_hints_and_cuts_an_error_beside_the_count() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.focused = true;
        let last = |a: &mut App, width| {
            let screen = render_at(a, &eight(), width, 5);
            screen.lines().last().unwrap().trim_end().to_owned()
        };
        assert_eq!(last(&mut a, 60), format!(" +4 more ◐1 ✓1 {FOOTER}"));
        assert_eq!(last(&mut a, 26), format!(" +4 more ◐1 ✓1 {FOOTER_SHORT}"));
        assert_eq!(last(&mut a, 25), " +4 more ◐1 ✓1");
        // With no worker off screen, the short hints are cut.
        let screen = render_at(&mut a, &eight(), 8, 9);
        assert!(screen.ends_with("⏎ v o l…"), "{screen}");
        a.error = Some("calling session.view: no route".into());
        assert_eq!(last(&mut a, 20), " +4 more ◐1 calling…");
        // A pane of a line and the footer still tells of all the others.
        assert_eq!(render_at(&mut a, &eight(), 20, 1), " +8 more ◐1 calling…");
    }

    #[test]
    fn a_blocked_worker_that_gives_way_to_the_count_is_counted() {
        let rex = Fake::default();
        let mut rows = eight();
        rows[4].state = "blocked".into();
        rows[6].state = "working".into();
        let screen = render_at(&mut app(&rex), &rows, 22, 5);
        assert!(screen.contains(" +4 more ◐1 ✓1"), "{screen}");
    }

    #[test]
    fn the_line_for_workers_off_screen_drops_the_least_pressing_states_first() {
        let rows: Vec<Row> = ["idle", "done", "starting", "error", "blocked", "working"]
            .iter()
            .map(|s| worker(s, s, false, None, ""))
            .collect();
        let rows: Vec<&Row> = rows.iter().collect();
        let text = |width| off_screen_line(&rows, width).to_string();
        assert_eq!(text(40), " +6 more ◐1 ✗1 ✓1 ○1 ·1");
        assert_eq!(text(20), " +6 more ◐1 ✗1 ✓1 ○1");
        assert_eq!(text(19), " +6 more ◐1 ✗1 ✓1");
        assert_eq!(text(10), " +6 more");
        assert_eq!(text(3), " +…");
        let line = off_screen_line(&rows, 40);
        assert_eq!(line.spans[1].style, glyph("blocked", Duration::ZERO).1);
    }

    #[test]
    fn the_selection_scrolls_clear_of_the_footer() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.error = Some("oops".into());
        let rows: Vec<Row> = ["a1", "a2", "a3"]
            .iter()
            .map(|l| worker(l, "idle", false, None, ""))
            .collect();
        a.selected = Some("block:a3".into());
        let screen = render_at(&mut a, &rows, 20, 3);
        assert!(
            screen.lines().nth(1).unwrap().starts_with(" ○  a3"),
            "{screen}"
        );
        assert!(screen.lines().nth(2).unwrap().contains("oops"), "{screen}");
    }

    #[test]
    fn a_zero_height_pane_draws_nothing_even_with_a_footer() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.error = Some("oops".into());
        let rows = [worker("a1", "idle", false, None, "")];
        assert_eq!(render_at(&mut a, &rows, 20, 0), "");
    }

    #[test]
    fn a_focus_change_resizes_once_for_the_footer() {
        let rex = Fake::default();
        // The pane has 3 rows, for 3 workers: it fits until the footer shows.
        sized(&rex, 3);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        assert!(rex.params("session.resize_layer").is_empty());

        a.on_terminal_event(&TermEvent::FocusGained, &[]);
        a.note_rows(3);
        assert!(a.fit.dirty);
        a.fit_layer();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // The pane now has the 4 rows it wants: no further resize.
        sized(&rex, 4);
        a.on_terminal_event(&TermEvent::Resize(40, 4), &[]);
        a.note_rows(3);
        a.fit_layer();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // Another loop pass with nothing new does nothing.
        a.note_rows(3);
        assert!(!a.fit.dirty);
    }

    #[test]
    fn keys_move_and_toggle() {
        let rex = Fake::default();
        let mut a = app(&rex);
        hold(&mut a, &["block:1", "block:2"]);
        let rows = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "idle", false),
        ];
        a.on_terminal_event(&press('j'), &rows);
        assert_eq!(a.selected.as_deref(), Some("block:2"));
        a.on_terminal_event(&press('j'), &rows);
        assert_eq!(a.selected.as_deref(), Some("block:2"));
        a.on_terminal_event(&key(KeyCode::Up), &rows);
        assert_eq!(a.selected.as_deref(), Some("block:1"));

        a.on_terminal_event(&key(KeyCode::Enter), &rows);
        assert_eq!(
            rex.methods(),
            [
                "session.move_block",
                "session.float_block",
                "session.focus_block"
            ]
        );
        assert_eq!(
            rex.params("session.move_block")[0]["anchor_block_id"],
            "block:lead"
        );

        a.on_terminal_event(&press('l'), &rows);
        assert_eq!(
            rex.params("session.focus_block")[1]["block_id"],
            "block:lead"
        );
        assert!(a.on_terminal_event(&press('q'), &rows));
    }

    /// Make `blocks` the lead's workers in `a`'s model, as their meta
    /// records would.
    fn hold(a: &mut App, blocks: &[&str]) {
        for block in blocks {
            let meta = crate::model::Record {
                app: "rexlead".into(),
                state: "idle".into(),
                msg: Some(r#"{"lead":"block:lead"}"#.into()),
                updated_at: None,
                pid: None,
            };
            a.model.apply(
                Event::Status {
                    block: (*block).into(),
                    id: "meta".into(),
                    record: meta,
                },
                0,
            );
        }
    }

    #[test]
    fn a_toggle_on_a_worker_closed_earlier_in_the_batch_does_nothing() {
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:a", "label": "fix", "placement": "detached"}]}),
        );
        let meta = json!({"lead": "block:lead", "task": "t"}).to_string();
        rex.on(
            "block:a program_status",
            json!({"records": [{"id": "meta", "app": "rexlead", "state": "idle", "msg": meta}]}),
        );
        let mut a = app(&rex);
        a.model.refresh(&rex, "s", 0).unwrap();
        let rows = a.rows(0);
        render(&mut a, &rows);
        rex.calls.borrow_mut().clear();
        // One batch: the worker closes, then Enter and a double-click on the
        // rows drawn before.
        let mut needs = Needs::default();
        let closed = Msg::Rex(Some(Event::BlockClosed("block:a".into(), None)));
        a.handle(closed, &rows, &mut needs).unwrap();
        a.handle(Msg::Term(key(KeyCode::Enter)), &rows, &mut needs)
            .unwrap();
        a.handle(Msg::Term(left_click(5, 0)), &rows, &mut needs)
            .unwrap();
        a.handle(Msg::Term(left_click(5, 0)), &rows, &mut needs)
            .unwrap();
        assert!(rex.methods().is_empty(), "{:?}", rex.methods());
        assert_eq!(a.error, None);
    }

    #[test]
    fn enter_hides_a_shown_worker() {
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:1", "label": "a", "placement": "placed"}]}),
        );
        let mut a = app(&rex);
        a.model.refresh(&rex, "s", 0).unwrap();
        hold(&mut a, &["block:1"]);
        rex.calls.borrow_mut().clear();
        a.toggle("block:1");
        assert_eq!(rex.methods(), ["session.detach_block"]);
    }

    #[test]
    fn double_click_toggles_the_row() {
        let rex = Fake::default();
        let mut a = app(&rex);
        hold(&mut a, &["block:1", "block:2"]);
        let rows = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "idle", false),
        ];
        render(&mut a, &rows);
        let click = TermEvent::Mouse(ratatui::crossterm::event::MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 5,
            row: 1,
            modifiers: KeyModifiers::NONE,
        });
        a.on_terminal_event(&click, &rows);
        assert_eq!(a.selected.as_deref(), Some("block:2"));
        assert!(rex.methods().is_empty());
        a.on_terminal_event(&click, &rows);
        assert_eq!(rex.params("session.move_block")[0]["block_id"], "block:2");
    }

    fn sized(rex: &Fake, roster_rows: u16) {
        rex.on(
            "session.view",
            serde_json::from_str(include_str!("../testdata/view.json")).unwrap(),
        );
        rex.on(
            "block:lead size",
            json!({"rows": 25, "desired": [{"rows": 25}]}),
        );
        rex.on(
            "block:roster size",
            json!({"rows": roster_rows, "desired": [{"rows": roster_rows}]}),
        );
    }

    #[test]
    fn fits_the_layer_to_the_rows() {
        let rex = Fake::default();
        sized(&rex, 1);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        let p = &rex.params("session.resize_layer")[0];
        assert_eq!(p["layer_id"], "layer:float");
        // Lead: 0.5 of the window over 25 rows, so 0.02 a row; 2 rows missing.
        let h = p["bounds"][3].as_f64().unwrap();
        assert!((h - 0.16).abs() < 1e-9, "{h}");
    }

    #[test]
    fn fits_to_a_zoomed_lead() {
        let rex = Fake::default();
        sized(&rex, 1);
        let mut v: Value = serde_json::from_str(include_str!("../testdata/view.json")).unwrap();
        v["windows"][0]["zoomed_block_id"] = json!("block:lead");
        rex.on("session.view", v);
        // Zoomed, the lead's 50 rows fill the window: 0.02 a row.
        rex.on(
            "block:lead size",
            json!({"rows": 50, "desired": [{"rows": 50}]}),
        );
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        let h = rex.params("session.resize_layer")[0]["bounds"][3]
            .as_f64()
            .unwrap();
        assert!((h - 0.16).abs() < 1e-9, "{h}");
    }

    #[test]
    fn widens_to_a_zoomed_lead() {
        let rex = Fake::default();
        sized(&rex, 3);
        // The lead's cell is half the window, 100 columns wide; zoomed, it
        // draws 200 columns over the whole window: 0.005 a column.
        let mut v: Value = serde_json::from_str(include_str!("../testdata/view.json")).unwrap();
        v["windows"][0]["layers"][0]["layout"]["children"][0]["rect"] = json!([0, 0, 0.5, 1]);
        v["windows"][0]["zoomed_block_id"] = json!("block:lead");
        rex.on("session.view", v);
        rex.on(
            "block:lead size",
            json!({"rows": 50, "columns": 200, "desired": [{"rows": 50}]}),
        );
        rex.on(
            "block:roster size",
            json!({"rows": 3, "columns": 20, "desired": [{"rows": 3}]}),
        );
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.note_columns(size::MIN_COLUMNS);
        a.fit_layer();
        assert!(
            (a.follow.cell[0] - 0.005).abs() < 1e-9,
            "{:?}",
            a.follow.cell
        );
        let p = &rex.params("session.resize_layer")[0];
        let missing = f64::from(size::MIN_COLUMNS - 20);
        let w = p["bounds"][2].as_f64().unwrap();
        assert!((w - (0.27 + missing * 0.005)).abs() < 1e-9, "{w}");
    }

    #[test]
    fn does_not_fit_while_another_pane_is_zoomed_over_the_lead() {
        let rex = Fake::default();
        sized(&rex, 1);
        let mut v: Value = serde_json::from_str(include_str!("../testdata/view.json")).unwrap();
        v["windows"][0]["zoomed_block_id"] = json!("block:other");
        rex.on("session.view", v);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        assert!(rex.params("session.resize_layer").is_empty());
        // The fit waits for the lead to show again, however long that takes.
        a.fit.retry_at = None;
        rex.on(
            "session.view",
            serde_json::from_str(include_str!("../testdata/view.json")).unwrap(),
        );
        view_pass(&mut a);
        let h = resized(&rex, 0)[3];
        assert!((h - 0.16).abs() < 1e-9, "{h}");
    }

    #[test]
    fn a_fit_held_while_zoomed_still_stops_at_max_fits() {
        // The lead shows again, but the fits for this row count are used up.
        let rex = Fake::default();
        sized(&rex, 1);
        let mut v: Value = serde_json::from_str(include_str!("../testdata/view.json")).unwrap();
        v["windows"][0]["zoomed_block_id"] = json!("block:other");
        rex.on("session.view", v);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        assert!(a.fit.hidden);
        a.fit.attempts = MAX_FITS;
        a.fit.retry_at = None;
        rex.on(
            "session.view",
            serde_json::from_str(include_str!("../testdata/view.json")).unwrap(),
        );
        view_pass(&mut a);
        assert!(!a.fit.hidden);
        assert_eq!(a.fit.attempts, MAX_FITS);
        assert!(rex.params("session.resize_layer").is_empty());
    }

    /// `measure` for the roster in `view`, with 3 rows and 30 columns
    /// wanted, a lead of 25 rows and 100 columns, and a roster drawn as
    /// `mine`.
    fn measured(rex: &Fake, view: &Value, mine: Value) -> Option<Measured> {
        measured_by(rex, &mut app(rex), view, mine)
    }

    /// [`measured`], by `a`.
    fn measured_by(rex: &Fake, a: &mut App, view: &Value, mine: Value) -> Option<Measured> {
        rex.on(
            "block:lead size",
            json!({"rows": 25, "columns": 100, "desired": [{"rows": 25}]}),
        );
        rex.on("block:roster size", mine);
        a.note_rows(3);
        a.note_columns(30);
        a.measure("block:roster", view, [0.72, 0.02, 0.27, 0.12])
    }

    fn view_fixture() -> Value {
        serde_json::from_str(include_str!("../testdata/view.json")).unwrap()
    }

    fn roster_drawn() -> Value {
        json!({"rows": 1, "columns": 20, "desired": [{"rows": 1}]})
    }

    #[test]
    fn measuring_needs_both_sizes() {
        let rex = Fake::default();
        rex.fail("block:lead size");
        assert_eq!(measured(&rex, &view_fixture(), roster_drawn()), None);
        assert_eq!(rex.methods(), ["block:lead size"]);
        let rex = Fake::default();
        rex.fail("block:roster size");
        assert_eq!(measured(&rex, &view_fixture(), roster_drawn()), None);
        assert_eq!(rex.methods(), ["block:lead size", "block:roster size"]);
    }

    #[test]
    fn a_lead_outside_a_tiled_layer_is_measured_by_its_layout_cell() {
        // Zoomed, a tiled lead fills the window, more than its layout cell.
        let mut v = view_fixture();
        v["windows"][0]["zoomed_block_id"] = json!("block:lead");
        let rex = Fake::default();
        let zoomed = measured(&rex, &v, roster_drawn());
        // Outside a tiled layer the zoom isn't the lead's to fill: its layout
        // cell, [0, 0, 1, 0.5] over 25 rows and 100 columns, measures it.
        v["windows"][0]["layers"][0]["kind"] = json!("other");
        assert!(rex::tiled_area_of(&v, "block:lead").is_none());
        let rex = Fake::default();
        let mut a = app(&rex);
        let cell = measured_by(&rex, &mut a, &v, roster_drawn());
        assert_eq!(a.follow.cell, [0.01, 0.02]);
        assert_ne!(cell, zoomed);
        let rex = Fake::default();
        assert_eq!(cell, measured(&rex, &view_fixture(), roster_drawn()));
    }

    #[test]
    fn no_width_fits_until_the_columns_wanted_are_known() {
        let rex = Fake::default();
        rex.on(
            "block:lead size",
            json!({"rows": 25, "columns": 100, "desired": [{"rows": 25}]}),
        );
        rex.on("block:roster size", roster_drawn());
        let mut a = app(&rex);
        a.note_rows(3);
        let (height, width) = a
            .measure("block:roster", &view_fixture(), [0.72, 0.02, 0.27, 0.12])
            .unwrap();
        assert!(height.is_some());
        assert_eq!(width, None);
    }

    #[test]
    fn a_roster_size_without_columns_fits_only_the_height() {
        let rex = Fake::default();
        let mine = json!({"rows": 1, "desired": [{"rows": 1}]});
        let (height, width) = measured(&rex, &view_fixture(), mine).unwrap();
        assert!(height.is_some());
        assert_eq!(width, None);
    }

    #[test]
    fn widens_a_narrow_layer_and_keeps_its_height() {
        let rex = Fake::default();
        sized(&rex, 3);
        // Lead: the full window width over 100 columns, so 0.01 a column.
        rex.on(
            "block:lead size",
            json!({"rows": 25, "columns": 100, "desired": [{"rows": 25}]}),
        );
        rex.on(
            "block:roster size",
            json!({"rows": 3, "columns": 20, "desired": [{"rows": 3}]}),
        );
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.note_columns(size::MIN_COLUMNS);
        a.fit_layer();
        let p = &rex.params("session.resize_layer")[0];
        let b: Vec<f64> = p["bounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_f64().unwrap())
            .collect();
        // 30 columns missing: 0.27 + 0.30 wide, right edge still at 0.99.
        assert!((b[2] - 0.57).abs() < 1e-9, "{b:?}");
        assert!((b[0] + b[2] - 0.99).abs() < 1e-9, "{b:?}");
        assert_eq!(b[1], 0.02);
        assert!((b[3] - 0.12).abs() < 1e-9, "{b:?}");
    }

    #[test]
    fn grows_a_layer_squeezed_below_a_row() {
        // Rex reports one row, but at 15px of a 34px cell it is half hidden.
        let rex = Fake::default();
        sized(&rex, 1);
        rex.on(
            "block:lead size",
            json!({"rows": 25, "cell_height_px": 34, "desired": [{"rows": 25}]}),
        );
        rex.on(
            "block:roster size",
            json!({"rows": 1, "cell_height_px": 15, "desired": [{"rows": 1}]}),
        );
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(1);
        a.fit_layer();
        let p = &rex.params("session.resize_layer")[0];
        // A row is 0.02 of the window: one row missing.
        let h = p["bounds"][3].as_f64().unwrap();
        assert!((h - 0.14).abs() < 1e-9, "{h}");
    }

    #[test]
    fn does_not_resize_when_it_fits_or_before_the_pane_is_drawn() {
        let rex = Fake::default();
        sized(&rex, 3);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        assert!(rex.params("session.resize_layer").is_empty());

        rex.on(
            "block:roster size",
            json!({"rows": 24, "columns": 80, "desired": []}),
        );
        a.fit.dirty = true;
        a.fit_layer();
        assert!(rex.params("session.resize_layer").is_empty());
    }

    #[test]
    fn stops_resizing_after_max_fits() {
        let rex = Fake::default();
        // The rows never change, as if every resize lands on the same height.
        sized(&rex, 1);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        for _ in 0..10 {
            a.fit.dirty = true;
            a.fit_layer();
        }
        assert_eq!(
            rex.params("session.resize_layer").len(),
            usize::from(MAX_FITS)
        );
        // Our own resize echoing back as a terminal resize grants no new attempts.
        a.on_terminal_event(&TermEvent::Resize(50, 5), &[]);
        a.fit_layer();
        assert_eq!(
            rex.params("session.resize_layer").len(),
            usize::from(MAX_FITS)
        );
    }

    /// A view with the lead tiled at `lead` and the roster floating at `roster`.
    fn laid_out(lead: [f64; 4], roster: [f64; 4]) -> Value {
        json!({"windows": [{"window_id": "window:1", "layers": [
            {"layer_id": "layer:tiled", "kind": "tiled", "bounds": [0, 0, 1, 1],
             "layout": {"rect": [0, 0, 1, 1], "children": [
                {"rect": lead, "block_id": "block:lead"},
                {"rect": [0.5, 0, 0.5, 1], "block_id": "block:other"}]},
             "blocks": [{"block_id": "block:lead"}, {"block_id": "block:other"}]},
            {"layer_id": "layer:float", "kind": "floating", "bounds": roster,
             "layout": {"rect": roster, "block_id": "block:roster"},
             "blocks": [{"block_id": "block:roster"}]}
        ]}]})
    }

    const START: [f64; 4] = [0.72, 0.02, 0.27, 0.12];
    const FULL: [f64; 4] = [0.0, 0.0, 1.0, 1.0];
    const LEFT_HALF: [f64; 4] = [0.0, 0.0, 0.5, 1.0];

    /// A roster whose lead fills the window, and the roster in its corner.
    fn following(rex: &Fake) -> App<'_> {
        rex.on("session.view", laid_out(FULL, START));
        let mut a = app(rex);
        a.model.me = Some("block:roster".into());
        view_pass(&mut a);
        assert!(rex.params("session.resize_layer").is_empty());
        a
    }

    /// What a `session_view_changed` event leads to: a fresh view, then a fit.
    fn view_pass(a: &mut App) {
        a.sync(Needs {
            view: true,
            blocks: false,
        });
        a.fit_if_due();
    }

    /// The bounds of the `n`th `session.resize_layer` call.
    fn resized(rex: &Fake, n: usize) -> [f64; 4] {
        let p = &rex.params("session.resize_layer")[n];
        let b: Vec<f64> = p["bounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_f64().unwrap())
            .collect();
        [b[0], b[1], b[2], b[3]]
    }

    fn close(a: [f64; 4], b: [f64; 4]) -> bool {
        a.iter().zip(b).all(|(x, y)| (x - y).abs() < 1e-9)
    }

    #[test]
    fn follows_the_lead_when_it_splits() {
        let rex = Fake::default();
        let mut a = following(&rex);
        // The lead splits: it now has the left half of the window.
        rex.on("session.view", laid_out(LEFT_HALF, START));
        view_pass(&mut a);
        let moved = resized(&rex, 0);
        assert!(close(moved, [0.22, 0.02, 0.27, 0.12]), "{moved:?}");
        assert_eq!(
            rex.params("session.resize_layer")[0]["layer_id"],
            "layer:float"
        );
        // Its own move coming back in the view isn't taken for a drag.
        rex.on("session.view", laid_out(LEFT_HALF, moved));
        view_pass(&mut a);
        assert!(!a.follow.dragged);
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // The other pane closes: back to the window's corner.
        rex.on("session.view", laid_out(FULL, moved));
        view_pass(&mut a);
        assert!(close(resized(&rex, 1), START), "{:?}", resized(&rex, 1));
    }

    #[test]
    fn stays_where_it_was_dragged() {
        let rex = Fake::default();
        let mut a = following(&rex);
        let dropped = [0.3, 0.4, 0.27, 0.12];
        rex.on("session.view", laid_out(FULL, dropped));
        view_pass(&mut a);
        assert!(a.follow.dragged);
        rex.on("session.view", laid_out(LEFT_HALF, dropped));
        view_pass(&mut a);
        assert!(rex.params("session.resize_layer").is_empty());
    }

    #[test]
    fn a_resize_that_keeps_the_corner_is_not_a_drag() {
        let rex = Fake::default();
        let mut a = following(&rex);
        // Pulled out from the bottom left corner: the top right stays.
        rex.on("session.view", laid_out(FULL, [0.5, 0.02, 0.49, 0.3]));
        view_pass(&mut a);
        assert!(!a.follow.dragged);
        rex.on("session.view", laid_out(LEFT_HALF, [0.5, 0.02, 0.49, 0.3]));
        view_pass(&mut a);
        let moved = resized(&rex, 0);
        assert!(close(moved, [0.0, 0.02, 0.49, 0.3]), "{moved:?}");
    }

    #[test]
    fn does_not_move_unless_the_lead_is_tiled_in_its_window() {
        let rex = Fake::default();
        let mut a = following(&rex);
        // The lead floats.
        let mut v = laid_out(LEFT_HALF, START);
        let tiled = &mut v["windows"][0]["layers"][0];
        tiled["layout"]["children"][0]["block_id"] = json!("block:x");
        tiled["blocks"][0]["block_id"] = json!("block:x");
        v["windows"][0]["layers"]
            .as_array_mut()
            .unwrap()
            .push(json!(
                {"layer_id": "layer:lead", "kind": "floating", "bounds": [0.1, 0.1, 0.3, 0.3],
                 "layout": {"rect": [0.1, 0.1, 0.3, 0.3], "block_id": "block:lead"},
                 "blocks": [{"block_id": "block:lead"}]}
            ));
        rex.on("session.view", v);
        view_pass(&mut a);
        // The lead is tiled, but in another window.
        let mut v = laid_out(LEFT_HALF, START);
        let float = v["windows"][0]["layers"][1].take();
        v["windows"][0]["layers"].as_array_mut().unwrap().pop();
        v["windows"]
            .as_array_mut()
            .unwrap()
            .push(json!({"window_id": "window:2", "layers": [float]}));
        rex.on("session.view", v);
        view_pass(&mut a);
        // Another pane is zoomed over the lead.
        let mut v = laid_out(LEFT_HALF, START);
        v["windows"][0]["zoomed_block_id"] = json!("block:other");
        rex.on("session.view", v);
        view_pass(&mut a);
        assert!(rex.params("session.resize_layer").is_empty());
        assert!(!a.follow.dragged);
    }

    #[test]
    fn rounding_by_rex_is_not_a_drag() {
        let rex = Fake::default();
        let mut a = following(&rex);
        // Measured: 100 columns and 50 rows over the window.
        rex.on(
            "block:lead size",
            json!({"rows": 50, "columns": 100, "desired": [{"rows": 50}]}),
        );
        rex.on(
            "block:roster size",
            json!({"rows": 4, "columns": 30, "desired": [{"rows": 4}]}),
        );
        a.note_rows(4);
        a.fit_if_due();
        assert!(a.follow.cell[0] > 0.0 && a.follow.cell[1] > 0.0);
        let [x, y, w, h] = a.follow.set.unwrap();
        // Rex snaps the corner by a third of a column and of a row.
        rex.on(
            "session.view",
            laid_out(FULL, [x + 0.0033, y + 0.0067, w, h]),
        );
        view_pass(&mut a);
        assert!(!a.follow.dragged);
        // A drag of one column is still a drag.
        rex.on("session.view", laid_out(FULL, [x - 0.01, y, w, h]));
        view_pass(&mut a);
        assert!(a.follow.dragged);
    }

    /// The lead fills a window of 100 columns and 50 rows; the roster is at
    /// `bounds`, `cols` columns wide, and already has the rows it wants.
    fn columns_at(rex: &Fake, a: &App, bounds: [f64; 4], cols: u16) {
        rex.on("session.view", laid_out(FULL, bounds));
        rex.on(
            "block:lead size",
            json!({"rows": 50, "columns": 100, "desired": [{"rows": 50}]}),
        );
        let rows = a.fit.want;
        rex.on(
            "block:roster size",
            json!({"rows": rows, "columns": cols, "desired": [{"rows": rows}]}),
        );
    }

    /// One pass of the run loop: note what the rows need, then fit.
    fn width_pass(a: &mut App, rows: &[Row]) {
        a.note_rows(total_lines(rows, a.width, a.expanded()));
        a.note_columns(a.wanted_columns(rows));
        a.sync(Needs {
            view: true,
            blocks: false,
        });
        a.fit_if_due();
    }

    /// The roster's terminal now has `cols` columns at the last bounds it set.
    fn landed(rex: &Fake, a: &App, cols: u16) -> [f64; 4] {
        let n = rex.params("session.resize_layer").len();
        let b = resized(rex, n - 1);
        columns_at(rex, a, b, cols);
        b
    }

    const RIGHT: f64 = 0.72 + 0.27;

    #[test]
    fn wanted_columns_follow_the_view_and_the_panel() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let short = [row("block:1", "a", "idle", false)];
        let long = [row("block:1", "a-twenty-column-name", "idle", false)];
        // Compact: the widest row (glyph, marker, label, time) and a column.
        assert_eq!(a.wanted_columns(&short), size::COMPACT_MIN_COLUMNS);
        assert_eq!(a.wanted_columns(&long), 4 + 20 + 4 + 1);
        a.opts.border = Border::Rounded;
        assert_eq!(a.wanted_columns(&long), 4 + 20 + 4 + 1 + 2);
        a.panel = Some(Panel {
            cursor: 0,
            start: a.opts,
        });
        assert_eq!(a.wanted_columns(&short), size::PANEL_COLUMNS + 2);
        a.panel = None;
        a.opts.view = View::Expanded;
        assert_eq!(a.wanted_columns(&short), size::MIN_COLUMNS);
    }

    #[test]
    fn the_compact_width_holds_as_idle_times_change() {
        let rex = Fake::default();
        let a = app(&rex);
        let at = |state: &str, age| {
            let mut r = row("block:1", "a-twenty-column-name", state, false);
            r.age = Some(age);
            a.wanted_columns(&[r])
        };
        let w = at("idle", 9);
        assert_eq!(at("idle", 10), w);
        assert_eq!(at("idle", 600), w);
        assert_eq!(at("working", 10), w);
    }

    #[test]
    fn compact_narrows_to_its_rows_and_v_refits_both_ways() {
        let rex = Fake::default();
        // Opened 50 columns wide.
        rex.on(
            "session.view",
            laid_out(FULL, [RIGHT - 0.5, 0.02, 0.5, 0.12]),
        );
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        view_pass(&mut a);
        let rows = [row("block:1", "a-twenty-column-name", "idle", false)];
        a.note_rows(total_lines(&rows, a.width, a.expanded()));
        columns_at(&rex, &a, [RIGHT - 0.5, 0.02, 0.5, 0.12], 50);
        width_pass(&mut a, &rows);
        // 28 columns at 0.01 each, with the right edge where it was.
        let b = landed(&rex, &a, 29);
        assert!(close(b, [RIGHT - 0.29, 0.02, 0.29, 0.12]), "{b:?}");
        width_pass(&mut a, &rows);
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        assert!(!a.follow.dragged && !a.follow.user_width);
        // v: the expanded view widens to 50 columns.
        a.on_terminal_event(&press('v'), &rows);
        width_pass(&mut a, &rows);
        let b = landed(&rex, &a, 50);
        assert!(
            (b[2] - 0.5).abs() < 1e-9 && (b[0] + b[2] - RIGHT).abs() < 1e-9,
            "{b:?}"
        );
        // And back.
        a.on_terminal_event(&press('v'), &rows);
        width_pass(&mut a, &rows);
        let b = landed(&rex, &a, 29);
        assert!(close(b, [RIGHT - 0.29, 0.02, 0.29, 0.12]), "{b:?}");
        assert!(!a.follow.dragged && !a.follow.user_width);
    }

    #[test]
    fn a_roster_widened_by_hand_is_not_narrowed_until_r() {
        let rex = Fake::default();
        let mut a = following(&rex);
        let rows = [row("block:1", "a-twenty-column-name", "idle", false)];
        a.note_rows(total_lines(&rows, a.width, a.expanded()));
        columns_at(&rex, &a, START, 27);
        width_pass(&mut a, &rows);
        let b = landed(&rex, &a, 29);
        // The user drags the left edge out to 60 columns.
        columns_at(&rex, &a, [RIGHT - 0.6, b[1], 0.6, b[3]], 60);
        width_pass(&mut a, &rows);
        assert!(a.follow.user_width && !a.follow.dragged);
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // A row count change refits the height, not the width.
        a.fit.dirty = true;
        a.fit_if_due();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // r lets the width go.
        a.on_terminal_event(&press('r'), &rows);
        a.fit_if_due();
        let b = resized(&rex, 1);
        assert!(close(b, [RIGHT - 0.29, 0.02, 0.29, 0.12]), "{b:?}");
    }

    #[test]
    fn r_puts_a_dragged_roster_back_and_it_follows_again() {
        let rex = Fake::default();
        let mut a = following(&rex);
        let dropped = [0.3, 0.4, 0.27, 0.12];
        rex.on("session.view", laid_out(FULL, dropped));
        view_pass(&mut a);
        a.on_terminal_event(&press('r'), &[]);
        a.fit_if_due();
        assert!(close(resized(&rex, 0), START), "{:?}", resized(&rex, 0));
        assert!(!a.follow.dragged);
        rex.on("session.view", laid_out(FULL, START));
        view_pass(&mut a);
        rex.on("session.view", laid_out(LEFT_HALF, START));
        view_pass(&mut a);
        let moved = resized(&rex, 1);
        assert!(close(moved, [0.22, 0.02, 0.27, 0.12]), "{moved:?}");
    }

    #[test]
    fn a_move_alone_leaves_the_next_terminal_resize_to_the_user() {
        let rex = Fake::default();
        let mut a = following(&rex);
        a.fit.attempts = MAX_FITS;
        rex.on("session.view", laid_out(LEFT_HALF, START));
        view_pass(&mut a);
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // Moving doesn't resize the terminal, so this one is the user's.
        a.on_terminal_event(&TermEvent::Resize(60, 5), &[]);
        assert_eq!(a.fit.attempts, 0);
    }

    #[test]
    fn r_does_nothing_while_following() {
        let rex = Fake::default();
        let mut a = following(&rex);
        a.on_terminal_event(&press('r'), &[]);
        a.fit_if_due();
        assert!(rex.params("session.resize_layer").is_empty());
    }

    #[test]
    fn the_reset_control_shows_while_dragged_and_a_click_puts_it_back() {
        for border in [Border::None, Border::Rounded] {
            let rex = Fake::default();
            let mut a = following(&rex);
            a.opts.border = border;
            let rows = [row("block:1", "a", "idle", false)];
            let screen = render(&mut a, &rows);
            assert!(!screen.contains('↺'), "{screen}");
            rex.on("session.view", laid_out(FULL, [0.3, 0.4, 0.27, 0.12]));
            view_pass(&mut a);
            let screen = render(&mut a, &rows);
            let top = screen.lines().next().unwrap();
            let reset_at = if border == Border::None { 45 } else { 43 };
            assert_eq!(
                top.chars()
                    .skip(reset_at)
                    .collect::<String>()
                    .trim_end_matches(['╮', ' ']),
                "↺ reset",
                "{screen}"
            );
            let click = TermEvent::Mouse(ratatui::crossterm::event::MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 47,
                row: 0,
                modifiers: KeyModifiers::NONE,
            });
            a.on_terminal_event(&click, &rows);
            // The click doesn't select or show a worker.
            assert_eq!(a.selected, None);
            assert!(a.last_click.is_none());
            a.fit_if_due();
            assert!(close(resized(&rex, 0), START), "{:?}", resized(&rex, 0));
            let screen = render(&mut a, &rows);
            assert!(!screen.contains('↺'), "{screen}");
        }
    }

    #[test]
    fn the_reset_control_never_covers_row_text() {
        let long = "a-very-long-worker-label-that-runs-on";
        let rows = [row("block:1", long, "idle", false)];
        for width in [20, 26] {
            let rex = Fake::default();
            let mut a = following(&rex);
            let before = render_at(&mut a, &rows, width, 5);
            rex.on("session.view", laid_out(FULL, [0.3, 0.4, 0.27, 0.12]));
            view_pass(&mut a);
            let after = render_at(&mut a, &rows, width, 5);
            let reset = if width >= 40 { RESET } else { RESET_SHORT };
            // The label gives up the room, cut with `…`; the glyph and the
            // idle time stay whole, with a space before the control.
            let top = after.lines().next().unwrap();
            let label = usize::from(width) - reset.width() - 1 - " ○   1m".width();
            let cut_label = cut(long, label);
            assert!(cut_label.ends_with('…'), "{cut_label}");
            assert_eq!(top, format!(" ○  {cut_label} 1m {reset}"), "{after}");
            // The lines below, and how many there are, don't change.
            assert_eq!(
                after.lines().skip(1).collect::<Vec<_>>(),
                before.lines().skip(1).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn the_reset_control_leaves_the_lines_below_in_place() {
        let rows = [
            row("block:1", "first", "idle", false),
            row("block:2", "second", "idle", false),
        ];
        let rex = Fake::default();
        let mut a = following(&rex);
        rex.on("session.view", laid_out(FULL, [0.3, 0.4, 0.27, 0.12]));
        view_pass(&mut a);
        let screen = render_at(&mut a, &rows, 30, 5);
        let lines: Vec<_> = screen.lines().collect();
        assert!(
            lines[0].contains("first") && lines[0].contains('↺'),
            "{screen}"
        );
        assert!(lines[1].contains("second"), "{screen}");
    }

    #[test]
    fn scrolled_into_a_row_the_reset_control_keeps_its_line() {
        // Scrolled so the top line is a row's message, not its first line.
        let rows = [
            tasked("alpha", "one", None),
            tasked("beta", "two", None),
            tasked("gamma", "three", None),
        ];
        let rex = Fake::default();
        let mut a = following(&rex);
        a.opts.view = View::Expanded;
        rex.on("session.view", laid_out(FULL, [0.3, 0.4, 0.27, 0.12]));
        view_pass(&mut a);
        a.selected = Some("block:gamma".into());
        let screen = render_at(&mut a, &rows, 30, 4);
        assert_eq!(a.offset, 3);
        let top = screen.lines().next().unwrap();
        assert!(top.contains("two") && !top.contains("beta"), "{screen}");
    }

    #[test]
    fn scrolled_to_a_row_the_reset_control_still_keeps_its_idle_time() {
        let long = "a-very-long-worker-label-that-runs-on";
        let rows = [
            row("block:1", long, "idle", false),
            row("block:2", long, "idle", false),
        ];
        let rex = Fake::default();
        let mut a = following(&rex);
        rex.on("session.view", laid_out(FULL, [0.3, 0.4, 0.27, 0.12]));
        view_pass(&mut a);
        a.selected = Some("block:2".into());
        let screen = render_at(&mut a, &rows, 26, 1);
        assert_eq!(a.offset, 1);
        let top = screen.lines().next().unwrap();
        assert!(top.contains("… 1m"), "{screen}");
    }

    #[test]
    fn a_message_line_on_top_stops_short_of_the_reset_control() {
        let long = "x".repeat(80);
        let rows = [
            tasked("alpha", "one", None),
            tasked("beta", &long, None),
            tasked("gamma", "three", None),
        ];
        let rex = Fake::default();
        let mut a = following(&rex);
        a.opts.view = View::Expanded;
        rex.on("session.view", laid_out(FULL, [0.3, 0.4, 0.27, 0.12]));
        view_pass(&mut a);
        a.selected = Some("block:gamma".into());
        let screen = render_at(&mut a, &rows, 30, 4);
        let top: Vec<char> = screen.lines().next().unwrap().chars().collect();
        assert_eq!(top[27], 'x', "{screen}");
        assert_eq!(top[28..], [' ', '↺'], "{screen}");
    }

    #[test]
    fn with_a_border_the_reset_control_leaves_the_first_row_whole() {
        let rows = [row("block:1", "a-very-long-worker-label", "idle", false)];
        let rex = Fake::default();
        let mut a = following(&rex);
        a.opts.border = Border::Rounded;
        let before = render_at(&mut a, &rows, 26, 5);
        rex.on("session.view", laid_out(FULL, [0.3, 0.4, 0.27, 0.12]));
        view_pass(&mut a);
        let after = render_at(&mut a, &rows, 26, 5);
        assert!(after.contains('↺'), "{after}");
        assert_eq!(after.lines().nth(1), before.lines().nth(1), "{after}");
    }

    #[test]
    fn spinner_frame_follows_elapsed_time() {
        let ms = Duration::from_millis;
        assert_eq!(spinner_frame(ms(0)), "⠋");
        assert_eq!(spinner_frame(ms(99)), "⠋");
        assert_eq!(spinner_frame(ms(100)), "⠙");
        assert_eq!(spinner_frame(ms(950)), "⠏");
        // Wraps after the last frame.
        assert_eq!(spinner_frame(ms(1000)), "⠋");
        assert_eq!(spinner_frame(ms(1_234_567)), SPINNER[5]);
        // Only `working` spins.
        assert_eq!(glyph("working", ms(300)).0, "⠸");
        assert_eq!(glyph("blocked", ms(300)).0, "◐");
        assert_eq!(glyph("blocked", ms(700)).0, "◐");
    }

    #[test]
    fn ticks_fast_only_while_a_worker_is_working() {
        assert_eq!(tick(&[]), IDLE_TICK);
        let idle = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "done", false),
        ];
        assert_eq!(tick(&idle), IDLE_TICK);
        let busy = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "working", false),
        ];
        assert_eq!(tick(&busy), SPIN_TICK);
    }

    #[test]
    fn redrawing_a_spinner_frame_changes_only_that_cell() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [
            row("block:1", "alpha", "working", false),
            row("block:2", "beta", "done", false),
        ];
        let mut t = Terminal::new(TestBackend::new(52, 4)).unwrap();
        t.draw(|f| a.draw(f, &rows)).unwrap();
        let before = t.backend().buffer().clone();
        a.spin_start -= SPIN_TICK;
        t.draw(|f| a.draw(f, &rows)).unwrap();
        let after = t.backend().buffer().clone();
        let changed: Vec<_> = before
            .diff(&after)
            .into_iter()
            .map(|(x, y, _)| (x, y))
            .collect();
        // ratatui writes only the diff, so the frame is one cell: no flicker.
        assert_eq!(changed, [(1, 0)]);
    }

    #[test]
    fn wraps_words_and_caps_with_an_ellipsis() {
        assert_eq!(wrap("one two three", 7, 3), ["one two", "three"]);
        assert_eq!(wrap("", 10, 3), Vec::<String>::new());
        // A word longer than the line is broken.
        assert_eq!(wrap("abcdefghij", 4, 3), ["abcd", "efgh", "ij"]);
        // Too long for three lines: the third ends in an ellipsis.
        assert_eq!(
            wrap("aa bb cc dd ee ff gg", 5, 3),
            ["aa bb", "cc dd", "ee f…"]
        );
        assert_eq!(wrap("text", 0, 3), Vec::<String>::new());
    }

    #[test]
    fn ellipsis_never_sits_alone_on_a_line() {
        let path = "/home/u/dev/smd/.worktrees/feat-max-width;";
        let w = path.width();
        let cut_path = "/home/u/dev/smd/.worktrees/feat-max-width…";
        // The message ends in an ellipsis word after a long unbreakable word:
        // the last line is full, so its final character gives way.
        let msg = format!("Running cd {path} …");
        assert_eq!(wrap(&msg, w, 3), ["Running cd", cut_path]);
        // Room on the last line: the ellipsis is appended.
        assert_eq!(
            wrap(&msg, w + 5, 3),
            ["Running cd".to_owned(), format!("{path}…")]
        );
        // Our own cut, with the last kept line full of one long word.
        let msg = format!("Running cd {path} sed -n 1,40p");
        assert_eq!(wrap(&msg, w, 2), ["Running cd", cut_path]);
        assert_eq!(wrap("abcd efgh …", 4, 2), ["abcd", "efg…"]);
        // A message that is only an ellipsis stays as it is.
        assert_eq!(wrap("…", 4, 3), ["…"]);
        // Compact view: `cut` puts the ellipsis on the text.
        assert_eq!(cut("abcdef …", 6), "abcde…");
        assert_eq!(cut("abc …", 5), "abc …");
    }

    #[test]
    fn ellipsis_word_over_the_line_cap_is_not_added_twice() {
        assert_eq!(wrap("aa bb cc dd …", 5, 2), ["aa bb", "cc d…"]);
    }

    fn tasked(label: &str, msg: &str, task: Option<&str>) -> Row {
        Row {
            task: task.map(Into::into),
            ..worker(label, "blocked", false, Some(5), msg)
        }
    }

    #[test]
    fn worker_height_in_each_view() {
        let short = tasked("a", "Allow push?", Some("fix login"));
        let long = tasked("b", &"word ".repeat(40), Some("bump deps"));
        let same = tasked("c", "fix login", Some("fix login"));
        let none = tasked("d", "", None);
        for r in [&short, &long, &same, &none] {
            assert_eq!(worker_height(r, 30, false), 1);
        }
        // Header, one msg line, the task.
        assert_eq!(worker_height(&short, 30, true), 3);
        // Header, msg capped at three lines, the task.
        assert_eq!(worker_height(&long, 30, true), 1 + MSG_LINES + 1);
        // The task is left out when it is the message.
        assert_eq!(worker_height(&same, 30, true), 2);
        assert_eq!(worker_height(&none, 30, true), 1);

        let rows = [short, long, same, none];
        assert_eq!(total_lines(&rows, 30, false), 4);
        assert_eq!(total_lines(&rows, 30, true), 3 + 5 + 2 + 1);
        assert_eq!(
            size::wanted_rows(total_lines(&rows, 30, true), true, Border::None),
            12
        );
    }

    #[test]
    fn draws_the_expanded_view() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('v'), &[]);
        assert!(a.expanded());
        let rows = [
            tasked(
                "alpha",
                "Allow git push to the remote branch now?",
                Some("fix login"),
            ),
            tasked("beta", "PR raised", None),
        ];
        assert_eq!(
            render_at(&mut a, &rows, 25, 6),
            [
                " ◐  alpha  5s            ",
                "    Allow git push to the",
                "    remote branch now?   ",
                "    fix login            ",
                " ◐  beta   5s            ",
                "    PR raised            ",
            ]
            .join("\n")
        );
    }

    #[test]
    fn clicks_on_any_line_pick_the_worker() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.opts.view = View::Expanded;
        let rows = [
            tasked("alpha", "one", Some("task a")),
            tasked("beta", "two", None),
        ];
        render_at(&mut a, &rows, 24, 6);
        assert_eq!(a.line_owner, [0, 0, 0, 1, 1]);
        assert_eq!(a.row_at(3, 2), Some(0));
        assert_eq!(a.row_at(3, 3), Some(1));
        assert_eq!(a.row_at(3, 4), Some(1));
        assert_eq!(a.row_at(3, 5), None);
        // j moves by worker, not by line.
        a.on_terminal_event(&press('j'), &rows);
        assert_eq!(a.selected.as_deref(), Some("block:beta"));
    }

    #[test]
    fn toggling_the_view_or_a_rewrap_resizes_once() {
        let rex = Fake::default();
        sized(&rex, 2);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.width = 24;
        let mut rows = vec![
            tasked("alpha", "short", None),
            tasked("beta", "short", None),
        ];
        a.note_rows(total_lines(&rows, a.width, a.expanded()));
        a.fit_layer();
        assert!(rex.params("session.resize_layer").is_empty());

        a.opts.view = View::Expanded;
        a.note_rows(total_lines(&rows, a.width, a.expanded()));
        a.fit_layer();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        sized(&rex, 4);
        a.note_rows(total_lines(&rows, a.width, a.expanded()));
        assert!(!a.fit.dirty);

        // A longer message wraps to two lines: one more resize.
        rows[0].msg = "a message that needs two lines".into();
        a.note_rows(total_lines(&rows, a.width, a.expanded()));
        assert!(a.fit.dirty);
        a.fit_layer();
        assert_eq!(rex.params("session.resize_layer").len(), 2);
    }

    #[test]
    fn errors_show_even_without_focus() {
        // A background refresh fails while a worker has focus.
        let rex = Fake::default();
        let mut a = app(&rex);
        a.error = Some("calling session.view: boom".into());
        let rows = [worker("alpha", "idle", false, Some(5), "hi")];
        let screen = render_at(&mut a, &rows, 40, 2);
        assert!(screen.contains("boom"), "{screen}");
        // And the height makes room for it.
        a.note_rows(1);
        assert_eq!(a.fit.want, 2);
    }

    #[test]
    fn a_tall_selected_worker_keeps_its_header_on_screen() {
        // A 5-line worker in a 3-line pane.
        let rex = Fake::default();
        let mut a = app(&rex);
        a.opts.view = View::Expanded;
        let rows = [
            tasked("alpha", "one", None),
            tasked("beta", &"word ".repeat(40), Some("task")),
        ];
        a.selected = Some("block:beta".into());
        let screen = render_at(&mut a, &rows, 24, 3);
        assert!(
            screen.lines().next().unwrap().starts_with(" ◐  beta"),
            "{screen}"
        );
    }

    #[test]
    fn panel_is_a_state_machine() {
        let mut opts = Options::default();
        let mut p = Panel::new(opts);
        assert_eq!(p.key(KeyCode::Enter, &mut opts), PanelAction::Stay);
        assert_eq!(opts.border, Border::Rounded);
        p.key(KeyCode::Char('j'), &mut opts);
        assert_eq!(p.cursor, 1);
        p.key(KeyCode::Down, &mut opts);
        p.key(KeyCode::Down, &mut opts);
        p.key(KeyCode::Down, &mut opts);
        assert_eq!(p.cursor, 3, "stops at the last option");
        p.key(KeyCode::Up, &mut opts);
        p.key(KeyCode::Up, &mut opts);
        p.key(KeyCode::Char(' '), &mut opts);
        assert_eq!(opts.view, View::Expanded);
        p.key(KeyCode::Left, &mut opts);
        assert_eq!(opts.view, View::Compact);
        // Back where it started: only the border changed.
        assert_eq!(p.changed(opts), [Key::Border]);
        p.key(KeyCode::Up, &mut opts);
        p.key(KeyCode::Right, &mut opts);
        assert!(p.changed(opts).is_empty());
        p.click(1, &mut opts);
        assert_eq!((p.cursor, opts.view), (1, View::Expanded));
        p.click(9, &mut opts);
        assert_eq!(
            opts.view,
            View::Expanded,
            "a click past the options does nothing"
        );
        assert_eq!(p.key(KeyCode::Esc, &mut opts), PanelAction::Close);
        assert_eq!(p.key(KeyCode::Char('o'), &mut opts), PanelAction::Close);
    }

    #[test]
    fn draws_the_options_panel() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        assert!(a.panel.is_some());
        assert_eq!(
            render_at(&mut a, &[], 32, 6),
            [
                "Options                         ",
                "›border  none                   ",
                " view    compact                ",
                " watch   true                   ",
                " notify  none                   ",
                "⏎ change · esc save and close   ",
            ]
            .join("\n")
        );
        // q doesn't quit from the panel; Esc closes it.
        assert!(!a.on_terminal_event(&press('q'), &[]));
        a.on_terminal_event(&key(KeyCode::Esc), &[]);
        assert!(a.panel.is_none());
    }

    #[test]
    fn draws_a_rounded_border_in_both_views() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.opts.border = Border::Rounded;
        a.focused = true;
        let rows = [tasked("alpha", "Running tests", Some("fix login"))];
        assert_eq!(
            render_at(&mut a, &rows, 30, 3),
            [
                "╭ workers ───────────────────╮",
                "│›◐  alpha  5s               │",
                "╰⏎ v o l r q─────────────────╯",
            ]
            .join("\n")
        );
        a.opts.view = View::Expanded;
        assert_eq!(
            render_at(&mut a, &rows, 30, 5),
            [
                "╭ workers ───────────────────╮",
                "│›◐  alpha  5s               │",
                "│    Running tests           │",
                "│    fix login               │",
                "╰⏎ v o l r q─────────────────╯",
            ]
            .join("\n")
        );
    }

    #[test]
    fn sizes_for_the_panel_and_both_borders() {
        let n = Border::None;
        let r = Border::Rounded;
        // The panel: heading, four options, hints; no separate footer.
        assert_eq!(size::wanted_rows(PANEL_LINES, false, n), 6);
        assert_eq!(size::wanted_rows(PANEL_LINES, false, r), 8);
        let rex = Fake::default();
        let mut a = app(&rex);
        a.focused = true;
        a.panel = Some(Panel::new(a.opts));
        assert!(!a.footer_shown());
        a.note_rows(PANEL_LINES);
        assert_eq!(a.fit.want, 6);
    }

    #[test]
    fn a_border_change_in_the_panel_resizes_once_and_saves() {
        let rex = Fake::default();
        sized(&rex, 6);
        let dir = own_dir();
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.config_path = Some(dir.join("config.toml"));
        a.on_terminal_event(&press('o'), &[]);
        a.note_rows(PANEL_LINES);
        a.fit_layer();
        assert!(
            rex.params("session.resize_layer").is_empty(),
            "6 rows fit the panel"
        );
        a.on_terminal_event(&key(KeyCode::Enter), &[]);
        assert_eq!(a.opts.border, Border::Rounded);
        a.note_rows(PANEL_LINES);
        a.fit_layer();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        sized(&rex, 8);
        a.note_rows(PANEL_LINES);
        assert!(!a.fit.dirty, "no second resize once it fits");

        a.on_terminal_event(&press('o'), &[]);
        assert!(a.panel.is_none());
        assert_eq!(a.shown_error(), None);
        let text = std::fs::read_to_string(dir.join("config.toml")).unwrap();
        assert_eq!(text, "border = \"rounded\"\n");
    }

    #[test]
    fn the_view_option_sets_the_current_view_too() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        a.on_terminal_event(&key(KeyCode::Down), &[]);
        a.on_terminal_event(&key(KeyCode::Enter), &[]);
        assert!(a.expanded());
        // With nowhere to save, closing reports it.
        a.on_terminal_event(&key(KeyCode::Esc), &[]);
        assert!(a.shown_error().unwrap().contains("no config directory"));
    }

    #[test]
    fn cycling_the_view_away_and_back_keeps_the_current_view() {
        // Compact -> expanded -> compact in the panel.
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        a.on_terminal_event(&key(KeyCode::Down), &[]);
        a.on_terminal_event(&key(KeyCode::Enter), &[]);
        assert!(a.expanded());
        a.on_terminal_event(&key(KeyCode::Left), &[]);
        assert_eq!(a.opts.view, View::Compact);
        assert!(!a.expanded());
    }

    #[test]
    fn the_borderless_footer_uses_the_full_width() {
        // The footer must not be cut two columns short.
        let rex = Fake::default();
        let mut a = app(&rex);
        a.focused = true;
        let screen = render_at(&mut a, &[], 45, 1);
        assert_eq!(screen, FOOTER);
    }

    #[test]
    fn an_error_clears_on_the_next_refresh_or_action_that_works() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [worker("alpha", "idle", false, Some(5), "hi")];
        let blocks = Needs {
            blocks: true,
            view: false,
        };
        rex.fail("session.list_blocks");
        a.sync(blocks);
        assert!(render_at(&mut a, &rows, 40, 2).contains("boom"));
        // A pass with nothing to fetch keeps it.
        a.sync(Needs::default());
        assert!(a.error.is_some());
        rex.heal();
        a.sync(blocks);
        assert_eq!(a.error, None);
        assert!(!render_at(&mut a, &rows, 40, 2).contains("boom"));
        a.note_rows(1);
        assert_eq!(a.fit.want, 1, "the footer row goes too");

        // One failure in a pass is kept even when the rest of it works.
        rex.fail("session.view");
        a.sync(Needs {
            blocks: true,
            view: true,
        });
        assert!(a.error.as_deref().unwrap().contains("session.view"));
        // A failed action shows; the same action working clears it.
        rex.heal();
        rex.fail("session.focus_block");
        a.focus_lead();
        assert!(a.error.is_some());
        rex.heal();
        a.focus_lead();
        assert_eq!(a.error, None);

        // A config file problem stays until a key press.
        a.config_error = Some("bad config".into());
        a.sync(blocks);
        assert!(render_at(&mut a, &rows, 40, 2).contains("bad config"));
        a.on_terminal_event(&press('j'), &rows);
        assert_eq!(a.shown_error(), None);
    }

    #[test]
    fn says_once_that_a_watcher_could_not_be_started() {
        let dir = crate::lock::temp_dir("tui-watcher");
        let rex = Fake::default();
        let mut a = starting(&rex, &dir);
        let failed = || Err(anyhow::anyhow!("couldn't start the watcher"));
        watch::note(&a.pin, &failed());
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::Term(TermEvent::FocusGained)).unwrap();
        send_later(&tx, Duration::from_millis(300), Msg::Rex(None));
        let mut t = Terminal::new(TestBackend::new(60, 4)).unwrap();
        a.run(&mut t, &rx).unwrap_err();
        assert!(screen(&t).contains("couldn't start the watcher"));
        a.on_terminal_event(&press('j'), &[]);
        a.check_watcher();
        assert_eq!(a.shown_error(), None);

        // The line goes when a watcher starts.
        a.watch_seen = UNIX_EPOCH;
        a.check_watcher();
        assert!(a.shown_error().is_some());
        watch::note(&a.pin, &Ok(true));
        a.check_watcher();
        assert_eq!(a.shown_error(), None);
    }

    #[test]
    fn a_new_roster_shows_the_note_of_the_open_that_started_it_and_no_older_one() {
        let rex = Fake::default();
        for (age, shown) in [(1, Some("no")), (30, None)] {
            let s = settings();
            watch::note(&s.pin, &Err(anyhow::anyhow!("no")));
            let left = SystemTime::now() - Duration::from_secs(age);
            let note = s.pin.with_extension("watcher");
            let note = std::fs::File::options().write(true).open(note).unwrap();
            note.set_modified(left).unwrap();
            let (tx, _rx) = mpsc::channel();
            let mut a = App::new(&rex, &[], tx, "l".into(), "s".into(), None, s);
            a.check_watcher();
            assert_eq!(a.shown_error(), shown, "{age} s old");
        }
    }

    #[test]
    fn retries_the_fit_until_the_pane_is_drawn() {
        let rex = Fake::default();
        sized(&rex, 1);
        let undrawn = json!({"rows": 24, "columns": 80, "desired": []});
        rex.on("block:roster size", undrawn.clone());
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_if_due();
        assert!(rex.params("session.resize_layer").is_empty());
        assert!(a.fit.retry_at.is_some(), "a retry is scheduled");
        // Not due yet: nothing happens.
        a.fit_if_due();
        assert_eq!(a.fit.retries, 1);

        // A client draws the pane, and no Resize ever arrives.
        rex.on(
            "block:roster size",
            json!({"rows": 1, "desired": [{"rows": 1}]}),
        );
        a.fit.retry_at = Some(Instant::now());
        a.fit_if_due();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        assert_eq!((a.fit.retries, a.fit.retry_at), (0, None));

        // A pane that is never drawn: the retries stop within the budget.
        rex.on("block:roster size", undrawn);
        a.note_rows(5);
        let mut fits = 0;
        while a.fit.dirty || a.fit.retry_at.is_some() {
            a.fit.retry_at = a.fit.retry_at.map(|_| Instant::now());
            a.fit_if_due();
            fits += 1;
            assert!(fits < 100, "never stops");
        }
        let budget = (0..).map_while(size::retry_delay).count();
        assert_eq!(fits, budget + 1);
    }

    #[test]
    fn the_shown_marker_is_apart_from_the_label_at_every_width() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [
            worker("beta-deps", "working", true, Some(5), "hi"),
            worker("gamma", "idle", false, Some(5), "hi"),
        ];
        for width in 4..40 {
            let screen = render_at(&mut a, &rows, width, 2);
            let shown = screen.lines().next().unwrap();
            let hidden = screen.lines().nth(1).unwrap();
            let after = |l: &str| l.chars().nth(3);
            assert_eq!(shown.chars().nth(2), Some('▸'), "{width}: {shown}");
            assert_eq!(after(shown), Some(' '), "{width}: {shown}");
            assert_eq!(after(hidden), Some(' '), "{width}: {hidden}");
            if width > 4 {
                // Both labels start in the same column.
                assert_eq!(shown.find('b').map(|i| shown[..i].chars().count()), Some(4));
                assert_eq!(
                    hidden.find('g').map(|i| hidden[..i].chars().count()),
                    Some(4)
                );
            }
        }
    }

    #[test]
    fn v_and_the_panel_share_one_view() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('v'), &[]);
        assert_eq!(a.opts.view, View::Expanded);
        // The panel shows the view in use, and closing it unchanged saves
        // nothing (with nowhere to save, a save would be an error).
        a.on_terminal_event(&press('o'), &[]);
        assert!(render_at(&mut a, &[], 32, 4).contains("view    expanded"));
        a.on_terminal_event(&key(KeyCode::Esc), &[]);
        assert_eq!(a.shown_error(), None);
        assert!(a.expanded());
        a.on_terminal_event(&press('v'), &[]);
        assert!(!a.expanded());
    }

    #[test]
    fn a_view_change_fetches_the_view_once_per_pass() {
        let rex = Fake::default();
        sized(&rex, 1);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        // A resize echo and a view event in the same pass.
        a.on_terminal_event(&TermEvent::Resize(40, 1), &[]);
        a.sync(Needs {
            blocks: true,
            view: true,
        });
        a.fit_if_due();
        assert_eq!(rex.params("session.view").len(), 1);
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // The view isn't kept past the pass.
        assert!(a.view.is_none());
        a.fit.dirty = true;
        a.fit_if_due();
        assert_eq!(rex.params("session.view").len(), 2);
    }

    #[test]
    fn a_double_click_follows_the_worker_not_the_row() {
        let rex = Fake::default();
        let mut a = app(&rex);
        hold(&mut a, &["block:1", "block:2"]);
        let one = row("block:1", "a", "idle", false);
        let two = row("block:2", "b", "idle", false);
        let click = TermEvent::Mouse(ratatui::crossterm::event::MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 5,
            row: 1,
            modifiers: KeyModifiers::NONE,
        });
        let rows = [one.clone(), two.clone()];
        render(&mut a, &rows);
        a.on_terminal_event(&click, &rows);
        // The rows swap places before the second click on the same line.
        let swapped = [two, one];
        render(&mut a, &swapped);
        a.on_terminal_event(&click, &swapped);
        assert!(rex.methods().is_empty(), "{:?}", rex.methods());
        assert_eq!(a.selected.as_deref(), Some("block:1"));
        // A second click on block:1 is the double-click.
        a.on_terminal_event(&click, &swapped);
        assert_eq!(rex.params("session.move_block")[0]["block_id"], "block:1");
    }

    #[test]
    fn restoring_input_turns_off_mouse_capture_and_focus_reports() {
        // The panic hook and the normal exit both use this.
        let mut out = Vec::new();
        restore_input(&mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("\x1b[?1004l"), "focus reports: {out:?}");
        assert!(out.contains("\x1b[?1000l"), "mouse capture: {out:?}");
    }

    #[test]
    fn a_failed_save_survives_the_refresh_that_closing_the_panel_causes() {
        // The panel closes, the layer resizes, and the view event's refresh
        // must not wipe the save error before it is drawn.
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        a.on_terminal_event(&key(KeyCode::Enter), &[]);
        a.on_terminal_event(&key(KeyCode::Esc), &[]);
        a.sync(Needs {
            blocks: true,
            view: true,
        });
        let screen = render_at(&mut a, &[], 45, 1);
        assert!(screen.contains("no config directory"), "{screen}");
    }

    #[test]
    fn a_resize_after_the_retries_ran_out_gets_new_ones() {
        // No client for 5 s, then one attaches and its first
        // Resize lands before the pane reports a drawn size.
        let rex = Fake::default();
        sized(&rex, 1);
        rex.on(
            "block:roster size",
            json!({"rows": 24, "columns": 80, "desired": []}),
        );
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        while a.fit.dirty || a.fit.retry_at.is_some() {
            a.fit.retry_at = a.fit.retry_at.map(|_| Instant::now());
            a.fit_if_due();
        }
        a.on_terminal_event(&TermEvent::Resize(48, 5), &[]);
        a.fit_if_due();
        assert!(a.fit.retry_at.is_some(), "the resize's fit is retried");
    }

    fn mouse(kind: MouseEventKind, column: u16, row: u16) -> TermEvent {
        TermEvent::Mouse(ratatui::crossterm::event::MouseEvent {
            kind,
            column,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    fn left_click(column: u16, row: u16) -> TermEvent {
        mouse(MouseEventKind::Down(MouseButton::Left), column, row)
    }

    #[test]
    fn ctrl_c_quits_even_from_the_panel() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let ctrl = |c| TermEvent::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
        assert!(a.on_terminal_event(&ctrl('c'), &[]));
        // Without Ctrl, c is an unbound key.
        assert!(!a.on_terminal_event(&press('c'), &[]));

        a.on_terminal_event(&press('o'), &[]);
        a.on_terminal_event(&key(KeyCode::Enter), &[]);
        assert!(a.on_terminal_event(&ctrl('c'), &[]));
        // The panel is left open: nothing is saved on the way out.
        assert!(a.panel.is_some());
        assert_eq!(a.config_error, None);

        // Ctrl+Shift+C quits too.
        let shifted = KeyEvent::new(
            KeyCode::Char('C'),
            KeyModifiers::CONTROL | KeyModifiers::SHIFT,
        );
        assert!(a.on_terminal_event(&TermEvent::Key(shifted), &[]));

        // Any other Ctrl, Super, Hyper or Meta chord does nothing, in the list
        // or the panel, though like any key press it clears the errors.
        let mut a = app(&rex);
        let rows = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "idle", false),
        ];
        let chords = [
            KeyModifiers::CONTROL,
            KeyModifiers::SUPER,
            KeyModifiers::HYPER,
            KeyModifiers::META,
        ];
        let with = |m, c| TermEvent::Key(KeyEvent::new(KeyCode::Char(c), m));
        a.error = Some("boom".into());
        for m in chords {
            for c in ['j', 'l', 'q', 'o', 'v'] {
                assert!(!a.on_terminal_event(&with(m, c), &rows), "{m:?} {c}");
            }
        }
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::CONTROL);
        assert!(!a.on_terminal_event(&TermEvent::Key(enter), &rows));
        assert_eq!(a.error, None);
        assert_eq!(a.selected, None);
        assert_eq!(a.opts, Options::default());
        assert!(a.panel.is_none());
        assert!(rex.methods().is_empty());

        a.on_terminal_event(&press('o'), &rows);
        a.on_terminal_event(&ctrl('j'), &rows);
        a.on_terminal_event(&with(KeyModifiers::SUPER, 'j'), &rows);
        assert_eq!(a.panel.as_ref().map(|p| p.cursor), Some(0));

        // Alt still acts as the bare key: a quick Esc then a key arrives as
        // Alt+key over a slow link, and must not be lost.
        let mut a = app(&rex);
        a.on_terminal_event(&with(KeyModifiers::ALT, 'o'), &rows);
        assert!(a.panel.is_some());
    }

    #[test]
    fn a_key_release_does_nothing_and_an_unbound_key_only_clears_errors() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [row("block:1", "a", "idle", false)];
        a.error = Some("boom".into());
        a.config_error = Some("bad config".into());
        a.pin_error = Some("pin".into());
        let release = KeyEvent::new_with_kind(
            KeyCode::Char('q'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        );
        assert!(!a.on_terminal_event(&TermEvent::Key(release), &rows));
        assert_eq!(a.error.as_deref(), Some("boom"), "a release isn't a press");

        assert!(!a.on_terminal_event(&press('x'), &rows));
        assert_eq!((a.error, a.config_error, a.pin_error), (None, None, None));
        assert_eq!(a.selected, None);
        assert_eq!(a.opts, Options::default());
        assert!(a.panel.is_none());
        assert!(rex.methods().is_empty());
    }

    #[test]
    fn enter_with_no_workers_does_nothing() {
        let rex = Fake::default();
        let mut a = app(&rex);
        assert!(!a.on_terminal_event(&key(KeyCode::Enter), &[]));
        assert!(rex.methods().is_empty());
    }

    #[test]
    fn a_click_in_the_panel_cycles_the_option_under_it() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [row("block:1", "a", "idle", false)];
        // Draw the list first, so a click that reached it would pick block:1.
        render_at(&mut a, &rows, 32, 6);
        a.on_terminal_event(&press('o'), &rows);
        render_at(&mut a, &rows, 32, 6);
        // Line 2 is the second option, view.
        a.on_terminal_event(&left_click(3, 2), &rows);
        assert_eq!(a.opts.view, View::Expanded);
        assert_eq!(a.panel.as_ref().unwrap().cursor, 1);
        // The heading and the hint line below the options do nothing.
        let before = a.opts;
        a.on_terminal_event(&left_click(3, 0), &rows);
        a.on_terminal_event(&left_click(3, 5), &rows);
        // Nor does a click just past the panel's right edge.
        a.on_terminal_event(&left_click(32, 2), &rows);
        assert_eq!(a.opts, before);
        assert_eq!(a.panel.as_ref().unwrap().cursor, 1);
        // While the panel is open a click never picks a worker.
        assert_eq!(a.selected, None);
        assert!(a.last_click.is_none());
        assert!(rex.methods().is_empty());
    }

    #[test]
    fn a_click_below_the_options_a_short_panel_shows_does_nothing() {
        // Rounded, 5 rows: the panel shows only border and view, on lines 2-3.
        let rex = Fake::default();
        let mut a = app(&rex);
        a.opts.border = Border::Rounded;
        a.on_terminal_event(&press('o'), &[]);
        render_at(&mut a, &[], 32, 5);
        let before = a.opts;
        // The bottom border sits where the hidden watch option would be.
        a.on_terminal_event(&left_click(3, 4), &[]);
        assert_eq!(a.opts, before);
        assert_eq!(a.panel.as_ref().unwrap().cursor, 0);
        // The last line it does show still works.
        a.on_terminal_event(&left_click(3, 3), &[]);
        assert_eq!(a.opts.view, View::Expanded);
    }

    #[test]
    fn a_click_before_the_reopened_panel_is_drawn_does_nothing() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        render_at(&mut a, &[], 32, 6);
        a.on_terminal_event(&key(KeyCode::Esc), &[]);
        // The layout changes, then 'o' and a click arrive in one batch,
        // with no draw in between.
        a.opts.border = Border::Rounded;
        a.on_terminal_event(&press('o'), &[]);
        let before = a.opts;
        a.on_terminal_event(&left_click(3, 2), &[]);
        assert_eq!(a.opts, before);
        assert_eq!(a.panel.as_ref().unwrap().cursor, 0);
        // Once drawn, clicks land on the new option lines.
        render_at(&mut a, &[], 32, 6);
        a.on_terminal_event(&left_click(3, 3), &[]);
        assert_eq!(a.opts.view, View::Expanded);
    }

    #[test]
    fn a_click_after_a_panel_click_changes_the_border_waits_for_the_draw() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        render_at(&mut a, &[], 32, 6);
        // One batch: a click on border shifts the option lines down a row,
        // then a click meant for the old view line.
        a.on_terminal_event(&left_click(3, 1), &[]);
        assert_eq!(a.opts.border, Border::Rounded);
        let before = a.opts;
        a.on_terminal_event(&left_click(3, 3), &[]);
        assert_eq!(a.opts, before);
        render_at(&mut a, &[], 32, 7);
        a.on_terminal_event(&left_click(3, 3), &[]);
        assert_eq!(a.opts.view, View::Expanded);
    }

    #[test]
    fn a_click_after_a_panel_key_changes_the_border_waits_for_the_draw() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        render_at(&mut a, &[], 32, 6);
        a.on_terminal_event(&key(KeyCode::Enter), &[]);
        assert_eq!(a.opts.border, Border::Rounded);
        let before = a.opts;
        a.on_terminal_event(&left_click(3, 2), &[]);
        assert_eq!(a.opts, before);
    }

    #[test]
    fn a_double_click_on_an_option_that_keeps_the_layout_cycles_it_twice() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        render_at(&mut a, &[], 32, 6);
        // Both clicks on the view line arrive in one batch.
        a.on_terminal_event(&left_click(3, 2), &[]);
        a.on_terminal_event(&left_click(3, 2), &[]);
        assert_eq!(a.opts.view, View::Compact, "cycled there and back");
    }

    #[test]
    fn a_click_after_closing_a_panel_that_changed_the_view_waits_for_the_draw() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "idle", false),
        ];
        render(&mut a, &rows);
        a.on_terminal_event(&press('o'), &rows);
        render(&mut a, &rows);
        a.on_terminal_event(&key(KeyCode::Down), &rows);
        a.on_terminal_event(&key(KeyCode::Enter), &rows);
        assert_eq!(a.opts.view, View::Expanded);
        // One batch: close, then a click on the compact list's second line.
        a.on_terminal_event(&key(KeyCode::Esc), &rows);
        a.on_terminal_event(&left_click(5, 1), &rows);
        assert_eq!((a.selected.as_ref(), a.last_click.as_ref()), (None, None));
    }

    #[test]
    fn a_click_after_v_waits_for_the_draw() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "idle", false),
        ];
        render(&mut a, &rows);
        a.on_terminal_event(&press('v'), &rows);
        a.on_terminal_event(&left_click(5, 1), &rows);
        assert_eq!((a.selected.as_ref(), a.last_click.as_ref()), (None, None));
        render(&mut a, &rows);
        a.on_terminal_event(&left_click(5, 0), &rows);
        assert_eq!(a.selected.as_deref(), Some("block:1"));
    }

    #[test]
    fn a_click_after_a_resize_waits_for_the_draw() {
        let rex = Fake::default();
        let mut a = app(&rex);
        a.on_terminal_event(&press('o'), &[]);
        render_at(&mut a, &[], 32, 6);
        // Shrunk to 3 rows: the notify line at row 4 is gone.
        a.on_terminal_event(&TermEvent::Resize(32, 3), &[]);
        let before = a.opts;
        a.on_terminal_event(&left_click(3, 4), &[]);
        assert_eq!(a.opts, before);

        // The worker list too.
        let mut a = app(&rex);
        let rows = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "idle", false),
        ];
        render(&mut a, &rows);
        a.on_terminal_event(&TermEvent::Resize(52, 1), &rows);
        a.on_terminal_event(&left_click(5, 1), &rows);
        assert_eq!(a.selected, None);
    }

    /// An app whose roster has just started, so it isn't done yet.
    fn starting<'a>(rex: &'a Fake, dir: &Path) -> App<'a> {
        let mut a = app(rex);
        a.model = Model::new("block:lead".into(), Some("block:me".into()), now());
        a.pin = dir.join("pin");
        a
    }

    /// Run the loop on `rx` in a 40x4 test terminal; the screen it left.
    /// A watchdog ends the stream after 10 s, so a loop that no longer
    /// quits fails instead of hanging.
    fn run_loop(a: &mut App, tx: &Sender<Msg>, rx: &Receiver<Msg>) -> (Result<()>, String) {
        send_later(tx, Duration::from_secs(10), Msg::Rex(None));
        let mut t = Terminal::new(TestBackend::new(40, 4)).unwrap();
        let res = a.run(&mut t, rx);
        (res, screen(&t))
    }

    /// Send `msg` on `tx` after `after`, from another thread.
    fn send_later(tx: &Sender<Msg>, after: Duration, msg: Msg) {
        let tx = tx.clone();
        std::thread::spawn(move || {
            std::thread::sleep(after);
            let _ = tx.send(msg);
        });
    }

    fn settings() -> Settings {
        Settings {
            opts: Options::default(),
            path: None,
            error: None,
            pin: own_dir().join("pin"),
            sources: Vec::new(),
        }
    }

    /// A flag an `Undo` sets when it runs.
    fn undo_flag() -> (std::rc::Rc<std::cell::Cell<bool>>, Undo) {
        let flag = std::rc::Rc::new(std::cell::Cell::new(false));
        let set = flag.clone();
        (flag, Box::new(move || set.set(true)))
    }

    #[test]
    fn setup_subscribes_lists_takes_the_terminal_then_gives_it_all_back() {
        let rex = Fake::default();
        rex.on("session.list_blocks", json!({"blocks": []}));
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
        let note = |what: &str| {
            let log = log.clone();
            let what = what.to_owned();
            move || log.borrow_mut().push(what.clone())
        };
        let listed = note("list");
        rex.on_call("session.list_blocks", move |_| listed());
        let left = note("leave");
        rex.on_call("session.set_block_label", move |_| left());
        let (subscribed, stop) = (note("events"), note("stop"));
        let events = |session: &str, _tx| -> Result<Undo> {
            assert_eq!(session, "s");
            subscribed();
            Ok(Box::new(stop))
        };
        let (taken, restore) = (note("terminal"), note("restore"));
        let terminal = |tx: Sender<Msg>| -> (Terminal<TestBackend>, Undo, Undo) {
            taken();
            // The first thing typed: quit. The watchdog fails a loop that
            // no longer quits, as in run_loop.
            tx.send(Msg::Term(press('q'))).unwrap();
            send_later(&tx, Duration::from_secs(10), Msg::Rex(None));
            let t = Terminal::new(TestBackend::new(40, 4)).unwrap();
            (t, Box::new(restore), Box::new(|| {}))
        };
        let me = Some("block:me".to_owned());
        run_in(
            &rex,
            events,
            terminal,
            "block:lead".into(),
            "s".into(),
            me,
            settings(),
        )
        .unwrap();
        assert_eq!(
            *log.borrow(),
            ["events", "list", "terminal", "leave", "restore", "stop"]
        );
        // After the listing, the view for workers minimized before the roster
        // started.
        assert_eq!(rex.methods()[..2], ["session.list_blocks", "session.view"]);
    }

    type Log = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

    /// What logs `what` to `log` when called.
    fn note(log: &Log, what: &str) -> impl Fn() + 'static {
        let (log, what) = (log.clone(), what.to_owned());
        move || log.borrow_mut().push(what.clone())
    }

    /// Run `run_in` with `rex`, logging the steps that hand things back.
    /// The terminal starter panics when `terminal_panics`; l then q are
    /// typed. The panic's message, if it panicked.
    fn run_logged(rex: &Fake, log: &Log, terminal_panics: bool) -> Option<String> {
        rex.on("session.list_blocks", json!({"blocks": []}));
        let stop = note(log, "stop");
        let events = |_: &str, _tx| -> Result<Undo> { Ok(Box::new(stop)) };
        let (restore, after_panic) = (note(log, "restore"), note(log, "after panic"));
        let terminal = |tx: Sender<Msg>| -> (Terminal<TestBackend>, Undo, Undo) {
            assert!(!terminal_panics, "no tty");
            tx.send(Msg::Term(press('l'))).unwrap();
            tx.send(Msg::Term(press('q'))).unwrap();
            send_later(&tx, Duration::from_secs(10), Msg::Rex(None));
            let t = Terminal::new(TestBackend::new(40, 4)).unwrap();
            (t, Box::new(restore), Box::new(after_panic))
        };
        let me = Some("block:me".to_owned());
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_in(
                rex,
                events,
                terminal,
                "block:lead".into(),
                "s".into(),
                me,
                settings(),
            )
        }));
        res.err().map(|p| {
            p.downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default()
        })
    }

    #[test]
    fn a_panic_after_setup_still_leaves_restores_and_stops_the_events() {
        // In the first sync, right after the terminal is taken.
        let rex = Fake::default();
        let log = Log::default();
        let left = note(&log, "leave");
        rex.on_call("session.set_block_label", move |_| left());
        rex.on_call("session.view", |_| panic!("boom"));
        assert_eq!(run_logged(&rex, &log, false).as_deref(), Some("boom"));
        // The panic hook already gave the terminal back; only the rest runs.
        assert_eq!(*log.borrow(), ["leave", "after panic", "stop"]);

        // Inside the loop: l focuses the lead.
        let rex = Fake::default();
        let log = Log::default();
        let left = note(&log, "leave");
        rex.on_call("session.set_block_label", move |_| left());
        rex.on_call("session.focus_block", |_| panic!("in the loop"));
        assert_eq!(
            run_logged(&rex, &log, false).as_deref(),
            Some("in the loop")
        );
        assert_eq!(*log.borrow(), ["leave", "after panic", "stop"]);
    }

    #[test]
    fn a_panic_in_leaving_still_restores_and_stops_and_the_first_panic_wins() {
        let rex = Fake::default();
        let log = Log::default();
        let left = note(&log, "leave");
        rex.on_call("session.set_block_label", move |_| {
            left();
            panic!("leaving");
        });
        assert_eq!(run_logged(&rex, &log, false).as_deref(), Some("leaving"));
        assert_eq!(*log.borrow(), ["leave", "after panic", "stop"]);

        // Leaving panics too after the loop did: the loop's panic goes on.
        let rex = Fake::default();
        let log = Log::default();
        let left = note(&log, "leave");
        rex.on_call("session.set_block_label", move |_| {
            left();
            panic!("leaving");
        });
        rex.on_call("session.view", |_| panic!("boom"));
        assert_eq!(run_logged(&rex, &log, false).as_deref(), Some("boom"));
        assert_eq!(*log.borrow(), ["leave", "after panic", "stop"]);
    }

    #[test]
    fn a_panic_taking_the_terminal_still_leaves_and_stops_the_events() {
        let rex = Fake::default();
        let log = Log::default();
        let left = note(&log, "leave");
        rex.on_call("session.set_block_label", move |_| left());
        assert_eq!(run_logged(&rex, &log, true).as_deref(), Some("no tty"));
        assert_eq!(*log.borrow(), ["leave", "stop"]);
    }

    #[test]
    fn setup_stops_the_events_and_leaves_the_terminal_when_the_first_listing_fails() {
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        let (stopped, stop) = undo_flag();
        let taken = std::cell::Cell::new(false);
        let terminal = |_tx| -> (Terminal<TestBackend>, Undo, Undo) {
            taken.set(true);
            (
                Terminal::new(TestBackend::new(40, 4)).unwrap(),
                Box::new(|| {}),
                Box::new(|| {}),
            )
        };
        let err = run_in(
            &rex,
            |_: &str, _| Ok(stop),
            terminal,
            "block:lead".into(),
            "s".into(),
            None,
            settings(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("session.list_blocks"),
            "{err:#}"
        );
        assert!(stopped.get());
        assert!(!taken.get());
    }

    /// Run `run_in` as `block:me` with `settings`, for a roster whose first
    /// listing fails: the terminal is never taken.
    fn run_unstarted(rex: &Fake, settings: Settings) -> std::thread::Result<Result<()>> {
        let terminal = |_tx| -> (Terminal<TestBackend>, Undo, Undo) {
            unreachable!("the terminal is not taken")
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_in(
                rex,
                |_: &str, _| Ok(Box::new(|| {})),
                terminal,
                "block:lead".into(),
                "s".into(),
                Some("block:me".into()),
                settings,
            )
        }))
    }

    /// Settings whose pin holds the lead's label, as spawn leaves it.
    fn pinned() -> Settings {
        let s = settings();
        pin::write(&s.pin, "lead name").unwrap();
        s
    }

    #[test]
    fn a_roster_whose_first_listing_fails_gives_up_its_label_and_keeps_the_pin() {
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        let s = pinned();
        let pin = s.pin.clone();
        let err = run_unstarted(&rex, s).unwrap().unwrap_err();
        assert!(
            format!("{err:#}").contains("session.list_blocks"),
            "{err:#}"
        );
        assert_eq!(
            rex.params("session.set_block_label"),
            [json!({"session_id": "s", "block_id": "block:me", "label": LEAVING_LABEL})]
        );
        // A worker the spawn started may be running: its label stays pinned.
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));

        // The listing panics.
        let rex = Fake::default();
        rex.on_call("session.list_blocks", |_| panic!("boom"));
        let s = pinned();
        let pin = s.pin.clone();
        let panic = run_unstarted(&rex, s).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"boom"));
        assert_eq!(rex.params("session.set_block_label").len(), 1);
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn a_failed_leave_does_not_hide_why_the_first_listing_failed() {
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        rex.on_call("session.set_block_label", |_| panic!("leaving"));
        let err = run_unstarted(&rex, pinned()).unwrap().unwrap_err();
        assert!(
            format!("{err:#}").contains("session.list_blocks"),
            "{err:#}"
        );
        assert_eq!(rex.params("session.set_block_label").len(), 1);
    }

    #[test]
    fn a_held_open_lock_does_not_keep_an_unstarted_roster_from_exiting() {
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        let s = pinned();
        let pin = s.pin.clone();
        let _held = Lock::acquire(&launch::open_lock(&pin)).unwrap();
        let err = run_unstarted(&rex, s).unwrap().unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("couldn't take the open lock to leave")
                && err.contains("session.list_blocks"),
            "{err}"
        );
        assert!(rex.params("session.set_block_label").is_empty());
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn a_roster_whose_events_cannot_start_gives_up_its_label() {
        let rex = Fake::default();
        let s = pinned();
        let pin = s.pin.clone();
        let terminal = |_tx| -> (Terminal<TestBackend>, Undo, Undo) {
            unreachable!("the terminal is not taken")
        };
        let err = run_in(
            &rex,
            |_: &str, _| Err(anyhow::anyhow!("no rex")),
            terminal,
            "block:lead".into(),
            "s".into(),
            Some("block:me".into()),
            s,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "no rex");
        assert_eq!(rex.methods(), ["session.set_block_label"]);
        assert_eq!(pin::read(&pin).as_deref(), Some("lead name"));
    }

    #[test]
    fn setup_fails_before_listing_when_the_event_stream_cannot_start() {
        let rex = Fake::default();
        let taken = std::cell::Cell::new(false);
        let terminal = |_tx| -> (Terminal<TestBackend>, Undo, Undo) {
            taken.set(true);
            (
                Terminal::new(TestBackend::new(40, 4)).unwrap(),
                Box::new(|| {}),
                Box::new(|| {}),
            )
        };
        let err = run_in(
            &rex,
            |_: &str, _| Err(anyhow::anyhow!("no rex")),
            terminal,
            "block:lead".into(),
            "s".into(),
            None,
            settings(),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "no rex");
        assert!(rex.methods().is_empty());
        assert!(!taken.get());
    }

    #[test]
    fn the_loop_exits_without_drawing_once_the_roster_is_done() {
        let rex = Fake::default();
        rex.on("session.list_blocks", json!({"blocks": []}));
        let dir = crate::lock::temp_dir("tui-run-done");
        let mut a = app(&rex);
        a.pin = dir.join("pin");
        let (tx, rx) = mpsc::channel();
        let (res, screen) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        // The model said done; the listing confirmed it.
        assert_eq!(rex.methods(), ["session.list_blocks"]);
        assert!(screen.trim().is_empty(), "{screen}");
    }

    #[test]
    fn q_quits_the_loop_after_a_draw() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-run-q");
        let mut a = starting(&rex, &dir);
        a.focused = true;
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::Term(press('q'))).unwrap();
        let (res, screen) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        assert!(screen.contains(FOOTER_SHORT), "{screen}");
        // The first pass fits the layer; nothing else reached rex.
        assert_eq!(rex.methods(), ["session.view"]);
    }

    #[test]
    fn ctrl_c_quits_the_loop_from_the_options_panel() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-run-panel");
        let mut a = starting(&rex, &dir);
        a.panel = Some(Panel::new(a.opts));
        let (tx, rx) = mpsc::channel();
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        tx.send(Msg::Term(TermEvent::Key(ctrl_c))).unwrap();
        let (res, screen) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        assert!(screen.starts_with("Options"), "{screen}");
    }

    #[test]
    fn the_loop_fails_when_the_rex_event_stream_ends_or_its_channel_closes() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-run-end");
        let mut a = starting(&rex, &dir);
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::Rex(None)).unwrap();
        let (res, _) = run_loop(&mut a, &tx, &rx);
        assert_eq!(res.unwrap_err().to_string(), "rex events stopped");

        // Every sender gone: the watchdog's ends with the run, so look at
        // the loop alone.
        let (tx, rx) = mpsc::channel::<Msg>();
        drop(tx);
        let mut t = Terminal::new(TestBackend::new(40, 4)).unwrap();
        let res = a.run(&mut t, &rx);
        assert_eq!(res.unwrap_err().to_string(), "rex events stopped");
    }

    #[test]
    fn the_loop_handles_a_batch_then_syncs_before_the_next_wait() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-run-batch");
        let mut a = starting(&rex, &dir);
        let (tx, rx) = mpsc::channel();
        for msg in [
            Msg::Rex(Some(Event::SessionLabel("x".into()))),
            Msg::Rex(Some(Event::BlockCreated("block:w".into(), None))),
            // No other source: these find nothing to update.
            Msg::Feed((0, 0, None)),
            Msg::Reachable(0, Ok(())),
            Msg::Term(TermEvent::FocusGained),
        ] {
            tx.send(msg).unwrap();
        }
        // q arrives once the batch's sync lists the new block.
        let quit = tx.clone();
        rex.on_call("session.list_blocks", move |_| {
            let _ = quit.send(Msg::Term(press('q')));
        });
        let (res, screen) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        // The first pass fits the layer; the new block is listed after the
        // batch, before the wait that q ends.
        assert_eq!(rex.methods()[..2], ["session.view", "session.list_blocks"]);
        assert!(
            screen.contains(FOOTER_SHORT),
            "drawn again, focused: {screen}"
        );
    }

    #[test]
    fn the_loop_wakes_for_a_fit_retry_before_the_tick() {
        let rex = Fake::default();
        let dir = crate::lock::temp_dir("tui-run-retry");
        let mut a = starting(&rex, &dir);
        let (tx, rx) = mpsc::channel();
        // The first pass's fit finds no layer and retries after RETRY_FIRST,
        // before the idle tick: the loop wakes with nothing received. q
        // comes only with that second fit.
        let quit = tx.clone();
        rex.on_call("session.view", move |rex| {
            if rex.params("session.view").len() == 2 {
                let _ = quit.send(Msg::Term(press('q')));
            }
        });
        let start = Instant::now();
        let (res, _) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        assert_eq!(rex.params("session.view").len(), 2);
        assert!(start.elapsed() < IDLE_TICK, "woke before the tick");
    }

    #[test]
    fn the_loop_reads_again_what_failed_without_an_event() {
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:a", "label": "fix", "placement": "detached"}]}),
        );
        let meta = json!({"lead": "block:lead"}).to_string();
        rex.on(
            "block:a program_status",
            json!({"records": [{"id": "meta", "app": "rexlead", "state": "idle", "msg": meta}]}),
        );
        let dir = crate::lock::temp_dir("tui-run-reread");
        let mut a = starting(&rex, &dir);
        rex.fail("block:a program_status");
        a.model.refresh(&rex, "s", now()).unwrap();
        rex.fail("session.list_blocks");
        a.sync(Needs {
            blocks: true,
            view: false,
        });
        assert!(a.error.is_some());
        rex.heal();
        // Nothing arrives until q, after the retries are due.
        let (tx, rx) = mpsc::channel();
        let quit = tx.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(3500));
            let _ = quit.send(Msg::Term(press('q')));
        });
        let (res, screen) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        assert!(screen.contains("fix"), "{screen}");
        assert_eq!(a.error, None);
        assert_eq!(rex.params("block:a program_status").len(), 2);
        assert_eq!(rex.params("session.list_blocks").len(), 3);
    }

    #[test]
    fn a_worker_found_by_the_exit_check_is_drawn_at_once() {
        // The model says done, but the confirming listing finds a worker.
        let rex = Fake::default();
        rex.on(
            "session.list_blocks",
            json!({"blocks": [{"block_id": "block:a", "label": "fix", "placement": "detached"}]}),
        );
        let meta = json!({"lead": "block:lead", "task": "t"}).to_string();
        rex.on(
            "block:a program_status",
            json!({"records": [{"id": "meta", "app": "rexlead", "state": "idle", "msg": meta}]}),
        );
        let dir = crate::lock::temp_dir("tui-run-found");
        let mut a = app(&rex);
        a.pin = dir.join("pin");
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::Term(press('q'))).unwrap();
        let (res, screen) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        assert!(screen.contains("fix"), "{screen}");
        // The pass sized the layer for that worker's line too.
        assert_eq!(a.fit.want, 1);
    }

    #[test]
    fn keys_held_by_the_exit_check_act_on_the_worker_it_found() {
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        let dir = crate::lock::temp_dir("tui-run-held-keys");
        let mut a = app(&rex);
        a.pin = dir.join("pin");
        let Some(long_ago) =
            Instant::now().checked_sub(EXIT_UNCONFIRMED_AFTER + Duration::from_secs(1))
        else {
            return; // A monotonic clock this young can't say "long ago".
        };
        a.confirm_failing_since = Some(long_ago);
        let meta = crate::model::Record {
            app: "rexlead".into(),
            state: "idle".into(),
            msg: Some(r#"{"lead":"block:lead"}"#.into()),
            updated_at: None,
            pid: None,
        };
        let (tx, rx) = mpsc::channel();
        // A worker starts while every listing fails; Enter and q wait behind it.
        for msg in [
            Msg::Rex(Some(Event::BlockCreated("block:a".into(), None))),
            Msg::Rex(Some(Event::Status {
                block: "block:a".into(),
                id: "meta".into(),
                record: meta,
            })),
            Msg::Term(key(KeyCode::Enter)),
            Msg::Term(press('q')),
        ] {
            tx.send(msg).unwrap();
        }
        let (res, _) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        assert_eq!(
            a.selected, None,
            "Enter picks the first row without selecting"
        );
        assert_eq!(rex.params("session.move_block")[0]["block_id"], "block:a");
    }

    #[test]
    fn input_held_by_an_unconfirmed_exit_is_handled_first() {
        let rex = Fake::default();
        rex.fail("session.list_blocks");
        let dir = crate::lock::temp_dir("tui-run-held");
        let mut a = app(&rex);
        a.pin = dir.join("pin");
        // Every listing has failed for longer than the exit waits.
        let Some(long_ago) =
            Instant::now().checked_sub(EXIT_UNCONFIRMED_AFTER + Duration::from_secs(1))
        else {
            return; // A monotonic clock this young can't say "long ago".
        };
        a.confirm_failing_since = Some(long_ago);
        let (tx, rx) = mpsc::channel();
        // A worker started meanwhile keeps the roster; the q queued behind it
        // is handled from the held messages, without waiting.
        tx.send(Msg::Rex(Some(Event::BlockCreated("block:w".into(), None))))
            .unwrap();
        tx.send(Msg::Term(press('q'))).unwrap();
        let (res, _) = run_loop(&mut a, &tx, &rx);
        res.unwrap();
        assert!(a.held.is_empty());
        assert_eq!(a.confirm_failing_since, None);
        // The loop took the held needs; q quit before their sync.
        assert_eq!(a.held_needs, Needs::default());
        // The failed confirming listing, then the first pass's fit.
        assert_eq!(rex.methods(), ["session.list_blocks", "session.view"]);
    }

    #[test]
    fn a_click_off_the_rows_or_with_another_button_does_nothing() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [
            row("block:1", "a", "idle", false),
            row("block:2", "b", "idle", false),
        ];
        render(&mut a, &rows);
        // Below the last worker.
        a.on_terminal_event(&left_click(5, 4), &rows);
        assert_eq!((a.selected.as_ref(), a.last_click.as_ref()), (None, None));
        // Past the right edge.
        a.on_terminal_event(&left_click(60, 1), &rows);
        assert_eq!(a.selected, None);
        // Lines drawn for rows that have since gone.
        a.on_terminal_event(&left_click(5, 1), &rows[..1]);
        assert_eq!(a.selected, None);
        for kind in [
            MouseEventKind::Down(MouseButton::Right),
            MouseEventKind::Up(MouseButton::Left),
            MouseEventKind::ScrollDown,
        ] {
            assert!(!a.on_terminal_event(&mouse(kind, 5, 1), &rows));
        }
        assert!(!a.on_terminal_event(&TermEvent::Paste("q".into()), &rows));
        assert_eq!(a.selected, None);
        assert!(rex.methods().is_empty());
    }

    #[test]
    fn a_second_click_after_the_double_click_window_is_a_single_click() {
        let rex = Fake::default();
        let mut a = app(&rex);
        let rows = [row("block:1", "a", "idle", false)];
        render(&mut a, &rows);
        a.on_terminal_event(&left_click(5, 0), &rows);
        let t = a.last_click.as_ref().unwrap().1;
        std::thread::sleep(DOUBLE_CLICK + Duration::from_millis(20));
        a.on_terminal_event(&left_click(5, 0), &rows);
        assert!(rex.methods().is_empty());
        assert!(a.last_click.as_ref().unwrap().1 > t, "the window restarts");
    }

    #[test]
    fn a_resize_rex_keeps_refusing_stops_being_retried() {
        let rex = Fake::default();
        sized(&rex, 1);
        rex.fail("session.resize_layer");
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        let mut fits = 0;
        while a.fit.dirty || a.fit.retry_at.is_some() {
            a.fit.retry_at = a.fit.retry_at.map(|_| Instant::now());
            a.fit_if_due();
            fits += 1;
            assert!(fits < 100, "never stops");
        }
        let budget = (0..).map_while(size::retry_delay).count();
        assert_eq!(rex.params("session.resize_layer").len(), budget + 1);
        assert_eq!(a.fit.attempts, 0);
    }

    #[test]
    fn a_move_that_lands_gets_fresh_retries() {
        let rex = Fake::default();
        sized(&rex, 1);
        let mut a = app(&rex);
        a.model.me = Some("block:gone".into());
        a.fit.place = true;
        a.fit_layer();
        assert_eq!(a.fit.retries, 1);
        a.model.me = Some("block:roster".into());
        a.fit.retry_at = Some(Instant::now());
        a.fit_if_due();
        assert_eq!((a.fit.retries, a.fit.retry_at), (0, None));
    }

    #[test]
    fn a_fit_that_lands_drops_its_pending_retry() {
        let rex = Fake::default();
        sized(&rex, 1);
        let undrawn = json!({"rows": 24, "columns": 80, "desired": []});
        rex.on("block:roster size", undrawn);
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        assert!(a.fit.retry_at.is_some(), "the fit is retried");
        // Drawn, and fitted before the retry is due.
        rex.on(
            "block:roster size",
            json!({"rows": 1, "desired": [{"rows": 1}]}),
        );
        a.fit.dirty = true;
        a.fit_layer();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        // A failed move after that is retried as a move, not as a fit.
        a.model.me = Some("block:gone".into());
        a.fit.place = true;
        a.fit_layer();
        assert_eq!(a.fit.attempts, 1);
        a.model.me = Some("block:roster".into());
        a.fit.retry_at = Some(Instant::now());
        a.fit_if_due();
        assert_eq!(a.fit.attempts, 1, "no fit was due, so none ran");
    }

    #[test]
    fn one_pass_takes_one_retry() {
        let rex = Fake::default();
        let mut a = following(&rex);
        // Not drawn yet, and the move after the lead is refused.
        rex.fail("session.resize_layer");
        rex.on("session.view", laid_out(LEFT_HALF, START));
        a.fit.dirty = true;
        view_pass(&mut a);
        assert_eq!(rex.params("session.resize_layer").len(), 1);
        assert_eq!(a.fit.retries, 1);
    }

    #[test]
    fn a_refused_resize_clears_its_error_after_a_refit() {
        let rex = Fake::default();
        sized(&rex, 1);
        rex.fail("session.resize_layer");
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        assert!(a.error.is_some());
        // New rows start a new fit before the retry; that one is taken.
        rex.heal();
        a.note_rows(4);
        a.note_columns(30);
        a.fit_layer();
        assert_eq!(rex.params("session.resize_layer").len(), 2);
        assert_eq!(a.error, None);
    }

    #[test]
    fn a_fit_needs_its_own_block() {
        let rex = Fake::default();
        sized(&rex, 1);
        let mut a = app(&rex);
        a.model.me = None;
        a.note_rows(3);
        a.fit.place = true;
        a.fit_layer();
        assert!(rex.methods().is_empty());
        assert!(
            a.fit.dirty && a.fit.place,
            "the request waits for the block"
        );
        assert_eq!(a.fit.retry_at, None);
        a.model.me = Some("block:roster".into());
        a.fit_if_due();
        assert_eq!(rex.params("session.resize_layer").len(), 1);
    }

    #[test]
    fn a_view_without_the_roster_layer_retries_the_move() {
        let rex = Fake::default();
        sized(&rex, 1);
        let mut a = app(&rex);
        a.model.me = Some("block:gone".into());
        a.fit.place = true;
        a.fit_layer();
        assert_eq!(rex.methods(), ["session.view"]);
        assert!(a.fit.retry_at.is_some(), "the move is retried");
        assert_eq!(a.fit.retries, 1);
        a.fit.retry_at = Some(Instant::now());
        a.fit_if_due();
        assert_eq!(rex.methods(), ["session.view", "session.view"]);
        assert!(!a.fit.dirty, "a move is retried as a move, not a fit");

        a.note_rows(3);
        a.fit_layer();
        assert!(rex.params("session.resize_layer").is_empty());
        assert!(a.fit.retry_at.is_some());
        assert_eq!(a.fit.retries, 1);
    }

    #[test]
    fn a_failed_resize_shows_and_is_not_taken_as_set() {
        let rex = Fake::default();
        sized(&rex, 1);
        rex.fail("session.resize_layer");
        let mut a = app(&rex);
        a.model.me = Some("block:roster".into());
        a.note_rows(3);
        a.fit_layer();
        assert!(a.error.as_deref().unwrap().contains("session.resize_layer"));
        // Where it was, not where the failed resize would have put it.
        assert_eq!(a.follow.set, Some([0.72, 0.02, 0.27, 0.12]));
        assert_eq!(a.fit.attempts, 0, "a failed resize is no attempt");
        assert_eq!(a.fit.last_resize, None);
        assert!(a.fit.retry_at.is_some(), "the resize is retried");

        rex.heal();
        a.fit.retry_at = Some(Instant::now());
        a.fit_if_due();
        assert_eq!(rex.params("session.resize_layer").len(), 2);
        assert_ne!(a.follow.set, Some([0.72, 0.02, 0.27, 0.12]));
        assert_eq!(a.error, None, "the resize took on the retry");
        assert_eq!(a.fit.attempts, 1);
        assert_eq!((a.fit.retries, a.fit.retry_at), (0, None));
    }
}

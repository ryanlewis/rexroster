# rexroster

rexroster is a small terminal UI and command-line tool for [Rex](https://www.superlogical.com/rex), a terminal multiplexer made by Superlogical. It is for people who run one "lead" Claude Code session that starts other Claude Code sessions as workers. Each worker runs in a detached Rex block, so it takes no space on screen; rexroster lists the lead's workers in a small floating pane, shows what each one is doing, and brings a worker into view when it is waiting on a prompt.

Claude Code tells Rex what it is doing (working, waiting on a prompt, done) through Rex's [program status protocol](https://www.superlogical.com/rex/docs/build/program-status), and the roster shows that state for each worker. Any other program that sends those records works the same way.

rexroster is intended to be used mainly by your lead agents, not directly by you. The lead runs the commands; you watch and use the roster pane.

![The roster in its floating pane as a lead starts four workers. Each shows a spinner and its current step, then a tick when it finishes. With focus, the roster switches to the expanded view and back, and turns on a border from its options panel.](docs/demo/demo.gif)

To run this demo yourself, run `docs/demo/demo.sh` from a Rex pane. Its workers are pretend ones that send the same status records Claude Code does.

## Requirements

- Rex, with its `rex` CLI. rexroster finds it at `$REX_BIN_DIR/rex` (Rex sets this in every terminal) or on `PATH`. Rex is in beta; see its [installation page](https://www.superlogical.com/rex/docs/installation).
- macOS or Linux.
- Rust 1.89 or later, to build it.

## Install

```sh
cargo install --locked --git https://github.com/ryanlewis/rexroster
```

or, from a clone, `cargo install --locked --path .`.

## Setting up a lead

Tell the lead agent to run `rexroster skill` and follow it. The command prints a guide for an agent acting as the lead: how to start workers, read their state, show, hide and close them, and the traps to avoid. The guide is built into the binary, so it always matches the installed version. Point the agent at the command; don't copy the guide into its instructions.

To start a worker, the lead runs this from its own pane:

```sh
rexroster spawn "$REX_BLOCK" fix-login --task "fix the login redirect" --cwd ~/dev/app -- "$(command -v claude)" "…"
```

This starts the worker as a detached block and opens the roster if it isn't open already. The roster closes itself once the last worker's program has ended or its block has closed; a detached block that isn't tagged as a worker may be one still starting, and holds it open for up to 30 s after the roster first saw it. It also starts the [watcher](#the-watcher), which brings a worker into view when it is waiting on a prompt.

## Commands

Every command except `tag`, `watch`, `skill` and `lua` reads the session from `$REX_SESSION`, or, when that is not set (as in Rex 1.0.2), looks up the session that holds `$REX_BLOCK`. It stops with an error if neither is set, and so does `tag`.

| Command | What it does |
| --- | --- |
| `rexroster [--lead <block-id>] [--border none\|rounded] [--view compact\|expanded] [--source <host>:<session-id>]…` | Runs the roster for a lead. `--lead` defaults to `$REXROSTER_LEAD`. `--border` and `--view` override the config file for this run. `--source` adds a session to follow (see [Remote sources](#remote-sources)). |
| `rexroster open <lead-block-id> [--border …] [--view …] [--source …]…` | Opens the lead's roster in a floating layer at the top right of the lead's pane, without focus, unless one is already open: a block labelled `roster-<last 6 characters of the lead id>`. After a Rex server restart that block is a plain shell; `open` then relabels it `shell`, leaves it open and opens a new roster. Prints the new layer id, or nothing. Exits 0 in both cases. Passes `--border`, `--view` and `--source` on to the roster; a roster already open keeps the sources it started with, so close it first to change them. Then starts the watcher, if the config's `watch` is on and no watcher is running. |
| `rexroster spawn <lead-block-id> <name> [--task <text>] [--cwd <dir>] -- <cmd> [args...]` | Starts a detached block labelled `<name>` that runs `rexroster tag <lead> [--task <text>] -- <cmd...>`, then does what `open` does. Prints `{"block_id":"…","roster_layer_id":"…"}`, where `roster_layer_id` is `null` if the roster was already open. Fails, and starts nothing, if `--cwd` is not a directory the worker can start in. |
| `rexroster pin <lead-block-id> [<label>]` | Pins the session's name for the lead's run (see [The session name](#the-session-name)). With `<label>`, pins it and renames the session to it; without, pins the current name. Prints the pinned name. |
| `rexroster events <lead-block-id> [--reports <dir>] [--source …]…` | Prints one line per change in the lead's workers that the lead must act on (ready, stopped, blocked, error, exited, closed), for an agent's background monitor. With `--reports`, a stop carries the first line of the newest `<dir>/<name>#*.md` written during that turn; `<dir>` must be an existing directory, or the command fails at startup. With sources, it covers their workers too. Exits 0 once the lead has no workers left in any source, or after 30 seconds if it never had one, and 1 if the lead's own Rex event stream ends. |
| `rexroster tag <lead-block-id> [--task <text>] -- <cmd> [args...]` | Marks the terminal as the lead's worker, then replaces itself with `<cmd>`. |
| `rexroster watch [--source …]…` | Runs the watcher in the foreground. Exits at once, with status 0, if a watcher is already running for this user and Rex server. |
| `rexroster skill` | Prints the guide for AI agents, from [`docs/agent.md`](docs/agent.md). |
| `rexroster lua [--loader]` | Prints a Lua snippet that adds rexroster's actions to Rex's command palette, or with `--loader`, a loader for `init.lua` that fetches it at config load (see [Palette actions](#palette-actions)). |

Two `open` or `spawn` calls at the same time make only one roster: each holds a lock file while it checks for the roster and creates it. `spawn` holds it from pinning until the roster is open, and the roster holds it while it decides to exit and leaves, so a worker spawned as the last one closes either keeps the roster or gets a new one. `rexroster pin` holds it while it changes the pin and renames the session, so no other writer changes the pin in between. A leaving roster relabels its block `roster (closing)` until the block is gone.

Rex can start the worker and its reply still get lost, to a timeout or a dropped connection. If the server takes an `idempotency_key` (Rex Server 1.0.0 and later do), `spawn` then asks once more with the same key, and Rex answers with the block it already made. If that gets no answer, or the server doesn't take the key, `spawn` fails and says the worker may have started.

### Running the worker's command

`spawn` runs `<cmd>` directly with `exec`, not through a shell. That keeps a shell prompt from dropping the worker's meta record. So:

- Give `<cmd>` as an absolute path or a name on the server's `PATH`, for example `"$(command -v claude)"`.
- The worker also gets the `PATH` of the shell that ran `spawn`, added in front of the server's own.
- Shell syntax such as pipes, `&&` and `~` is not expanded. Wrap it in `sh -c '…'` if you need it.

### The meta record

`tag` clears the terminal's status records, so a failure left there by an earlier command doesn't show as this worker's. It then writes this sequence, and runs the command whether or not the write worked. Both go to `/dev/tty`, or to stdout if there is no terminal:

```text
ESC ] 7501 ; state=idle:id=meta:app=rexlead:msg=<base64 of {"lead":…,"task":…,"cwd":…}> ESC \
```

The roster lists a block only when this record names its own lead.

Rex drops a record whose message, before base64, is over 2,048 bytes or holds a control character. So `tag` writes control characters as JSON escapes, and makes a longer record fit: it leaves out a `cwd` that would take more than half of it, then cuts the task and ends it with `…`. `<cmd>` still gets all of its arguments.

If `<cmd>` can't be started, `tag` writes a second record, with the reason as its message, and exits with status 1. The roster then shows the worker as `✗` error, and `events` prints an `error:` line:

```text
ESC ] 7501 ; state=error:app=rexroster:msg=<base64 of the reason> ESC \
```

## Remote sources

A lead can have workers on more than one Rex server: a lead on one machine can start a worker on another with `rex -S <host> run … -- rexroster tag <lead-block-id> …`, since the meta record names the lead by its block id only. To list and follow those workers, give each session they run in as a source:

```sh
rexroster events "$REX_BLOCK" --source bert:session:01a2…
```

A source is `<host>:<session-id>`. `<host>` is what `rex -S` takes: a host's label from `rex hosts`, or a server address such as `unix:///run/user/1000/rex/server.sock`. Leave it empty, as in `:session:01a2…`, for another session on the local server. `--source` can be repeated, and works on the roster, `open`, `events` and `watch`. Without it, those read the `sources` list in the config file (see [Options](#options)); with it, the config's list is not used. The lead's own session is always followed.

What each command does with a source:

- **The roster** lists its workers with the others, and adds a column naming each worker's source (`local` for the lead's own server). `Enter` on a worker in another source does nothing but say where it runs: it can't be moved into the lead's tab.
- **`events`** merges every source into one stream. A worker in another source is named `<host>/<label>`, for example `bert/fix-login done`, or `local/<label>` if the source's host is empty. If a source's event stream ends, `events` prints `rexroster events: bert: the rex event stream ended, reconnecting`, keeps that source's workers as they were, and tries again 5 seconds later, then every 5 seconds; `rexroster events: bert: reconnected` follows when it is back. A source that can't connect at startup gets a `can't connect, retrying` line. Only the end of the lead's own stream ends the command. It exits once no source has workers left. A source that was never reached counts as one that may still have workers, so a source that stays down keeps it running, as does the roster.
- **The watcher** can't float a worker from another server into a local tab. With `notify = "cases"` it follows each source with a host itself, and opens a case when a worker there (a block `rexroster tag` marked) turns `blocked` or is found blocked when it connects, withdrawing it when the worker moves on. With `notify = "none"` it ignores other sources. Its sources are those of the command that started it: `open`'s `--source` flags, or else the config file's. `spawn` passes none, and a watcher already running keeps the sources it started with.
- **`pin`** is unchanged: it only pins the lead's own session.

With `--reports`, a remote worker's stop line looks for `<dir>/<label>#*.md` on the lead's machine, by its label without the host, so it shows a report only if one is copied there. Give workers labels that are unique across sources, or a local and a remote worker with the same label share their reports.

`events` and the roster give up on a request to another server after 5 seconds. The roster connects another source only once its server has answered a check made in the background, so a host that is down doesn't hold it up.

## The roster

By default the roster has no frame or title, because Rex's pane title already names it. In the compact view (the default) each worker takes one line:

- `›` on the selected worker, while the roster has focus
- a glyph for the worker's state: that of its root status record (the one Claude Code reports), or, while that is idle or done, working or blocked if any of its subagents is: a turning braille spinner (`⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏`) while working, `◐` blocked, `✓` done, `✗` error, `○` idle, `·` starting
- `▸` if the worker is shown
- the label, in a column as wide as the longest label (6 to 20 characters)
- the worker's source, when any worker is in [another source](#remote-sources)
- how long it has been in its state, except while it is working, when this is blank. After subagents, this counts from when the last one stopped

Press `v` for the expanded view. Each worker then has a line with its label and time, then the record's message wrapped to the pane width (at most 3 lines), then its task in dim text if that differs from the message. When there is no message, the task takes its place. When the record carries the worker's `cwd`, that path in the message shows as `.`, and a leading `cd <cwd> && ` or `cd <cwd>; ` is dropped, with the path quoted or ending in `/` or not.

| Key | Action |
| --- | --- |
| `j` / `k`, `↓` / `↑` | Move the selection |
| `Enter`, double-click | Show the worker as a centred float beside the lead and focus it. On a shown worker, hide it again |
| `v` | Switch between the compact and expanded views (not saved) |
| `o` | Open the options panel |
| `l` | Focus the lead |
| `r`, click `↺ reset` or `↺` | Move the roster back to the lead's pane and follow it again, after you have dragged it |
| `q`, `Ctrl-C` | Quit |

A line of key hints shows at the bottom while the roster has focus. With a border, the hints sit on the bottom border instead. Where the full hints don't fit, a short form shows the keys alone: `⏎ v o l r q`. When not every worker fits, the bottom line or border says how many are off screen and in which states: ` +4 more ◐1` means four, one of them blocked. Move to them with `j` and `k`.

To hide a shown worker, press `Enter` on it or minimize its pane: the roster turns a minimized worker back into a hidden one. Closing a worker's pane ends the worker.

The roster's layer sits at the top right of the lead's pane, and moves with it when the layout changes: a split forms, a pane closes or is resized. When the lead is zoomed, the roster sits at the top right of the window. When the lead floats, is in another window, or has another pane zoomed over it, the roster stays where it is. Once you drag the roster somewhere else, it stays there and shows `↺ reset`, or `↺` alone when it is under 40 columns wide, at its top right; click it or press `r` to send it back. Resizing it by its left or bottom edge, or its bottom left corner, keeps it following; moving its top or right edge counts as a drag.

The layer's height follows the lines the workers take, plus the hints line while focused, up to 60% of the window's height. The width follows the view: in the compact view, the widest worker row plus a column, and at least 20 columns. In the expanded view it is 50 columns, for the messages, and while the options panel is open it is at least 30. The roster grows and shrinks its pane at the left edge, so it stays in the corner. It never narrows a pane you have resized yourself, until you press `r` or it reopens. If the roster never gets a worker, it exits after 30 seconds. A block whose status Rex fails to give may be a worker, so it can hold any exit for up to a minute, or five if it couldn't be asked again.

The spinner redraws every 100 ms while any worker is working. Otherwise the roster wakes once a second to update the times.

### The session name

Workers are blocks in the lead's session, so a worker that renames its session (Claude Code in Rex is told to) renames the lead's. To stop that, `spawn` pins the session's name before the worker starts, unless a pin is already held, and while the lead has live workers the roster renames the session back whenever it changes. It stops reverting after 5 renames in a minute and says so on its footer line, so it never fights someone for long. The pin goes when the roster exits by itself or with `q`. Closing its pane ends the roster before it can drop the pin. While no roster runs, nothing renames the session back. The next `spawn` or `open` that opens a roster pins the name the session has then, unless there is still a pin and the lead has live workers: that pin stays, so the new roster puts the pinned name back at the next rename. This is on purpose, since workers rename the session by themselves. To rename the session on purpose mid-run, use `rexroster pin <lead> <label>`, or rename it and then run `rexroster pin <lead>` to keep the new name. The pin is a file next to the lock files.

rexroster has no key binding of its own. To move focus between a lead and its roster from the keyboard, add a [custom action](https://www.superlogical.com/rex/docs/customize/actions) to Rex's `init.lua` that finds the block labelled `roster-<last 6 characters of the lead id>` in the active window and focuses it with `rex.session.focus_block`, bind it with `rex.bind`, then run `rex config reload`.

## Palette actions

`rexroster lua` prints a Lua snippet ([`lua/palette.lua`](lua/palette.lua)) that adds two actions to Rex's command palette, on every connected Rex app, including iOS:

- **Roster: Rename session…** asks for a new name, with the current one filled in, and renames the session through `rexroster pin`, so the roster keeps the new name while workers run. If no lead in the session has live workers or an open roster, it renames the session directly. If more than one lead has, it changes every one's pin, since each lead's roster would put its own pin back.
- **Roster: Show worker…** lists the session's workers, with each one's task and state, and floats the one you pick beside its lead, as `Enter` does in the roster. It works with the roster closed. A worker that cleared its status records, as Claude Code does when its folder is trusted, is not listed. A worker that is already shown is left where it is.

To install it, add a loader to Rex's `init.lua` and reload:

```sh
rexroster lua --loader >> ~/.config/rex/init.lua
rex config reload
```

The loader runs `rexroster lua` each time Rex loads its config and runs the output, so the actions match the installed binary after an upgrade. It names the binary that printed it. If that binary is on your `PATH`, the loader uses the `PATH` spelling, so a stable symlink such as Homebrew's survives upgrades; a version manager's shim or an older `rexroster` earlier on your `PATH` is a different file and is skipped. It names an absolute path only. If rexroster is missing, fails, or prints Lua that does not run, Rex logs a warning and loads the rest of the config.

You can instead save a copy and load that:

```sh
rexroster lua > ~/.config/rex/rexroster.lua
```

```lua
-- in ~/.config/rex/init.lua
dofile(os.getenv("HOME") .. "/.config/rex/rexroster.lua")
```

The copy goes stale: it keeps the old actions and the path of the binary that printed it until you save it again. Saved without its first line, the actions look for `rexroster` on the Rex server's `PATH`.

Each action takes its answer as an argument and only asks when it is missing, so a script can run it with nobody there:

```sh
rex do roster_rename_session name=my-session
rex do roster_show_worker block=fix-login   # a block id or label
```

## The watcher

`rexroster watch` floats a detached worker into view when it is waiting on you, and puts it back when it moves on:

- When a detached block's own status record turns `blocked` (for example a Claude Code permission prompt), the watcher moves it into its session's active window as a large floating pane.
- When the record turns to any other state, or goes away, the watcher detaches the block again. A sub-task record going away (a Claude Code subagent finishing, say) changes nothing. Rex keeps a limited number of records for each block, and drops the oldest when there are more. A record lost that way still counts: the block stays in view until its record is set again, Rex says that its program ended, or it closes. If the program ends while no watcher runs, or leaves only idle or done records, the watcher doesn't learn of it, so hide the pane yourself then. If the block closed, there is nothing to do.
- Blocks that are already in a window are left alone.
- If the session has no window, or Rex can't move the block, the worker can't float yet. With `notify = "cases"` it gets its case all the same. With `notify = "none"` only a line in the watcher's log says so. The worker floats once the session has a window.
- When the watcher starts, it floats the detached blocks that are blocked already.

It watches every session on the Rex server, including ones created later. Workers on other servers can't float; see [Remote sources](#remote-sources). The work is done by a Lua script built into the binary ([`lua/blocked-float.lua`](lua/blocked-float.lua)). The watcher replaces itself with `rex do -e <script> --all`, so in a process list it shows as `rex do`.

`open` and `spawn` start the watcher in the background, in its own session with no terminal, so closing the shell or the roster does not stop it. If the watcher can't start, ends at once or isn't up within 2 seconds, they say so on stderr, and the lead's roster shows it on its bottom line until you press a key. Set `watch = false` in the config to turn this off.

Only one watcher runs per user per Rex server, whether `REX_SERVER` is unset or names a local one as a path, as `unix://…` or through a symlink. With it unset, this needs `XDG_RUNTIME_DIR` or `REX_RUNTIME_DIR` set, as rexroster only then knows which socket Rex uses. The watcher holds a lock file in `$XDG_RUNTIME_DIR/rexroster/`, or in `rexroster-<uid>/` under the temp directory when `XDG_RUNTIME_DIR` is not set, for as long as it runs. A second watcher finds the lock taken and exits. The lock goes when the process ends, however it ends. rexroster refuses a lock directory that another user owns or can open.

What a watcher in the background prints on stderr goes to `watch-….log` beside the lock, and the next one that starts clears it.

Beside the lock, the watcher keeps a `watch-….json` file of the blocks it floated and the cases it opened, and one more file for each remote source. The next watcher on the same Rex server starts from those files:

- A block that is still blocked stays as it is, with the same case.
- A block that moved on is put back, and its case is withdrawn.
- If a block has closed, its case is withdrawn.
- A worker that is now blocked on another prompt counts as newly blocked: its old case is withdrawn, it gets a new one with the new message, and it floats again if you had hidden it.
- If the Rex server restarted in between, the watcher withdraws the cases and leaves the panes where they are, as you may be using them by now.

The cases of a remote source wait until a watcher follows that source again. Without a readable file, the watcher starts with no memory of earlier floats: it leaves those panes and cases as they are, and logs a line. If a call to Rex fails, the watcher looks at the blocks again 30 seconds later.

If the config file can't be parsed, `open` and `spawn` print a warning and don't start the watcher, and `rexroster watch` stops with the error.

The watcher runs until the Rex server goes away or the process is killed. It reads `notify` and `sources` when it starts, so restart it after changing either: kill the `rex do` process, and once it has ended, the next `open` or `spawn` starts a new one. It ends within a moment, or after up to 10 seconds if a `cases` call is running (on Linux, `tail --pid=<pid> -f /dev/null` waits for it). With `notify = "cases"` and remote sources, the watcher is a `rexroster watch` process with `rex do` as its child; kill the `rexroster watch` one (on Linux its children end with it; elsewhere kill its `rex do` and `rex … events` children too).

### Notifications

Notifications are optional and off by default. With `notify = "none"` (the default) the watcher only floats and sinks.

With `notify = "cases"`, the watcher also runs a separate `cases` CLI: it opens a "stuck" case with the prompt's message when it floats a worker (`cases open --kind=stuck …`), and withdraws the case when the worker sinks (`cases withdraw`). A worker that is still blocked on the same prompt when the watcher restarts keeps its case. If the watcher is stopped while `cases open` runs, or that call gives no id, the next watcher can't tell whether a case opened: it logs that one may still be open, and opens a case if the worker is still blocked, so you can get two.

A `cases` call that fails is logged, and made again within about 30 seconds:

- `cases open`, for as long as the worker is blocked on that prompt. One that may have worked is logged, and this watcher doesn't make it again for that prompt, as each could open one more case: it ran into its time limit (10 seconds, or 30 for a remote worker), was killed, gave no id, or said that the case "may or may not have been stored".
- `cases withdraw`, up to 20 times, also by the next watcher if this one is stopped. Then the log says that the case may still be open. Exit status 3 means that the case can't be withdrawn any more, for example because you answered it, so the watcher lets it go.

While `cases` is slow, the watcher goes on floating other workers. Once its calls to `cases` took a second, it finishes the one in progress and pauses for 2 seconds, so a worker that moved on is hidden within about one call. With many workers blocked, a call that failed can then take longer than 30 seconds to come round again. Each text is passed as `--body=<text>`, so one that starts with a dash is not taken for a flag. rexroster does not provide `cases`; leave this off unless you have a tool by that name that takes those commands.

## Options

Options live in `$XDG_CONFIG_HOME/rexroster/config.toml`, or `~/.config/rexroster/config.toml` when `XDG_CONFIG_HOME` is not set:

```toml
border = "rounded"   # "none" (default) or "rounded": a box titled "workers"
view = "expanded"    # "compact" (default) or "expanded": the view the roster starts in
watch = false        # true (default) or false: whether open and spawn start the watcher
notify = "cases"     # "none" (default) or "cases": see Notifications above
sources = ["bert:session:01a2…"]  # more sessions to follow: see Remote sources
```

A missing file or key means the default, and unknown keys are ignored. If the file can't be parsed, the roster shows one error line and uses the defaults. `--border` and `--view` on the command line win over the file.

Press `o` to open the options panel in the roster:

- `j`/`k` or the arrow keys move between options.
- `Enter`, `Space`, `←` or `→` change the value, as does clicking an option. `border` and `view` apply straight away. `watch` and `notify` apply once saved: `watch` at the next `open` or `spawn`, `notify` when the next watcher starts.
- `Esc` or `o` closes the panel and saves the options you changed to the config file. Other keys and comments in the file are kept.

The roster writes this file itself, so don't manage it with a dotfiles tool that would overwrite it.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo deny check
```

`rust-toolchain.toml` pins the Rust version for development and CI. CI also runs the tests on the minimum version, Rust 1.89.

The tests replay `rex events --json` output recorded in `testdata/` and use a fake `rex`. The ignored ones, which `cargo test -- --ignored` runs, call the real `rex do` on the server that `REX_SERVER` names.

## Licence

Licensed under either of MIT or Apache-2.0, at your option.

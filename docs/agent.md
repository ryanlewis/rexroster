# rexroster: running worker sessions from a lead agent

You are a lead: an agent in a Rex terminal that starts other agent sessions
(workers) to do parts of a task. rexroster runs each worker in a detached Rex
block, which takes no space on screen, and lists your workers with their state
in a small floating pane (the roster) at the top right of your pane. The user
looks in on a worker from the roster; you read its state with `rex`.
`rexroster skill` prints this guide.

Use rexroster when you start more than one worker and the user should not have
to arrange panes for them. For a single helper the user wants to watch, a plain
`rex` split is simpler.

`$REX_BLOCK` is your own block id, and the lead id in every rexroster command;
`$REX_SESSION` is your session. Some Rex versions don't set `$REX_SESSION`;
the `rex` commands below need it, so start each shell command that uses them
with:

```sh
export REX_SESSION=${REX_SESSION:-$(rex whoami --json | jq -er '.session_id // empty')}
```

If `$REX_SESSION` is still empty after that, you are not in a Rex terminal.
rexroster finds the session from `$REX_BLOCK` by itself. If `$REX_BLOCK` is
unset or not found, run `rex whoami --json`. `rex` means the `rex` command; if
`command -v rex` finds nothing, call `"$REX_BIN_DIR/rex"`, which Rex sets in
every terminal.

## Start a worker

One worker per command:

```sh
rexroster spawn "$REX_BLOCK" <name> --task '<the task in one line>' --cwd <dir> -- \
  "$(command -v claude)" <args...>
```

- `<name>` is the block label shown in the roster. Name it after the work.
- `--task` is shown in the roster's expanded view, which the user opens with
  `v`. A task over about 1,900 bytes is cut there; put the full brief in the
  worker's own arguments. Write a task that starts with `-` as `--task='-…'`.
- `--cwd` is the worker's working directory. Without it the worker starts in
  the user's home directory. If it isn't a directory the worker can start in,
  `spawn` fails and starts nothing. In `--cwd=~/dir` the shell may leave `~` as
  it is: write `--cwd ~/dir`.
- The command runs with `exec`, not through a shell, so give an absolute path
  (as above) or a name on the server's `PATH`. Pipes, `&&` and `~` are not
  expanded; wrap them in `sh -c '…'` if you need them.

It prints one line of JSON:

```json
{"block_id":"block:…","roster_layer_id":"layer:…"}
```

Record `block_id`: every later call about this worker needs it. The worker has
no layer. `roster_layer_id` is `null` when the roster was already open. If the
roster could not open, a warning goes to stderr and the worker runs anyway.
`spawn` also starts the watcher (below) if none is running and the config
allows it.

If `spawn` fails with `the worker may have started`, Rex didn't confirm the
worker's block. Don't run it again until you have looked for the block:

```sh
rex block ls -s "$REX_SESSION" --short=false
```

If a new block has the worker's name, the worker is running: record that
block's id, and run `rexroster open "$REX_BLOCK"` for the roster.

## Read a worker's state

To wait on your workers, follow them with `rexroster events` (see
[Follow your workers](#follow-your-workers)) rather than reading their state in
a loop.

Claude Code reports its state to Rex. Read that instead of the screen:

```sh
rex block call -s "$REX_SESSION" -b <block_id> program_status '{}' \
  | jq -r '.records[] | select(.app == "claude-code" and (.id // "") == "")
           | "\(.state) \(.kind // "") \(.msg // "")"'
```

Use only the record with no `id`: records with an `id` are the worker's
subagents, and their state is not the worker's. The state is one of:

- `idle`: waiting for input. A new worker is ready for its first message.
- `working`: busy. `msg` is the current step.
- `done`: finished its turn.
- `blocked`: waiting on a permission prompt, question or dialog in the pane.
- `error`: it hit an error. If the worker's command couldn't be started, this
  record's `app` is `rexroster`, not `claude-code`.

No `claude-code` record means Claude Code has not started yet, has exited, or
is showing a startup dialog. `rex capture -s "$REX_SESSION" -b <block_id> --trim`
shows the screen when the state is not enough. The `rexlead` record with
`id: "meta"` is rexroster's own; ignore it.

## Show and hide a worker

The user can show a worker by selecting it in the roster and pressing Enter,
and hide it the same way. To show one yourself, place it beside your block,
then float it:

```sh
rex api call session.move_block "$(jq -nc --arg s "$REX_SESSION" --arg b <block_id> --arg a "$REX_BLOCK" \
  '{session_id:$s, block_id:$b, anchor_block_id:$a}')"
rex api call session.float_block "$(jq -nc --arg s "$REX_SESSION" --arg b <block_id> \
  '{session_id:$s, block_id:$b, bounds:[0.1,0.08,0.8,0.8]}')"
```

Neither call moves focus. To hide it again, detach it:

```sh
rex api call session.detach_block "$(jq -nc --arg s "$REX_SESSION" --arg b <block_id> \
  '{session_id:$s, block_id:$b}')"
```

Never close a worker's pane to hide it: that ends the worker.

## Close a worker

When a worker's work is finished and you no longer need it:

```sh
rex api call block.close "$(jq -nc --arg s "$REX_SESSION" --arg b <block_id> \
  '{session_id:$s, block_id:$b}')"
```

This ends the program in the block. The roster keeps `done` workers listed
until their block closes or their program exits, and exits by itself once its
list is empty. A detached block that isn't tagged as anyone's worker may be one
still starting, so it holds that exit for up to 30 s after the roster first saw
it.

## Bring the roster back

If the user closed the roster, or it exited before you started more workers:

```sh
rexroster open "$REX_BLOCK"
```

It prints the new layer id, or nothing if one is already open.

## The session name

Your workers are blocks in your session, so a worker that renames "its"
session renames yours. `spawn` pins your session's name before your first
worker starts, and while you have live workers the roster puts that name back
whenever the session is renamed. The pin is released when your last worker's
program exits or its block closes. To change the name on purpose during a run:

```sh
rexroster pin "$REX_BLOCK" '<new name>'   # pin it and rename the session
rexroster pin "$REX_BLOCK"                # keep the session's current name
```

Without `pin`, a rename during a run is reverted. One made while the roster was
closed isn't kept either: with workers still running, a new roster goes by the
old pin. After 5 reverts in a minute the roster stops reverting for a while and
shows why.

The user may have rexroster's palette actions loaded (`rexroster lua` prints
them; `rexroster lua --loader` prints what Rex's init.lua loads them with): "Roster: Rename session…" renames through the pin,
and "Roster: Show worker…" shows one of your workers. You don't need them;
use `rexroster pin` and the commands above.

## Follow your workers

`rexroster events` prints one line each time one of your workers needs you,
and nothing while they work. Run it under your harness's background monitor
(Claude Code's Monitor tool), so each line wakes you and you never poll:

```sh
rexroster events "$REX_BLOCK" --reports <dir>
```

| Line | Means |
| --- | --- |
| `<name> ready` | a new worker reached its prompt: brief it. One that has already finished a turn by then gets a `done` line instead. When `events` starts without saved state, `ready` means only that the worker is at its prompt, `idle`: if you may have briefed it already, read its screen first |
| `<name> done: <first line> (<path>)` | it stopped, and wrote that report this turn |
| `<name> done: no report` | it stopped without one: read its screen |
| `<name> blocked: <msg>` | a prompt is waiting; read the screen and answer it or raise it |
| `<name> blocked: no status yet, read its screen` | Claude Code has waited in a startup dialog for 30 s or more and sent no status for it, such as "New MCP server found in this project". Read the screen first: the line can come a few seconds after you answered. Answer it, then read the screen again, as another may follow. `ready` comes once it is at its prompt |
| `<name> error: <msg>` | Claude Code reported an error, or the worker's command couldn't be started (`running <command>: …`) |
| `<name> exited` | its program exited, or was suspended with Ctrl-Z; the block is still open. rexroster then forgets the worker: nothing that runs there later is reported, unless a suspended program goes on while `events` still runs. If it was your only worker, `events` ends 10 s after this line, and nobody reports it after `fg` |
| `<name> closed` | its block closed. It can follow `exited` by up to 10 s. After a restart of `events` it can also mean that the block, though open, has no status left: the program ended meanwhile, or Rex restarted (see [Traps](#traps)). If the worker was working and wrote a report meanwhile, `: <first line> (<path>)` follows |

`idle` may stand in for `done`. A worker waiting on its own subagent counts as
working, so a long review is not a stop. With `--reports`, have each worker
write its final report to `<dir>/<name>#<n>.md`, first line the verdict, and
not send it as a message: the stop line then carries the verdict, and one
turn wakes you once. A line gives at most 500 characters of a verdict or a
message, then `…`, with a space for each control character. Without a
verdict the line says that the first line is empty or that it can't read the
report. Only a regular file, or a symlink to one, counts as a report.
Start it after your first `spawn`: with no worker it exits after 30 s. It exits
by itself, status 0, once you have no workers left. Just before, it asks Rex
once more what blocks there are, and stays for up to a minute while a source is
down or can't say. A detached block that isn't tagged as anyone's worker may be
one still starting, so it holds that exit for up to 30 s after `events` first
saw it. A block whose status Rex fails to give may be a worker: it is asked
again, after a second and then ever less often, and holds that exit for up to a
minute (five while slow calls to other blocks keep it from being asked again),
or until it closes if it was a worker when last known.
A line `rexroster events: the rex event stream ended`
and status 1 means the Rex server went away. A stop line
waits until the worker has stayed stopped for 10 s, so a subagent starting or
finishing does not wake you. With `--reports`, it keeps what it knew in
`<dir>/.rexroster-events.json`, so after a restart (say, a monitor timeout) it
prints the stops, prompts and closes it missed, once, and repeats no line it
already printed, a worker still blocked on the same prompt included. Of several
turns a worker finished meanwhile, it reports the last, and none if the worker
is in another turn by then or was interrupted. A worker that had finished a turn
before the very first start, and is `done`, gets no line. Without `--reports`, a
restart reports the workers already blocked or in error, and prints `ready`
again for each one that is `idle`. Claude Code is that before its first turn,
but also after `/clear`, after a turn that was interrupted and when Rex resumed
it after a server restart; after a normal turn it is `done`. So read the screen
of a worker you may have briefed before you brief it again. A restart also
repeats `no status yet` for a worker that still waits so and whose status, the
record that names you, is there.

Claude Code clears a worker's status, the record that names you included, when
its "trust this folder" prompt is answered and when it exits. A running
`events` or roster still knows the worker is yours, and so does an `events`
restarted with the same `--reports`. As the worker may run on, `<name> exited`
comes at least 10 s late then, once Rex shows that its program is gone (asked
every 10 s for a minute, then every 30 s). If its block closes first, both
lines come at once. A worker that quits before it ever sent a status also gets
`exited` that way, 10 to 30 s after it quits, or later with many silent workers
or a slow Rex server. No `exited` comes for a worker started as
`bash -c '(<worker>); exec bash'`: Rex shows the same process before and after,
so close its block yourself.

The `no status yet` line is only for Claude Code, started as `claude`: a shell,
a build or a script under `tag` never gets it, nor does a worker that runs
inside a shell script or a Claude Code that npm installed, which runs as a
script. A dialog is known by the keys on its last lines, such as "enter to
confirm", so one that names other keys gets no line. Nor does any while each
look takes Rex three seconds or more. The line comes once per dialog, unless
one follows another so fast that `events` sees no gap: it looks every 10 s for
the first minute, every 30 s until ten minutes are over, and then every 2
minutes. If a worker that got the line is started again in the same terminal
while `events` is down, and waits in a dialog again, an `events` restarted with
the same `--reports` takes it for the same wait: no line comes.

An `events` or roster started fresh after the prompt was answered can't tell
and leaves the worker out, so start `events` before you answer it. If someone
quits a worker's Claude Code and starts their own in the same pane while
`events` is down, the next `events` takes it for the worker.

## The watcher

`rexroster watch` runs in the background, one per user per Rex server; `spawn`
and `open` start it unless the config sets `watch = false`. When a detached worker turns `blocked`, it floats the
worker into the session's active tab so the user sees the prompt. When the
worker moves to any other state, it detaches it again. If you answer a prompt
yourself, the watcher hides the worker; don't detach it yourself. Workers that
are already shown are left alone. One in a session without a window floats once
the session has one. A watcher that starts later floats the workers
that are blocked by then, and hides those that an earlier watcher floated and
that have moved on since. After a Rex server restart it leaves the floated panes
where they are.

`notify` in `~/.config/rexroster/config.toml` (or under `$XDG_CONFIG_HOME`)
controls notifications. `"none"`, the default, only floats and hides.
`"cases"` also runs a separate `cases` CLI that rexroster does not provide: it
opens a "stuck" case when a worker floats and withdraws it when the worker
moves on. The watcher reads the config when it starts.

## Starting workers some other way

The roster lists a block only when the block carries a meta record naming its
lead. The easy way to add one is to make `rexroster tag` the block's command,
with no shell in front of it:

```sh
rexroster tag "$REX_BLOCK" --task '<the task>' -- <absolute path to command> <args...>
```

`tag` writes the record to the terminal, then replaces itself with the
command. A program can also write the record itself:

```text
ESC ] 7501 ; state=idle:id=meta:app=rexlead:msg=<base64 of {"lead":"<lead block id>","task":"…","cwd":"…"}> ESC \
```

Rex drops idle records when a shell prints a new prompt, so the record must
come from the program that runs in the block, not from a shell before it. It
also drops a record whose message, before base64, is over 2,048 bytes or holds
a control character; `tag` escapes and shortens its record to fit.

## Workers on another Rex server

Your workers can run on another Rex server. `rex -S <host>` reaches it; start
the worker there with `rexroster tag` naming your own block id (`spawn` only
starts local workers). Give absolute paths as they are on that host:

```sh
rex -S <host> run -s <their session> --focus=false --shell=none -- \
  <rexroster on that host> tag "$REX_BLOCK" --task '<the task>' -- <command on that host> <args...>
```

It prints the new block id.

Then follow that session as a source, `<host>:<session id>`:

```sh
rexroster events "$REX_BLOCK" --reports <dir> --source <host>:<session id>
```

- Lines about those workers name them `<host>/<name>`, for example
  `bert/fix-login done`. Every source merges into one stream.
- A source's stream that ends prints
  `rexroster events: <host>: the rex event stream ended, reconnecting`, and
  `rexroster events: <host>: reconnected` once it is back. Its workers are
  kept meanwhile. Only your own server's stream ending stops the command.
- A source it can't reach at the start prints
  `rexroster events: <host>: can't connect, retrying: <error>`.
- It exits once no source has workers left. A source it has never reached may
  have some, so it goes on until it has reached that one.
- An empty host, as in `:session:…`, is another session on your own server. Its
  workers are named `local/<name>`.
- Read or close such a worker with `rex -S <host> …` and its session id, not
  `$REX_SESSION`.
- `--source` also works on `rexroster open` (a roster already open keeps the
  sources it started with) and the roster, which then list
  those workers with a column naming their host; they can't be shown in your
  tab. The user can set `sources = ["<host>:<session id>", …]` in the config
  file instead; `--source` replaces that list. If `events` can't read that file,
  it prints `rexroster events: following no sources from the config: <error>`.
- The watcher can't float those workers. With `notify = "cases"` it opens a
  case when one turns blocked; otherwise read its screen yourself when a
  `blocked` line comes.
- A report the worker writes lands on its own machine, so `--reports` finds it
  only if it is copied into `<dir>`, named by its label without the host.
  Keep labels unique across sources.

## Traps

- Closing a shown worker's pane ends the worker. Hide it with
  `session.detach_block`, or let the watcher do it.
- A Rex server restart stops every worker, the roster and `events`. Rex brings
  the blocks back with the same ids and labels, each running a shell, and then
  resumes Claude Code in those where it had taken a turn. A server that was
  killed may not bring back the newest blocks.
  - Trust `events` restarted with the same `--reports`. It prints
    `<name> closed` within about 10 s for each worker that wasn't resumed, and
    follows the others as before.
  - A resumed worker that was cut off in the middle of a turn waits at its
    prompt and doesn't go on by itself. That `events` prints
    `<name> idle: no report` for it after about 10 s, or a report's first line
    if it wrote one this turn. Read its screen, then send it a message to
    continue.
  - Don't trust the roster, or `events` without `--reports`: a resumed worker no
    longer has the record that names you, so they leave it out.
  - Without such an `events`, read a block's screen before you close it or start
    its work again. It may hold your worker, and a second one would do the same
    work twice.
  - Close the block of each worker that wasn't resumed (see
    [Close a worker](#close-a-worker)) and spawn its work again. `spawn` or
    `open` opens a new roster. The old roster's pane stays open, as a shell
    labelled `shell`.
- A pane has no real size until a client draws it. A detached block's `size`
  reports 80×24 with an empty `desired` list; don't trust it.
- `session.float_block` and `session.focus_block` fail on a detached block.
  Place it with `session.move_block` first.
- Pass absolute command paths to `spawn` and `tag`. The worker gets your
  `PATH` in front of the server's, but no shell, aliases or functions.

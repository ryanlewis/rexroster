-- Float detached workers that are waiting on you.
--
-- When a detached block reports `blocked` (a Claude Code permission prompt,
-- say), move it into its session's active window as a floating layer, so you
-- see it. When it reports anything else, or exits, put it back out of sight.
-- Blocks that are already placed are left alone: you can see those. A block
-- whose session has no window floats once it has one.
--
-- What it floated is kept in a state file, so the next watcher can put it
-- back, or keep it and its case. On start it also looks for blocks that are
-- blocked already. The watcher can be killed at any point, so what it is about
-- to do to a pane or a case is in the file before it does it.
--
-- `rexroster watch` runs this with `rex do -e <script> --all`, and puts one
-- line in front of it that sets NOTIFY:
--
--   "none"   only float and sink (the default)
--   "cases"  also open a "stuck" case with the prompt's message when a block
--            blocks, and withdraw it when the block moves on. This needs the
--            `cases` CLI on PATH.

local NOTIFY = NOTIFY or "none"

local BOUNDS = { 0.1, 0.08, 0.8, 0.8 }
local TERMINAL = "com.superlogical.terminal"
-- How long to wait before looking again after a call to Rex failed, like
-- REREAD_SECS in src/watch.rs.
local RESCAN_SECS = 30
-- How often a case is tried to be withdrawn, like WITHDRAW_TRIES there.
local WITHDRAW_TRIES = 20
-- How many records Rex keeps for a block (not documented, but measured).
local RECORDS = 64
-- Once calls to `cases` took this long, leave it alone for a while, so that
-- events come through.
local SLOW_SECS, PAUSE_SECS = 1, 2

-- The state file, which `rexroster watch` names. Without it nothing is kept.
local STATE = os.getenv("REXROSTER_WATCH_STATE")
-- This run of the Rex server, once Rex has said.
local RUN
-- The descriptor that holds the watcher's lock, if `sh` can close it: it need
-- not know one above 9.
local LOCK_FD = (os.getenv("REXROSTER_WATCH_LOCK_FD") or ""):match("^%d$")

-- block_id -> { session = id, case = id, label = text, msg = text, asking = bool,
--               moving = bool, ending = bool, unseen = bool, by_hand = bool,
--               check = bool, tried = n, since = n, told = bool,
--               evicted = bool }
-- `case` is nil until `cases` opened one, and false if it may have.
-- `msg` is the prompt it was floated for, which tells it from a later one.
-- `asking` is set from before `cases` is asked until it gives an id.
-- `moving` is set from before the block is moved into view until it floats.
-- `ending` is set once the block moved on, until it is out of view.
-- `unseen` marks a block that couldn't be floated yet.
-- `by_hand` marks one that was placed by hand meanwhile. It isn't ours to hide.
-- `evicted` is set while Rex has dropped its record to make room for newer ones.
-- `tried` is the number of the last `cases open` that failed, and `since` is
-- when the block began to wait for the next one.
-- `told` is set once the log says that the session has no window.
-- `check` marks a block the scan is to look at: one from the state file, or one
-- a failed call left in doubt.
local floated = {}

-- The state file's blocks, until RUN tells whether they are from this run of
-- the server. No event moves them before that.
local waiting = {}

-- The cases to withdraw, until `cases` did: { id = id, tries = n, tried = n }.
-- `tried` is the number of the last call that failed, and `tries` counts them.
local owed = {}

-- A failed call says nothing about its block, so nothing is done on the
-- strength of one: the scan looks again later.
local scan
local scan_due = false
local function look_again(err)
  if scan_due then return end
  scan_due = true
  rex.log("warn", "looking again in " .. RESCAN_SECS .. " s: " .. err)
  rex.after(RESCAN_SECS, function()
    scan_due = false
    scan()
  end)
end

-- Write the state file, whole or not at all. If that fails, go on without.
-- Until RUN is known, the file stays as the last watcher left it.
local function save()
  if not STATE or not RUN then return end
  local blocks = {}
  for id, f in pairs(floated) do
    blocks[id] = {
      session = f.session, case = f.case or nil, msg = f.msg, asking = f.asking and f.label or nil,
      moving = f.moving, ending = f.ending, unseen = f.unseen, by_hand = f.by_hand,
      evicted = f.evicted,
    }
  end
  local withdraw = {}
  for i, o in ipairs(owed) do withdraw[i] = o.id end
  local tmp = STATE .. ".tmp"
  local file, err = io.open(tmp, "w")
  local ok = file
  if file then
    ok, err = file:write(rex.json.encode{ run = RUN, blocks = blocks, withdraw = withdraw })
    local closed, close_err = file:close()
    if ok and not closed then ok, err = nil, close_err end
  end
  if ok then ok, err = os.rename(tmp, STATE) end
  if not ok then rex.log("warn", "can't write the state file: " .. tostring(err)) end
end

-- A block in the active window's tiled layout: the focused one if it is
-- tiled, else the first tiled block, else the focused block. Anchoring on a
-- block in a floating layer (a roster, say) would split the worker into that
-- layer instead. Nil if there is no such block, or nil and an error.
local function anchor(session_id)
  local view, err = rex.session.view{ session_id = session_id }
  if not view then return nil, err end
  for _, w in ipairs(view.windows or {}) do
    if w.window_id == view.active_window_id then
      for _, layer in ipairs(w.layers or {}) do
        if layer.kind == "tiled" and layer.blocks and layer.blocks[1] then
          for _, b in ipairs(layer.blocks) do
            if b.block_id == w.focused_block_id then return b.block_id end
          end
          return layer.blocks[1].block_id
        end
      end
      return w.focused_block_id
    end
  end
end

-- Start `cases` without the lock, which it would keep if it outlived the
-- watcher. Rex stops it when the handler or timer returns.
local function start_cases(...)
  local argv = { "cases", ... }
  if LOCK_FD then argv = { "sh", "-c", "exec " .. LOCK_FD .. '>&-; exec "$@"', "sh", unpack(argv) } end
  return rex.exec.start(argv, { timeout = 10 })
end

-- Wait for a call from `start_cases`. No event comes meanwhile, so if the call
-- is slow, look for other blocks to float. Many short calls hold events up as
-- well, so `spent` adds up what they took since `cases` was last left alone.
local float_blocked
local slow
local spent, last_call = 0, 0
local function finish(call, err)
  local r
  local start = rex.time.monotonic()
  if start - last_call >= PAUSE_SECS then spent = 0 end
  while call do
    r, err = call:wait(1)
    if r or err ~= "timeout" then break end
    float_blocked()
  end
  last_call = rex.time.monotonic()
  spent = spent + last_call - start
  slow = spent >= SLOW_SECS
  local why = r and r.timed_out and "timed out" or r and r.stderr or err
  return r, (tostring(why):gsub("%s+$", ""))
end

-- The calls to `cases` that failed are numbered. Those up to `due` can be made
-- again.
local failures, due, retrying = 0, 0, false
local call_cases
local function try_again(o)
  failures = failures + 1
  o.tried, o.since = failures, rex.time.monotonic()
  if retrying then return end
  retrying = true
  rex.after(RESCAN_SECS, function()
    due, retrying = failures, false
    call_cases()
  end)
end
local function is_due(o) return (o.tried or 0) <= due end

local function open_case(f)
  f.asking = true
  save()
  -- With `=`, a text that starts with a dash isn't taken for a flag.
  local r, why = finish(start_cases(
    "open", "--json",
    "--kind=stuck", "--urgency=blocking",
    "--title=" .. f.label .. " is waiting on a prompt",
    "--body=" .. ((f.msg ~= nil and f.msg ~= "") and f.msg or "Blocked with no message."),
    "--worker=" .. f.label, "--label=rex-watch"
  ))
  local ok, v = pcall(rex.json.decode, r and r.ok and r.stdout or "")
  if ok and type(v) == "table" and type(v.id) == "string" then
    f.case, f.asking = v.id, nil
  elseif r and (r.ok or r.timed_out or r.code < 0 or why:find("may or may not have been stored", 1, true)) then
    -- Asked again, it could open one more each time.
    f.case = false
    rex.log("warn", "cases open gave no id, so a case may be open for " .. f.label .. ": " .. why)
  else
    f.asking = nil
    rex.log("warn", "cases open failed for " .. f.label .. ", trying again within 30 s: " .. why)
    try_again(f)
  end
  save()
end

-- Open the cases that are missing, the one that waited longest first, until
-- `cases` was slow.
local function open_missing_cases()
  if NOTIFY ~= "cases" then return end
  local f
  repeat
    f = nil
    for _, g in pairs(floated) do
      if g.case == nil and not g.check and is_due(g) and (not f or (g.since or 0) < (f.since or 0)) then f = g end
    end
    if f then open_case(f) end
  until slow or not f
end

-- Take the case off a block, to be withdrawn. Save after this.
local function owe(f)
  if f.case then owed[#owed + 1] = { id = f.case, tries = 0 } end
  f.case = nil
end

local function withdraw_owed()
  local calls, left = {}, {}
  for _, o in ipairs(owed) do
    if is_due(o) then
      calls[o] = { start_cases("withdraw", o.id, "--reason", "No longer blocked") }
    end
  end
  for _, o in ipairs(owed) do
    if calls[o] then
      local r, why = finish(unpack(calls[o], 1, 2))
      -- With 3, `cases` says that this case can't be withdrawn any more.
      if not r or not (r.ok or r.code == 3) then
        o.tries = o.tries + 1
        if o.tries < WITHDRAW_TRIES then
          left[#left + 1] = o
          rex.log("warn", "cases withdraw failed for " .. o.id .. ", trying again within 30 s: " .. why)
          try_again(o)
        else
          rex.log("warn", "case " .. o.id .. " may still be open; cases withdraw keeps failing: " .. why)
        end
      end
    else
      left[#left + 1] = o
    end
  end
  owed = left
  if next(calls) then save() end
end

-- Bring the cases in line with the blocks: first those that someone is to see.
-- A handler does this last, as `cases` can be slow. No event is handled during
-- a call, so after slow ones `cases` is left alone for a while. Opening and
-- withdrawing take turns then.
local first, second, paused = open_missing_cases, withdraw_owed, false
function call_cases()
  if paused then return end
  slow = false
  first()
  if slow then
    first, second = second, first
  else
    second()
  end
  if not slow then return end
  paused = true
  rex.after(PAUSE_SECS, function()
    paused = false
    call_cases()
  end)
end

-- Float a detached block that is blocked on `msg`. One that can't be floated
-- is `unseen`, and gets its case all the same. Returns an error if a call
-- failed and the block may still need floating.
local function float(session_id, block_id, msg)
  local at = { session_id = session_id, block_id = block_id }
  local d, err = rex.session.describe_block(at)
  if not d then return err end
  local f = floated[block_id] or {}
  if d.block.placement ~= "detached" then
    if f.unseen then
      f.unseen, f.by_hand = nil, true
      save()
    end
    return
  end
  floated[block_id] = f
  f.session, f.label, f.msg = session_id, d.block.label or block_id, msg
  f.since = f.since or rex.time.monotonic()
  local a, _
  a, err = anchor(session_id)
  if a then
    f.moving, f.unseen, f.by_hand = true, nil, nil
    save()
    _, err = rex.session.move_block{ session_id = session_id, block_id = block_id, anchor_block_id = a }
    if err then
      -- Rex may have moved it and only the reply got lost.
      d = rex.session.describe_block(at)
      if not d then
        f.check = true
        return err
      end
      if d.block.placement ~= "detached" then err = nil end
    end
  elseif not err and not f.told then
    f.told = true
    rex.log("warn", f.label .. " is blocked, and floats once its session has a window")
  end
  if not a or err then
    f.moving, f.unseen = nil, true
    save()
    return err
  end
  _, err = rex.session.float_block{ session_id = session_id, block_id = block_id, bounds = BOUNDS }
  if err then rex.log("warn", "float_block: " .. err) end
  f.moving = nil
  save()
  print("floated " .. f.label .. ": " .. (msg or ""))
end

-- `session_id` is the session the block is in now, or nil if it closed. Its
-- case is owed after this.
local function sink(session_id, block_id)
  local f = floated[block_id]
  if not f then return end
  owe(f)
  local ours = not (f.unseen or f.by_hand)
  if session_id and ours then
    f.ending = true
    save()
    local _, err = rex.session.detach_block{ session_id = session_id, block_id = block_id }
    if err then
      -- Still in view, so still ours.
      f.check = true
      return look_again(err)
    end
  end
  floated[block_id] = nil
  save()
  if ours then print("sank " .. block_id) end
end

-- Where a block is now: a table with its `session_id` and `label`, and a
-- `window_id` unless it is detached; false if no session has it, or nil and an
-- error.
local function find(block_id)
  local r, err = rex.call("target.resolve", { kinds = { "block" }, queries = { block_id } })
  local hit = r and r.results and r.results[1]
  if not hit then return nil, err or "target.resolve gave no result" end
  return hit.status == "resolved" and hit.target or false
end

-- Set or clear whether Rex evicted a block's own record.
local function set_evicted(block_id, evicted)
  local f = floated[block_id] or waiting[block_id]
  if not f or f.evicted == evicted then return end
  f.evicted = evicted
  save()
end

-- A block's own record, {} if it has none, or nil and an error. One that Rex
-- evicted still holds: a new one comes with an event.
local function root_record(session_id, block_id)
  local st, err = rex.block.call(TERMINAL, "program_status", { session_id = session_id, block_id = block_id })
  if not st then return nil, err end
  for _, r in ipairs(st.records or {}) do
    if r.id == nil or r.id == "" then
      set_evicted(block_id, nil)
      return r
    end
  end
  -- With this many left, it was evicted too, and the event was missed.
  if #(st.records or {}) >= RECORDS then set_evicted(block_id, true) end
  local f = floated[block_id]
  return f and f.evicted and { state = "blocked", msg = f.msg } or {}
end

-- Whether a block is blocked on `msg` now. An event can't say so, as it may have
-- waited behind a slow `cases`. Returns nil if Rex can't say, and leaves the
-- block to the scan.
local function is_on(ctx, msg)
  local root, err = root_record(ctx.session_id, ctx.block_id)
  if root then return root.state == "blocked" and (root.msg or "") == (msg or "") end
  local f = floated[ctx.block_id]
  if f then f.check = true end
  look_again(err)
end

-- An event says that the block moved on.
local function moved_on(ctx)
  local f = floated[ctx.block_id]
  if f and is_on(ctx, f.msg) == false then sink(ctx.session_id, ctx.block_id) end
end

rex.on("terminal.program_status_changed", function(ctx, ev)
  -- Only the program's own record (no id), not its sub-tasks. src/events.rs
  -- turns every record into a roster row, so it tracks each id; the watcher
  -- floats on the prompt the worker itself is waiting on, so a subagent's
  -- record, set or removed, never moves the block. An id that isn't a
  -- string names no record, as in src/events.rs, so it is ignored too.
  if ev.id ~= nil and ev.id ~= "" then return end
  set_evicted(ctx.block_id, nil)
  -- A null record, or one without a state, is a removal, as in
  -- src/events.rs, so it sinks the block like any state but blocked.
  local state = type(ev.record) == "table" and ev.record.state
  if state == "blocked" then
    local f, msg = floated[ctx.block_id], ev.record.msg
    if f and not f.case and not f.check and (f.msg or "") ~= (msg or "") and is_on(ctx, msg) then
      -- The case that didn't open was for another prompt.
      f.msg, f.case, f.tried = msg, nil, nil
    elseif not f and not waiting[ctx.block_id] and is_on(ctx, msg) then
      local err = float(ctx.session_id, ctx.block_id, msg)
      if err then look_again(err) end
    end
  else
    moved_on(ctx)
  end
  call_cases()
end)

-- Only the root record's removal sinks the block. A subagent's record goes
-- when it finishes, named in `ids`; that says nothing about the prompt still
-- waiting. A missing or null `ids` is the root, else the listed ids, falling
-- back to `id`, as src/events.rs reads it. An id that isn't a string names
-- nothing.
local function removes_root(ev)
  if type(ev.ids) ~= "table" then return ev.id == nil or ev.id == "" end
  for _, i in ipairs(ev.ids) do
    if i == "" then return true end
  end
  return false
end

local function removed(ctx, ev)
  local f = floated[ctx.block_id] or waiting[ctx.block_id]
  -- No list names an evicted record, but its program can end all the same.
  local ended = f and f.evicted and (ev.reason == "foreground" or ev.reason == "child_exited")
  if not (removes_root(ev) or ended) then return end
  set_evicted(ctx.block_id, ev.reason == "evicted" or nil)
  moved_on(ctx)
  call_cases()
end

-- Rex sends program_status_removed (also when a program exits). Rex's events
-- reference doesn't list program_status_cleared and it hasn't been seen, but
-- src/events.rs reads it as a removal, so the watcher does too.
rex.on("terminal.program_status_removed", removed)
rex.on("terminal.program_status_cleared", removed)
rex.on("block_closed", function(_, ev)
  local f = floated[ev.block_id]
  if not f then return end
  -- A tab that moves to another session closes its blocks in the old one.
  local now, err = find(ev.block_id)
  if now == false then
    sink(nil, ev.block_id)
    return call_cases()
  end
  if not now then
    f.check = true
    return look_again(err)
  end
  f.session = now.session_id
  save()
end)

-- The session may have a window now.
rex.on("session_view_changed", function(ctx)
  local unseen = {}
  for id, f in pairs(floated) do
    if f.unseen and not f.check and f.session == ctx.session_id then unseen[id] = f end
  end
  for id, f in pairs(unseen) do
    local err = float(ctx.session_id, id, f.msg)
    if err then look_again(err) end
  end
end)

-- Read what the last watcher floated. Returns the run it was in.
local function load()
  if not STATE then return end
  local file, err = io.open(STATE)
  local ok, v
  if file then
    ok, v, err = pcall(rex.json.decode, (file:read("*a")))
    file:close()
  end
  if not ok or type(v) ~= "table" or type(v.blocks) ~= "table" then
    return rex.log("warn", "starting with no saved state: " .. (err or STATE .. " is damaged"))
  end
  for id, f in pairs(v.blocks) do
    local case = type(f) == "table" and type(f.case) == "string" and f.case or nil
    if type(f) == "table" then
      waiting[id] = {
        session = f.session, case = case, msg = f.msg, moving = f.moving, ending = f.ending, unseen = f.unseen,
        by_hand = f.by_hand, evicted = f.evicted, check = true,
      }
      if not case and type(f.asking) == "string" then
        rex.log("warn", "a case opened earlier for " .. f.asking .. " may still be open")
      end
    end
  end
  for _, case in ipairs(type(v.withdraw) == "table" and v.withdraw or {}) do owe{ case = case } end
  return v.run
end
local saved_run = load()

-- Take over what the last watcher floated. If the Rex server has restarted
-- since, those prompts are gone, and the panes are plain shells or programs
-- Rex resumed, which you may be using: withdraw the cases, and leave the panes
-- where they are. Returns an error if Rex can't say which it is.
local function take_over()
  if RUN then return end
  local st, err = rex.call("server.status", {})
  if not st then return err end
  RUN = st.instance_id or "unknown"
  for id, f in pairs(waiting) do
    if saved_run == RUN then
      floated[id] = f
    else
      owe(f)
    end
  end
  waiting = {}
  save()
end

-- Take up a float that is still blocked, at `now` (from `find`), on `msg`.
-- Returns an error like `float`.
local function keep(id, f, now, msg)
  local same = not f.ending and (f.msg or "") == (msg or "")
  if not same then owe(f) end
  f.session, f.label, f.msg = now.session_id, now.label or id, msg
  f.ending, f.check = nil, nil
  -- One you put out of sight stays there, until another prompt.
  if not now.window_id and (f.moving or f.unseen or not same) then
    f.moving, f.unseen = nil, true
    save()
    return float(now.session_id, id, msg)
  end
  if now.window_id and f.unseen then f.unseen, f.by_hand = nil, true end
  -- Killed before it floated, or before that was saved: then this fails.
  if f.moving then rex.session.float_block{ session_id = now.session_id, block_id = id, bounds = BOUNDS } end
  f.moving = nil
  save()
end

-- Float every detached block that is blocked now. A call that fails skips only
-- what it was for, and the scan runs again later.
function float_blocked()
  local sessions, err = rex.call("session.list", {})
  if not sessions then look_again(err) end
  for _, s in ipairs(sessions and sessions.sessions or {}) do
    local list, err = rex.session.list_blocks{ session_id = s.session_id }
    if not list then look_again(err) end
    for _, b in ipairs(list and list.blocks or {}) do
      if b.placement == "detached" and b.creator_name == TERMINAL
        and not floated[b.block_id] and not waiting[b.block_id] then
        local root, err = root_record(s.session_id, b.block_id)
        if root and root.state == "blocked" then err = float(s.session_id, b.block_id, root.msg) end
        if err then look_again(err) end
      end
    end
  end
end

-- Float what is blocked, and check each block the last watcher floated or a
-- failed call left in doubt. `cases` can be slow, so it comes after the floats.
function scan()
  local err = take_over()
  if err then look_again(err) end
  float_blocked()
  local check = {}
  for id, f in pairs(floated) do
    if f.check or f.unseen then check[id] = f end
  end
  for id, f in pairs(check) do
    local now, err = find(id)
    local root
    if now then root, err = root_record(now.session_id, id) end
    if now == false then
      sink(nil, id)
    elseif not root then
      look_again(err)
    elseif root.state ~= "blocked" then
      sink(now.session_id, id)
    else
      err = keep(id, f, now, root.msg)
      if err then look_again(err) end
    end
  end
  call_cases()
end

-- A timer runs only once Rex sends this script its events, and those that come
-- during the scan are handled after it, so no change is missed.
rex.after(0, scan)

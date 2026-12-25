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
--            floats, and withdraw it when the block sinks. This needs the
--            `cases` CLI on PATH.

local NOTIFY = NOTIFY or "none"

local BOUNDS = { 0.1, 0.08, 0.8, 0.8 }
local TERMINAL = "com.superlogical.terminal"
-- How long to wait before looking again after a call to Rex failed, like
-- REREAD_SECS in src/watch.rs.
local RESCAN_SECS = 30

-- The state file, which `rexroster watch` names. Without it nothing is kept.
local STATE = os.getenv("REXROSTER_WATCH_STATE")
-- This run of the Rex server, once Rex has said.
local RUN
-- The descriptor that holds the watcher's lock, if `sh` can close it: it need
-- not know one above 9.
local LOCK_FD = (os.getenv("REXROSTER_WATCH_LOCK_FD") or ""):match("^%d$")

-- block_id -> { session = id, case = id, label = text, msg = text, asking = bool,
--               moving = bool, ending = bool, unseen = bool, by_hand = bool,
--               evicted = bool, check = bool, told = bool }
-- `case` is nil until `cases` was asked for one, and false if it gave none.
-- `msg` is the prompt it was floated for, which tells it from a later one.
-- `asking` is set from before `cases` is asked until it gives an id.
-- `moving` is set from before the block is moved into view until it floats.
-- `ending` is set once the block moved on, until it is out of view.
-- `unseen` marks a block that couldn't be floated yet.
-- `by_hand` marks one that was placed by hand meanwhile. It isn't ours to hide.
-- `evicted` is set when Rex drops its record to make room for newer ones.
-- `told` is set once the log says that the session has no window.
-- `check` marks a block the scan is to look at: one from the state file, or one
-- a failed call left in doubt.
local floated = {}

-- The state file's blocks, until RUN tells whether they are from this run of
-- the server. No event moves them before that.
local waiting = {}

-- The cases to withdraw, until `cases` was asked to.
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
      moving = f.moving, ending = f.ending, unseen = f.unseen, by_hand = f.by_hand, evicted = f.evicted,
    }
  end
  local tmp = STATE .. ".tmp"
  local file, err = io.open(tmp, "w")
  local ok = file
  if file then
    ok, err = file:write(rex.json.encode{ run = RUN, blocks = blocks, withdraw = owed })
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

-- The command that runs `cases` without the lock, which it would keep if it
-- outlived the watcher.
local function cases(...)
  if not LOCK_FD then return { "cases", ... } end
  return { "sh", "-c", "exec " .. LOCK_FD .. '>&-; exec "$@"', "sh", "cases", ... }
end

local function open_case(label, msg)
  local r = rex.exec(cases(
    "open", "--json",
    "--kind", "stuck", "--urgency", "blocking",
    "--title", label .. " is waiting on a prompt",
    "--body", (msg ~= nil and msg ~= "") and msg or "Blocked with no message.",
    "--worker", label, "--label", "rex-watch"
  ), { timeout = 10 })
  if r and r.ok then
    -- A bad reply must not stop the float from being recorded.
    local ok, v = pcall(rex.json.decode, r.stdout)
    if ok and type(v) == "table" then return v.id end
  end
  rex.log("warn", "cases open failed: " .. ((r and r.stderr) or "did not run"))
end

-- Take the case off a block, to be withdrawn. Save after this.
local function owe(f)
  if f.case then owed[#owed + 1] = f.case end
  f.case = nil
end

-- Withdraw the cases that are owed. A handler does this last, as `cases` can
-- be slow. Not detached: Rex would let the calls outlive the watcher.
local function withdraw_owed()
  if #owed == 0 then return end
  local calls = {}
  for i, id in ipairs(owed) do
    calls[i] = rex.exec.start(cases("withdraw", id, "--reason", "No longer blocked"), { timeout = 10 })
  end
  for _, call in ipairs(calls) do call:wait() end
  owed = {}
  save()
end

local function open_missing_case(f)
  if NOTIFY ~= "cases" then return end
  if f.case ~= nil then return end
  f.asking = true
  save()
  f.case = open_case(f.label, f.msg) or false
  if f.case then f.asking = nil end
  save()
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
  f.evicted = nil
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

-- A block's own record, or {} if it has none. One of `f` that Rex dropped to
-- make room still holds, as the block has told of no other state, unless its
-- program ended: then only records that are done or failed are left. Returns
-- nil and an error if Rex can't say.
local function root_record(session_id, block_id, f)
  local st, err = rex.block.call(TERMINAL, "program_status", { session_id = session_id, block_id = block_id })
  if not st then return nil, err end
  local runs = false
  for _, r in ipairs(st.records or {}) do
    if r.id == nil or r.id == "" then
      if f then f.evicted = nil end
      return r
    end
    runs = runs or r.state ~= "done" and r.state ~= "error"
  end
  return f and f.evicted and runs and { state = "blocked", msg = f.msg } or {}
end

rex.on("terminal.program_status_changed", function(ctx, ev)
  -- Only the program's own record (no id), not its sub-tasks. src/events.rs
  -- turns every record into a roster row, so it tracks each id; the watcher
  -- floats on the prompt the worker itself is waiting on, so a subagent's
  -- record, set or removed, never moves the block. An id that isn't a
  -- string names no record, as in src/events.rs, so it is ignored too.
  if ev.id ~= nil and ev.id ~= "" or ev.reason == "evicted" then return end
  local f = floated[ctx.block_id]
  if f and f.evicted then
    f.evicted = nil
    save()
  end
  -- A null record, or one without a state, is a removal, as in
  -- src/events.rs, so it sinks the block like any state but blocked.
  local state = type(ev.record) == "table" and ev.record.state
  if state == "blocked" then
    if not floated[ctx.block_id] and not waiting[ctx.block_id] then
      local err = float(ctx.session_id, ctx.block_id, ev.record.msg)
      if err then look_again(err) end
      if floated[ctx.block_id] then open_missing_case(floated[ctx.block_id]) end
    end
  else
    sink(ctx.session_id, ctx.block_id)
    withdraw_owed()
  end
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
  if ev.reason == "evicted" then
    -- It made room for newer records, as Rex keeps so many for a block, and
    -- was not taken back.
    if f and not f.ending and removes_root(ev) then
      f.evicted = true
      save()
    end
    return
  end
  if not removes_root(ev) then
    -- An evicted root is in no list, so see whether this was the end of it.
    if not (f and f.evicted) then return end
    local root, err = root_record(ctx.session_id, ctx.block_id, f)
    if not root then
      f.check = true
      return look_again(err)
    end
    if root.state == "blocked" then return end
  end
  sink(ctx.session_id, ctx.block_id)
  withdraw_owed()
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
    return withdraw_owed()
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
  for _, case in ipairs(type(v.withdraw) == "table" and v.withdraw or {}) do owed[#owed + 1] = case end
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

-- Float every detached block that is blocked now, and check each one the last
-- watcher floated. A call that fails skips only what it was for, and the scan
-- runs again later. `cases` can be slow, so it is called after the floats.
function scan()
  local err = take_over()
  if err then look_again(err) end
  local sessions
  sessions, err = rex.call("session.list", {})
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
  local check = {}
  for id, f in pairs(floated) do
    if f.check or f.unseen then check[id] = f end
  end
  for id, f in pairs(check) do
    local now, err = find(id)
    local root
    if now then root, err = root_record(now.session_id, id, f) end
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
  for _, f in pairs(floated) do
    if not f.check then open_missing_case(f) end
  end
  withdraw_owed()
end

-- A timer runs only once Rex sends this script its events, and those that come
-- during the scan are handled after it, so no change is missed.
rex.after(0, scan)

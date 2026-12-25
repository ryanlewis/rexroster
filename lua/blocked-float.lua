-- Float detached workers that are waiting on you.
--
-- When a detached block reports `blocked` (a Claude Code permission prompt,
-- say), move it into its session's active window as a floating layer, so you
-- see it. When it reports anything else, or exits, put it back out of sight.
-- Blocks that are already placed are left alone: you can see those.
--
-- What it floated is kept in a state file, so the next watcher can put it
-- back, or keep it and its case. On start it also looks for blocks that are
-- blocked already.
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
-- This run of the Rex server.
local RUN = (rex.call("server.status", {}) or {}).instance_id

-- block_id -> { session = id, case = id, label = text, msg = text, saved = bool }
-- `case` is nil until `cases` was asked for one, and false if it gave none.
-- `saved` marks a block from the state file that the scan hasn't checked yet.
local floated = {}

-- Write the state file, whole or not at all. If that fails, go on without.
local function save()
  if not STATE then return end
  local blocks = {}
  for id, f in pairs(floated) do
    blocks[id] = { session = f.session, case = f.case or nil }
  end
  local tmp = STATE .. ".tmp"
  local file, err = io.open(tmp, "w")
  local ok = file
  if file then
    ok, err = file:write(rex.json.encode{ run = RUN, blocks = blocks })
    file:close()
  end
  if ok then ok, err = os.rename(tmp, STATE) end
  if not ok then rex.log("warn", "can't write the state file: " .. tostring(err)) end
end

-- A block in the active window's tiled layout: the focused one if it is
-- tiled, else the first tiled block, else the focused block. Anchoring on a
-- block in a floating layer (a roster, say) would split the worker into that
-- layer instead.
local function anchor(session_id)
  local view = rex.session.view{ session_id = session_id }
  if not view then return nil end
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

local function open_case(label, msg)
  if NOTIFY ~= "cases" then return nil end
  local r = rex.exec({
    "cases", "open", "--json",
    "--kind", "stuck", "--urgency", "blocking",
    "--title", label .. " is waiting on a prompt",
    "--body", (msg ~= nil and msg ~= "") and msg or "Blocked with no message.",
    "--worker", label, "--label", "rex-watch",
  }, { timeout = 10 })
  if r and r.ok then
    -- A bad reply must not stop the float from being recorded.
    local ok, v = pcall(rex.json.decode, r.stdout)
    if ok and type(v) == "table" then return v.id end
  end
  rex.log("warn", "cases open failed: " .. ((r and r.stderr) or "did not run"))
end

local function close_case(id)
  if not id then return end
  rex.exec({ "cases", "withdraw", id, "--reason", "No longer blocked" }, { timeout = 10 })
end

local function open_missing_case(f)
  if f.case ~= nil then return end
  f.case = open_case(f.label, f.msg) or false
  save()
end

local function float(session_id, block_id, msg)
  local d = rex.session.describe_block{ session_id = session_id, block_id = block_id }
  if not d or d.block.placement ~= "detached" then return end
  local a = anchor(session_id)
  if not a then return end
  local _, err = rex.session.move_block{ session_id = session_id, block_id = block_id, anchor_block_id = a }
  if err then return rex.log("warn", "move_block: " .. err) end
  local label = d.block.label or block_id
  floated[block_id] = { session = session_id, label = label, msg = msg }
  save()
  _, err = rex.session.float_block{ session_id = session_id, block_id = block_id, bounds = BOUNDS }
  if err then rex.log("warn", "float_block: " .. err) end
  print("floated " .. label .. ": " .. (msg or ""))
end

-- `session_id` is the session the block is in now, or nil if it closed.
local function sink(session_id, block_id)
  local f = floated[block_id]
  if not f then return end
  if session_id then
    local _, err = rex.session.detach_block{ session_id = session_id, block_id = block_id }
    if err then rex.log("warn", "detach_block: " .. err) end
  end
  close_case(f.case)
  floated[block_id] = nil
  save()
  print("sank " .. block_id)
end

-- Where a block is now: a table with its `session_id` and `label`, false if
-- no session has it, or nil and an error.
local function find(block_id)
  local r, err = rex.call("target.resolve", { kinds = { "block" }, queries = { block_id } })
  local hit = r and r.results and r.results[1]
  if not hit then return nil, err or "target.resolve gave no result" end
  return hit.status == "resolved" and hit.target or false
end

rex.on("terminal.program_status_changed", function(ctx, ev)
  -- Only the program's own record (no id), not its sub-tasks. src/events.rs
  -- turns every record into a roster row, so it tracks each id; the watcher
  -- floats on the prompt the worker itself is waiting on, so a subagent's
  -- record, set or removed, never moves the block. An id that isn't a
  -- string names no record, as in src/events.rs, so it is ignored too.
  if ev.id ~= nil and ev.id ~= "" then return end
  -- A null record, or one without a state, is a removal, as in
  -- src/events.rs, so it sinks the block like any state but blocked.
  local state = type(ev.record) == "table" and ev.record.state
  if state == "blocked" then
    if not floated[ctx.block_id] then
      float(ctx.session_id, ctx.block_id, ev.record.msg)
      if floated[ctx.block_id] then open_missing_case(floated[ctx.block_id]) end
    end
  else
    sink(ctx.session_id, ctx.block_id)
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
  if removes_root(ev) then sink(ctx.session_id, ctx.block_id) end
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
  local now = find(ev.block_id)
  if not now then return sink(nil, ev.block_id) end
  f.session = now.session_id
  save()
end)

-- Take in what the last watcher floated. If the Rex server has restarted
-- since, those prompts are gone, and the panes are plain shells or programs
-- Rex resumed, which you may be using: withdraw the cases, and leave the panes
-- where they are.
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
    if type(f) == "table" and v.run == RUN then
      floated[id] = { session = f.session, case = case, saved = true }
    elseif case then
      -- Not waited for, so a slow `cases` doesn't hold up the start.
      rex.exec.start({ "cases", "withdraw", case, "--reason", "No longer blocked" }, { timeout = 10 })
    end
  end
  save()
end

-- A block's own record, {} if it has none, or nil and an error.
local function root_record(session_id, block_id)
  local st, err = rex.block.call(TERMINAL, "program_status", { session_id = session_id, block_id = block_id })
  if not st then return nil, err end
  for _, r in ipairs(st.records or {}) do
    if r.id == nil or r.id == "" then return r end
  end
  return {}
end

-- Float every detached block that is blocked now, and check each one the last
-- watcher floated. A call that fails skips only what it was for, and the scan
-- runs again later. `cases` can be slow, so it is called after the floats.
local function scan()
  local failed
  local sessions, err = rex.call("session.list", {})
  if not sessions then failed = err end
  for _, s in ipairs(sessions and sessions.sessions or {}) do
    local list, err = rex.session.list_blocks{ session_id = s.session_id }
    if not list then failed = err end
    for _, b in ipairs(list and list.blocks or {}) do
      if b.placement == "detached" and b.creator_name == TERMINAL and not floated[b.block_id] then
        local root, err = root_record(s.session_id, b.block_id)
        if not root then failed = err end
        if root and root.state == "blocked" then float(s.session_id, b.block_id, root.msg) end
      end
    end
  end
  for id, f in pairs(floated) do
    if f.saved then
      local now, err = find(id)
      local root
      if now then root, err = root_record(now.session_id, id) end
      if now == false then
        sink(nil, id)
      elseif not root then
        failed = err
      elseif root.state ~= "blocked" then
        sink(now.session_id, id)
      else
        f.session, f.label, f.msg, f.saved = now.session_id, now.label or id, root.msg, nil
      end
    end
  end
  for _, f in pairs(floated) do
    if not f.saved then open_missing_case(f) end
  end
  if failed then
    rex.log("warn", "looking again in " .. RESCAN_SECS .. " s: " .. failed)
    rex.after(RESCAN_SECS, scan)
  end
end

load()
-- A timer runs only once Rex sends this script its events, and those that come
-- during the scan are handled after it, so no change is missed.
rex.after(0, scan)

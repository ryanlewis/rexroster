-- Float detached workers that are waiting on you.
--
-- When a detached block reports `blocked` (a Claude Code permission prompt,
-- say), move it into its session's active window as a floating layer, so you
-- see it. When it reports anything else, or exits, put it back out of sight.
-- Blocks that are already placed are left alone: you can see those.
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

-- block_id -> { case = id or nil, session = id }
local floated = {}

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

local function float(session_id, block_id, msg)
  local d = rex.session.describe_block{ session_id = session_id, block_id = block_id }
  if not d or d.block.placement ~= "detached" then return end
  local a = anchor(session_id)
  if not a then return end
  local _, err = rex.session.move_block{ session_id = session_id, block_id = block_id, anchor_block_id = a }
  if err then return rex.log("warn", "move_block: " .. err) end
  _, err = rex.session.float_block{ session_id = session_id, block_id = block_id, bounds = BOUNDS }
  if err then rex.log("warn", "float_block: " .. err) end
  local label = d.block.label or block_id
  floated[block_id] = { session = session_id, case = open_case(label, msg) }
  print("floated " .. label .. ": " .. (msg or ""))
end

local function sink(block_id, closed)
  local f = floated[block_id]
  if not f then return end
  floated[block_id] = nil
  if not closed then rex.session.detach_block{ session_id = f.session, block_id = block_id } end
  close_case(f.case)
  print("sank " .. block_id)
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
    if not floated[ctx.block_id] then float(ctx.session_id, ctx.block_id, ev.record.msg) end
  else
    sink(ctx.block_id, false)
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
  if removes_root(ev) then sink(ctx.block_id, false) end
end

-- Rex sends program_status_removed (also when a program exits). Rex's events
-- reference doesn't list program_status_cleared and it hasn't been seen, but
-- src/events.rs reads it as a removal, so the watcher does too.
rex.on("terminal.program_status_removed", removed)
rex.on("terminal.program_status_cleared", removed)
rex.on("block_closed", function(_, ev) sink(ev.block_id, true) end)

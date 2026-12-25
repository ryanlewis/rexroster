-- A pretend Rex for the watcher's script (lua/blocked-float.lua), for the
-- tests in src/watch.rs, which run it through `rex do -e` with the script
-- itself as the body of `watcher`. What the script does ends up in `log`.
local STATE = os.getenv("REXROSTER_WATCH_STATE")
local real_print = print
local json = rex.json
local handlers, timers, log = {}, {}, {}
-- block id -> { session =, placement =, records = }; `broken` names the calls
-- that fail; `run` is the server's run.
local blocks, broken, run, cases = {}, {}, "run-1", 0

local function note(s) log[#log + 1] = s end
local function reply(call, v)
  if broken[call] then return nil, call .. " broke" end
  return v
end
local function in_session(a)
  local b = blocks[a.block_id]
  if b and b.session == a.session_id then return b end
  return nil, "block not found"
end
local function run_cases(argv)
  if argv[2] == "withdraw" then return note("withdraw " .. argv[3]) end
  -- cases open --json --kind K --urgency U --title T --body B --worker W …
  note("open " .. argv[13] .. ": " .. argv[11])
  if broken.killed then error("the watcher is killed here") end
  if broken.cases then return { ok = false, stderr = "cases broke" } end
  cases = cases + 1
  return { ok = true, stdout = '{"id":"case-' .. cases .. '"}' }
end

-- A file whose last bytes don't fit on the disk, seen only when it closes.
local real_open = io.open
io.open = function(path, mode)
  local f, err = real_open(path, mode)
  if not (f and mode == "w" and broken.close) then return f, err end
  return { write = function() return true end, close = function() f:close() return nil, "disk full" end }
end

print = note
rex = {
  json = json,
  log = function(_, s) note("log: " .. s) end,
  on = function(name, f) handlers[name] = f end,
  after = function(_, f) timers[#timers + 1] = f end,
  exec = setmetatable({ start = function(argv, opts)
    -- Detached, it would keep the watcher's lock after the watcher.
    if opts.detach then note("detached") end
    run_cases(argv)
    return { wait = function() note("waited") end }
  end }, { __call = function(_, argv) return run_cases(argv) end }),
  call = function(method, a)
    if method == "server.status" then return reply(method, { instance_id = run }) end
    if method == "session.list" then
      return reply(method, { sessions = { { session_id = "s1" }, { session_id = "s2" } } })
    end
    local b = blocks[a.queries[1]]
    return reply(method, { results = { b and {
      status = "resolved", target = { session_id = b.session, label = a.queries[1] },
    } or { status = "not_found" } } })
  end,
  block = { call = function(_, _, a)
    local b, err = in_session(a)
    if not b then return nil, err end
    return reply("status " .. a.block_id, { records = b.records })
  end },
  session = {
    list_blocks = function(a)
      local out = {}
      for id, b in pairs(blocks) do
        if b.session == a.session_id then
          out[#out + 1] = { block_id = id, placement = b.placement, creator_name = "com.superlogical.terminal" }
        end
      end
      table.sort(out, function(x, y) return x.block_id < y.block_id end)
      return reply("list " .. a.session_id, { blocks = out })
    end,
    describe_block = function(a)
      local b, err = in_session(a)
      if not b then return nil, err end
      return reply("describe " .. a.block_id, { block = { placement = b.placement, label = a.block_id } })
    end,
    view = function()
      return reply("view", { active_window_id = "w", windows = { { window_id = "w",
        layers = { { kind = "tiled", blocks = { { block_id = "anchor" } } } } } } })
    end,
    move_block = function(a)
      if broken["move " .. a.block_id] then return nil, "move " .. a.block_id .. " broke" end
      in_session(a).placement = "placed"
      return reply("reply to move " .. a.block_id, {})
    end,
    float_block = function() return {} end,
    detach_block = function(a)
      local b, err = in_session(a)
      if not b then return nil, err end
      if broken["detach " .. a.block_id] then return nil, "detach " .. a.block_id .. " broke" end
      b.placement = "detached"
      return {}
    end,
  },
}

-- The world as a test drives it.
local function block(id, session, state, msg)
  blocks[id] = {
    session = session, placement = "detached",
    records = { { id = "sub", state = "blocked", msg = "not mine" }, { state = state, msg = msg } },
  }
end
-- A block's own record changes; a running watcher hears of it.
local function set(id, state, msg)
  blocks[id].records = { { state = state, msg = msg } }
  local f = handlers["terminal.program_status_changed"]
  if f then f({ session_id = blocks[id].session, block_id = id }, { record = blocks[id].records[1] }) end
end
local function close(id)
  local old = blocks[id].session
  blocks[id] = nil
  if handlers.block_closed then handlers.block_closed({ session_id = old, block_id = id }, { block_id = id }) end
end
local function transfer(id, to)
  local old = blocks[id].session
  blocks[id].session = to
  if handlers.block_closed then handlers.block_closed({ session_id = old, block_id = id }, { block_id = id }) end
end
local function tick()
  local due = timers
  timers = {}
  for _, f in ipairs(due) do f() end
end
local function kill() handlers, timers = {}, {} end
local function where(id) note(id .. " is " .. (blocks[id] and blocks[id].placement or "gone")) end
local function write_state(text)
  local f = assert(io.open(STATE, "w"))
  f:write(text)
  f:close()
end
local function fresh()
  kill()
  blocks, broken, run, cases, log = {}, {}, "run-1", 0, {}
  os.remove(STATE)
end


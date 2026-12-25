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
-- case id -> its text, while it is open; commands started and not waited for.
local open_cases, running = {}, 0
-- The watcher is killed at this many steps from now: before or after a thing
-- it does to Rex, `cases` or its state file.
local die_in
-- session id -> true while it has no window; what happens while a slow `cases`
-- runs, one entry for each second.
local no_window, meanwhile = {}, {}
-- How many seconds each call to `cases` takes, and the time.
local slow_cases, clock = 0, 0

local function note(s) log[#log + 1] = s end
local function reply(call, v)
  if broken[call] then return nil, call .. " broke" end
  return v
end
local function step()
  if not die_in then return end
  die_in = die_in - 1
  if die_in == 0 then error("killed", 0) end
end
local function in_session(a)
  local b = blocks[a.block_id]
  if b and b.session == a.session_id then return b end
  return nil, "block not found"
end
local function run_cases(argv)
  step()
  -- `cases` must not get the watcher's lock, which in_world says is on 7.
  if argv[1] == "sh" and argv[2] == "-c" and argv[3] == 'exec 7>&-; exec "$@"' and argv[4] == "sh" then
    local rest = {}
    for i = 5, #argv do rest[#rest + 1] = argv[i] end
    argv = rest
  else
    note("cases gets the lock")
  end
  if argv[2] == "withdraw" then
    note("withdraw " .. argv[3])
    if broken.withdraw then return broken.withdraw end
    open_cases[argv[3]] = nil
    step()
    return { ok = true, code = 0 }
  end
  -- The value of a flag, as `cases` reads it: it takes a text that starts with
  -- a dash only after a `=`.
  local function flag(name)
    for i = 3, #argv do
      local v = argv[i]:match("^%-%-" .. name .. "=(.*)$")
      if v then return v end
      if argv[i] == "--" .. name and argv[i + 1]:sub(1, 1) ~= "-" then return argv[i + 1] end
    end
    return "NO " .. name
  end
  note("open " .. flag("worker") .. ": " .. flag("body"))
  if flag("title") ~= flag("worker") .. " is waiting on a prompt" then note("title " .. flag("title")) end
  if broken.cases == true then return { ok = false, code = 1, stderr = "cases broke\n" } end
  if broken.cases then return broken.cases end
  cases = cases + 1
  open_cases["case-" .. cases] = flag("body")
  step()
  return { ok = true, code = 0, stdout = '{"id":"case-' .. cases .. '"}' }
end

-- A file whose last bytes don't fit on the disk, seen only when it closes.
local real_open = io.open
io.open = function(path, mode)
  local f, err = real_open(path, mode)
  if not (f and mode == "w" and broken.close) then return f, err end
  return { write = function() return true end, close = function() f:close() return nil, "disk full" end }
end

local real_rename = os.rename
os.rename = function(from, to)
  step()
  local ok, err = real_rename(from, to)
  step()
  return ok, err
end

print = note
rex = {
  json = json,
  log = function(_, s) note("log: " .. s) end,
  on = function(name, f) handlers[name] = f end,
  time = { monotonic = function() return clock end },
  after = function(_, f) timers[#timers + 1] = f end,
  exec = setmetatable({ start = function(argv, opts)
    -- Detached, it would keep the watcher's lock after the watcher.
    if opts.detach then note("detached") end
    local result = run_cases(argv)
    running = running + 1
    local left = slow_cases
    return { wait = function(_, seconds)
      local happens = table.remove(meanwhile, 1)
      if not happens and seconds and left > seconds then
        clock, left = clock + seconds, left - seconds
        return nil, "timeout"
      end
      if happens then
        clock = clock + 1
        if not seconds then note("nothing else can float now") end
        happens()
        if seconds then return nil, "timeout" end
      end
      clock, running = clock + left, running - 1
      return result
    end }
  end }, { __call = function(_, argv) return run_cases(argv) end }),
  call = function(method, a)
    if method == "server.status" then return reply(method, { instance_id = run }) end
    if method == "session.list" then
      return reply(method, { sessions = { { session_id = "s1" }, { session_id = "s2" } } })
    end
    local b = blocks[a.queries[1]]
    return reply(method, { results = { b and {
      status = "resolved", target = {
        session_id = b.session, label = a.queries[1], window_id = b.placement == "placed" and "w" or nil,
      },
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
    view = function(a)
      if no_window[a.session_id] then return reply("view", {}) end
      return reply("view", { active_window_id = "w", windows = { { window_id = "w",
        layers = { { kind = "tiled", blocks = { { block_id = "anchor" } } } } } } })
    end,
    move_block = function(a)
      if broken["move " .. a.block_id] then return nil, "move " .. a.block_id .. " broke" end
      step()
      local b = in_session(a)
      b.placement, b.layer = "placed", "tiled"
      step()
      if broken.after_move then broken["describe " .. a.block_id] = true end
      return reply("reply to move " .. a.block_id, {})
    end,
    float_block = function(a)
      step()
      in_session(a).layer = "floating"
      step()
      return {}
    end,
    detach_block = function(a)
      local b, err = in_session(a)
      if not b then return nil, err end
      if broken["detach " .. a.block_id] then return nil, "detach " .. a.block_id .. " broke" end
      step()
      b.placement, b.layer = "detached", nil
      step()
      return {}
    end,
  },
}

-- The world as a test drives it. Rex ends the commands a handler or timer
-- started when it returns.
local function run_handler(f, ...)
  f(...)
  if running > 0 then note("a command was cut off") end
end
local function block(id, session, state, msg)
  blocks[id] = {
    session = session, placement = "detached",
    records = { { id = "sub", state = "blocked", msg = "not mine" }, { state = state, msg = msg } },
  }
end
-- The session loses its windows, or gets one.
local function window(session, there)
  no_window[session] = not there or nil
  if handlers.session_view_changed then
    run_handler(handlers.session_view_changed, { session_id = session }, { revision = 1 })
  end
end
-- A block's own record changes; a running watcher hears of it.
local function set(id, state, msg)
  blocks[id].records = { { state = state, msg = msg } }
  local f = handlers["terminal.program_status_changed"]
  if f then run_handler(f, { session_id = blocks[id].session, block_id = id }, { record = blocks[id].records[1] }) end
end
-- Rex removes a block's records `ids`: its own, or a subagent's.
local function remove(id, ids, reason)
  local f = handlers["terminal.program_status_removed"]
  if f then run_handler(f, { session_id = blocks[id].session, block_id = id }, { ids = ids, reason = reason }) end
end
-- Newer records push the block's own out.
local function evict(id)
  blocks[id].records = { { id = "sub", state = "working" } }
  remove(id, { "" }, "evicted")
end
local function close(id)
  local old = blocks[id].session
  blocks[id] = nil
  if handlers.block_closed then run_handler(handlers.block_closed, { session_id = old, block_id = id }, { block_id = id }) end
end
local function transfer(id, to)
  local old = blocks[id].session
  blocks[id].session = to
  if handlers.block_closed then run_handler(handlers.block_closed, { session_id = old, block_id = id }, { block_id = id }) end
end
local function tick()
  local due = timers
  timers, clock = {}, clock + 30
  for _, f in ipairs(due) do run_handler(f) end
end
local function kill() handlers, timers, running = {}, {}, 0 end
local function where(id) note(id .. " is " .. (blocks[id] and blocks[id].placement or "gone")) end
local function write_state(text)
  local f = assert(io.open(STATE, "w"))
  f:write(text)
  f:close()
end
local function fresh()
  kill()
  blocks, broken, run, cases, log = {}, {}, "run-1", 0, {}
  open_cases, die_in, no_window, meanwhile, slow_cases = {}, nil, {}, {}, 0
  os.remove(STATE)
end


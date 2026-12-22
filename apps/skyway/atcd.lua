-- Skyway ATC server: the tower's brain. Runs from boot as a PogOS service (pogos.services), so pilots get answers
-- with nobody logged on; the Tower app on this computer and any number of remote consoles (role "console",
-- e.g. a pocket computer) show it and give the orders. Pilots talk to it as in lib.lua. Consoles:
--   console -> server { sky = "sub", since = newest log id held }   every 2 s; views stop 30 s after the last
--   server -> console { sky = "view", open, mode, closed, tpos, flights, pads, zones, log = { entries newer than since },
--                       controllers (local console only), me }        every second and after every order
--   console -> server { sky = "cmd", op, ... } -> { sky = "cmdr", op, ok, err, note } (+ { sky = "track", call, pts })
--   server -> console { sky = "denied", user }  the console's account isn't on the access list
-- A console on this computer uses the address "local": plain os events, never the network, always allowed.
-- The access list (T.controllers: account names or full addresses) is set from that local console.
-- State survives restarts in /skyway/tower.db, tracks of the last 20 flights in /skyway/tracks.db.
local SVC = "/apps/skyway/atcd.lua"
local inline = ... == "inline" -- run inside the Tower app (PogOS without boot services): stops with it, not by the list
if skyatc and skyatc.on then return end
local L = assert(loadfile("/apps/skyway/lib.lua", nil, _ENV))()
local db = dofile("/pog/db.lua")

local DB = "/skyway/tower.db"
local T = db.load(DB)
if T.open == nil then T.open = true end
T.mode, T.ground, T.ok, T.log = T.mode or "auto", T.ground or {}, T.ok or {}, T.log or {}
T.pads, T.zones, T.controllers = T.pads or {}, T.zones or {}, T.controllers or {} -- { { name, x, z } }, { { name, x, z, r } }, { "name" }
T.logN = T.logN or 0
for i = #T.log, 1, -1 do if not T.log[i].id then T.logN = T.logN + 1 T.log[i].id = T.logN end end -- logs from before ids
local TRACKS = "/skyway/tracks.db"
local tracks, tracksDirty, tracksSaved = db.load(TRACKS), false, os.clock() -- address -> { call, pts = { { t, x, z, alt } } }

local craft = {} -- address -> { call, x, y, z, alt, gs, hdg, vs, thr, seen, req, trail, ap, ctl, land, zone }
local subs = {} -- console address -> { seen, since }
local owner = {} -- flight address -> { src, by, t }: the console flying it
local tpos
local S = { on = true }
_G.skyatc = S

local function save() db.save(DB, T) end
local function log(text, col, alert)
  T.logN = T.logN + 1
  table.insert(T.log, 1, { id = T.logN, t = os.epoch("utc"), text = text, col = col, alert = alert })
  T.log[61] = nil
  save()
end

-- Who is giving the order: the account part of host.account.pognet; on this computer, the logged-on user.
local function who(src)
  if src == "local" then return S.localUser or "ATC" end
  return src:match("^[^.]+%.([^.]+)") or src
end
local function allowed(src)
  if src == "local" then return true end
  for _, n in ipairs(T.controllers) do if n == src or n == who(src) then return true end end
end

local function send(dst, m)
  if dst == "local" then os.queueEvent("pog_message", "local", m) return true end
  return pogos.net.send(dst, m)
end

local function stateOf(addr)
  if T.ground[addr] then return "grounded" end
  if not T.open then return "closed" end
  if T.mode == "auto" or T.ok[addr] then return "cleared" end
  return "pending"
end

local function reply(addr)
  local st = stateOf(addr)
  local why = st == "grounded" and T.ground[addr] or st == "closed" and T.closed or {}
  local traffic = {}
  for a, o in pairs(craft) do
    if a ~= addr and o.x and os.clock() - o.seen < 30 and #traffic < 16 then
      traffic[#traffic + 1] = { call = o.call, x = o.x, y = o.y, z = o.z, alt = o.alt, hdg = o.hdg, gs = o.gs, state = stateOf(a) }
    end
  end
  pogos.net.send(addr, { sky = "atc", state = st, reason = why.reason, by = why.by, tower = tpos, traffic = traffic, pads = T.pads, zones = T.zones })
end
local function pushAll() for a, o in pairs(craft) do if os.clock() - o.seen < 30 then reply(a) end end end

local function view(src)
  local s = subs[src]
  local flights, log = {}, {}
  for a, c in pairs(craft) do
    flights[#flights + 1] = { addr = a, call = c.call, x = c.x, y = c.y, z = c.z, alt = c.alt, gs = c.gs, hdg = c.hdg, vs = c.vs, thr = c.thr,
      age = os.clock() - c.seen, state = stateOf(a), gnd = T.ground[a] and T.ground[a].reason, req = c.req, ap = c.ap, ctl = c.ctl,
      land = c.land, zone = c.zone, trail = c.trail, by = owner[a] and os.clock() - owner[a].t < 3 * L.CTL and owner[a].by or nil }
  end
  for _, e in ipairs(T.log) do if e.id > s.since then log[#log + 1] = e end end
  s.since = T.logN
  send(src, { sky = "view", open = T.open, mode = T.mode, closed = T.closed, tpos = tpos, flights = flights, pads = T.pads, zones = T.zones,
    log = log, logN = T.logN, controllers = src == "local" and T.controllers or nil, me = who(src) })
end
local function pushViews()
  for src, s in pairs(subs) do
    if os.clock() - s.seen > 30 then subs[src] = nil else view(src) end
  end
end

-- Flight recorder: a point every 10 s, 180 per flight (30 min), the 20 most recent flights.
local function record(src, c)
  local now = math.floor(os.epoch("utc") / 1000)
  local tr = tracks[src]
  if not tr then
    local n, oldest, ot = 0, nil, nil
    for a, o in pairs(tracks) do
      n = n + 1
      local t = o.pts[#o.pts] and o.pts[#o.pts][1] or 0
      if not ot or t < ot then oldest, ot = a, t end
    end
    if n >= 20 then tracks[oldest] = nil end
    tr = { pts = {} }
    tracks[src] = tr
  end
  tr.call = c.call
  local lastPt = tr.pts[#tr.pts]
  if lastPt and now - lastPt[1] < 10 then return end
  tr.pts[#tr.pts + 1] = { now, math.floor(c.x), math.floor(c.z), c.alt and math.floor(c.alt) }
  if #tr.pts > 180 then table.remove(tr.pts, 1) end
  tracksDirty = true
end

-- From pilots.
local function pilot(src, m)
  if m.sky == "pos" then
    local c = craft[src]
    if not c then
      local count = 0
      for _ in pairs(craft) do count = count + 1 end
      if count >= 40 then return end
      c = { trail = {} }
      craft[src] = c
    end
    local fresh = not c.seen or os.clock() - c.seen > 60
    local call = L.str(m.call, 8):gsub("[^%w%-]", "")
    c.call = call ~= "" and call or src:match("^[^.]+")
    local x, z = L.num(m.x), L.num(m.z)
    if x and z then
      if c.x and math.abs(c.x - x) + math.abs(c.z - z) >= 2 then
        table.insert(c.trail, 1, { c.x, c.z })
        c.trail[7] = nil
      end
      c.x, c.y, c.z = x, L.num(m.y), z
    else c.x, c.y, c.z = nil, nil, nil end
    c.alt, c.gs, c.hdg, c.vs, c.thr = L.num(m.alt), L.num(m.gs), L.num(m.hdg), L.num(m.vs), L.num(m.thr)
    c.seen = os.clock()
    if fresh then log(c.call .. " checked in (" .. src .. ")", colors.cyan) end
    if m.req and not c.req and stateOf(src) ~= "cleared" then log(c.call .. " requests clearance", colors.orange, true) end
    c.req = m.req and true or nil
    if m.bypass then log(c.call .. " flew without ATC contact (bypass)", colors.orange) end
    local ap = type(m.ap) == "table" and L.num(m.ap.x) and L.num(m.ap.z) and m.ap
    c.ap = ap and { x = ap.x, z = ap.z, alt = L.num(ap.alt), forced = ap.forced == true, arrived = ap.arrived == true } or nil
    if ap and c.ap.arrived and not (c.apWas and c.apWas.arrived) then log(c.call .. " arrived at " .. ("%d %d"):format(ap.x, ap.z), colors.cyan) end
    if c.ap then c.ap.land = ap.land == true end
    c.apWas, c.ctl, c.land = c.ap, m.ctl == true, m.land == true
    local zone = type(m.zone) == "string" and L.name(m.zone) or nil
    if zone and zone ~= c.zone then log(c.call .. " ENTERED NO-FLY ZONE " .. zone, colors.red, true) end
    c.zone = zone
    if c.x then record(src, c) end
    reply(src)
  elseif m.sky == "msg" and craft[src] then
    log(craft[src].call .. ": " .. L.str(m.text, 120), colors.white, true)
  end
end

-- Orders from consoles. -> ok, err, note
local OPS = {}
function OPS.air(src, m, by)
  if m.open then T.open, T.closed = true, nil log("Airspace open (" .. by .. ")", colors.lime)
  else
    local why = L.str(m.reason, 60)
    if why == "" then return false, "Give a reason" end
    T.open, T.closed = false, { reason = why, by = by }
    log("Airspace CLOSED: " .. why .. " (" .. by .. ")", colors.red)
  end
  save() pushAll()
  return true
end
function OPS.mode(src, m, by)
  T.mode = m.mode == "manual" and "manual" or "auto"
  log(T.mode == "auto" and "Auto clearance: every flight is cleared" or "Manual clearance: new flights wait", colors.cyan)
  save() pushAll()
  return true
end
function OPS.clear(src, m, by, c)
  T.ground[m.addr], T.ok[m.addr] = nil, true
  log(c.call .. " cleared (" .. by .. ")", colors.lime)
  save() reply(m.addr)
  return true, nil, not T.open and "Airspace is closed: open it to release flights" or nil
end
function OPS.ground(src, m, by, c)
  local why = L.str(m.reason, 60)
  if why == "" then return false, "Give a reason" end
  T.ground[m.addr], T.ok[m.addr] = { reason = why, by = by, t = os.epoch("utc") }, nil
  log(c.call .. " GROUNDED: " .. why .. " (" .. by .. ")", colors.red)
  save() reply(m.addr)
  return true
end
function OPS.msg(src, m, by, c)
  local text = L.str(m.text, 120)
  if text == "" then return false, "Empty message" end
  if m.all then
    for a, o in pairs(craft) do if os.clock() - o.seen < 30 then pogos.net.send(a, { sky = "msg", text = text }) end end
    log("> ALL: " .. text .. " (" .. by .. ")", colors.yellow)
    return true
  end
  if not c then return false, "No such flight" end
  local sent, e = pogos.net.send(m.addr, { sky = "msg", text = text })
  if not sent then log("Not sent to " .. c.call .. ": " .. tostring(e), colors.red) return false, "Not sent: " .. tostring(e) end
  log("> " .. c.call .. ": " .. text .. " (" .. by .. ")", colors.yellow)
  return true
end
function OPS.route(src, m, by, c)
  if m.cancel then
    pogos.net.send(m.addr, { sky = "route", cancel = true })
    log("Route for " .. c.call .. " cancelled (" .. by .. ")", colors.purple)
    return true
  end
  local x, z = L.num(m.x), L.num(m.z)
  if not x or not z then return false, "No destination" end
  local why = m.reason and L.str(m.reason, 60) or nil
  local land = m.land == true or nil
  pogos.net.send(m.addr, { sky = "route", x = math.floor(x), z = math.floor(z), alt = L.num(m.alt), land = land, force = why and true or nil, reason = why })
  log(("%s %s route to %s"):format(why and "Forced" or "Offered", c.call, m.name and L.name(m.name) or ("%d %d"):format(x, z)) .. (land and ", land" or "")
    .. (why and ": " .. why or "") .. " (" .. by .. ")", why and colors.red or colors.purple)
  return true
end
function OPS.map(src, m, by)
  local kind, name = m.kind, L.name(m.name)
  if name == "" or not (kind == "pad" or kind == "zone" or kind == "del") then return false, "pad NAME, zone NAME RADIUS or del NAME" end
  local x, z, r = L.num(m.x), L.num(m.z), L.num(m.r)
  if kind ~= "del" and not (x and z) then return false, "Click the radar to drop a marker first" end
  if kind == "pad" and #T.pads >= 32 then return false, "32 pads at most" end
  if kind == "zone" and (not r or r < 1 or r > 5000) then return false, "zone NAME RADIUS (1-5000)" end
  if kind == "zone" and #T.zones >= 16 then return false, "16 zones at most" end
  for _, list in ipairs({ T.pads, T.zones }) do
    for i = #list, 1, -1 do if list[i].name == name then table.remove(list, i) end end
  end
  if kind == "del" then log("Removed " .. name .. " (" .. by .. ")", colors.cyan)
  elseif kind == "pad" then
    table.insert(T.pads, { name = name, x = math.floor(x), z = math.floor(z) })
    log(("Pad %s at %d %d (%s)"):format(name, x, z, by), colors.cyan)
  else
    table.insert(T.zones, { name = name, x = math.floor(x), z = math.floor(z), r = math.floor(r) })
    log(("No-fly zone %s at %d %d, %dm (%s)"):format(name, x, z, math.floor(r), by), colors.red)
  end
  save() pushAll()
  return true
end
function OPS.track(src, m)
  local tr = m.addr and tracks[m.addr]
  if not m.addr then
    local call = L.str(m.call, 8):upper()
    for _, o in pairs(tracks) do
      if o.call == call and #o.pts > 0 and (not tr or o.pts[#o.pts][1] > tr.pts[#tr.pts][1]) then tr = o end
    end
  end
  if not tr or #tr.pts == 0 then return false, "No recorded track" end
  send(src, { sky = "track", call = tr.call, pts = tr.pts })
  return true
end
-- One console flies a flight at a time; it holds it while it keeps sending (the pilot lets go after 3 * L.CTL s).
function OPS.ctl(src, m, by, c)
  local o = owner[m.addr]
  if o and o.src ~= src and os.clock() - o.t < 3 * L.CTL then return false, o.by .. " is flying " .. c.call end
  if m.off then
    owner[m.addr] = nil
    pogos.net.send(m.addr, { sky = "ctl", off = true })
    if o then log("Control of " .. c.call .. " handed back (" .. by .. ")", colors.magenta) end
    return true
  end
  if not o or o.src ~= src then log("Took control of " .. c.call .. " (" .. by .. ")", colors.magenta) end
  owner[m.addr] = { src = src, by = by, t = os.clock() }
  local thr = L.num(m.thr)
  pogos.net.send(m.addr, { sky = "ctl", fwd = m.fwd == true or nil, back = m.back == true or nil, left = m.left == true or nil,
    right = m.right == true or nil, thr = thr and L.clamp(math.floor(thr), 0, 15) or nil })
  return true, nil, nil, true
end
function OPS.access(src, m)
  if src ~= "local" then return false, "Only at the tower computer" end
  local list = {}
  for _, n in ipairs(type(m.list) == "table" and m.list or {}) do
    n = L.str(n, 40):gsub("[^%w%-_.]", "")
    if n ~= "" and #list < 32 then list[#list + 1] = n end
  end
  T.controllers = list
  log("Access list: " .. (#list > 0 and table.concat(list, ", ") or "this computer only"), colors.cyan)
  save()
  return true
end
local FLIGHT = { clear = true, ground = true, route = true, ctl = true } -- need m.addr to be a known flight

local function console(src, m)
  if m.sky ~= "sub" and m.sky ~= "cmd" then return end
  if not allowed(src) then send(src, { sky = "denied", user = who(src) }) return end
  if src == "local" and m.user then S.localUser = L.str(m.user, 20) end
  if m.sky == "sub" then
    local fresh = not subs[src]
    subs[src] = { seen = os.clock(), since = math.max(0, math.floor(L.num(m.since) or 0)) }
    if fresh then view(src) end
    return
  end
  local f, c = OPS[m.op], type(m.addr) == "string" and craft[m.addr] or nil
  local ok, err, note, quiet
  if not f then ok, err = false, "Unknown order"
  elseif FLIGHT[m.op] and not c then ok, err = false, "No such flight"
  else ok, err, note, quiet = f(src, m, who(src), c) end
  if not quiet or not ok then send(src, { sky = "cmdr", op = m.op, ok = ok, err = err, note = note }) end
  if not quiet then pushViews() end
end

local function main()
  local timer = os.startTimer(1)
  local ticks = 0
  while true do
    local ev, a, b = os.pullEvent()
    if ev == "pog_message" and type(a) == "string" and type(b) == "table" then
      if b.sky == "sub" or b.sky == "cmd" then console(a, b)
      elseif a ~= "local" then
        local n = T.logN
        pilot(a, b)
        if T.logN ~= n then pushViews() end -- radio and alerts show at once
      end
    elseif ev == "pogos_services" or ev == "timer" and a == timer then
      local listed = inline
      for _, p in ipairs(settings.get("pogos.services", {})) do if p == SVC then listed = true end end
      if not listed then return end
      if ev == "timer" then
        ticks = ticks + 1
        pushViews()
        if ticks % 5 == 0 then
          for addr, c in pairs(craft) do if os.clock() - c.seen > 300 then craft[addr] = nil end end
          if tracksDirty and os.clock() - tracksSaved >= 60 then db.save(TRACKS, tracks) tracksDirty, tracksSaved = false, os.clock() end
        end
        timer = os.startTimer(1)
      end
    end
  end
end

local function gpsLoop()
  -- A tower never moves: `set skyway.pos "x y z"` (or the GPS Host app's gps.pos) stands in for GPS.
  local fx, fy, fz = tostring(settings.get("skyway.pos") or settings.get("gps.pos") or ""):match("^%s*(%-?[%d.]+)[%s,]+(%-?[%d.]+)[%s,]+(%-?[%d.]+)%s*$")
  if fx then tpos = { x = math.floor(L.num(fx) or 0), y = math.floor(L.num(fy) or 0), z = math.floor(L.num(fz) or 0) } end
  while true do -- returning would stop the server (waitForAny)
    if not fx then
      local x, y, z = gps.locate(2)
      if x then tpos = { x = math.floor(x), y = math.floor(y), z = math.floor(z) } end
    end
    sleep(tpos and 60 or 15)
  end
end

local ok, err = pcall(parallel.waitForAny, main, gpsLoop)
S.on = false
for addr, o in pairs(owner) do if os.clock() - o.t < 3 * L.CTL then pogos.net.send(addr, { sky = "ctl", off = true }) end end
if tracksDirty then db.save(TRACKS, tracks) end
if not ok then error(err, 0) end

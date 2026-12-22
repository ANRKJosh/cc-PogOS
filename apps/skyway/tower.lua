-- Skyway tower (ATC): radar of every Skyway flight reporting to this computer, clearances, grounding with a reason,
-- closing the airspace, and radio. Pilots point their Setup at this computer's pognet address (default
-- atc.dc.pognet: log a datacenter computer in as host "atc"). State survives restarts in /skyway/tower.db.
-- Click the radar to drop a marker; Route sends a flight there (offered, or forced with a reason); Map saves the
-- marker as a named pad or a no-fly zone, both sent to every pilot. Tracks of the last 20 flights are kept in
-- /skyway/tracks.db (a point every 10 s, 30 min each) for Track to replay. A spare monitor shows the radar big.
-- Unlisted: F6 on a selected flight takes its controls (WASD, R/F burner, Space stop); F6 again hands them back.
local L = ...
package.path = "/?.lua;" .. package.path
local db = require("pog.db")
local ui = pogos.ui
local root = term.current()

local DB = "/skyway/tower.db"
local RANGES = { 64, 128, 256, 512, 1024, 2048, 4096 }
local SHORT = { cleared = "CLR", pending = "STBY", grounded = "GND", closed = "CLSD" }
local T = db.load(DB)
if T.open == nil then T.open = true end
T.mode, T.ground, T.ok, T.log = T.mode or "auto", T.ground or {}, T.ok or {}, T.log or {}
T.pads, T.zones = T.pads or {}, T.zones or {} -- { { name, x, z } }, { { name, x, z, r } }
local TRACKS = "/skyway/tracks.db"
local tracks, tracksDirty, tracksSaved = db.load(TRACKS), false, os.clock() -- address -> { call, pts = { { t, x, z, alt } } }
local me = pogos.user or "ATC"

local craft = {} -- address -> { call, x, y, z, alt, gs, hdg, vs, thr, seen, req, trail }
local sel, range, tpos, flash = nil, 3, nil, nil
local mark, ctl -- radar marker { x, z }; ctl = { addr, call, on = {}, thr, sent } while flying a flight
local replay -- { call, pts, i } while replaying a track

local function save() db.save(DB, T) end
local function log(text, col)
  table.insert(T.log, 1, { t = os.epoch("utc"), text = text, col = col })
  T.log[61] = nil
  save()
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

local function live()
  local list = {}
  for a, o in pairs(craft) do list[#list + 1] = a end
  table.sort(list, function(a, b) return craft[a].call < craft[b].call end)
  return list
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

local function receive(src, m)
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
    if m.req and not c.req and stateOf(src) ~= "cleared" then
      log(c.call .. " requests clearance", colors.orange)
      pogos.notify("Skyway Tower", c.call .. " requests clearance", "app:skyway")
      L.beep()
    end
    c.req = m.req and true or nil
    if m.bypass then log(c.call .. " flew without ATC contact (bypass)", colors.orange) end
    local ap = type(m.ap) == "table" and L.num(m.ap.x) and L.num(m.ap.z) and m.ap
    c.ap = ap and { x = ap.x, z = ap.z, alt = L.num(ap.alt), forced = ap.forced == true, arrived = ap.arrived == true } or nil
    if ap and c.ap.arrived and not (c.apWas and c.apWas.arrived) then log(c.call .. " arrived at " .. ("%d %d"):format(ap.x, ap.z), colors.cyan) end
    if c.ap then c.ap.land = ap.land == true end
    c.apWas, c.ctl, c.land = c.ap, m.ctl == true, m.land == true
    local zone = type(m.zone) == "string" and L.name(m.zone) or nil
    if zone and zone ~= c.zone then
      log(c.call .. " ENTERED NO-FLY ZONE " .. zone, colors.red)
      pogos.notify("Skyway Tower", c.call .. " entered no-fly zone " .. zone, "app:skyway")
      L.beep(18)
    end
    c.zone = zone
    if c.x then record(src, c) end
    reply(src)
  elseif m.sky == "msg" and craft[src] then
    local text = L.str(m.text, 120)
    log(craft[src].call .. ": " .. text, colors.white)
    pogos.notify("Skyway: " .. craft[src].call, text, "app:skyway")
    L.beep()
  end
end

local function comms()
  local timer = os.startTimer(5)
  while true do
    local ev, a, b = os.pullEvent()
    if ev == "pog_message" and type(b) == "table" and type(a) == "string" then receive(a, b)
    elseif ev == "timer" and a == timer then
      for addr, c in pairs(craft) do if os.clock() - c.seen > 300 then craft[addr] = nil if sel == addr then sel = nil end end end
      if tracksDirty and os.clock() - tracksSaved >= 60 then db.save(TRACKS, tracks) tracksDirty, tracksSaved = false, os.clock() end
      timer = os.startTimer(5)
    end
  end
end

local opened = {} -- wireless modems we opened the GPS channel on, closed again on exit
local function gpsLoop()
  -- A tower never moves: `set skyway.pos "x y z"` stands in for GPS out of range of any GPS hosts.
  local fx, fy, fz = tostring(settings.get("skyway.pos", "")):match("^%s*(%-?[%d.]+)[%s,]+(%-?[%d.]+)[%s,]+(%-?[%d.]+)%s*$")
  if fx then
    tpos = { x = math.floor(L.num(fx) or 0), y = math.floor(L.num(fy) or 0), z = math.floor(L.num(fz) or 0) }
    -- ...and with it the tower is a GPS host too, like `gps host x y z`, while this app runs.
    for _, m in ipairs({ peripheral.find("modem", function(_, m) return m.isWireless() end) }) do
      local side = peripheral.getName(m)
      if not m.isOpen(gps.CHANNEL_GPS) then m.open(gps.CHANNEL_GPS) opened[side] = true end
    end
    if next(opened) then flash = { ("GPS host at %d %d %d"):format(tpos.x, tpos.y, tpos.z), os.clock() + 4, colors.green } end
    while true do
      local _, side, ch, replyCh, msg, dist = os.pullEvent("modem_message")
      if ch == gps.CHANNEL_GPS and msg == "PING" and dist then -- no dist: another dimension, can't help
        pcall(peripheral.call, side, "transmit", replyCh, gps.CHANNEL_GPS, { tonumber(fx), tonumber(fy), tonumber(fz) })
      end
    end
  end
  while true do -- returning would end the app (waitForAny)
    local x, y, z
    if not fx then x, y, z = gps.locate(2) end
    if x then tpos = { x = math.floor(x), y = math.floor(y), z = math.floor(z) } end
    sleep(tpos and 60 or 15)
  end
end

-------------------------------------------------------------------------------- screen
local B, cells = {}, {}

local function draw()
  local w, h = root.getSize()
  B = {}
  local rp = replay and replay.pts[replay.i]
  local online = pogos.net.online()
  local bar = ctl and colors.magenta or replay and colors.cyan or colors.green
  ui.fill(root, 1, 1, w, 1, bar)
  ui.text(root, 2, 1, ctl and "CONTROLLING" or replay and "REPLAY" or "SKYWAY TOWER", colors.white, bar)
  local right = w
  local function top(id, label, fg, bg)
    right = right - #label - 2
    if right < 15 then return end
    B[id] = ui.button(root, right + 1, 1, label, fg, bg)
    right = right - 1
  end
  top("mode", T.mode == "auto" and "AUTO" or "MANUAL", colors.black, colors.white)
  top("air", T.open and "OPEN" or "CLOSED", colors.black, T.open and colors.lime or colors.red)
  local rpTxt = replay and ("%s %s %d/%d"):format(replay.call, os.date("%H:%M", rp[1]), replay.i, #replay.pts)
  ui.text(root, 15, 1, ui.trunc(rpTxt or ctl and ctl.call or online and pogos.net.name() or "OFFLINE", right - 15), ctl and colors.white or online and colors.lightBlue or colors.red, bar)

  local bh = h - 2
  local sw = math.max(8, math.min(math.floor(bh * 1.5 + 0.5), math.floor(w * 0.5)))
  ui.fill(root, 1, 2, w, bh, colors.black)
  local cc = ctl and craft[ctl.addr]
  local at = rp and { x = rp[2], z = rp[3] } or cc and cc.x and cc or tpos or { x = 0, z = 0 } -- follow the flight being flown
  local blips = {}
  for _, p in ipairs(T.pads) do blips[#blips + 1] = { x = p.x, z = p.z, col = "8", dot = true, label = p.name, lcol = colors.lightGray } end
  if tpos then blips[1] = { x = tpos.x, z = tpos.z, col = "9", me = true } end
  if mark then blips[#blips + 1] = { x = mark.x, z = mark.z, col = "2", me = true } end
  local sc = sel and craft[sel]
  if sc and sc.ap then blips[#blips + 1] = { x = sc.ap.x, z = sc.ap.z, col = "a", label = "WPT", lcol = colors.purple } end
  local list = live()
  if replay then
    for _, p in ipairs(replay.pts) do blips[#blips + 1] = { x = p[2], z = p[3], col = "3", dot = true } end
    blips[#blips + 1] = { x = rp[2], z = rp[3], col = "0", label = replay.call .. (rp[4] and " " .. rp[4] or ""), lcol = colors.white }
  end
  for _, a in ipairs(replay and {} or list) do
    local c = craft[a]
    if c.x then
      local lost = os.clock() - c.seen > 15
      for _, p in ipairs(c.trail) do blips[#blips + 1] = { x = p[1], z = p[2], col = "7", dot = true } end
      local st = stateOf(a)
      local col = a == sel and "0" or lost and "8" or st == "cleared" and "5" or st == "pending" and "1" or "e"
      blips[#blips + 1] = { x = c.x, z = c.z, col = col, label = c.call .. (c.alt and " " .. math.floor(c.alt) or ""), lcol = a == sel and colors.white or colors.lightGray, addr = a }
    end
  end
  local o = { cx = at.x, cz = at.z, range = RANGES[range], sweep = (os.clock() * 2) % (math.pi * 2), blips = blips, zones = T.zones }
  cells = L.scope(root, 1, 2, sw, bh, o)
  B.view = o
  B.scope = { x = 1, y = 2, w = sw, h = bh }
  ui.text(root, 1, h - 1, RANGES[range] .. "m", colors.gray, colors.black)
  if not tpos then ui.text(root, 1, 2, "NO GPS", colors.red, colors.black) end

  -- flight strips
  local x, pw = sw + 2, w - sw - 1
  local y = 2
  ui.text(root, x, y, ui.trunc("FLIGHT    ALT  GS STAT", pw), colors.gray, colors.black)
  y = y + 1
  local strips = math.max(1, math.min(#list, math.floor((bh - 2) / 2)))
  B.strips = {}
  if #list == 0 then ui.text(root, x, y, ui.trunc("No flights.", pw), colors.gray, colors.black) y = y + 1 end
  for i = 1, math.min(#list, strips) do
    local a, c = list[i], craft[list[i]]
    local lost, st = os.clock() - c.seen > 15, stateOf(list[i])
    local on = a == sel
    local bg = on and colors.blue or colors.black
    local flag = c.req and st ~= "cleared" and math.floor(os.clock() * 2) % 2 == 0 and "!" or " "
    local stxt = lost and "LOST" or SHORT[st]
    local scol = lost and colors.gray or L.STATE[st][2]
    ui.fill(root, x, y, pw, 1, bg)
    ui.text(root, x, y, ui.trunc(("%s%-8s %4s %3s "):format(flag, c.call, c.alt and math.floor(c.alt) or "--", c.gs and math.floor(c.gs + 0.5) or "-"), pw), on and colors.white or colors.lightGray, bg)
    if x + 19 < x + pw then ui.text(root, x + 19, y, ui.trunc(stxt, pw - 19), scol, bg) end
    B.strips[#B.strips + 1] = { r = { x = x, y = y, w = pw }, a = a }
    y = y + 1
  end
  -- selected flight
  if sel and craft[sel] and y < h - 1 then
    local c = craft[sel]
    local info = c.x and ("%d %d %d"):format(math.floor(c.x), math.floor(c.y or 0), math.floor(c.z)) or "no GPS"
    if c.hdg then info = info .. (" %03d %s"):format(math.floor(c.hdg), L.compass(c.hdg)) end
    ui.text(root, x, y, ui.trunc(info, pw), colors.cyan, colors.black)
    y = y + 1
    if T.ground[sel] and y < h - 1 then ui.text(root, x, y, ui.trunc("GND: " .. T.ground[sel].reason, pw), colors.red, colors.black) y = y + 1 end
    if c.ap and y < h - 1 then
      local t = ("AUTO %d %d"):format(c.ap.x, c.ap.z) .. (c.ap.alt and (" %dm"):format(c.ap.alt) or "") .. (c.ap.land and " land" or "")
        .. (c.ap.arrived and " arrived" or "") .. (c.ap.forced and " (forced)" or "")
      ui.text(root, x, y, ui.trunc(t, pw), c.ap.forced and colors.red or colors.purple, colors.black)
      y = y + 1
    end
    if c.ctl and y < h - 1 then ui.text(root, x, y, ui.trunc("Under tower control", pw), colors.magenta, colors.black) y = y + 1 end
    if c.land and y < h - 1 then ui.text(root, x, y, ui.trunc("Landing", pw), colors.orange, colors.black) y = y + 1 end
    if c.zone and y < h - 1 then ui.text(root, x, y, ui.trunc("IN NO-FLY ZONE " .. c.zone, pw), colors.red, colors.black) y = y + 1 end
  end
  -- radio log
  if y < h - 1 then
    ui.fill(root, x, y, pw, 1, colors.gray)
    ui.text(root, x, y, ui.trunc(" RADIO", pw), colors.white, colors.gray)
    y = y + 1
    for _, e in ipairs(T.log) do
      for i, l in ipairs(ui.wrap(L.hhmm(e.t) .. " " .. e.text, pw - 1)) do
        if y >= h then break end
        ui.text(root, x, y, (i > 1 and " " or "") .. l, e.col or colors.lightGray, colors.black)
        y = y + 1
      end
    end
  end

  ui.fill(root, 1, h, w, 1, colors.lightGray)
  local bx = 1
  local function btn(id, label, fg, bg)
    if bx + #label + 1 > w then return end
    B[id] = ui.button(root, bx, h, label, fg or colors.black, bg or colors.white)
    bx = bx + #label + 3
  end
  if flash and os.clock() < flash[2] then ui.text(root, 1, h, ui.trunc(flash[1], w), flash[3] or colors.red, colors.lightGray) return end
  if ctl then
    local k = ctl.on
    local t = ("%s%s%s%s  R/F burner %d  Space stop  F6 release"):format(k.fwd and "W" or "-", k.left and "A" or "-", k.back and "S" or "-", k.right and "D" or "-", ctl.thr)
    ui.text(root, 1, h, ui.trunc(t, w), colors.magenta, colors.lightGray)
    return
  end
  if replay then
    btn("stopReplay", "Stop replay", colors.white, colors.red)
  elseif sel then
    btn("clear", "Clear", colors.white, colors.green)
    btn("ground", "Ground", colors.white, colors.red)
    btn("route", "Route", colors.white, colors.purple)
    btn("msg", "Radio")
    btn("track", "Track")
  else
    btn("all", "All")
    btn("map", "Map")
    btn("track", "Track")
  end
  btn("pilot", "Pilot")
end

-------------------------------------------------------------------------------- actions
local function ask(label, default)
  local s = L.prompt(root, label, default)
  return s and L.str(s, 60)
end

local function act(id)
  local c = sel and craft[sel]
  if id == "air" then
    if T.open then
      local why = ask("Close airspace, reason: ")
      if not why then return end
      T.open, T.closed = false, { reason = why, by = me }
      log("Airspace CLOSED: " .. why, colors.red)
    else
      T.open, T.closed = true, nil
      log("Airspace open", colors.lime)
    end
    save() pushAll()
  elseif id == "mode" then
    T.mode = T.mode == "auto" and "manual" or "auto"
    log(T.mode == "auto" and "Auto clearance: every flight is cleared" or "Manual clearance: new flights wait", colors.cyan)
    save() pushAll()
  elseif id == "clear" and c then
    T.ground[sel], T.ok[sel] = nil, true
    log(c.call .. " cleared", colors.lime)
    if not T.open then flash = { "Airspace is closed: open it to release flights", os.clock() + 3 } end
    save() reply(sel)
  elseif id == "ground" and c then
    local why = ask("Ground " .. c.call .. ", reason: ", T.ground[sel] and T.ground[sel].reason)
    if not why then return end
    T.ground[sel], T.ok[sel] = { reason = why, by = me, t = os.epoch("utc") }, nil
    log(c.call .. " GROUNDED: " .. why, colors.red)
    save() reply(sel)
  elseif id == "msg" and c then
    local s = ask("To " .. c.call .. ": ")
    if s and pogos.net.send(sel, { sky = "msg", text = s }) then log("> " .. c.call .. ": " .. s, colors.yellow) end
  elseif id == "route" and c then
    local s = ask("Route (x z / pad [land] / off): ", mark and ("%d %d"):format(mark.x, mark.z))
    if not s then return end
    if s:lower() == "off" then
      pogos.net.send(sel, { sky = "route", cancel = true })
      return log("Route for " .. c.call .. " cancelled", colors.purple)
    end
    local pads = {}
    for _, p in ipairs(T.pads) do pads[p.name] = p end
    local d = L.dest(s, pads)
    if d and not d.x and c.x then d.x, d.z = c.x, c.z end -- "land" alone: land where it is
    if not d or not d.x then flash = { "Type x z, x y z, a pad name, or off", os.clock() + 3 } return end
    local why = ask("Force it? Reason (blank = offer): ")
    pogos.net.send(sel, { sky = "route", x = d.x, z = d.z, alt = d.alt, land = d.land, force = why and true or nil, reason = why })
    log(("%s %s route to %s"):format(why and "Forced" or "Offered", c.call, d.name or ("%d %d"):format(d.x, d.z)) .. (d.land and ", land" or "")
      .. (why and ": " .. why or ""), why and colors.red or colors.purple)
  elseif id == "map" then
    local s = ask("Map: pad NAME / zone NAME R / del NAME: ")
    if not s then return end
    local kind, name, rad = s:lower():match("^%s*(%a+)%s+(%S+)%s*(%S*)")
    name = L.name(name)
    if name == "" or not (kind == "pad" or kind == "zone" or kind == "del") then flash = { "pad NAME, zone NAME RADIUS or del NAME", os.clock() + 3 } return end
    for _, list in ipairs({ T.pads, T.zones }) do
      for i = #list, 1, -1 do if list[i].name == name then table.remove(list, i) end end
    end
    if kind == "del" then log("Removed " .. name, colors.cyan)
    elseif not mark then flash = { "Click the radar to drop a marker first", os.clock() + 3 } return
    elseif kind == "pad" then
      if #T.pads >= 32 then flash = { "32 pads at most", os.clock() + 3 } return end
      table.insert(T.pads, { name = name, x = mark.x, z = mark.z })
      log(("Pad %s at %d %d"):format(name, mark.x, mark.z), colors.cyan)
    else
      local r = L.num(rad)
      if not r or r < 1 or r > 5000 then flash = { "zone NAME RADIUS (1-5000)", os.clock() + 3 } return end
      if #T.zones >= 16 then flash = { "16 zones at most", os.clock() + 3 } return end
      table.insert(T.zones, { name = name, x = mark.x, z = mark.z, r = math.floor(r) })
      log(("No-fly zone %s at %d %d, %dm"):format(name, mark.x, mark.z, math.floor(r)), colors.red)
    end
    save() pushAll()
  elseif id == "track" then
    local tr = sel and tracks[sel]
    if not sel then
      local s = ask("Replay callsign: ")
      if not s then return end
      s = s:upper()
      for _, o in pairs(tracks) do
        if o.call == s and (not tr or o.pts[#o.pts][1] > tr.pts[#tr.pts][1]) then tr = o end
      end
    end
    if not tr or #tr.pts == 0 then flash = { "No recorded track", os.clock() + 3 } return end
    replay = { call = tr.call, pts = tr.pts, i = 1 }
  elseif id == "stopReplay" then replay = nil
  elseif id == "all" then
    local s = ask("To all flights: ")
    if not s then return end
    for a, o in pairs(craft) do if os.clock() - o.seen < 30 then pogos.net.send(a, { sky = "msg", text = s }) end end
    log("> ALL: " .. s, colors.yellow)
  end
end

-- Flying a flight from the tower: its pilot app takes these keys until "off" or L.CTL * 3 s of silence.
local KEYMAP = { [keys.w] = "fwd", [keys.s] = "back", [keys.a] = "left", [keys.d] = "right" }
local OPP = { fwd = "back", back = "fwd", left = "right", right = "left" }
local function sendCtl()
  local k = ctl.on
  pogos.net.send(ctl.addr, { sky = "ctl", fwd = k.fwd, back = k.back, left = k.left, right = k.right, thr = ctl.thr })
  ctl.sent = os.clock()
end
local function takeControl()
  if ctl then
    pogos.net.send(ctl.addr, { sky = "ctl", off = true })
    log("Control of " .. ctl.call .. " handed back", colors.magenta)
    ctl = nil
  elseif sel and craft[sel] then
    local c = craft[sel]
    ctl = { addr = sel, call = c.call, on = {}, thr = math.floor(c.thr or 0) }
    log("Took control of " .. c.call, colors.magenta)
    sendCtl()
  else flash = { "Select a flight first", os.clock() + 3 } end
end
local function ctlKey(ev, k, held)
  if ev == "key_up" then
    if KEYMAP[k] then ctl.on[KEYMAP[k]] = nil sendCtl() end
    return
  end
  if KEYMAP[k] then
    if held then return end
    ctl.on[KEYMAP[k]], ctl.on[OPP[KEYMAP[k]]] = true, nil
  elseif k == keys.r or k == keys.up then ctl.thr = math.min(15, ctl.thr + 1)
  elseif k == keys.f or k == keys.down then ctl.thr = math.max(0, ctl.thr - 1)
  elseif k == keys.x then ctl.thr = 0
  elseif k == keys.space then ctl.on = {}
  else return end
  sendCtl()
end

-- Big radar on a spare monitor, with the flight list under it.
local mon, frames = nil, 0
local function cockpit()
  frames = frames + 1
  if frames % 20 == 1 then mon = L.monitor() end
  if not mon or frames % 2 == 0 or not B.view then return end
  local lines = {}
  for i, a in ipairs(live()) do
    if i > 4 then break end
    local c, st = craft[a], stateOf(a)
    lines[i] = { ("%-8s %4s %s%s"):format(c.call, c.alt and math.floor(c.alt) or "--", SHORT[st], c.zone and " ZONE" or ""), c.zone and colors.red or L.STATE[st][2] }
  end
  if #lines == 0 then lines[1] = { "No flights", colors.gray } end
  local title = replay and "REPLAY " .. replay.call or ctl and "CONTROLLING " .. ctl.call or "SKYWAY TOWER " .. (T.open and "OPEN" or "CLOSED")
  if not pcall(L.cockpit, mon, title, replay and colors.cyan or ctl and colors.magenta or colors.green, B.view, lines) then mon = nil end
end

local function ui_loop()
  local frame = os.startTimer(0)
  while true do
    local ev, a, b, c = os.pullEvent()
    if ev == "timer" and a == frame then
      if ctl and os.clock() - ctl.sent >= L.CTL then sendCtl() end
      if replay and replay.i < #replay.pts then replay.i = replay.i + 1 end
      draw()
      cockpit()
      frame = os.startTimer(0.25)
    elseif ev == "key" and a == keys.f6 then takeControl() draw()
    elseif ctl and (ev == "key" or ev == "key_up") then ctlKey(ev, a, b) draw()
    elseif ev == "mouse_scroll" then range = L.clamp(range + a, 1, #RANGES) draw()
    elseif ev == "key" and (a == keys.equals or a == keys.pageUp) then range = math.max(1, range - 1) draw()
    elseif ev == "key" and (a == keys.minus or a == keys.pageDown) then range = math.min(#RANGES, range + 1) draw()
    elseif ev == "mouse_click" then
      if ui.hit(B.pilot, b, c) then return "pilot" end
      local done
      for _, id in ipairs({ "air", "mode", "clear", "ground", "route", "msg", "all", "map", "track", "stopReplay" }) do
        if not done and ui.hit(B[id], b, c) then act(id) done = true end
      end
      for _, s in ipairs(B.strips or {}) do -- click again to deselect
        if not done and ui.hit(s.r, b, c) then sel = sel ~= s.a and s.a or nil done = true end
      end
      if not done and ui.hit(B.scope, b, c) then
        local p = L.pick(cells, b, c)
        if p and p.addr then sel = p.addr
        else mark = L.unscope(B.scope.x, B.scope.y, B.scope.w, B.scope.h, B.view, b, c) or mark end
      end
      draw()
      frame = os.startTimer(0.25) -- a prompt's read() eats the frame timer
    elseif ev == "term_resize" then draw() end
  end
end

local nxt
parallel.waitForAny(function() nxt = ui_loop() end, comms, gpsLoop)
if ctl then pogos.net.send(ctl.addr, { sky = "ctl", off = true }) end
for side in pairs(opened) do pcall(peripheral.call, side, "close", gps.CHANNEL_GPS) end
return nxt

-- Skyway tower (ATC): radar of every Skyway flight reporting to this computer, clearances, grounding with a reason,
-- closing the airspace, and radio. Pilots point their Setup at this computer's pognet address (default
-- atc.dc.pognet: log a datacenter computer in as host "atc"). State survives restarts in /skyway/tower.db.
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
local me = pogos.user or "ATC"

local craft = {} -- address -> { call, x, y, z, alt, gs, hdg, vs, thr, seen, req, trail }
local sel, range, tpos, flash = nil, 3, nil, nil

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
  pogos.net.send(addr, { sky = "atc", state = st, reason = why.reason, by = why.by, tower = tpos, traffic = traffic })
end
local function pushAll() for a, o in pairs(craft) do if os.clock() - o.seen < 30 then reply(a) end end end

local function live()
  local list = {}
  for a, o in pairs(craft) do list[#list + 1] = a end
  table.sort(list, function(a, b) return craft[a].call < craft[b].call end)
  return list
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
    end
    c.req = m.req and true or nil
    if m.bypass then log(c.call .. " flew without ATC contact (bypass)", colors.orange) end
    reply(src)
  elseif m.sky == "msg" and craft[src] then
    local text = L.str(m.text, 120)
    log(craft[src].call .. ": " .. text, colors.white)
    pogos.notify("Skyway: " .. craft[src].call, text, "app:skyway")
  end
end

local function comms()
  local timer = os.startTimer(5)
  while true do
    local ev, a, b = os.pullEvent()
    if ev == "pog_message" and type(b) == "table" and type(a) == "string" then receive(a, b)
    elseif ev == "timer" and a == timer then
      for addr, c in pairs(craft) do if os.clock() - c.seen > 300 then craft[addr] = nil if sel == addr then sel = nil end end end
      timer = os.startTimer(5)
    end
  end
end

local function gpsLoop()
  -- A tower never moves: `set skyway.pos "x y z"` stands in for GPS out of range of any GPS hosts.
  local fx, fy, fz = tostring(settings.get("skyway.pos", "")):match("^%s*(%-?[%d.]+)[%s,]+(%-?[%d.]+)[%s,]+(%-?[%d.]+)%s*$")
  if fx then tpos = { x = math.floor(L.num(fx) or 0), y = math.floor(L.num(fy) or 0), z = math.floor(L.num(fz) or 0) } end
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
  local online = pogos.net.online()
  ui.fill(root, 1, 1, w, 1, colors.green)
  ui.text(root, 2, 1, "SKYWAY TOWER", colors.white, colors.green)
  local right = w
  local function top(id, label, fg, bg)
    right = right - #label - 2
    if right < 15 then return end
    B[id] = ui.button(root, right + 1, 1, label, fg, bg)
    right = right - 1
  end
  top("mode", T.mode == "auto" and "AUTO" or "MANUAL", colors.black, colors.white)
  top("air", T.open and "OPEN" or "CLOSED", colors.black, T.open and colors.lime or colors.red)
  ui.text(root, 15, 1, ui.trunc(online and pogos.net.name() or "OFFLINE", right - 15), online and colors.lightBlue or colors.red, colors.green)

  local bh = h - 2
  local sw = math.max(8, math.min(math.floor(bh * 1.5 + 0.5), math.floor(w * 0.5)))
  ui.fill(root, 1, 2, w, bh, colors.black)
  local at = tpos or { x = 0, z = 0 }
  local blips = {}
  if tpos then blips[1] = { x = tpos.x, z = tpos.z, col = "9", me = true } end
  local list = live()
  for _, a in ipairs(list) do
    local c = craft[a]
    if c.x then
      local lost = os.clock() - c.seen > 15
      for _, p in ipairs(c.trail) do blips[#blips + 1] = { x = p[1], z = p[2], col = "7", dot = true } end
      local st = stateOf(a)
      local col = a == sel and "0" or lost and "8" or st == "cleared" and "5" or st == "pending" and "1" or "e"
      blips[#blips + 1] = { x = c.x, z = c.z, col = col, label = c.call .. (c.alt and " " .. math.floor(c.alt) or ""), lcol = a == sel and colors.white or colors.lightGray, addr = a }
    end
  end
  cells = L.scope(root, 1, 2, sw, bh, { cx = at.x, cz = at.z, range = RANGES[range], sweep = (os.clock() * 2) % (math.pi * 2), blips = blips })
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
  end
  -- radio log
  if y < h - 1 then
    ui.fill(root, x, y, pw, 1, colors.gray)
    ui.text(root, x, y, ui.trunc(" RADIO", pw), colors.white, colors.gray)
    y = y + 1
    for _, e in ipairs(T.log) do
      for i, l in ipairs(ui.wrap(L.hhmm(e.t) .. " " .. e.text, pw)) do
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
  if flash and os.clock() < flash[2] then ui.text(root, 1, h, ui.trunc(flash[1], w), colors.red, colors.lightGray) return end
  if sel then
    btn("clear", "Clear", colors.white, colors.green)
    btn("ground", "Ground", colors.white, colors.red)
    btn("msg", "Radio")
  end
  btn("all", "Radio all")
  btn("pilot", "Pilot mode")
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
  elseif id == "all" then
    local s = ask("To all flights: ")
    if not s then return end
    for a, o in pairs(craft) do if os.clock() - o.seen < 30 then pogos.net.send(a, { sky = "msg", text = s }) end end
    log("> ALL: " .. s, colors.yellow)
  end
end

local function ui_loop()
  local frame = os.startTimer(0)
  while true do
    local ev, a, b, c = os.pullEvent()
    if ev == "timer" and a == frame then draw() frame = os.startTimer(0.25)
    elseif ev == "mouse_scroll" then range = L.clamp(range + a, 1, #RANGES) draw()
    elseif ev == "key" and (a == keys.equals or a == keys.pageUp) then range = math.max(1, range - 1) draw()
    elseif ev == "key" and (a == keys.minus or a == keys.pageDown) then range = math.min(#RANGES, range + 1) draw()
    elseif ev == "mouse_click" then
      if ui.hit(B.pilot, b, c) then return "pilot" end
      local done
      for _, id in ipairs({ "air", "mode", "clear", "ground", "msg", "all" }) do
        if not done and ui.hit(B[id], b, c) then act(id) done = true end
      end
      for _, s in ipairs(B.strips or {}) do if not done and ui.hit(s.r, b, c) then sel = s.a done = true end end
      if not done and ui.hit(B.scope, b, c) then
        local p = L.pick(cells, b, c)
        sel = p and p.addr or sel
      end
      draw()
      frame = os.startTimer(0.25) -- a prompt's read() eats the frame timer
    elseif ev == "term_resize" then draw() end
  end
end

local nxt
parallel.waitForAny(function() nxt = ui_loop() end, comms, gpsLoop)
return nxt

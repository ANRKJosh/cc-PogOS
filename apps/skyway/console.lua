-- Skyway ATC console: the radar, flight strips and radio of an ATC server (atcd.lua), and its orders: clearances,
-- grounding with a reason, closing the airspace, routes, pads and no-fly zones, radio, track replay.
-- The Tower app is this console on the server's own computer (server "local", plus the Access list);
-- role "console" is the same screen on any other computer (`skyway.atc` = the server's address), and a pocket
-- computer gets a pocket layout: Radar / Flights / Log tabs and on-screen flying keys.
-- Click the radar to drop a marker (Route target, Map pad/zone). A spare monitor shows the radar big.
-- Unlisted: F6 on a selected flight takes its controls (WASD, R/F burner, Space stop); F6 again hands them back.
local L, server = ...
local ui = pogos.ui
local root = term.current()

local RANGES = { 64, 128, 256, 512, 1024, 2048, 4096 }
local SHORT = { cleared = "CLR", pending = "STBY", grounded = "GND", closed = "CLSD" }
local V -- the server's last view
local craft = {} -- address -> flight from the view, with seen = os.clock() it was last heard
local logs, newest, synced = {}, 0, false
local got, denied = nil, nil -- os.clock() of the last view; account name the server refused
local sel, range, flash = nil, 3, nil
local mark, ctl -- radar marker { x, z }; ctl = { addr, call, on = {}, thr, sent } while flying a flight
local replay -- { call, pts, i } while replaying a track
local tab, unread = "radar", false -- pocket layout

local function send(m)
  if server == "local" then os.queueEvent("pog_message", "local", m) return true end
  return pogos.net.send(server, m)
end
local function cmd(op, m) m = m or {} m.sky, m.op = "cmd", op return send(m) end
local function sub() send({ sky = "sub", since = newest, user = server == "local" and pogos.user or nil }) end

local function live()
  local list = {}
  for a in pairs(craft) do list[#list + 1] = a end
  table.sort(list, function(a, b) return craft[a].call < craft[b].call end)
  return list
end

local function receive(m)
  if m.sky == "view" then
    got, denied, V, craft = os.clock(), nil, m, {}
    for _, f in ipairs(type(m.flights) == "table" and m.flights or {}) do
      if type(f.addr) == "string" then f.seen, craft[f.addr] = os.clock() - (L.num(f.age) or 0), f end
    end
    if sel and not craft[sel] then sel = nil end
    if (L.num(m.logN) or 0) < newest then logs, newest = {}, 0 end -- server started over
    local new = type(m.log) == "table" and m.log or {}
    for i = #new, 1, -1 do
      local e = new[i]
      if type(e) == "table" and (L.num(e.id) or 0) > newest then
        newest = e.id
        table.insert(logs, 1, e)
        logs[61] = nil
        if synced and e.alert then
          pogos.notify("Skyway Tower", L.str(e.text, 120), "app:skyway")
          L.beep(e.col == colors.red and 18 or nil)
          if tab ~= "log" then unread = true end
        end
      end
    end
    synced = true
  elseif m.sky == "cmdr" then
    if not m.ok then flash = { L.str(m.err or "Refused", 60), os.clock() + 3 } elseif m.note then flash = { L.str(m.note, 60), os.clock() + 3 } end
    if m.op == "ctl" and not m.ok then ctl = nil end
  elseif m.sky == "denied" then denied = L.str(m.user, 20)
  elseif m.sky == "track" and type(m.pts) == "table" and #m.pts > 0 then
    replay = { call = L.str(m.call, 8), pts = m.pts, i = 1 }
  end
end

-------------------------------------------------------------------------------- screen
local B, cells = {}, {}

local function drawScope(x, y, w, h)
  ui.fill(root, x, y, w, h, colors.black)
  local rp = replay and replay.pts[replay.i]
  local tpos = V and V.tpos
  local cc = ctl and craft[ctl.addr]
  local at = rp and { x = rp[2], z = rp[3] } or cc and cc.x and cc or tpos or { x = 0, z = 0 } -- follow the flight being flown
  local blips = {}
  for _, p in ipairs(V and V.pads or {}) do blips[#blips + 1] = { x = p.x, z = p.z, col = "8", dot = true, label = p.name, lcol = colors.lightGray } end
  if tpos then table.insert(blips, 1, { x = tpos.x, z = tpos.z, col = "9", me = true }) end
  if mark then blips[#blips + 1] = { x = mark.x, z = mark.z, col = "2", me = true } end
  local sc = sel and craft[sel]
  if sc and sc.ap then blips[#blips + 1] = { x = sc.ap.x, z = sc.ap.z, col = "a", label = "WPT", lcol = colors.purple } end
  if replay then
    for _, p in ipairs(replay.pts) do blips[#blips + 1] = { x = p[2], z = p[3], col = "3", dot = true } end
    blips[#blips + 1] = { x = rp[2], z = rp[3], col = "0", label = replay.call .. (rp[4] and " " .. rp[4] or ""), lcol = colors.white }
  end
  for _, a in ipairs(replay and {} or live()) do
    local c = craft[a]
    if c.x then
      local lost = os.clock() - c.seen > 15
      for _, p in ipairs(c.trail or {}) do blips[#blips + 1] = { x = p[1], z = p[2], col = "7", dot = true } end
      local col = a == sel and "0" or lost and "8" or c.state == "cleared" and "5" or c.state == "pending" and "1" or "e"
      blips[#blips + 1] = { x = c.x, z = c.z, col = col, label = c.call .. (c.alt and " " .. math.floor(c.alt) or ""), lcol = a == sel and colors.white or colors.lightGray, addr = a }
    end
  end
  local o = { cx = at.x, cz = at.z, range = RANGES[range], sweep = (os.clock() * 2) % (math.pi * 2), blips = blips, zones = V and V.zones or {} }
  cells = L.scope(root, x, y, w, h, o)
  B.view = o
  B.scope = { x = x, y = y, w = w, h = h }
  ui.text(root, x, y + h - 1, RANGES[range] .. "m", colors.gray, colors.black)
  if V and not tpos then ui.text(root, x, y, "NO GPS", colors.red, colors.black) end
end

-- Flight strips, then the selected flight. -> next free row
local function drawStrips(x, y, pw, bottom, rows)
  local list = live()
  ui.text(root, x, y, ui.trunc("FLIGHT    ALT  GS STAT", pw), colors.gray, colors.black)
  y = y + 1
  B.strips = {}
  if #list == 0 then ui.text(root, x, y, ui.trunc(V and "No flights." or "Waiting for server...", pw), colors.gray, colors.black) y = y + 1 end
  for i = 1, math.min(#list, math.max(1, rows)) do
    local a, c = list[i], craft[list[i]]
    local lost, st = os.clock() - c.seen > 15, c.state
    local on = a == sel
    local bg = on and colors.blue or colors.black
    local flag = c.req and st ~= "cleared" and math.floor(os.clock() * 2) % 2 == 0 and "!" or " "
    local stxt = lost and "LOST" or SHORT[st] or "?"
    local scol = lost and colors.gray or L.STATE[st] and L.STATE[st][2] or colors.white
    ui.fill(root, x, y, pw, 1, bg)
    ui.text(root, x, y, ui.trunc(("%s%-8s %4s %3s "):format(flag, c.call, c.alt and math.floor(c.alt) or "--", c.gs and math.floor(c.gs + 0.5) or "-"), pw), on and colors.white or colors.lightGray, bg)
    if x + 19 < x + pw then ui.text(root, x + 19, y, ui.trunc(stxt, pw - 19), scol, bg) end
    B.strips[#B.strips + 1] = { r = { x = x, y = y, w = pw }, a = a }
    y = y + 1
  end
  local c = sel and craft[sel]
  if not c then return y end
  local function line(text, col)
    if y >= bottom then return end
    ui.text(root, x, y, ui.trunc(text, pw), col, colors.black)
    y = y + 1
  end
  local info = c.x and ("%d %d %d"):format(math.floor(c.x), math.floor(c.y or 0), math.floor(c.z)) or "no GPS"
  if c.hdg then info = info .. (" %03d %s"):format(math.floor(c.hdg), L.compass(c.hdg)) end
  line(info, colors.cyan)
  if c.gnd then line("GND: " .. c.gnd, colors.red) end
  if c.ap then
    line(("AUTO %d %d"):format(c.ap.x, c.ap.z) .. (c.ap.alt and (" %dm"):format(c.ap.alt) or "") .. (c.ap.land and " land" or "")
      .. (c.ap.arrived and " arrived" or "") .. (c.ap.forced and " (forced)" or ""), c.ap.forced and colors.red or colors.purple)
  end
  if c.by then line("Flown by " .. c.by, colors.magenta) elseif c.ctl then line("Under tower control", colors.magenta) end
  if c.land then line("Landing", colors.orange) end
  if c.zone then line("IN NO-FLY ZONE " .. c.zone, colors.red) end
  return y
end

local function drawLog(x, y, pw, bottom)
  ui.fill(root, x, y, pw, 1, colors.gray)
  ui.text(root, x, y, ui.trunc(" RADIO", pw), colors.white, colors.gray)
  y = y + 1
  for _, e in ipairs(logs) do
    for i, l in ipairs(ui.wrap(L.hhmm(e.t) .. " " .. L.str(e.text, 160), pw - 1)) do
      if y >= bottom then return end
      ui.text(root, x, y, (i > 1 and " " or "") .. l, e.col or colors.lightGray, colors.black)
      y = y + 1
    end
  end
end

local function draw()
  local w, h = root.getSize()
  local pocket = w < 39
  B = {}
  local rp = replay and replay.pts[replay.i]
  local bar = ctl and colors.magenta or replay and colors.cyan or colors.green
  ui.fill(root, 1, 1, w, 1, bar)
  ui.text(root, 2, 1, pocket and (ctl and "FLY" or replay and "RPL" or "ATC") or ctl and "CONTROLLING" or replay and "REPLAY" or "SKYWAY TOWER", colors.white, bar)
  local right, left = w, pocket and 6 or 15
  local function top(id, label, fg, bg)
    right = right - #label - 2
    if right < left then return end
    B[id] = ui.button(root, right + 1, 1, label, fg, bg)
    right = right - 1
  end
  if V then
    top("mode", V.mode == "auto" and "AUTO" or "MANUAL", colors.black, colors.white)
    top("air", V.open and "OPEN" or "CLOSED", colors.black, V.open and colors.lime or colors.red)
  end
  local link = got and os.clock() - got < 5
  local name = server == "local" and (pogos.net.online() and pogos.net.name() or "OFFLINE") or server
  local status = replay and ("%s %s %d/%d"):format(replay.call, os.date("%H:%M", rp[1]), replay.i, #replay.pts) or ctl and ctl.call
    or not link and (got and "NO LINK " or "") .. name or name
  if not pocket or replay or ctl then
    ui.text(root, left, 1, ui.trunc(status, right - left), (ctl or replay) and colors.white or link and name ~= "OFFLINE" and colors.lightBlue or colors.red, bar)
  end

  local top2, bottom = 2, pocket and h - 2 or h - 1 -- content rows top2..bottom
  if pocket then
    top2 = 3
    ui.fill(root, 1, 2, w, 1, colors.gray)
    local tx = 1
    for _, t in ipairs({ { "radar", "Radar" }, { "flights", "Flights " .. #live() }, { "log", unread and "Log*" or "Log" } }) do
      B["tab_" .. t[1]] = ui.button(root, tx, 2, t[2], tab == t[1] and colors.black or colors.white, tab == t[1] and colors.white or colors.gray)
      tx = tx + #t[2] + 2
    end
  end
  ui.fill(root, 1, top2, w, bottom - top2 + 1, colors.black)
  if denied then
    local y = top2 + 1
    for _, l in ipairs(ui.wrap(("%s won't let %s in. Ask the tower to add %s to its Access list."):format(server, denied, denied), w - 2)) do
      ui.text(root, 2, y, l, colors.orange, colors.black)
      y = y + 1
    end
  elseif pocket then
    if tab == "radar" then drawScope(1, top2, w, bottom - top2 + 1)
    elseif tab == "flights" then drawStrips(1, top2, w, bottom + 1, math.floor((bottom - top2) / 2))
    else drawLog(1, top2, w, bottom + 1) end
  else
    local bh = h - 2
    local sw = math.max(8, math.min(math.floor(bh * 1.5 + 0.5), math.floor(w * 0.5)))
    drawScope(1, 2, sw, bh)
    local x, pw = sw + 2, w - sw - 1
    local y = drawStrips(x, 2, pw, h - 1, math.floor((bh - 2) / 2))
    if y < h - 1 then drawLog(x, y, pw, h) end
  end

  -- buttons: one row at the bottom, two on a pocket computer
  local by = pocket and h - 1 or h
  ui.fill(root, 1, by, w, h - by + 1, colors.lightGray)
  local bx = 1
  local function btn(id, label, fg, bg)
    if bx + #label + 1 > w and by < h then by, bx = by + 1, 1 end
    if bx + #label + 1 > w then return end
    B[id] = ui.button(root, bx, by, label, fg or colors.black, bg or colors.white)
    bx = bx + #label + (pocket and 2 or 3)
  end
  if flash and os.clock() < flash[2] then ui.text(root, 1, h, ui.trunc(flash[1], w), flash[3] or colors.red, colors.lightGray) return end
  if ctl then
    local k = ctl.on
    if not pocket then
      local t = ("%s%s%s%s  R/F burner %d  Space stop  F6 release"):format(k.fwd and "W" or "-", k.left and "A" or "-", k.back and "S" or "-", k.right and "D" or "-", ctl.thr)
      ui.text(root, 1, by, ui.trunc(t, w), colors.magenta, colors.lightGray)
      return
    end
    local function key(id, label, on) btn("k_" .. id, label, colors.white, on and colors.magenta or colors.gray) end
    key("fwd", "W", k.fwd) key("left", "A", k.left) key("back", "S", k.back) key("right", "D", k.right)
    btn("k_stop", "Stop") btn("k_up", "R+")
    by, bx = by + 1, 1
    if by > h then return end
    btn("k_down", "F-")
    ui.text(root, bx, by, "burner " .. ctl.thr, colors.magenta, colors.lightGray)
    bx = bx + 10
    btn("k_off", "Release", colors.white, colors.red)
    return
  end
  if denied or not V then btn("pilot", "Pilot") return end
  if replay then
    btn("stopReplay", "Stop replay", colors.white, colors.red)
  elseif sel then
    btn("clear", "Clear", colors.white, colors.green)
    btn("ground", "Ground", colors.white, colors.red)
    btn("route", "Route", colors.white, colors.purple)
    btn("msg", "Radio")
    btn("track", "Track")
    if pocket then btn("fly", "Fly", colors.white, colors.magenta) end
  else
    btn("all", "All")
    btn("map", "Map")
    btn("track", "Track")
    if server == "local" then btn("access", "Access") end
  end
  btn("pilot", "Pilot")
end

-------------------------------------------------------------------------------- actions
local function ask(label, default)
  local s = L.prompt(root, label, default)
  return s and L.str(s, 60)
end

-- Flying a flight from the console: its pilot app takes these keys until "off" or L.CTL * 3 s of silence.
local KEYMAP = { [keys.w] = "fwd", [keys.s] = "back", [keys.a] = "left", [keys.d] = "right" }
local OPP = { fwd = "back", back = "fwd", left = "right", right = "left" }
local function sendCtl()
  local k = ctl.on
  cmd("ctl", { addr = ctl.addr, fwd = k.fwd, back = k.back, left = k.left, right = k.right, thr = ctl.thr })
  ctl.sent = os.clock()
end
local function takeControl()
  if ctl then
    cmd("ctl", { addr = ctl.addr, off = true })
    ctl = nil
  elseif sel and craft[sel] then
    local c = craft[sel]
    ctl, tab = { addr = sel, call = c.call, on = {}, thr = math.floor(c.thr or 0) }, "radar"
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
-- On-screen keys (pocket): tap toggles a direction on, tap again lets go.
local function ctlButton(id)
  local d = id:sub(3)
  if d == "off" then return takeControl() end
  if OPP[d] then
    if ctl.on[d] then ctl.on[d] = nil else ctl.on[d], ctl.on[OPP[d]] = true, nil end
  elseif d == "up" then ctl.thr = math.min(15, ctl.thr + 1)
  elseif d == "down" then ctl.thr = math.max(0, ctl.thr - 1)
  elseif d == "stop" then ctl.on = {} end
  sendCtl()
end

local function act(id)
  local c = sel and craft[sel]
  if id == "air" then
    if V.open then
      local why = ask("Close airspace, reason: ")
      if why then cmd("air", { open = false, reason = why }) end
    else cmd("air", { open = true }) end
  elseif id == "mode" then cmd("mode", { mode = V.mode == "auto" and "manual" or "auto" })
  elseif id == "clear" and c then cmd("clear", { addr = sel })
  elseif id == "ground" and c then
    local why = ask("Ground " .. c.call .. ", reason: ", c.gnd)
    if why then cmd("ground", { addr = sel, reason = why }) end
  elseif id == "msg" and c then
    local s = ask("To " .. c.call .. ": ")
    if s then cmd("msg", { addr = sel, text = s }) end
  elseif id == "route" and c then
    local s = ask("Route (x z / pad [land] / off): ", mark and ("%d %d"):format(mark.x, mark.z))
    if not s then return end
    if s:lower() == "off" then return cmd("route", { addr = sel, cancel = true }) end
    local pads = {}
    for _, p in ipairs(V.pads or {}) do pads[p.name] = p end
    local d = L.dest(s, pads)
    if d and not d.x and c.x then d.x, d.z = c.x, c.z end -- "land" alone: land where it is
    if not d or not d.x then flash = { "Type x z, x y z, a pad name, or off", os.clock() + 3 } return end
    local why = ask("Force it? Reason (blank = offer): ")
    cmd("route", { addr = sel, x = d.x, z = d.z, alt = d.alt, land = d.land, name = d.name, reason = why })
  elseif id == "map" then
    local s = ask("Map: pad NAME / zone NAME R / del NAME: ")
    if not s then return end
    local kind, name, rad = s:lower():match("^%s*(%a+)%s+(%S+)%s*(%S*)")
    cmd("map", { kind = kind, name = name, r = L.num(rad), x = mark and mark.x, z = mark and mark.z })
  elseif id == "track" then
    if sel then cmd("track", { addr = sel })
    else
      local s = ask("Replay callsign: ")
      if s then cmd("track", { call = s }) end
    end
  elseif id == "stopReplay" then replay = nil
  elseif id == "all" then
    local s = ask("To all flights: ")
    if s then cmd("msg", { all = true, text = s }) end
  elseif id == "access" then
    local w, h = root.getSize()
    local label = "Access (accounts, blank=none): "
    ui.fill(root, 1, h, w, 1, colors.lightGray)
    ui.text(root, 1, h, label, colors.black, colors.lightGray)
    local s = ui.input(root, #label + 1, h, w - #label, { default = table.concat(V.controllers or {}, " ") })
    if s == nil then return end -- cancelled: keep the list
    local list = {}
    for n in tostring(s or ""):gmatch("[^%s,]+") do list[#list + 1] = n end
    cmd("access", { list = list })
  elseif id == "fly" then takeControl() end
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
    local c = craft[a]
    lines[i] = { ("%-8s %4s %s%s"):format(c.call, c.alt and math.floor(c.alt) or "--", SHORT[c.state] or "?", c.zone and " ZONE" or ""), c.zone and colors.red or L.STATE[c.state] and L.STATE[c.state][2] or colors.white }
  end
  if #lines == 0 then lines[1] = { "No flights", colors.gray } end
  local title = replay and "REPLAY " .. replay.call or ctl and "CONTROLLING " .. ctl.call or "SKYWAY TOWER " .. (V and (V.open and "OPEN" or "CLOSED") or "")
  if not pcall(L.cockpit, mon, title, replay and colors.cyan or ctl and colors.magenta or colors.green, B.view, lines) then mon = nil end
end

local CLICKS = { "air", "mode", "clear", "ground", "route", "msg", "all", "map", "track", "stopReplay", "access", "fly" }
local function ui_loop()
  local frame, subbed = os.startTimer(0), -99
  while true do
    local ev, a, b, c = os.pullEvent()
    if ev == "timer" and a == frame then
      if os.clock() - subbed >= 2 then sub() subbed = os.clock() end
      if ctl and os.clock() - ctl.sent >= L.CTL then sendCtl() end
      if replay and replay.i < #replay.pts then replay.i = replay.i + 1 end
      draw()
      cockpit()
      frame = os.startTimer(0.25)
    elseif ev == "pog_message" and a == server and type(b) == "table" then receive(b)
    elseif ev == "key" and a == keys.f6 then takeControl() draw()
    elseif ctl and (ev == "key" or ev == "key_up") then ctlKey(ev, a, b) draw()
    elseif ev == "mouse_scroll" then range = L.clamp(range + a, 1, #RANGES) draw()
    elseif ev == "key" and (a == keys.equals or a == keys.pageUp) then range = math.max(1, range - 1) draw()
    elseif ev == "key" and (a == keys.minus or a == keys.pageDown) then range = math.min(#RANGES, range + 1) draw()
    elseif ev == "mouse_click" then
      if ui.hit(B.pilot, b, c) then return "pilot" end
      local done
      for id, r in pairs(B) do
        if not done and type(id) == "string" and id:sub(1, 2) == "k_" and ui.hit(r, b, c) then ctlButton(id) done = true end
        if not done and type(id) == "string" and id:sub(1, 4) == "tab_" and ui.hit(r, b, c) then
          tab, done = id:sub(5), true
          if tab == "log" then unread = false end
        end
      end
      for _, id in ipairs(CLICKS) do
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

local nxt = ui_loop()
if ctl then cmd("ctl", { addr = ctl.addr, off = true }) end
return nxt

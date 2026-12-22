-- Skyway pilot: flies a Create Aeronautics hot air balloon from the keyboard.
-- Wiring: each output is a computer side (or "relay:side" on a CC Redstone Relay over a wired modem) feeding a
-- Create Redstone Link transmitter; matching receivers sit at the Hot Air Burner (analog 0-15 = throttle) and the
-- propeller clutches. A Create clutch STOPS when powered: tick INV, or put a torch inverter in, so a dead computer
-- means stopped props. Optional on the computer or its wired network: altitude_sensor, gimbal_sensor (Simulated).
-- GPS position goes to the tower every 2 s; the tower clears or grounds the flight and relays other traffic.
local L = ...
local ui = pogos.ui
local root = term.current()

local CH = {
  { id = "burner", name = "Burner" }, { id = "fwd", name = "Fwd", key = "W" }, { id = "back", name = "Back", key = "S" },
  { id = "left", name = "Left", key = "A" }, { id = "right", name = "Right", key = "D" },
}
-- Twin mode: one clutch per propeller. W runs both; A stops the left one (yaw left), D the right one.
local TWIN = { CH[1], { id = "propl", name = "L prop" }, { id = "propr", name = "R prop" } }
local SIDES = { "top", "bottom", "left", "right", "front", "back" }
local KEYMAP = { [keys.w] = "fwd", [keys.s] = "back", [keys.a] = "left", [keys.d] = "right" }
local OPP = { fwd = "back", back = "fwd", left = "right", right = "left" }
local RANGES = { 32, 64, 128, 256, 512, 1024, 2048 }
-- shortcut: untuned altitude-hold gains (throttle/s per metre off target, per m/s of climb); retune if it bobs.
local KI, KD = 0.08, 1.5

local function defaults(list, out)
  local used = {}
  local want = { burner = "top", fwd = "bottom", back = "back", left = "left", right = "right", propl = "left", propr = "right" }
  for _, c in ipairs(list) do
    local s = want[c.id]
    if peripheral.isPresent(s) or used[s] then
      s = ""
      for _, o in ipairs(SIDES) do if o ~= "front" and not peripheral.isPresent(o) and not used[o] then s = o break end end
    end
    used[s], out[c.id] = true, s
  end
  return out
end

local cfg = {
  call = settings.get("skyway.call"), atc = settings.get("skyway.atc", "atc.dc.pognet"),
  out = settings.get("skyway.out") or defaults(TWIN, defaults(CH, {})), inv = settings.get("skyway.inv", {}),
  twin = settings.get("skyway.twin", false),
}
local function outs() return cfg.twin and TWIN or CH end
local firstRun = cfg.call == nil
cfg.call = cfg.call or (os.getComputerLabel() or "SKY" .. os.getComputerID()):upper():gsub("[^%w]", ""):sub(1, 8)

local S = { thr = 0, on = {}, latch = false, range = 3, msgs = {}, started = os.clock() }
local flash -- { text, until }

local function say(text, col) flash = { text, os.clock() + 4, col } end
local function addMsg(text)
  table.insert(S.msgs, 1, { text = text, t = os.clock() })
  flash = nil
  S.msgs[9] = nil
end

-- Link state: what the tower last said if it said it recently, else lost (bypassable).
local function status()
  if cfg.atc == "" then return "free" end
  if S.heard and os.clock() - S.heard < L.LOST then return S.atc.state end
  if S.bypass then return "bypass" end
  if S.atc and S.atc.state == "cleared" then return "cleared" end -- lost contact after a clearance: keep it
  if not S.heard and os.clock() - S.started < L.LOST then return "contact" end
  return "lost"
end
local function locked(st) return not (st == "cleared" or st == "bypass" or st == "free") end

-- Outputs: only written when they change.
local last = {}
local function drive(target, v)
  if target == "" then return end
  local name, side = target:match("^(.+):(%a+)$")
  if name then pcall(peripheral.call, name, "setAnalogOutput", side, v) else pcall(redstone.setAnalogOutput, target, v) end
end
local function want(id)
  local on = S.on
  if id == "propl" then return (on.fwd or on.right) and not on.left end
  if id == "propr" then return (on.fwd or on.left) and not on.right end
  return on[id]
end
local function apply()
  local free = not locked(status())
  for _, c in ipairs(outs()) do
    local v = c.id ~= "burner" and (free and want(c.id) and 15 or 0) or math.floor(S.thr + 0.5)
    if cfg.inv[c.id] then v = 15 - v end
    local tg = cfg.out[c.id] or ""
    if last[c.id] ~= tg .. "=" .. v then last[c.id] = tg .. "=" .. v drive(tg, v) end
  end
end

local function setThr(v)
  v = L.clamp(v, 0, 15)
  if v > S.thr and locked(status()) then return say("Locked: burner can only go down", colors.red) end
  S.thr = v
  apply()
end

-- Sensors and the tower link, twice a second.
local wasLocked, n = false, 0
local function tick()
  n = n + 1
  local now = os.clock()
  local alt = S.pos and S.pos.y
  local as = peripheral.find("altitude_sensor")
  if as then
    local ok, v = pcall(as.getHeight)
    if ok and L.num(v) then alt = v end
    local ok2, p = pcall(as.getAirPressure)
    S.press = ok2 and L.num(p) or nil
  else S.press = nil end
  local gim = peripheral.find("gimbal_sensor")
  local okg, a = false, nil
  if gim then okg, a = pcall(gim.getAngles) end
  S.tilt = okg and type(a) == "table" and a or nil
  if alt then
    if S.altAt then
      local dt = now - S.altAt[2]
      if dt > 0 then S.vs = (S.vs or 0) * 0.5 + (alt - S.altAt[1]) / dt * 0.5 end
    end
    S.altAt, S.alt = { alt, now }, alt
  end
  local st = status()
  if locked(st) and not wasLocked then
    S.on, S.hold = {}, nil
    local why = S.heard and S.atc.reason ~= "" and ": " .. S.atc.reason or ""
    if st ~= "contact" then say("Props locked, " .. L.STATE[st][1] .. why, colors.red) end
  end
  wasLocked = locked(st)
  if S.hold and S.alt then S.thr = L.clamp(S.thr + (KI * (S.hold - S.alt) - KD * (S.vs or 0)) * 0.5, 0, 15) end
  if cfg.atc ~= "" and n % (L.EVERY * 2) == 1 then
    local p = S.pos and not S.pos.stale and S.pos or {}
    pogos.net.send(cfg.atc, { sky = "pos", call = cfg.call, x = p.x, y = p.y, z = p.z, alt = S.alt, gs = S.gs, hdg = S.hdg,
      vs = S.vs, thr = math.floor(S.thr + 0.5), req = S.req or nil, bypass = S.reportBypass or nil })
    S.reportBypass = nil
  end
  apply()
end

local function receive(m)
  if m.sky == "atc" and L.TOWER_STATES[m.state] then
    local before = S.heard and S.atc.state
    local tw = type(m.tower) == "table" and L.num(m.tower.x) and L.num(m.tower.z) and { x = m.tower.x, y = L.num(m.tower.y), z = m.tower.z }
    local traffic = {}
    for _, o in ipairs(type(m.traffic) == "table" and m.traffic or {}) do
      if #traffic >= 16 then break end
      if type(o) == "table" and L.num(o.x) and L.num(o.z) then
        traffic[#traffic + 1] = { call = L.str(o.call, 8), x = o.x, z = o.z, alt = L.num(o.alt), state = L.TOWER_STATES[o.state] and o.state or "cleared" }
      end
    end
    S.atc = { state = m.state, reason = L.str(m.reason, 60), by = L.str(m.by, 16), tower = tw, traffic = traffic }
    S.heard = os.clock()
    if S.bypass then S.bypass, S.reportBypass = false, true end
    if m.state == "cleared" then S.req = nil end
    if before ~= m.state then
      local text = "ATC: " .. L.STATE[m.state][1] .. (S.atc.reason ~= "" and " - " .. S.atc.reason or "")
      addMsg(text)
      if before then pogos.notify("Skyway ATC", text, "app:skyway") end
    end
    apply()
  elseif m.sky == "msg" then
    local text = L.str(m.text, 120)
    addMsg("ATC: " .. text)
    pogos.notify("Skyway ATC", text, "app:skyway")
  end
end

local function comms()
  local timer = os.startTimer(0.5)
  while true do
    local ev, a, b = os.pullEvent()
    if ev == "timer" and a == timer then tick() timer = os.startTimer(0.5)
    elseif ev == "pog_message" and a == cfg.atc and type(b) == "table" then receive(b) end
  end
end

-- GPS in its own coroutine: gps.locate swallows the events it waits through.
local function gpsLoop()
  local misses = 0
  while true do
    local x, y, z = gps.locate(1)
    local now = os.clock()
    if x then
      misses = 0
      local p = S.pos
      if p and not p.stale and now > p.t then
        local dx, dz, dt = x - p.x, z - p.z, now - p.t
        local gs = math.sqrt(dx * dx + dz * dz) / dt
        S.gs = (S.gs or gs) * 0.5 + gs * 0.5
        if gs > 0.3 then S.hdg = L.heading(dx, dz) end
      end
      S.pos = { x = x, y = y, z = z, t = now }
    else
      misses = misses + 1
      if S.pos and misses >= 3 then S.pos.stale = true S.gs, S.hdg = nil, nil end
    end
    sleep(0.5)
  end
end

-------------------------------------------------------------------------------- screen
local B, cells = {}, {}

local function draw()
  local w, h = root.getSize()
  local st = status()
  local lab, col = L.STATE[st][1], L.STATE[st][2]
  B = {}
  ui.fill(root, 1, 1, w, 1, colors.blue)
  ui.text(root, 2, 1, "SKYWAY", colors.white, colors.blue)
  local pill = " " .. lab .. " "
  ui.text(root, 9, 1, ui.trunc(cfg.call, w - 10 - #pill), colors.lightBlue, colors.blue)
  ui.text(root, w - #pill + 1, 1, pill, colors.black, col)

  local bh = h - 3
  local sw = math.max(8, math.min(math.floor(bh * 1.5 + 0.5), math.floor(w * 0.45)))
  ui.fill(root, 1, 2, w, bh, colors.black)
  local me = S.pos and not S.pos.stale and S.pos
  local blips = {}
  local at = me or (S.atc and S.atc.tower) or { x = 0, z = 0 }
  if S.atc and S.atc.tower then blips[#blips + 1] = { x = S.atc.tower.x, z = S.atc.tower.z, col = "9", label = "TWR", lcol = colors.cyan } end
  for _, o in ipairs(S.atc and S.atc.traffic or {}) do
    local c = L.STATE[o.state][2] == colors.red and "e" or "4"
    blips[#blips + 1] = { x = o.x, z = o.z, col = c, label = o.call .. (o.alt and " " .. math.floor(o.alt) or ""), lcol = colors.yellow }
  end
  if me then blips[#blips + 1] = { x = me.x, z = me.z, col = "0", me = true } end
  cells = L.scope(root, 1, 2, sw, bh, { cx = at.x, cz = at.z, range = RANGES[S.range], sweep = (os.clock() * 2) % (math.pi * 2), blips = blips })
  B.scope = { x = 1, y = 2, w = sw, h = bh }
  ui.text(root, 1, h - 2, RANGES[S.range] .. "m", colors.gray, colors.black)

  local x, pw = sw + 2, w - sw - 1
  local y = 2
  local function row(label, value, vcol)
    if y > h - 2 then return end
    ui.text(root, x, y, label, colors.gray, colors.black)
    ui.text(root, x + 5, y, ui.trunc(value, pw - 5), vcol or colors.white, colors.black)
    y = y + 1
  end
  local vs = S.vs or 0
  local arrow = vs > 0.15 and "\24" or vs < -0.15 and "\25" or " "
  row("ALT", S.alt and ("%.1fm %s %+.1f"):format(S.alt, arrow, vs) or "--", colors.white)
  row("GS", (S.gs and ("%.1f m/s"):format(S.gs) or "--") .. (S.hdg and ("  %03d %s"):format(math.floor(S.hdg), L.compass(S.hdg)) or ""))
  if me then row("POS", ("%d %d %d"):format(math.floor(me.x), math.floor(me.y), math.floor(me.z))) else row("POS", "NO GPS FIX", colors.red) end
  local tw = S.atc and S.atc.tower
  if me and tw then
    local dx, dz = tw.x - me.x, tw.z - me.z
    row("TWR", ("%dm %03d %s"):format(math.floor(math.sqrt(dx * dx + dz * dz)), math.floor(L.heading(dx, dz)), L.compass(L.heading(dx, dz))), colors.cyan)
  end
  if S.press then row("PRES", ("%.3f"):format(S.press)) end
  if S.tilt then row("TILT", ("%.1f %.1f"):format(L.num(S.tilt[1]) or 0, L.num(S.tilt[2]) or 0)) end
  -- burner bar: click it to set the throttle
  if y <= h - 2 then
    local bw = math.max(4, pw - 9)
    ui.text(root, x, y, "BURN", colors.gray, colors.black)
    local bgs = ""
    for i = 1, bw do
      local lit = i <= math.floor(S.thr / 15 * bw + 0.5)
      bgs = bgs .. (lit and (i > bw * 0.75 and "e" or i > bw * 0.4 and "1" or "4") or "7")
    end
    root.setCursorPos(x + 5, y) root.blit((" "):rep(bw), ("f"):rep(bw), bgs)
    ui.text(root, x + 6 + bw, y, ("%2d"):format(math.floor(S.thr + 0.5)), colors.orange, colors.black)
    B.bar = { x = x + 5, y = y, w = bw }
    y = y + 1
  end
  row("HOLD", S.hold and ("%dm"):format(S.hold) or "off", S.hold and colors.cyan or colors.gray)
  -- thrust keys
  if y + 1 <= h - 2 then
    y = y + (y + 2 <= h - 2 and 1 or 0)
    local lock = locked(st)
    local function key(c, kx, ky)
      local on = S.on[c.id]
      ui.text(root, kx, ky, " " .. c.key .. " ", on and colors.black or colors.lightGray, lock and colors.red or on and colors.lime or colors.gray)
      B["k" .. c.id] = { x = kx, y = ky, w = 3 }
    end
    key(CH[2], x + 4, y)
    key(CH[4], x, y + 1) key(CH[3], x + 4, y + 1) key(CH[5], x + 8, y + 1)
    ui.text(root, x + 13, y, S.latch and "LATCH" or "PUSH", S.latch and colors.yellow or colors.gray, colors.black)
    B.latch = { x = x + 13, y = y, w = 5 }
    ui.text(root, x + 13, y + 1, lock and "LOCKED" or "", colors.red, colors.black)
    y = y + 2
  end

  -- message line
  ui.fill(root, 1, h - 1, w, 1, colors.gray)
  local line, lcol
  if flash and os.clock() < flash[2] then line, lcol = flash[1], flash[3] or colors.yellow
  elseif S.msgs[1] and os.clock() - S.msgs[1].t < 20 then line, lcol = S.msgs[1].text, colors.yellow
  elseif locked(st) and S.atc and S.heard and st ~= "lost" then
    line, lcol = L.STATE[st][1] .. (S.atc.reason ~= "" and ": " .. S.atc.reason or "") .. (S.atc.by ~= "" and " (" .. S.atc.by .. ")" or ""), colors.red
  elseif st == "lost" then line, lcol = "Tower not answering. Bypass to fly uncontrolled.", colors.orange
  else line, lcol = "WASD thrust  R/F burner  H hold  Space stop", colors.lightGray end
  ui.text(root, 1, h - 1, ui.trunc(line, w), lcol, colors.gray)

  ui.fill(root, 1, h, w, 1, colors.lightGray)
  local bx = 1
  local function btn(id, label, fg, bg)
    if bx + #label + 1 > w then return end
    B[id] = ui.button(root, bx, h, label, fg or colors.black, bg or colors.white)
    bx = bx + #label + 3
  end
  local up = cfg.atc ~= "" and S.heard and os.clock() - S.heard < L.LOST
  if up and st ~= "cleared" then btn("req", S.req and "Requested" or "Request", colors.white, S.req and colors.gray or colors.green) end
  if up then btn("msg", "Radio") end
  if st == "lost" then btn("bypass", "Bypass", colors.black, colors.yellow) end
  btn("hold", "Hold")
  btn("stop", "Stop", colors.white, colors.red)
  btn("setup", "Setup")
end

-------------------------------------------------------------------------------- setup
local function setup()
  local old = {}
  for k, v in pairs(cfg.out) do old[k] = v end
  local function targets()
    local list = { "" }
    for _, s in ipairs(SIDES) do list[#list + 1] = s end
    for _, n in ipairs(peripheral.getNames()) do
      if peripheral.hasType(n, "redstone_relay") then for _, s in ipairs(SIDES) do list[#list + 1] = n .. ":" .. s end end
    end
    return list
  end
  while true do
    local w, h = root.getSize()
    local b = {}
    ui.fill(root, 1, 1, w, h, colors.black)
    ui.fill(root, 1, 1, w, 1, colors.blue)
    ui.text(root, 2, 1, "SKYWAY SETUP", colors.white, colors.blue)
    ui.text(root, 2, 2, "Callsign", colors.gray, colors.black)
    b.call = ui.button(root, 12, 2, cfg.call, colors.black, colors.white)
    ui.text(root, 2, 3, "ATC", colors.gray, colors.black)
    b.atc = ui.button(root, 12, 3, ui.trunc(cfg.atc ~= "" and cfg.atc or "(none)", w - 14), colors.black, colors.white)
    
    b.mode = ui.button(root, 12, 4, cfg.twin and "Twin props" or "4 clutches", colors.black, colors.white)
    ui.text(root, 2, 4, "Steering", colors.gray, colors.black)
    for i, c in ipairs(outs()) do
      local y = 4 + i
      if y > h - 2 then break end
      b["n" .. i] = ui.button(root, 1, y, ui.trunc(c.name .. (c.key and " " .. c.key or ""), 9), colors.white, colors.black)
      local tg = cfg.out[c.id] or ""
      local note = tg ~= "" and not tg:find(":") and peripheral.isPresent(tg) and " (" .. peripheral.getType(tg) .. ")" or ""
      b["t" .. i] = ui.button(root, 12, y, ui.trunc((tg == "" and "off" or tg) .. note, w - 20), note ~= "" and colors.red or colors.black, colors.lightGray)
      if c.id ~= "burner" then b["i" .. i] = ui.button(root, w - 5, y, "INV", cfg.inv[c.id] and colors.black or colors.lightGray, cfg.inv[c.id] and colors.yellow or colors.gray) end
    end
    if h >= 13 then
      ui.text(root, 2, 10, ui.trunc(cfg.twin and "W: both props. A/D: stop one to turn." or "Click an output: next, right-click: back.", w - 2), colors.gray, colors.black)
      ui.text(root, 2, 11, ui.trunc("Click a name to pulse it for 1 s.", w - 2), colors.gray, colors.black)
      ui.text(root, 2, 12, ui.trunc("INV: Create clutches stop when powered.", w - 2), colors.gray, colors.black)
    end
    ui.fill(root, 1, h, w, 1, colors.lightGray)
    b.done = ui.button(root, 1, h, "Done", colors.white, colors.green)
    b.tower = ui.button(root, 8, h, "Tower mode", colors.black, colors.white)
    local _, btn, cx, cy = os.pullEvent("mouse_click")
    if ui.hit(b.done, cx, cy) or ui.hit(b.tower, cx, cy) then
      for k, v in pairs(old) do if v ~= cfg.out[k] then drive(v, 0) end end
      last = {}
      settings.set("skyway.call", cfg.call) settings.set("skyway.atc", cfg.atc)
      settings.set("skyway.out", cfg.out) settings.set("skyway.inv", cfg.inv) settings.set("skyway.twin", cfg.twin)
      settings.save()
      if ui.hit(b.tower, cx, cy) then return "tower" end
      apply()
      return
    elseif ui.hit(b.call, cx, cy) then
      local s = L.prompt(root, "Callsign: ", cfg.call)
      if s then cfg.call = s:upper():gsub("[^%w%-]", ""):sub(1, 8) end
    elseif ui.hit(b.mode, cx, cy) then
      for _, c in ipairs(outs()) do if c.id ~= "burner" then drive(cfg.out[c.id] or "", cfg.inv[c.id] and 15 or 0) end end
      cfg.twin = not cfg.twin
      last = {}
    elseif ui.hit(b.atc, cx, cy) then
      local s = L.prompt(root, "Tower address (blank = none): ", cfg.atc)
      cfg.atc = s and s:gsub("%s", "") or ""
      S.heard, S.atc, S.started = nil, nil, os.clock()
    else
      for i, c in ipairs(outs()) do
        if ui.hit(b["t" .. i], cx, cy) then
          local list, cur = targets(), 1
          for j, v in ipairs(list) do if v == (cfg.out[c.id] or "") then cur = j end end
          drive(cfg.out[c.id] or "", 0)
          cfg.out[c.id] = list[(cur - 1 + (btn == 2 and -1 or 1)) % #list + 1]
          last = {}
        elseif ui.hit(b["i" .. i], cx, cy) then cfg.inv[c.id] = not cfg.inv[c.id] or nil last = {}
        elseif ui.hit(b["n" .. i], cx, cy) then
          local tg = cfg.out[c.id] or ""
          drive(tg, cfg.inv[c.id] and 0 or 15) sleep(1) drive(tg, cfg.inv[c.id] and 15 or 0)
          last = {}
        end
      end
      apply()
    end
  end
end

-------------------------------------------------------------------------------- input
local function stop() S.on = {} apply() end

local function radio()
  stop()
  local s = L.prompt(root, "To tower: ")
  if s then
    local ok, e = pogos.net.send(cfg.atc, { sky = "msg", text = L.str(s, 120) })
    if ok then addMsg("You: " .. L.str(s, 120)) else say("Not sent: " .. tostring(e), colors.red) end
  end
end

local function toggleHold()
  if S.hold then S.hold = nil say("Altitude hold off")
  elseif locked(status()) then say("Locked: no altitude hold", colors.red)
  elseif not S.alt then say("No altitude: needs GPS or an altitude sensor", colors.red)
  else S.hold = math.floor(S.alt + 0.5) say(("Holding %dm"):format(S.hold), colors.cyan) end
end

local function thrust(ch, toggle)
  if locked(status()) then return say("Props locked: " .. L.STATE[status()][1], colors.red) end
  if toggle then S.on[ch] = not S.on[ch] or nil else S.on[ch] = true end
  if S.on[ch] then S.on[OPP[ch]] = nil end
  apply()
end

local function burner(d)
  if S.hold then S.hold = S.hold + d * 2 say(("Holding %dm"):format(S.hold), colors.cyan)
  else setThr(math.floor(S.thr + 0.5) + d) end
end

local function ui_loop()
  if firstRun then if setup() then return "tower" end end
  local frame = os.startTimer(0)
  while true do
    local ev, a, b, c = os.pullEvent()
    if ev == "timer" and a == frame then draw() frame = os.startTimer(0.25)
    elseif ev == "key" then
      if KEYMAP[a] then if not b then thrust(KEYMAP[a], S.latch) end
      elseif a == keys.r or a == keys.up then burner(1)
      elseif a == keys.f or a == keys.down then burner(-1)
      elseif a == keys.x then S.hold = nil setThr(0)
      elseif a == keys.h then toggleHold()
      elseif a == keys.space then stop()
      elseif a == keys.l then S.latch = not S.latch stop()
      elseif a == keys.m or a == keys.t then if S.heard and os.clock() - S.heard < L.LOST then radio() end
      elseif a == keys.q then S.req = true say("Clearance requested")
      elseif a == keys.equals or a == keys.pageUp then S.range = math.max(1, S.range - 1)
      elseif a == keys.minus or a == keys.pageDown then S.range = math.min(#RANGES, S.range + 1) end
      draw()
      frame = os.startTimer(0.25) -- a prompt's read() eats the frame timer
    elseif ev == "key_up" and KEYMAP[a] and not S.latch then S.on[KEYMAP[a]] = nil apply()
    elseif ev == "mouse_scroll" then S.range = L.clamp(S.range + a, 1, #RANGES) draw()
    elseif ev == "mouse_click" then
      local hit
      for _, ch in ipairs(CH) do if ch.key and ui.hit(B["k" .. ch.id], b, c) then thrust(ch.id, true) hit = true end end
      if hit then
      elseif ui.hit(B.bar, b, c) then S.hold = nil setThr(math.floor((b - B.bar.x + 1) / B.bar.w * 15 + 0.5))
      elseif ui.hit(B.latch, b, c) then S.latch = not S.latch stop()
      elseif ui.hit(B.req, b, c) then S.req = true say("Clearance requested")
      elseif ui.hit(B.msg, b, c) then radio()
      elseif ui.hit(B.bypass, b, c) then S.bypass = true say("Bypass: flying without ATC. The tower is told later.", colors.yellow) apply()
      elseif ui.hit(B.hold, b, c) then toggleHold()
      elseif ui.hit(B.stop, b, c) then stop()
      elseif ui.hit(B.setup, b, c) then stop() if setup() then return "tower" end end
      draw()
      frame = os.startTimer(0.25)
    elseif ev == "term_resize" then draw() end
  end
end

apply()
local nxt
parallel.waitForAny(function() nxt = ui_loop() end, comms, gpsLoop)
S.thr, S.on = 0, {}
apply()
return nxt

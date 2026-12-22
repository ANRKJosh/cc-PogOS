-- Skyway pilot: flies a Create Aeronautics hot air balloon from the keyboard.
-- Wiring: each output is a computer side (or "relay:side" on a CC Redstone Relay over a wired modem) feeding a
-- Create Redstone Link transmitter; matching receivers sit at the Hot Air Burner (analog 0-15 = throttle) and the
-- propeller clutches. A Create clutch STOPS when powered: tick INV, or put a torch inverter in, so a dead computer
-- means stopped props. Optional on the computer or its wired network: altitude_sensor, gimbal_sensor (Simulated).
-- GPS position goes to the tower every 2 s; the tower clears or grounds the flight and relays other traffic.
-- Autopilot flies to x z or a saved place (G), around the tower's no-fly zones; B lands (holds a slow descent until
-- it stops). The tower can offer a route, force one with a reason, or take the controls. A spare monitor shows a cockpit view.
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
-- Altitude hold and auto-land: a burner change takes seconds to become lift, so chasing height directly overshoots.
-- Instead they steer climb rate: burner = hover burner (trim, learned slowly, kept in skyway.trim) + KV per m/s off.
-- shortcut: gains guessed for a laggy 4-burner balloon (no in-game tuning yet); retune if it bobs or is sluggish.
local VS_K, VS_MAX = 0.15, 1.5 -- wanted climb: m/s per metre off the hold height, capped
local KV, KV_MAX, TRIM_K = 3, 5, 0.1 -- burner per m/s off; most it strays from trim; trim creep per m/s per tick
local LAND_VS = -0.6 -- auto-land descent, m/s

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
  twin = settings.get("skyway.twin", false), places = settings.get("skyway.places", {}),
}
local function outs() return cfg.twin and TWIN or CH end
local firstRun = cfg.call == nil
cfg.call = cfg.call or (os.getComputerLabel() or "SKY" .. os.getComputerID()):upper():gsub("[^%w]", ""):sub(1, 8)

-- ap: autopilot target { x, z, alt, atc, forced, why, dist, brg, arrived }; offer: an ATC route awaiting Y/N;
-- remote: { t } while the tower flies; mark: radar click; alert: nearby traffic; track: heading over the last 4 s;
-- turn: autopilot turn in progress; land: { calm } while auto-landing; zone: name of the no-fly zone we're in.
local S = { thr = 0, on = {}, latch = false, range = 3, msgs = {}, started = os.clock() }
local flash -- { text, until }

local function say(text, col) flash = { text, os.clock() + 4, col } end
local function addMsg(text)
  table.insert(S.msgs, 1, { text = text, t = os.clock(), at = os.epoch("utc") })
  flash = nil
  S.msgs[51] = nil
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
  local free = S.remote or not locked(status())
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

-- Who flies besides the pilot: the tower's hands or a forced ATC route. Why the pilot can't, or nil.
local function busy()
  if S.remote then return "ATC has control" end
  if S.ap and S.ap.forced then return "ATC route" .. (S.ap.why ~= "" and ": " .. S.ap.why or "") end
end
local function burnLock() return S.remote or S.ap and S.ap.forced and S.ap.alt end
local function zones() return S.atc and S.atc.zones or {} end
-- Tower pads, then our own places (ours win on a name clash).
local function places()
  local all = {}
  for _, o in ipairs(S.atc and S.atc.pads or {}) do all[o.name] = o end
  for k, v in pairs(cfg.places) do all[k] = v end
  return all
end

local function land(on, why)
  if on and not S.alt then return say("No altitude: needs GPS or an altitude sensor", colors.red) end
  S.land = on and { calm = 0 } or nil
  if on then S.hold = nil addMsg("Landing: descending " .. -LAND_VS .. " m/s") elseif why then say(why) end
end

local function engage(ap, text)
  S.ap = ap
  if ap.alt and not locked(status()) then S.hold = ap.alt end
  addMsg(text or ("Autopilot: to %d %d"):format(ap.x, ap.z))
end

-- Where to steer for (tx, tz) without crossing a no-fly zone: straight out if inside one, else past the edge of the
-- first zone the straight line clips. shortcut: one zone at a time, zones touching each other can trap it; fine for
-- a few spread-out zones.
local function detour(me, tx, tz)
  for _, z in ipairs(zones()) do
    local cx, cz = z.x - me.x, z.z - me.z
    local d = math.sqrt(cx * cx + cz * cz)
    if d < z.r then
      if d < 0.5 then return z.x + z.r * 2, z.z end
      return z.x - cx / d * z.r * 1.5, z.z - cz / d * z.r * 1.5
    end
    local vx, vz = tx - me.x, tz - me.z
    local len2 = vx * vx + vz * vz
    local t = len2 > 0 and L.clamp((cx * vx + cz * vz) / len2, 0, 1) or 0
    local px, pz = me.x + vx * t - z.x, me.z + vz * t - z.z -- closest point of the line, from the centre
    local e, r = math.sqrt(px * px + pz * pz), z.r + 15
    if t > 0 and t < 1 and e < r then
      if e < 0.5 then px, pz, e = -vz, vx, math.sqrt(len2) end -- dead centre: go round the right
      return z.x + px / e * r * 1.3, z.z + pz / e * r * 1.3
    end
  end
  return tx, tz
end

-- shortcut: steers on the GPS track (direction of travel over 4 s), not the nose; turns start 35 degrees off and stop
-- at 15, so a slow-turning balloon doesn't zig-zag. If it weaves, pulse the turns or add a heading source.
local function autopilot()
  local ap, me = S.ap, S.pos
  if not ap or S.remote then return end
  if ap.alt and not S.land and not locked(status()) then S.hold = ap.alt end
  if not me or me.stale then S.on = {} return end
  local dx, dz = ap.x - me.x, ap.z - me.z
  ap.dist, ap.brg = math.sqrt(dx * dx + dz * dz), L.heading(dx, dz)
  if ap.dist < (ap.arrived and 16 or 6) then -- arrived: props off until it drifts 16 m away
    if not ap.arrived then
      ap.arrived = true
      addMsg("Autopilot: arrived")
      L.beep(12)
      if ap.land and not S.land then land(true) end
    end
    S.on, S.turn = {}, nil
    return
  end
  ap.arrived = nil
  local ax, az = detour(me, ap.x, ap.z)
  local err = S.track and (L.heading(ax - me.x, az - me.z) - S.track + 540) % 360 - 180
  if not err or math.abs(err) < 15 then S.turn = nil
  elseif S.turn or math.abs(err) > 35 then S.turn = err < 0 and "left" or "right" end
  S.on = S.turn and { [S.turn] = true } or { fwd = true }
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
  if S.remote and now - S.remote.t > L.CTL * 3 then S.remote, S.on = nil, {} addMsg("ATC control lost: props stopped") end
  local me = S.pos and not S.pos.stale and S.pos
  local z = me and L.inZone(zones(), me.x, me.z)
  if z and S.zone ~= z.name then addMsg("NO-FLY ZONE " .. z.name .. ": leave now") pogos.notify("Skyway", "Entered no-fly zone " .. z.name, "app:skyway") end
  if z and n % 4 == 0 then L.beep(18) end
  S.zone = z and z.name
  autopilot()
  if n % 4 == 0 then -- traffic within 40 m and 15 m of height
    S.alert = nil
    local me = S.pos and not S.pos.stale and S.pos
    for _, o in ipairs(me and S.heard and now - S.heard < L.LOST and S.atc.traffic or {}) do
      local dx, dz = o.x - me.x, o.z - me.z
      local d = math.sqrt(dx * dx + dz * dz)
      if d < 40 and (not o.alt or not S.alt or math.abs(o.alt - S.alt) < 15) and (not S.alert or d < S.alert.d) then
        S.alert = { call = o.call, d = d, brg = L.heading(dx, dz) }
      end
    end
    if S.alert then L.beep(24) end
  end
  local function climb(want)
    local vs = S.vs or 0
    S.trim = L.clamp((S.trim or settings.get("skyway.trim") or S.thr) + (want - vs) * TRIM_K, 0, 15)
    S.thr = L.clamp(S.trim + L.clamp((want - vs) * KV, -KV_MAX, KV_MAX), 0, 15)
  end
  if S.land and not S.remote and S.alt then
    S.held = nil
    local vs = S.vs or 0
    climb(LAND_VS)
    if vs < -0.3 then S.land.sank = true end
    -- down: not moving for 5 s after sinking (or with the burner idle)
    S.land.calm = (S.thr < 0.5 or S.land.sank) and math.abs(vs) < 0.1 and S.land.calm + 0.5 or 0
    if S.land.calm >= 5 then
      S.land, S.thr, S.on = nil, 0, {}
      S.ap = nil
      addMsg("Landed")
      L.beep(12)
    end
  elseif S.hold and S.alt then
    local err = S.hold - S.alt
    climb(math.abs(err) < 0.5 and 0 or L.clamp(err * VS_K, -VS_MAX, VS_MAX))
    S.held = S.held or os.clock()
    if os.clock() - S.held > 30 and math.abs(err) < 1 and math.abs(S.vs or 0) < 0.1 then -- steady: remember the hover burner
      settings.set("skyway.trim", math.floor(S.trim * 10 + 0.5) / 10) settings.save()
      S.held = os.clock()
    end
  elseif S.trim then S.trim, S.held = nil, nil end
  if cfg.atc ~= "" and n % (L.EVERY * 2) == 1 then
    local p = S.pos and not S.pos.stale and S.pos or {}
    pogos.net.send(cfg.atc, { sky = "pos", call = cfg.call, x = p.x, y = p.y, z = p.z, alt = S.alt, gs = S.gs, hdg = S.hdg,
      vs = S.vs, thr = math.floor(S.thr + 0.5), req = S.req or nil, bypass = S.reportBypass or nil, ctl = S.remote and true or nil,
      ap = S.ap and { x = S.ap.x, z = S.ap.z, alt = S.ap.alt, forced = S.ap.forced, arrived = S.ap.arrived, land = S.ap.land } or nil,
      land = S.land and true or nil, zone = S.zone })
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
    S.atc = { state = m.state, reason = L.str(m.reason, 60), by = L.str(m.by, 16), tower = tw, traffic = traffic,
      pads = L.places(m.pads, 32), zones = L.places(m.zones, 16, true) }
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
    S.unread = S.msgs[1] -- stays up until clicked or answered: 20 s is easy to miss mid-flight
    pogos.notify("Skyway ATC", text, "app:skyway")
    L.beep()
  elseif m.sky == "route" then
    if m.cancel then
      if S.ap and S.ap.atc then S.ap, S.on = nil, {} end
      S.offer = nil
      addMsg("ATC: route cancelled")
    elseif L.num(m.x) and L.num(m.z) then
      local ap = { x = math.floor(m.x), z = math.floor(m.z), alt = L.num(m.alt) and math.floor(m.alt), atc = true, why = L.str(m.reason, 40),
        land = m.land == true or nil }
      local where = ("%d %d"):format(ap.x, ap.z) .. (ap.alt and (" at %dm"):format(ap.alt) or "") .. (ap.land and " and land" or "")
      if m.force then
        ap.forced, S.offer = true, nil
        engage(ap, "ATC route (forced) to " .. where .. (ap.why ~= "" and ": " .. ap.why or ""))
      else
        S.offer = ap
        addMsg("ATC offers a route to " .. where .. ". Y accept, N decline")
      end
    else return end
    pogos.notify("Skyway ATC", S.msgs[1].text, "app:skyway")
    L.beep()
    apply()
  elseif m.sky == "ctl" then
    if m.off then
      if S.remote then S.remote, S.on = nil, {} addMsg("ATC released control") end
    else
      if not S.remote then
        addMsg("ATC HAS CONTROL")
        pogos.notify("Skyway ATC", "ATC has taken control", "app:skyway")
        L.beep(6)
      end
      S.remote, S.hold, S.land = { t = os.clock() }, nil, nil
      S.on = { fwd = m.fwd == true or nil, back = m.back == true or nil, left = m.left == true or nil, right = m.right == true or nil }
      if L.num(m.thr) then S.thr = L.clamp(math.floor(m.thr), 0, 15) end
    end
    apply()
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
  local misses, hist = 0, {}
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
      hist[#hist + 1] = S.pos
      while now - hist[1].t > 4 do table.remove(hist, 1) end
      local dx, dz = x - hist[1].x, z - hist[1].z
      S.track = dx * dx + dz * dz > 0.36 and L.heading(dx, dz) or nil -- moved 0.6 m+ in 4 s: a usable direction
    else
      misses = misses + 1
      if S.pos and misses >= 3 then S.pos.stale = true S.gs, S.hdg, S.track, hist = nil, nil, nil, {} end
    end
    sleep(0.5)
  end
end

-------------------------------------------------------------------------------- screen
local B, cells = {}, {}

local function msgCol(text)
  return text:sub(1, 4) == "ATC:" and colors.yellow or text:sub(1, 4) == "You:" and colors.lightBlue or colors.lightGray
end

local function draw()
  local w, h = root.getSize()
  local st = status()
  local lab, col = L.STATE[st][1], L.STATE[st][2]
  if S.remote then lab, col = "ATC CONTROL", colors.magenta end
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
  for k, v in pairs(places()) do if not (S.ap and S.ap.name == k) then blips[#blips + 1] = { x = v.x, z = v.z, col = "8", dot = true, label = k, lcol = colors.lightGray } end end
  if S.mark then blips[#blips + 1] = { x = S.mark.x, z = S.mark.z, col = "2", me = true } end
  if S.ap then blips[#blips + 1] = { x = S.ap.x, z = S.ap.z, col = "a", label = S.ap.name or "WPT", lcol = colors.purple } end
  if me then blips[#blips + 1] = { x = me.x, z = me.z, col = "0", me = true } end
  local o = { cx = at.x, cz = at.z, range = RANGES[S.range], sweep = (os.clock() * 2) % (math.pi * 2), blips = blips, zones = zones() }
  cells = L.scope(root, 1, 2, sw, bh, o)
  S.view = { 1, 2, sw, bh, o }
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
  if S.land then row("HOLD", "LANDING", colors.orange)
  else row("HOLD", S.hold and ("%dm"):format(S.hold) or "off", S.hold and colors.cyan or colors.gray) end
  if S.remote then row("CTRL", "ATC is flying", colors.magenta)
  elseif S.ap then
    local a = S.ap
    row("AUTO", (a.name or ("%d %d"):format(a.x, a.z)) .. (a.arrived and " arrived" or a.dist and (" %dm %03d"):format(math.floor(a.dist), math.floor(a.brg)) or ""),
      a.forced and colors.red or colors.cyan)
  end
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
  -- recent messages in whatever room is left; click (or J) for the full history
  if y + 2 <= h - 2 then
    y = y + 1
    ui.text(root, x, y, ui.trunc("MESSAGES  J: all", pw), colors.gray, colors.black)
    B.log = { x = x, y = y, w = pw, h = h - 1 - y }
    for i = 1, h - 2 - y do
      local m = S.msgs[i]
      if not m then break end
      ui.text(root, x, y + i, ui.trunc(L.hhmm(m.at) .. " " .. m.text, pw), msgCol(m.text), colors.black)
    end
  end

  -- message line
  ui.fill(root, 1, h - 1, w, 1, colors.gray)
  local line, lcol
  if flash and os.clock() < flash[2] then line, lcol = flash[1], flash[3] or colors.yellow
  elseif S.zone then line, lcol = "NO-FLY ZONE " .. S.zone .. ": leave now", colors.red
  elseif S.alert then line, lcol = ("TRAFFIC %s %dm %s"):format(S.alert.call, math.floor(S.alert.d), L.compass(S.alert.brg)), colors.red
  elseif S.unread then line, lcol = S.unread.text, colors.white
  elseif S.msgs[1] and os.clock() - S.msgs[1].t < 20 then line, lcol = S.msgs[1].text, colors.yellow
  elseif locked(st) and S.atc and S.heard and st ~= "lost" then
    line, lcol = L.STATE[st][1] .. (S.atc.reason ~= "" and ": " .. S.atc.reason or "") .. (S.atc.by ~= "" and " (" .. S.atc.by .. ")" or ""), colors.red
  elseif st == "lost" then line, lcol = "Tower not answering. Bypass to fly uncontrolled.", colors.orange
  else line, lcol = "WASD/RF fly G goto B land P place H hold Spc stop", colors.lightGray end
  ui.text(root, 1, h - 1, ui.trunc(line, w), lcol, colors.gray)

  ui.fill(root, 1, h, w, 1, colors.lightGray)
  local bx = 1
  local function btn(id, label, fg, bg)
    if bx + #label + 1 > w then return end
    B[id] = ui.button(root, bx, h, label, fg or colors.black, bg or colors.white)
    bx = bx + #label + 3
  end
  local up = cfg.atc ~= "" and S.heard and os.clock() - S.heard < L.LOST
  if S.offer then btn("acc", "Accept", colors.white, colors.green) btn("dec", "Decline", colors.white, colors.red) end
  if up and st ~= "cleared" then btn("req", S.req and "Requested" or "Request", colors.white, S.req and colors.gray or colors.green) end
  if up then btn("msg", S.unread and "Radio*" or "Radio") end
  if st == "lost" then btn("bypass", "Bypass", colors.black, colors.yellow) end
  btn("auto", S.ap and "Auto off" or "Auto", colors.black, S.ap and colors.cyan or colors.white)
  btn("land", S.land and "Landing" or "Land", colors.black, S.land and colors.orange or colors.white)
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
    local uses = {} -- one redstone side = one signal: two outputs on it move together
    for _, c in ipairs(outs()) do local tg = cfg.out[c.id] or "" if tg ~= "" then uses[tg] = (uses[tg] or 0) + 1 end end
    for i, c in ipairs(outs()) do
      local y = 4 + i
      if y > h - 2 then break end
      b["n" .. i] = ui.button(root, 1, y, ui.trunc(c.name .. (c.key and " " .. c.key or ""), 9), colors.white, colors.black)
      local tg = cfg.out[c.id] or ""
      local note = tg ~= "" and not tg:find(":") and peripheral.isPresent(tg) and " (" .. peripheral.getType(tg) .. ")" or (uses[tg] or 0) > 1 and " (shared)" or ""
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
    b.tower = ui.button(root, 8, h, "ATC roles", colors.black, colors.white)
    local _, btn, cx, cy = os.pullEvent("mouse_click")
    if ui.hit(b.done, cx, cy) or ui.hit(b.tower, cx, cy) then
      for k, v in pairs(old) do if v ~= cfg.out[k] then drive(v, 0) end end
      last = {}
      settings.set("skyway.call", cfg.call) settings.set("skyway.atc", cfg.atc)
      settings.set("skyway.out", cfg.out) settings.set("skyway.inv", cfg.inv) settings.set("skyway.twin", cfg.twin)
      settings.save()
      if ui.hit(b.tower, cx, cy) then return "choose" end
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
local function stop()
  local why = busy()
  if why then return say(why, colors.magenta) end
  if S.ap then S.ap = nil say("Autopilot off") end
  S.on = {}
  apply()
end
local function idle() if not S.ap and not busy() then S.on = {} apply() end end -- before a prompt: read() eats key_up

local function radio()
  S.unread = nil
  idle()
  local s = L.prompt(root, "To tower: ")
  if s then
    local ok, e = pogos.net.send(cfg.atc, { sky = "msg", text = L.str(s, 120) })
    if ok then addMsg("You: " .. L.str(s, 120)) else say("Not sent: " .. tostring(e), colors.red) end
  end
end

local function toggleHold()
  if burnLock() then return say(busy(), colors.magenta) end
  if S.land then land(false) end
  if S.hold then
    S.hold = nil
    if S.ap then S.ap.alt = nil end
    say("Altitude hold off")
  elseif locked(status()) then say("Locked: no altitude hold", colors.red)
  elseif not S.alt then say("No altitude: needs GPS or an altitude sensor", colors.red)
  else S.hold = math.floor(S.alt + 0.5) say(("Holding %dm"):format(S.hold), colors.cyan) end
end

local function thrust(ch, toggle)
  local why = busy()
  if why then return say(why, colors.magenta) end
  if locked(status()) then return say("Props locked: " .. L.STATE[status()][1], colors.red) end
  if S.ap then S.ap, S.on = nil, {} say("Autopilot off: manual") end
  if toggle then S.on[ch] = not S.on[ch] or nil else S.on[ch] = true end
  if S.on[ch] then S.on[OPP[ch]] = nil end
  apply()
end

local function burner(d)
  if burnLock() then return say(busy(), colors.magenta) end
  if S.land then land(false, "Landing cancelled") setThr(math.floor(S.thr + 0.5) + d) return end
  if S.hold then
    S.hold = S.hold + d * 2
    if S.ap and S.ap.alt then S.ap.alt = S.hold end
    say(("Holding %dm"):format(S.hold), colors.cyan)
  else setThr(math.floor(S.thr + 0.5) + d) end
end

local function setBurner(v)
  if burnLock() then return say(busy(), colors.magenta) end
  S.hold, S.land = nil, nil
  if S.ap then S.ap.alt = nil end
  setThr(v)
end

local function goTo()
  local why = busy()
  if why then return say(why, colors.magenta) end
  if S.ap then S.ap, S.on = nil, {} apply() return say("Autopilot off") end
  if locked(status()) then return say("Locked: no autopilot", colors.red) end
  idle()
  local s = L.prompt(root, "Go to x z / place (+ land): ", S.mark and ("%d %d"):format(S.mark.x, S.mark.z))
  if not s then return end
  local d = L.dest(s, places())
  if not d then return say("Type x z, x y z or a place name", colors.red) end
  if not d.x then return land(true) end
  local z = L.inZone(zones(), d.x, d.z)
  if z then return say("That's inside no-fly zone " .. z.name, colors.red) end
  d.why = ""
  engage(d, "Autopilot: to " .. (d.name or ("%d %d"):format(d.x, d.z)) .. (d.land and ", then land" or ""))
end

local function toggleLand()
  if burnLock() then return say(busy(), colors.magenta) end
  land(not S.land, "Landing cancelled")
end

-- Save where we are (or the radar marker) under a name; "-name" deletes one.
local function savePlace()
  idle()
  local s = L.prompt(root, "Save here as (-name deletes): ")
  if not s then return end
  local del = s:match("^%s*%-(.*)")
  local n = L.name(del or s)
  if n == "" then return say("Names: letters, digits, - and _", colors.red) end
  if del then
    if not cfg.places[n] then return say("No place " .. n, colors.red) end
    cfg.places[n] = nil
    say("Deleted " .. n)
  else
    local at = S.pos and not S.pos.stale and S.pos or S.mark
    if not at then return say("No GPS fix or marker to save", colors.red) end
    cfg.places[n] = { x = math.floor(at.x), z = math.floor(at.z) }
    say(("Saved %s at %d %d"):format(n, cfg.places[n].x, cfg.places[n].z), colors.cyan)
  end
  settings.set("skyway.places", cfg.places)
  settings.save()
end

local function answer(yes)
  local o = S.offer
  if not o then return end
  S.offer = nil
  local where = ("%d %d"):format(o.x, o.z)
  if yes then engage(o, "Autopilot: ATC route to " .. where .. (o.land and ", then land" or "")) end
  pogos.net.send(cfg.atc, { sky = "msg", text = (yes and "Accepting route to " or "Unable, declining route to ") .. where })
end

-- Cockpit monitor: radar and the numbers, every other frame; looks for the monitor again every 5 s.
local mon, frames = nil, 0
local function cockpit()
  frames = frames + 1
  if frames % 20 == 1 then mon = L.monitor() end
  if not mon or frames % 2 == 0 or not S.view then return end
  local st = status()
  local lab, col = L.STATE[st][1], L.STATE[st][2]
  if S.remote then lab, col = "ATC CONTROL", colors.magenta end
  local a, vs = S.ap, S.vs or 0
  local lines = {
    { S.alt and ("ALT %.1fm %+.1f m/s"):format(S.alt, vs) or "ALT --" },
    { (S.gs and ("GS %.1f m/s"):format(S.gs) or "GS --") .. (S.hdg and ("  HDG %03d %s"):format(math.floor(S.hdg), L.compass(S.hdg)) or "") },
    { S.land and "LANDING" or a and ("AUTO %s %s"):format(a.name or ("%d %d"):format(a.x, a.z), a.dist and ("%dm"):format(math.floor(a.dist)) or "")
      or S.hold and ("HOLD %dm"):format(S.hold) or ("BURNER %d"):format(math.floor(S.thr + 0.5)), S.land and colors.orange or a and colors.cyan },
    S.zone and { "NO-FLY ZONE " .. S.zone, colors.red } or S.alert and { ("TRAFFIC %s %dm"):format(S.alert.call, math.floor(S.alert.d)), colors.red }
      or { S.msgs[1] and S.msgs[1].text or "", colors.yellow },
  }
  if not pcall(L.cockpit, mon, cfg.call .. "  " .. lab, col, S.view[5], lines) then mon = nil end
end

-- Full message history: newest first, scroll bar, Clear. Flying keys pause (like a prompt); autopilot carries on.
local function history()
  S.unread = nil
  idle()
  local top, frame = 1, os.startTimer(0)
  while true do
    local w, h = root.getSize()
    local lines = {}
    for _, m in ipairs(S.msgs) do
      for i, l in ipairs(ui.wrap(L.hhmm(m.at) .. " " .. m.text, w - 2)) do lines[#lines + 1] = { i > 1 and "      " .. l or l, msgCol(m.text) } end
    end
    local rows = h - 2
    local maxTop = math.max(1, #lines - rows + 1)
    top = L.clamp(top, 1, maxTop)
    ui.fill(root, 1, 1, w, h, colors.black)
    ui.fill(root, 1, 1, w, 1, colors.blue)
    ui.text(root, 2, 1, ("MESSAGES (%d)"):format(#S.msgs), colors.white, colors.blue)
    for i = 1, rows do
      local l = lines[top + i - 1]
      if l then ui.text(root, 1, 1 + i, l[1], l[2], colors.black) end
    end
    if #lines == 0 then ui.text(root, 2, 3, "No messages", colors.gray, colors.black) end
    -- scroll bar: track in the last column, thumb sized to the visible share
    ui.fill(root, w, 2, 1, rows, colors.gray)
    local th = math.max(1, math.floor(rows * math.min(1, rows / math.max(1, #lines))))
    local ty = 2 + math.floor((rows - th) * (maxTop > 1 and (top - 1) / (maxTop - 1) or 0) + 0.5)
    ui.fill(root, w, ty, 1, th, colors.lightGray)
    ui.fill(root, 1, h, w, 1, colors.lightGray)
    local back = ui.button(root, 1, h, "Back", colors.black, colors.white)
    local clear = ui.button(root, back.w + 2, h, "Clear", colors.white, colors.red)
    local ev, a, b, c = os.pullEvent()
    if ev == "timer" and a == frame then cockpit() frame = os.startTimer(0.5)
    elseif ev == "mouse_scroll" then top = top + a * 2
    elseif ev == "key" then
      if a == keys.up then top = top - 1 elseif a == keys.down then top = top + 1
      elseif a == keys.pageUp then top = top - rows elseif a == keys.pageDown then top = top + rows
      elseif a == keys.home then top = 1 elseif a == keys["end"] then top = maxTop
      elseif a == keys.j or a == keys.backspace or a == keys.q then return end
    elseif ev == "mouse_click" or ev == "mouse_drag" then
      if ev == "mouse_click" and ui.hit(back, b, c) then return
      elseif ev == "mouse_click" and ui.hit(clear, b, c) then S.msgs, top = {}, 1
      elseif b == w and c >= 2 and c < 2 + rows then top = 1 + math.floor((c - 2) / math.max(1, rows - 1) * (maxTop - 1) + 0.5) end
    end
  end
end

local function ui_loop()
  if firstRun then if setup() then return "choose" end end
  local frame = os.startTimer(0)
  while true do
    local ev, a, b, c = os.pullEvent()
    if ev == "timer" and a == frame then draw() cockpit() frame = os.startTimer(0.25)
    elseif ev == "key" then
      if KEYMAP[a] then if not b then thrust(KEYMAP[a], S.latch) end
      elseif a == keys.r or a == keys.up then burner(1)
      elseif a == keys.f or a == keys.down then burner(-1)
      elseif a == keys.x then setBurner(0)
      elseif a == keys.g then goTo()
      elseif a == keys.y then answer(true)
      elseif a == keys.n then answer(false)
      elseif a == keys.h then toggleHold()
      elseif a == keys.b then toggleLand()
      elseif a == keys.p then savePlace()
      elseif a == keys.j then history()
      elseif a == keys.space then stop()
      elseif a == keys.l then S.latch = not S.latch idle()
      elseif a == keys.m or a == keys.t then if S.heard and os.clock() - S.heard < L.LOST then radio() end
      elseif a == keys.q then S.req = true say("Clearance requested")
      elseif a == keys.equals or a == keys.pageUp then S.range = math.max(1, S.range - 1)
      elseif a == keys.minus or a == keys.pageDown then S.range = math.min(#RANGES, S.range + 1) end
      draw()
      frame = os.startTimer(0.25) -- a prompt's read() eats the frame timer
    elseif ev == "key_up" and KEYMAP[a] and not S.latch and not S.ap and not busy() then S.on[KEYMAP[a]] = nil apply()
    elseif ev == "mouse_scroll" then S.range = L.clamp(S.range + a, 1, #RANGES) draw()
    elseif ev == "mouse_click" then
      local hit
      for _, ch in ipairs(CH) do if ch.key and ui.hit(B["k" .. ch.id], b, c) then thrust(ch.id, true) hit = true end end
      if c == select(2, root.getSize()) - 1 and S.unread then S.unread = nil hit = true end -- click the message bar: read
      if not hit and ui.hit(B.log, b, c) then history() hit = true end
      if hit then
      elseif ui.hit(B.bar, b, c) then setBurner(math.floor((b - B.bar.x + 1) / B.bar.w * 15 + 0.5))
      elseif ui.hit(B.latch, b, c) then S.latch = not S.latch idle()
      elseif ui.hit(B.acc, b, c) then answer(true)
      elseif ui.hit(B.dec, b, c) then answer(false)
      elseif ui.hit(B.auto, b, c) then goTo()
      elseif ui.hit(B.req, b, c) then S.req = true say("Clearance requested")
      elseif ui.hit(B.msg, b, c) then radio()
      elseif ui.hit(B.bypass, b, c) then S.bypass = true say("Bypass: flying without ATC. The tower is told later.", colors.yellow) apply()
      elseif ui.hit(B.hold, b, c) then toggleHold()
      elseif ui.hit(B.land, b, c) then toggleLand()
      elseif ui.hit(B.stop, b, c) then stop()
      elseif ui.hit(B.setup, b, c) then
        if busy() then say(busy(), colors.magenta) else stop() if setup() then return "choose" end end
      elseif ui.hit(B.scope, b, c) and S.view then
        local v = S.view
        local pt = L.unscope(v[1], v[2], v[3], v[4], v[5], b, c)
        if pt then S.mark = pt say(("Marker %d %d: G or Auto flies there"):format(pt.x, pt.z), colors.cyan) end
      end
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

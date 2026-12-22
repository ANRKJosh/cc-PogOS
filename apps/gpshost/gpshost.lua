-- GPS Host: makes this computer a GPS host for gps.locate, from boot, before anyone logs on.
-- The hosting itself is gpsd.lua, a PogOS boot service (pogos.services); this window sets it up and shows how it does:
-- requests answered, the other hosts it hears (and whether their positions add up), range and coverage warnings.
-- Keys: S start/stop, P position, R rescan, Q quit.
local ui = pogos.ui
local SVC = "/apps/gpshost/gpsd.lua"
local root = term.current()

local function parse(s)
  local x, y, z = tostring(s or ""):match("^%s*(%-?%d+)[%s,]+(%-?%d+)[%s,]+(%-?%d+)%s*$")
  if x then return { tonumber(x), tonumber(y), tonumber(z) } end
end
local function listed()
  for i, p in ipairs(settings.get("pogos.services", {})) do if p == SVC then return i end end
end
local function ago(s)
  s = math.floor(s)
  if s < 60 then return s .. "s" elseif s < 3600 then return math.floor(s / 60) .. "m" end
  return ("%dh%02dm"):format(math.floor(s / 3600), math.floor(s % 3600 / 60))
end
-- shortcut: CC server defaults (64 low, 384 high, scaled from Y 96 to the 320 build limit); edit if the server config differs.
local function range(y) return y <= 96 and 64 or math.floor(64 + 320 * (math.min(y, 320) - 96) / 224) end

local msg
local function prompt(label, default)
  local w, h = root.getSize()
  ui.fill(root, 1, h, w, 1, colors.lightGray)
  ui.text(root, 1, h, label, colors.black, colors.lightGray)
  return ui.input(root, #label + 1, h, w - #label, { default = default })
end

local function setPos()
  local cur = parse(settings.get("gps.pos"))
  local s = prompt("x y z (blank=locate): ", cur and table.concat(cur, " ") or "")
  if s == nil then return end
  local p = parse(s)
  if not p and not s:match("%S") then
    local x, y, z = gps.locate(2)
    if x then p = { math.floor(x + 0.5), math.floor(y + 0.5), math.floor(z + 0.5) } end
    if not p then msg = { "Locate failed: type this computer's F3 block coords", colors.red } return end
  end
  if not p then msg = { "Need three whole numbers: x y z", colors.red } return end
  settings.set("gps.pos", table.concat(p, " "))
  settings.save()
  msg = { "Position set to " .. table.concat(p, " "), colors.lime }
  return true
end

local function toggle()
  local list = settings.get("pogos.services", {})
  local i = listed()
  if i then
    table.remove(list, i)
    msg = { "Hosting stopped", colors.orange }
  else
    if not parse(settings.get("gps.pos")) and not setPos() then return end
    list[#list + 1] = SVC
    msg = { "Hosting. Starts on boot, no logon needed.", colors.lime }
  end
  settings.set("pogos.services", list)
  settings.save()
  os.queueEvent("pogos_services") -- boot starts it now; gpsd stops itself once off the list
end

local B = {}
local function draw()
  local w, h = root.getSize()
  local S = gpsd and gpsd.on and gpsd or nil
  local pos = parse(settings.get("gps.pos"))
  local err = pogosServiceErrors and pogosServiceErrors[SVC]
  local warn = {}
  B = {}
  root.setBackgroundColour(colors.black)
  root.clear()
  local state, bar = "OFF", colors.gray
  if S then state, bar = "HOSTING", colors.green
  elseif listed() then state, bar = "NOT RUNNING", colors.red end
  ui.fill(root, 1, 1, w, 1, bar)
  ui.text(root, 2, 1, "GPS HOST", colors.white, bar)
  ui.text(root, w - #state, 1, state, colors.white, bar)

  local function line(y, label, value, col)
    ui.text(root, 2, y, label, colors.lightGray, colors.black)
    ui.text(root, 10, y, ui.trunc(value, w - 10), col or colors.white, colors.black)
  end
  line(3, "Pos", pos and table.concat(pos, " ") or "not set", pos and colors.white or colors.orange)
  local modems = S and S.modems or {}
  if not S then for _, m in ipairs({ peripheral.find("modem", function(_, m) return m.isWireless() end) }) do modems[#modems + 1] = peripheral.getName(m) end end
  line(4, "Modems", #modems > 0 and table.concat(modems, ",") .. (pos and (" ~" .. range(pos[2]) .. "m, ender: all") or "") or "none", #modems > 0 and colors.white or colors.red)
  local y = 5
  if S then
    local up = os.clock() - S.started
    local n = 0
    for _, r in ipairs(S.recent) do if os.clock() - r.t < 60 then n = n + 1 end end
    line(5, "Served", ("%d, %d/min, up %s"):format(S.served, n, ago(up)))
    local d = {}
    for i = 1, math.min(6, #S.recent) do d[i] = math.floor(S.recent[i].dist) .. "m" end
    line(6, "Last", #d > 0 and table.concat(d, " ") or "no requests yet", colors.lightGray)
    -- Other hosts: heard answering us or anyone else within the last 10 minutes.
    local peers, good, ys = {}, 1, { [pos and pos[2] or 0] = true }
    for _, p in pairs(S.peers) do if os.clock() - p.seen < 600 then peers[#peers + 1] = p end end
    table.sort(peers, function(a, b) return a.dist < b.dist end)
    ui.text(root, 2, 8, ("Hosts heard: %d%s"):format(#peers, S.scanned and (" (scan " .. ago(os.clock() - S.scanned) .. " ago)") or ""), colors.yellow, colors.black)
    y = 9
    for _, p in ipairs(peers) do
      local bad = p.off > 2
      if not bad then good, ys[p.y] = good + 1, true end
      if y < h - 2 then
        ui.text(root, 3, y, ui.trunc(("%d %d %d  %dm"):format(p.x, p.y, p.z, math.floor(p.dist)), w - 14), colors.white, colors.black)
        ui.text(root, w - 9, y, bad and ("OFF %dm"):format(math.floor(p.off)) or "ok", bad and colors.red or colors.lime, colors.black)
        y = y + 1
      end
      if bad then warn[#warn + 1] = ("%d %d %d off by %dm: its pos or ours wrong"):format(p.x, p.y, p.z, math.floor(p.off)) end
    end
    if good < 4 then warn[#warn + 1] = ("%d host%s here; locate needs 4"):format(good, good == 1 and "" or "s")
    elseif not next(ys, next(ys)) then warn[#warn + 1] = "All hosts at one height: move one up/down" end
  elseif listed() then
    warn[#warn + 1] = err and ("Crashed: " .. err) or "Boot services need PogOS update"
  end
  if not pos then warn[#warn + 1] = "Set Pos: this computer's F3 block coords" end
  if #modems == 0 then warn[#warn + 1] = "Attach a wireless or ender modem" end
  if pos and pos[2] <= 96 and #modems > 0 then warn[#warn + 1] = "Below Y 96 range is 64m; ender has no limit" end

  local wy = h - 1 - math.min(#warn, 2)
  for i = 1, math.min(#warn, 2) do ui.text(root, 1, wy + i - 1, ui.trunc("! " .. warn[i], w), colors.orange, colors.black) end
  if msg then ui.text(root, 1, h - 1, ui.trunc(msg[1], w), msg[2], colors.black) end
  ui.fill(root, 1, h, w, 1, colors.lightGray)
  B.toggle = ui.button(root, 1, h, listed() and "Stop" or "Start")
  B.pos = ui.button(root, B.toggle.x + B.toggle.w + 1, h, "Position")
  if S then B.scan = ui.button(root, B.pos.x + B.pos.w + 1, h, "Scan") end
end

local frame = os.startTimer(0)
while true do
  local ev, a, b, c = os.pullEvent()
  local act, redraw = nil, ev ~= "timer"
  if ev == "timer" and a == frame then frame, redraw = os.startTimer(1), true
  elseif ev == "mouse_click" then
    for k, r in pairs(B) do if ui.hit(r, b, c) then act = k end end
  elseif ev == "key" then
    act = ({ [keys.s] = "toggle", [keys.p] = "pos", [keys.r] = "scan", [keys.q] = "quit" })[a]
  end
  if act == "quit" then break
  elseif act == "toggle" then toggle()
  elseif act == "pos" then setPos() frame = os.startTimer(0.1) -- read() eats the frame timer
  elseif act == "scan" and gpsd and gpsd.on then os.queueEvent("gpsd_scan") msg = { "Scanning for hosts...", colors.lightGray } end
  if redraw then draw() end
end

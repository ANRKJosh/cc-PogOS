-- GPS host service. PogOS boot runs it (setting pogos.services) so it answers before anyone logs on, and again after
-- every restart. Answers gps.locate PINGs on every wireless/ender modem from the fixed position in setting gps.pos
-- ("x y z", this computer's block). gps.locate asks for replies on the GPS channel itself, so every host also hears the
-- other hosts' answers: each is checked against our position (a wrong position anywhere breaks everyone's fix).
-- Shares its state as the global gpsd for the GPS app. Stops by itself when gps.pos or the pogos.services entry goes.
local SVC = "/apps/gpshost/gpsd.lua"
local CH = gps.CHANNEL_GPS
if gpsd and gpsd.on then return end -- one host per computer

local function parse(s)
  local x, y, z = tostring(s or ""):match("^%s*(%-?%d+)[%s,]+(%-?%d+)[%s,]+(%-?%d+)%s*$")
  if x then return { tonumber(x), tonumber(y), tonumber(z) } end
end
local function enabled()
  for _, p in ipairs(settings.get("pogos.services", {})) do if p == SVC then return parse(settings.get("gps.pos")) end end
end

local S = { on = true, started = os.clock(), served = 0, recent = {}, peers = {}, modems = {}, scanned = nil }
_G.gpsd = S
local opened = {}

local function attach() -- every wireless modem, again whenever one is added or removed
  S.modems = {}
  for _, m in ipairs({ peripheral.find("modem", function(_, m) return m.isWireless() end) }) do
    local side = peripheral.getName(m)
    if not m.isOpen(CH) then m.open(CH) opened[side] = true end
    S.modems[#S.modems + 1] = side
  end
end

local function scan() -- ask every host in range; their answers arrive as ordinary replies
  S.peers, S.scanned, S.scanning = {}, os.clock(), os.clock() + 2
  for _, side in ipairs(S.modems) do pcall(peripheral.call, side, "transmit", CH, CH, "PING") end
end

local function heard(msg, dist, pos)
  local x, y, z = tonumber(msg[1]), tonumber(msg[2]), tonumber(msg[3])
  if not (x and y and z) or (x == pos[1] and y == pos[2] and z == pos[3]) then return end -- ourselves, via a second modem
  local key = x .. " " .. y .. " " .. z
  local p = S.peers[key] or { x = x, y = y, z = z }
  p.dist, p.seen = dist, os.clock()
  -- Modems sit a block off their computers: up to ~2 blocks of slack before we call a position wrong.
  p.off = math.abs(dist - math.sqrt((x - pos[1]) ^ 2 + (y - pos[2]) ^ 2 + (z - pos[3]) ^ 2))
  S.peers[key] = p
end

attach()
local scanTimer = os.startTimer(3) -- first check soon after boot, then every 5 minutes
while true do
  local pos = enabled()
  if not pos then break end
  S.pos = pos
  local ev, a, b, c, d, e = os.pullEvent()
  if ev == "modem_message" and b == CH and e then -- no distance: another dimension, can't help
    if d == "PING" then
      if not (S.scanning and os.clock() < S.scanning and e < 3) then -- our own scan, heard by our other modem
        pcall(peripheral.call, a, "transmit", c, CH, { pos[1], pos[2], pos[3] })
        S.served = S.served + 1
        table.insert(S.recent, 1, { t = os.clock(), dist = e, side = a })
        S.recent[31] = nil
      end
    elseif type(d) == "table" then heard(d, e, pos) end
  elseif ev == "timer" and a == scanTimer then
    scan()
    scanTimer = os.startTimer(300)
  elseif ev == "gpsd_scan" then
    os.cancelTimer(scanTimer)
    scan()
    scanTimer = os.startTimer(300)
  elseif ev == "peripheral" or ev == "peripheral_detach" then attach() end
end
for side in pairs(opened) do pcall(peripheral.call, side, "close", CH) end
S.on = false

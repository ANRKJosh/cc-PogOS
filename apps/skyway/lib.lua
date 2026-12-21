-- Skyway shared code: wire protocol limits, formatting, the radar scope and the balloon picture.
local ui = pogos.ui
local L = {}

-- Messages over pognet (the network vouches for the sender's address, so nobody can pose as the tower):
--   pilot -> tower { sky = "pos", call, x, y, z, alt, gs, hdg, vs, thr, req, bypass }        every L.EVERY s
--   tower -> pilot { sky = "atc", state, reason, by, tower = { x, y, z }, traffic = { { call, x, y, z, alt, hdg, gs, state } } }
--   either way     { sky = "msg", text }
L.EVERY, L.LOST = 2, 10 -- seconds between reports; seconds without a tower reply before the link is lost

L.STATE = { -- label, colour
  cleared = { "CLEARED", colors.lime }, pending = { "STANDBY", colors.orange }, grounded = { "GROUNDED", colors.red },
  closed = { "AIRSPACE CLOSED", colors.red }, contact = { "CALLING ATC", colors.yellow }, lost = { "NO ATC", colors.orange },
  bypass = { "ATC BYPASS", colors.yellow }, free = { "NO ATC SET", colors.lightGray }, lostc = { "LOST", colors.gray },
}
L.TOWER_STATES = { cleared = true, pending = true, grounded = true, closed = true }

local atan2 = math.atan2 or math.atan

-- Numbers and text from the network: finite and in world range, or nil; no control chars, capped.
function L.num(v) v = tonumber(v) if v and v == v and v > -3e7 and v < 3e7 then return v end end
function L.str(v, n) return (tostring(v or ""):gsub("%c", " "):sub(1, n or 40)) end
function L.clamp(v, a, b) return math.max(a, math.min(b, v)) end

-- Minecraft: north is -Z, east is +X. Degrees clockwise from north.
function L.heading(dx, dz) return math.deg(atan2(dx, -dz)) % 360 end
local DIRS = { "N", "NE", "E", "SE", "S", "SW", "W", "NW" }
function L.compass(deg) return DIRS[math.floor((deg + 22.5) / 45) % 8 + 1] end

function L.hhmm(ms) return os.date("%H:%M", math.floor(ms / 1000)) end

-- Round radar scope filling (x, y, w, h), north up. o: cx, cz (world centre), range (blocks to the rim),
-- sweep (radians or nil), blips { { x, z, col = blit char, label, lcol, me, dot } }.
-- Off-scope blips sit on the rim. Returns { { sx, sy, blip } } in screen cells, for clicks.
function L.scope(t, x, y, w, h, o)
  local pw, ph = w * 2, h * 3
  local R = math.floor(math.min(pw, ph) / 2) - 1
  local mx, my = (pw + 1) / 2, (ph + 1) / 2
  local k, dots, labels, cells = R / o.range, {}, {}, {}
  for _, b in ipairs(o.blips) do
    local dx, dz = (b.x - o.cx) * k, (b.z - o.cz) * k
    local d = math.sqrt(dx * dx + dz * dz)
    local out = d > R - 1.5
    if out then dx, dz = dx * (R - 1.5) / d, dz * (R - 1.5) / d end
    local px, py = math.floor(mx + dx + 0.5), math.floor(my + dz + 0.5)
    local shape = b.dot and { { 0, 0 } } or b.me and { { 0, 0 }, { -1, 0 }, { 1, 0 }, { 0, -1 }, { 0, 1 } } or { { 0, 0 }, { 1, 0 }, { 0, 1 }, { 1, 1 } }
    for _, s in ipairs(shape) do dots[(py + s[2]) * 512 + px + s[1]] = b.col end
    local sx, sy = x + math.ceil(px / 2) - 1, y + math.ceil(py / 3) - 1
    if not b.dot then cells[#cells + 1] = { sx, sy, b } end
    if b.label and not out then labels[#labels + 1] = { sx + 2, sy, b.label, b.lcol or colors.lightGray } end
  end
  local sw, TAU = o.sweep, math.pi * 2
  ui.drawRows(t, x, y, ui.sextants(w, h, function(px, py)
    local c = dots[py * 512 + px]
    if c then return c end
    local dx, dy = px - mx, py - my
    local d = math.sqrt(dx * dx + dy * dy)
    if d > R + 0.5 then return "f" end
    if d > R - 0.5 then return "7" end
    if sw then
      local lag = (sw - atan2(dx, -dy)) % TAU
      if lag < 0.12 then return "5" end
      if lag < 0.5 then return "d" end
    end
    if math.abs(d - R / 2) < 0.5 or math.abs(dx) <= 0.5 or math.abs(dy) <= 0.5 then return "d" end
    return "f"
  end))
  ui.text(t, x + math.floor((w - 1) / 2), y, "N", colors.lime, colors.black)
  for _, l in ipairs(labels) do
    local room = x + w - l[1]
    if room >= 2 then ui.text(t, l[1], l[2], ui.trunc(l[3], room), l[4], colors.black) end
  end
  return cells
end

-- The nearest scope blip to a click within 2 cells, or nil.
function L.pick(cells, cx, cy)
  local best, bd
  for _, c in ipairs(cells) do
    local d = math.abs(c[1] - cx) + math.abs(c[2] - cy)
    if d <= 2 and (not bd or d < bd) then best, bd = c[3], d end
  end
  return best
end

-- A striped hot air balloon on a sky: pixel colour at (px, py) of a picture w x h pixels.
function L.balloon(w, h)
  local bx, rx, ry = w / 2 + 0.5, math.min(w / 2 - 1, h * 0.32), h * 0.32
  local by = ry + 1
  return function(px, py)
    local dx, dy = (px - bx) / rx, (py - by) / ry
    if dy < 0.55 and dx * dx + dy * dy <= 1 then return math.floor((px - bx) / math.max(1, rx / 2.5) + 10) % 2 == 0 and "e" or "4" end
    local top = by + ry * 0.55
    if py >= top and py < top + ry * 0.5 then -- the envelope narrows to the mouth
      local half = rx * 0.83 * (1 - (py - top) / (ry * 0.5)) + 1
      if math.abs(px - bx) <= half then return math.floor((px - bx) / math.max(1, rx / 2.5) + 10) % 2 == 0 and "e" or "4" end
    end
    local mouth = top + ry * 0.5
    if py >= mouth and py < mouth + 2 and math.abs(px - bx) <= 1 then return "1" end -- burner flame
    if py >= mouth + 2 and py < mouth + 4 and (math.abs(px - bx) == 2 or math.abs(px - bx) == 1.5) then return "7" end
    if py >= mouth + 4 and py < mouth + 7 and math.abs(px - bx) <= 2.5 then return "c" end -- basket
    if (py == 4 or py == 5) and (px + 6) % 17 < 6 or py == h - 3 and px % 13 < 5 then return "0" end -- clouds
    return "3"
  end
end

-- First run: pick this computer's role. Returns "pilot" or "tower".
function L.chooseRole(root)
  while true do
    local w, h = root.getSize()
    local pw = math.min(math.floor(w / 2) - 1, math.floor(h * 1.5))
    ui.fill(root, 1, 1, w, h, colors.lightBlue)
    ui.drawRows(root, 1, 1, ui.sextants(pw, h, L.balloon(pw * 2, h * 3)))
    local x = pw + 3
    ui.text(root, x, 2, "SKYWAY", colors.blue, colors.lightBlue)
    ui.text(root, x, 3, ui.trunc("Flight deck & ATC", w - x), colors.gray, colors.lightBlue)
    ui.text(root, x, 5, ui.trunc("This computer is the:", w - x), colors.black, colors.lightBlue)
    local p = ui.button(root, x, 7, ui.trunc("Pilot", w - x - 2), colors.white, colors.blue)
    ui.text(root, x, 8, ui.trunc("flies a balloon", w - x), colors.gray, colors.lightBlue)
    local tw = ui.button(root, x, 10, ui.trunc("Tower", w - x - 2), colors.white, colors.green)
    ui.text(root, x, 11, ui.trunc("air traffic control", w - x), colors.gray, colors.lightBlue)
    local _, _, cx, cy = os.pullEvent("mouse_click")
    if ui.hit(p, cx, cy) then return "pilot" end
    if ui.hit(tw, cx, cy) then return "tower" end
  end
end

-- One-line prompt on the bottom row. nil if cancelled or empty.
function L.prompt(root, label, default)
  local w, h = root.getSize()
  ui.fill(root, 1, h, w, 1, colors.lightGray)
  ui.text(root, 1, h, label, colors.black, colors.lightGray)
  local s = ui.input(root, #label + 1, h, w - #label, { default = default })
  if s and s:match("%S") then return s end
end

return L

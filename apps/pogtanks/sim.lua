-- PogTanks sim: pure deterministic Lua, API as in spec. Extras: sim.G/K/WA consts, weapon ry/dirt/split,
-- tank.fy/vy while falling, sim.muzzle(st,i,angle?), first step() returns the "fire" event.
local M = {}
local floor, ceil, sqrt, abs, max, min = math.floor, math.ceil, math.sqrt, math.abs, math.max, math.min
local W, H = 240, 100
M.W, M.H, M.WATER, M.TICK = W, H, 88, 1 / 20
M.G, M.K, M.WA = 0.12, 0.076, 0.02 -- px/tick^2 gravity, px/tick per power, px/tick^2 per wind
local WATER = M.WATER
M.WEAPONS = {
  { name = "Shell", r = 7, dmg = 45 },
  { name = "Heavy", r = 12, dmg = 60, ammo = 2 },
  { name = "Cluster", r = 6, dmg = 25, ammo = 2, split = 5 },
  { name = "Digger", r = 4, ry = 18, dmg = 25, ammo = 3 },
  { name = "Dirt", r = 9, dmg = 0, ammo = 3, dirt = true },
}
local BOMB = { r = 5, dmg = 22 }

function M.rand(seed, k)
  local m = 2147483647
  local s = (floor(seed) % m + floor(k) * 7919 + 12345) % m
  if s == 0 then s = 1 end
  for _ = 1, 3 do s = s * 48271 % m end
  return s / m
end

local function col(x) return min(W, max(1, floor(x + 0.5))) end

function M.new(seed, players)
  local st = { seed = seed, turn = 1, cur = 1, over = false, rev = 0, ground = {}, tanks = {} }
  local R = function(k) return M.rand(seed, k) end
  local n, g = #players, st.ground
  local ph, fq = {}, {}
  for j = 1, 4 do ph[j], fq[j] = R(j) * 6.283, (0.7 + R(j + 10)) * j * 6.283 / W end
  for x = 1, W do
    g[x] = 58 + 13 * math.sin(x * fq[1] + ph[1]) + 7 * math.sin(x * fq[2] + ph[2])
      + 3 * math.sin(x * fq[3] + ph[3]) + 1.5 * math.sin(x * fq[4] + ph[4])
  end
  -- lakes sit in the gaps between tanks so pads stay dry
  for j = 1, n - 1 do
    if j == 1 or R(30 + j) < 0.5 then
      local c = floor(W * j / n + (R(40 + j) - 0.5) * 10)
      local w = 9 + R(50 + j) * 7
      local depth = WATER + 5 + R(60 + j) * 4 - g[c]
      if depth > 0 then
        for x = max(1, ceil(c - w)), min(W, floor(c + w)) do
          g[x] = g[x] + depth * (0.5 + 0.5 * math.cos(math.pi * (x - c) / w))
        end
      end
    end
  end
  for x = 1, W do g[x] = min(H, max(12, floor(g[x] + 0.5))) end
  for i, p in ipairs(players) do
    local x = floor(W * (i - 0.5) / n + (R(70 + i) - 0.5) * 16)
    local sum = 0
    for c = x - 4, x + 4 do sum = sum + g[c] end
    local y = min(WATER - 6, floor(sum / 9 + 0.5))
    for c = x - 4, x + 4 do g[c] = y end
    local ammo = {}
    for k, wp in ipairs(M.WEAPONS) do ammo[k] = wp.ammo end
    st.tanks[i] = { x = x, y = y, hp = 100, angle = x < W / 2 and 45 or 135, power = 50, weapon = 1,
      ammo = ammo, alive = true, name = p.name, color = p.color, cpu = p.cpu }
  end
  st.wind = R(st.turn * 101) * 2 - 1
  return st
end

function M.muzzle(st, i, a)
  local t = st.tanks[i]
  a = math.rad(a or t.angle)
  return t.x + math.cos(a) * 4, t.y - 3 - math.sin(a) * 4
end

-- advance one tick; returns nil | "boom", tankIndex | "splash" | "gone" (p.x,p.y = where it ended)
local function move(st, p)
  local ox, oy = p.x, p.y
  local n = ceil(max(abs(p.vx), abs(p.vy), 1))
  local res, hit
  for s = 1, n do
    local x, y = ox + p.vx * s / n, oy + p.vy * s / n
    p.x, p.y = x, y
    if x < 1 or x > W or y < -600 then res = "gone" break end
    if y >= st.ground[col(x)] then res = "boom" break end
    for i, t in ipairs(st.tanks) do
      if t.alive and abs(x - t.x) <= 3 and y >= t.y - 4 and y <= t.y then res, hit = "boom", i break end
    end
    if res then break end
    if y > WATER then res = "splash" break end
  end
  p.vy = p.vy + M.G
  p.vx = p.vx + st.wind * M.WA
  return res, hit
end

local function launch(st, i, angle, power)
  local x, y = M.muzzle(st, i, angle)
  local a, v = math.rad(angle), power * M.K
  return { x = x, y = y, vx = math.cos(a) * v, vy = -math.sin(a) * v }
end

local function hurt(st, ev, i, dmg)
  local t = st.tanks[i]
  t.hp = max(0, t.hp - dmg)
  ev[#ev + 1] = { t = "hit", i = i, dmg = dmg }
  if t.hp == 0 then
    t.alive = false
    ev[#ev + 1] = { t = "die", i = i, why = "hp" }
  end
end

local function explode(st, ev, x, y, w, hit)
  local g, r = st.ground, w.r
  for c = max(1, ceil(x - r)), min(W, floor(x + r)) do
    local f = 1 - ((c - x) / r) ^ 2
    if f > 0 then
      if w.dirt then g[c] = max(1, min(g[c], floor(y - r * sqrt(f))))
      else g[c] = min(H, max(g[c], floor(y + (w.ry or r) * sqrt(f)))) end
    end
  end
  st.rev = st.rev + 1
  ev[#ev + 1] = { t = w.dirt and "dirt" or "boom", x = x, y = y, r = r }
  for i, t in ipairs(st.tanks) do
    if t.alive then
      local d = sqrt((t.x - x) ^ 2 + (t.y - 2 - y) ^ 2)
      local dmg = i == hit and w.dmg or floor(w.dmg * (1 - d / (r + 4)) + 0.5)
      if dmg > 0 then hurt(st, ev, i, dmg) end
    end
  end
end

-- tanks fall onto the highest ground under their 5 px footprint; drown below sea level
local function settle(st, ev)
  local busy = false
  for i, t in ipairs(st.tanks) do
    if t.alive then
      local s = H
      for c = t.x - 2, t.x + 2 do s = min(s, st.ground[col(c)]) end
      if t.y < s then
        t.fy, t.vy = t.fy or t.y, (t.vy or 0) + 0.25
        t.y = min(s, t.y + t.vy)
      else
        t.y = s
      end
      if t.fy and t.y == s then
        local dmg = floor(max(0, s - t.fy - 3) * 2)
        t.fy, t.vy = nil, nil
        ev[#ev + 1] = { t = "land", i = i }
        if dmg > 0 then hurt(st, ev, i, dmg) end
      end
      if t.alive and t.y > WATER then
        t.alive, t.hp = false, 0
        ev[#ev + 1] = { t = "die", i = i, why = "water" }
      end
      if t.fy then busy = true end
    end
  end
  return busy
end

local Shot = {}
Shot.__index = Shot

function Shot:step()
  local st, ev, keep = self.st, self.first or {}, {}
  self.first = nil
  self.n = self.n + 1
  for _, p in ipairs(self.proj) do
    local res, hit = move(st, p)
    if res == "boom" then explode(st, ev, p.x, p.y, p.w, hit)
    elseif res == "splash" then ev[#ev + 1] = { t = "splash", x = p.x, y = p.y }
    elseif res == nil and p.w.split and p.vy >= 0 then
      ev[#ev + 1] = { t = "split", x = p.x, y = p.y }
      for j = 1, p.w.split do
        keep[#keep + 1] = { x = p.x, y = p.y, vx = p.vx + (j - 3) * 0.45, vy = p.vy - 0.3, w = BOMB }
      end
    elseif res == nil and self.n < 1500 then keep[#keep + 1] = p end
  end
  self.proj = keep
  local busy = settle(st, ev)
  self.done = #keep == 0 and not busy
  return ev
end

function M.fire(st, angle, power, weapon)
  local t = st.tanks[st.cur]
  if (t.ammo[weapon] or 1) < 1 or not M.WEAPONS[weapon] then weapon = 1 end
  if t.ammo[weapon] then t.ammo[weapon] = t.ammo[weapon] - 1 end
  t.angle, t.power, t.weapon = angle, power, weapon
  local p = launch(st, st.cur, angle, power)
  p.w = M.WEAPONS[weapon]
  return setmetatable({ st = st, proj = { p }, n = 0, first = { { t = "fire", x = p.x, y = p.y, angle = angle } } }, Shot)
end

function M.finish(st, sh)
  sh = sh or setmetatable({ st = st, proj = {}, n = 0 }, Shot)
  local all = {}
  repeat
    for _, e in ipairs(sh:step()) do all[#all + 1] = e end
  until sh.done
  return all
end

function M.nextTurn(st)
  local alive, last = 0, nil
  for i, t in ipairs(st.tanks) do if t.alive then alive, last = alive + 1, i end end
  st.turn = st.turn + 1
  st.wind = M.rand(st.seed, st.turn * 101) * 2 - 1
  if alive <= 1 then
    st.over, st.winner = true, last
    return
  end
  local n = #st.tanks
  repeat st.cur = st.cur % n + 1 until st.tanks[st.cur].alive
end

-- trajectory of a test shell: points per tick, end x,y and tank hit (no carving)
local function trace(st, i, angle, power, n, pts)
  local p = launch(st, i, angle, power)
  for k = 1, n do
    local res, hit = move(st, p)
    if pts then pts[#pts + 1] = { p.x, p.y } end
    if res then return p.x, p.y, res, hit end
  end
  return p.x, p.y, "gone"
end

function M.preview(st, angle, power, n)
  local pts = {}
  trace(st, st.cur, angle, power, n, pts)
  return pts
end

function M.ai(st, i)
  local me = st.tanks[i]
  local lvl = me.cpu or 2
  local best, ba, bp = 1e9, me.angle, me.power
  local function try(a, p)
    local x, y, res, hit = trace(st, i, a, p, 400)
    if res == "gone" or hit == i or (x - me.x) ^ 2 + (y - me.y) ^ 2 < 144 then return end
    for j, t in ipairs(st.tanks) do
      if j ~= i and t.alive then
        local d = j == hit and 0 or sqrt((t.x - x) ^ 2 + (t.y - 2 - y) ^ 2)
        local s = d + (lvl == 3 and t.hp * 0.05 or abs(t.x - me.x) * 0.02)
        if s < best then best, ba, bp = s, a, p end
      end
    end
  end
  for a = 15, 165, 5 do for p = 20, 100, 5 do try(a, p) end end
  if lvl > 1 then
    local a0, p0 = ba, bp
    for a = a0 - 2, a0 + 2 do for p = p0 - 2, min(100, p0 + 2) do try(a, p) end end
  end
  local r = M.rand(st.seed, st.turn * 13 + i)
  local noise = ({ 7, 2.5, 0 })[lvl] or 0
  ba = floor(ba + (r - 0.5) * 2 * noise + 0.5)
  bp = min(100, max(5, floor(bp + (M.rand(st.seed, st.turn * 17 + i) - 0.5) * 3 * noise + 0.5)))
  local w, am = 1, me.ammo
  if lvl > 1 then
    if lvl == 3 and best > 20 and (am[4] or 0) > 0 then w = 4
    elseif (am[2] or 0) > 0 then w = 2
    elseif (am[3] or 0) > 0 then w = 3 end
  end
  return ba, bp, w
end

return M

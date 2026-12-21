-- PogTanks renderer: sextant pixels, palette day cycle + bloom, cached shaded terrain, particles.
local M = {}
local floor, min, max, sin, cos, abs, sqrt, rnd = math.floor, math.min, math.max, math.sin, math.cos, math.abs, math.sqrt, math.random
local WH, OR, MG, LB, YE, LI, PK, GY, LG, CY, PU, BL, BR, GR, RD, BK = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
local HX, CH, BAY = {}, {}, { 0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5 }
for i = 0, 15 do HX[i] = ("0123456789abcdef"):sub(i + 1, i + 1) BAY[i + 1] = (BAY[i + 1] + .5) / 16 end
for i = 0, 31 do CH[i] = string.char(128 + i) end
local function bay(x, y) return BAY[y % 4 * 4 + x % 4 + 1] end
local BAYER = { 0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5 }
local function hash(n) n = sin(n * 12.9898) * 43758.5453 return n - floor(n) end
local LUM = { [0] = 9, 6, 5, 7, 8, 6, 8, 2, 5, 4, 1, 3, 2, 3, 4, 0 }
local REFL = { [0] = LB, OR, PU, CY, YE, GR, MG, BK, GY, BL, BL, CY, BK, BK, RD, BK }
local DARK = { [0] = LG, RD, PU, MG, OR, GR, MG, BK, GY, PU, BK, PU, GY, BK, BR, BK }
local TANK = { RD, YE, WH, PK }
-- day RGBs; keyframes give tint rgb + sky slots (white magenta lightBlue pink cyan purple blue)
local DAY = { 0xF4F8FF, 0xFF8A1E, 0x9AA4D8, 0x8EC4F6, 0xFFE46A, 0x86C93C, 0xFFD9B8, 0x4A4550,
  0x9C948C, 0x3A9AD0, 0x1E3C78, 0x4A80DC, 0x7A5030, 0x3D7A2C, 0xE03828, 0x120E18 }
local SKY = { [0] = 4, [2] = 5, [3] = 6, [6] = 7, [9] = 8, [10] = 9, [11] = 10 }
local NI = { .26, .3, .5, 0x8088B0, 0x2A2850, 0x16244C, 0x2A2C58, 0x1A3360, 0x0A1430, 0x050A20 }
local DA = { 1, 1, 1, DAY[1], DAY[3], DAY[4], DAY[7], DAY[10], DAY[11], DAY[12] }
local KEYS = { { 0, NI }, { .2, NI }, { .27, { .95, .72, .72, 0xFFD0C8, 0x9A6898, 0x98A4D8, 0xFFA070, 0x5A7CB0, 0x2A3670, 0x3E52A8 } },
  { .35, DA }, { .65, DA }, { .73, { 1, .7, .5, 0xFFC090, 0xA04870, 0xC87C88, 0xFF7A30, 0x8A6A98, 0x3A2858, 0x463E8C } },
  { .8, NI }, { 1, NI } }

-- cloud density map (negative = shaded underside) and parallax hill profiles
local CW, CHt, CL, HL = 192, 24, {}, {}
for i = 1, CW * CHt do CL[i] = 0 end
for k = 1, 7 do
  local cx, cy, sz = hash(k) * CW, 7 + hash(k + 20) * 12, 3 + hash(k + 40) * 4
  for p = 1, 6 do
    local px, py, r = cx + (hash(k * 7 + p) - .5) * sz * 4, cy - hash(k * 9 + p) * sz * .6, sz * (.6 + hash(k * 11 + p) * .5)
    for y = max(0, floor(py - r)), min(CHt - 1, floor(cy + 1)) do
      for x = floor(px - r * 2), floor(px + r * 2) do
        local d, i = (1 - sqrt(((x - px) / 2) ^ 2 + (y - py) ^ 2) / r) * 2, y * CW + x % CW + 1
        if d > abs(CL[i]) then CL[i] = y > cy - 1 and -d or d end
      end
    end
  end
end
for k = 0, 511 do HL[k] = { 20 + 7 * sin(k * .021 + 1) + 4 * sin(k * .057 + 2) + 2 * sin(k * .13), 10 + 5 * sin(k * .034 + 4) + 2 * sin(k * .09 + 1) + sin(k * .3) } end

function M.new(t, sim)
  local G = setmetatable({ term = t, sim = sim, parts = {}, booms = {}, texts = {}, scorch = {}, motes = {}, shake = 0, flash = 0, orig = {}, F = {} }, { __index = M })
  for i = 0, 15 do G.orig[i] = { t.getPaletteColour(2 ^ i) } end
  for i = 1, 22 do G.motes[i] = { x = hash(i) * sim.W, y = 15 + hash(i + 50) * 60, p = hash(i + 9) * 6, c = ({ LI, YE, OR, WH })[i % 4 + 1] } end
  G.buf = window.create(t, 1, 1, 1, 1, false)
  G:resize()
  return G
end

function M:resize()
  local w, h = self.term.getSize()
  self.buf.reposition(1, 1, w, h)
  self.w, self.h, self.PW, self.PH, self.cx, self.bkey = w, h, w * 2, h * 3, nil, nil
end

-- back to the palette we found (PogOS has its own, not the native one)
function M:restore()
  for i = 0, 15 do for _, t in ipairs({ self.buf, self.term }) do t.setPaletteColour(2 ^ i, table.unpack(self.orig[i])) end end
end

function M:present() self.buf.setVisible(true) self.buf.setVisible(false) end
function M:world(cx, cy) return self.vx + (cx * 2 - 1) / self.s, self.vy + (cy * 3 - 1.5) / self.s end
function M:screen(wx, wy) return floor((wx - self.vx) * self.s / 2) + 1, floor((wy - self.vy) * self.s / 3) + 1 end

-- particle kinds: 1 debris, 2 ember, 3 smoke, 4 droplet, 5 spark
local function part(G, x, y, vx, vy, l, k, c) local P = G.parts if #P < 400 then P[#P + 1] = { x = x, y = y, vx = vx, vy = vy, l = l, l0 = l, k = k, c = c } end end
local function burst(G, x, y, n, sp, l, k, c, up)
  for _ = 1, n do local a = rnd() * 6.28 part(G, x, y, cos(a) * sp * rnd(), sin(a) * sp * rnd() - (up or 0), l * (.5 + rnd()), k, c) end
end
local function boom(G, x, y, r, d, fl, sk) G.booms[#G.booms + 1] = { x = x, y = y, r = r, t0 = os.clock(), d = d } G.flash, G.shake = min(1, G.flash + fl), min(7, G.shake + sk) end

function M:event(e)
  local t, k = e.t, e.i and self.st and self.st.tanks[e.i]
  if t == "boom" then
    local r = e.r
    boom(self, e.x, e.y, r, .7, .35 + r / 30, r / 3)
    burst(self, e.x, e.y, r * 3, r * 7, 1.2, 1, nil, r * 3) burst(self, e.x, e.y, r * 2, r * 6, .9, 2, nil, r * 2) burst(self, e.x, e.y, r * 2, r, 2.5, 3, nil, 4)
    table.insert(self.scorch, { x = e.x, y = e.y, r = r })
    if #self.scorch > 30 then table.remove(self.scorch, 1) end
  elseif t == "dirt" then burst(self, e.x, e.y, e.r * 3, e.r * 4, 1, 1, BR, e.r * 2)
  elseif t == "fire" then boom(self, e.x, e.y, 2.5, .18, .12, 1) burst(self, e.x, e.y, 8, 25, .3, 5, YE) burst(self, e.x, e.y, 6, 4, 1.5, 3)
  elseif t == "splash" then burst(self, e.x, e.y, 30, 30, 1.2, 4, nil, 35)
  elseif t == "split" then burst(self, e.x, e.y, 12, 30, .4, 5, YE)
  elseif t == "land" and k then burst(self, k.x, k.y, 10, 8, 1, 3)
  elseif t == "hit" and k then self.texts[#self.texts + 1] = { s = "-" .. e.dmg, x = k.x, y = k.y - 6, t0 = os.clock() }
  elseif t == "die" and k then boom(self, k.x, k.y - 2, 9, .9, 1, 7) burst(self, k.x, k.y - 2, 30, 50, 1.5, 2, nil, 30) end
end

-- per column: grass light B (normal . sun), cast-shadow line S (pixels below are shadowed), scorch SC
local function columns(G, st, lx, ly)
  local W, g, B, S, SC = G.sim.W, st.ground, {}, {}, {}
  local dir, ts = lx > 0 and 1 or -1, min(6, abs(ly) / max(abs(lx), .01))
  local x0 = dir > 0 and W or 1
  S[x0] = 1e9
  for x = x0 - dir, W + 1 - x0, -dir do S[x] = min(g[x + dir], S[x + dir]) + ts end
  for x = 1, W do
    local gp = (g[min(W, x + 1)] - g[max(1, x - 1)]) / 2
    B[x], SC[x] = (gp * lx - ly) / sqrt(gp * gp + 1), 0
  end
  for _, c in ipairs(G.scorch) do
    for x = max(1, floor(c.x - c.r - 2)), min(W, floor(c.x + c.r + 2)) do
      if sqrt((x - c.x) ^ 2 + (g[x] - c.y) ^ 2) < c.r + 3 then SC[x] = 3 end
    end
  end
  G.B, G.S, G.SC = B, S, SC
end

-- screen-space static layer: <16 colour, 16+depth water, 32+c sky, 48+c far hills
local function build(G, st, s, ix, iy)
  local PW, PH, base, ST, el = G.PW, G.PH, {}, {}, G.el
  local W, WA, g, B, S, SC = G.sim.W, G.sim.WATER, st.ground, G.B, G.S, G.SC
  local pyW = WA * s - iy
  local hs = min(1, max(.4, pyW / 70)) * s
  for px = 0, PW - 1 do
    local wx = min(W, max(1, floor((px + ix) / s)))
    local gy, b, sw, sc = g[wx], B[wx], S[wx], SC[wx]
    local dirt, roff = 4 + hash(wx) * 3, 3 * sin(wx * .07) + 2 * sin(wx * .23) + hash(wx + .3)
    local h1, h2 = pyW - HL[floor((px + ix * .25) / s) % 512][1] * hs, pyW - HL[floor((px + ix * .5) / s) % 512][2] * hs
    local blade = hash(wx + .5) < .4 and gy <= WA
    for py = 0, PH - 1 do
      local i, wy, bv = py * PW + px + 1, floor((py + iy) / s), BAY[py % 4 * 4 + px % 4 + 1]
      local c
      if wy >= gy then
        local d = wy - gy
        if gy > WA then c = bv < .6 and (d < 3 and BR or PU) or BR
        elseif d < 1 then c = b > .45 + bv * .4 and LI or GR
        elseif d < 3 then c = (b > .85 + bv * .4 or d < 2 + bv) and GR or BR
        elseif d < dirt or hash(wx * 7.1 + wy) < .05 then c = d > 6 and bv < .5 and GY or BR
        else
          local k = (wy + roff) % 14 + (bv - .5) * .8
          c = k < 8 and BR or k < 9.5 and GY or k < 11 and LG or k < 12 and GY or BR
          if d > 14 and hash(i * .71) < min(.3, (d - 14) / 50) then c = DARK[c] end
        end
        if sc > 0 and d < sc + bv * 2 then c = bv < .4 and BK or GY end
        if d < 4 and wy > sw and el > -.3 then c = (c == LI or c == GR) and GR or bv < .6 and DARK[c] or c end
      elseif wy > WA then c = 16 + min(15, wy - WA)
      elseif blade and wy == gy - 1 then c = b > .6 and LI or GR
      else
        local n = (BAYER[py % 4 * 4 + px % 4 + 1] + .5) / 16 -- ordered dither: smooth bands, no grain
        local f = (pyW - py) / max(pyW, 1) * 2.4 + (n - .5) * .9
        c = 32 + (f < .4 and PK or f < 1.4 and LB or BL)
        if py > h1 or py > h2 then c = 48 + MG
        elseif el < .45 and wy > sw and n < .3 then c = 32 + DARK[c - 32] end
        if c < 48 and hash(i * .37) < .02 then ST[i] = hash(i) * 6 end
      end
      base[i] = c
    end
  end
  G.base, G.ST = base, ST
end

local function palette(G, tt, fl)
  local k = 1
  while KEYS[k + 1][1] <= tt do k = k + 1 end
  local a, b = KEYS[k], KEYS[k + 1]
  local u = (tt - a[1]) / (b[1] - a[1])
  a, b = a[2], b[2]
  for i = 0, 15 do
    local tint, rgb = (i == OR or i == YE or i == RD) and .6 or 1, {}
    for ch = 1, 3 do
      local sh, j = 2 ^ (24 - 8 * ch), SKY[i]
      local q = j and (floor(a[j] / sh) % 256 * (1 - u) + floor(b[j] / sh) % 256 * u) / 255
        or floor(DAY[i + 1] / sh) % 256 / 255 * (1 - tint + tint * (a[ch] * (1 - u) + b[ch] * u))
      rgb[ch] = min(1, q + (({ 1, .85, .55 })[ch] - q) * fl * .55)
    end
    G.buf.setPaletteColour(2 ^ i, rgb[1], rgb[2], rgb[3])
  end
end

function M:draw(st, view)
  view = view or {}
  local PW, PH, F = self.PW, self.PH, self.F
  local W, H, WA, g = self.sim.W, self.sim.H, self.sim.WATER, st.ground
  local now = os.clock()
  local dt = min(.1, now - (self.last or now))
  self.last = now
  local tt = (view.time or .42) % 1
  -- sun direction (moon's at night), y down
  local an = (tt - .25) * 6.283
  local lx, ly, el = -cos(an), -sin(an), sin(an)
  self.el = el
  if el < 0 then lx, ly = -lx, -ly end
  -- new game (new st table): drop cached terrain + old scorch/effects
  if self.st ~= st then
    if self.st then self.scorch, self.parts, self.booms, self.texts = {}, {}, {}, {} end
    self.st, self.ckey, self.bkey, self.cx = st, nil, nil, nil
  end
  local ck = st.rev .. "," .. floor(tt * 96) .. "," .. #self.scorch
  if self.ckey ~= ck then self.ckey = ck columns(self, st, lx, ly) end
  -- camera: whole world when it fits, else 1:1 following focus
  local s = (PW >= W and PH >= H) and min(PW / W, PH / H) or 1
  local vw, vh, sh, f = PW / s, PH / s, view.sh, view.focus
  if not f and sh and sh.proj and sh.proj[1] then f = sh.proj[1] end
  f = f or st.tanks[st.cur]
  local tx = vw >= W and (W - vw) / 2 + 1 or max(1, min(W + 1 - vw, f.x - vw / 2))
  local ty = vh >= H and H - vh or max(-60, min(H - vh, max(f.y - vh * .55, g[min(W, max(1, floor(f.x)))] - vh * .85)))
  if not self.cx or self.s ~= s then self.cx, self.cy = tx, ty end
  local kf = min(1, dt * 5)
  self.cx, self.cy, self.s = self.cx + (tx - self.cx) * kf, self.cy + (ty - self.cy) * kf, s
  local ix, iy = floor(self.cx * s + .5), floor(self.cy * s + .5)
  local key = ix .. "," .. iy .. "," .. ck .. "," .. PW .. "," .. PH
  if self.bkey ~= key then self.bkey = key build(self, st, s, ix, iy) end
  local base, ST = self.base, self.ST
  -- shake shifts the sampled base; sprites use the same shifted camera
  self.shake = max(0, self.shake - dt * 14)
  local sx, sy = floor((rnd() * 2 - 1) * self.shake + .5), floor((rnd() - .5) * self.shake + .5)
  local so, cx, cy = sy * PW + sx, (ix + sx) / s, (iy + sy) / s
  self.vx, self.vy = cx, cy
  self.flash = max(0, self.flash - dt * 2.2)
  local pk = floor(tt * 400) .. "," .. floor(self.flash * 24)
  if pk ~= self.pkey then self.pkey = pk palette(self, tt, self.flash) end
  -- sky: sun/moon + glow, twinkling stars, drifting clouds
  local pyW = WA * s - iy - sy
  local sux, suy = PW * (.5 - .42 * cos(an)), pyW * (1 - abs(el) * .9)
  if el < 0 then sux = PW - sux end
  local R, GL, nf = 3.2 * s, 14 * s, min(1, max(0, -el * 5))
  local coff = cx * .6 + now * (1.5 + st.wind * 5)
  for py = 0, PH - 1 do
    local row, cyc, brow = py * PW, floor(py / s) - 1, py % 4 * 4 + 1
    local crow, near, dy2 = cyc >= 0 and cyc < CHt and cyc * CW, abs(py - suy) < GL, (py - suy) ^ 2
    for px = 1, PW do
      local i = row + px
      local c = base[i + so] or base[i]
      if c >= 32 then
        local col, bv = c % 16, BAY[brow + px % 4]
        if c < 48 then
          local t = ST[i]
          if t and t < nf * 6 then t = sin(now * 2.5 + t * 7) col = t > .5 and WH or t > -.3 and LG or col end
          if near and abs(px - sux) < GL then
            local d2 = (px - sux) ^ 2 + dy2
            if d2 < R * R then col = (el > 0 or (px - sux + R * .6) ^ 2 + dy2 > R * R) and WH or LG
            else
              local q = 1 - sqrt(d2) / GL
              if q * q * 1.6 > bv then col = el < 0 and (q > .6 and LB or col) or q > .6 and YE or PK end
            end
          end
        end
        if crow then
          local d = CL[crow + floor(px / s + coff) % CW + 1]
          if d ~= 0 and abs(d) > bv then col = d > 0 and WH or LG end
        end
        c = col
      end
      F[i] = c
    end
  end
  -- sprites: a world px covers a screen rect
  local SP = {}
  local function plot(x, y, c)
    local X0, Y0 = floor((x - cx) * s), floor((y - cy) * s)
    for Y = max(0, Y0), min(PH - 1, max(Y0, floor((y + 1 - cy) * s) - 1)) do
      for X = max(0, X0), min(PW - 1, max(X0, floor((x + 1 - cx) * s) - 1)) do F[Y * PW + X + 1] = c SP[Y * PW + X + 1] = true end
    end
  end
  local function gnd(x) return g[min(W, max(1, floor(x + .5)))] end
  for i, k in ipairs(st.tanks) do
    local c, a = k.alive and TANK[k.color or i] or GY, math.rad(i == st.cur and view.aim and view.aim.angle or k.angle)
    local x, y = floor(k.x + .5), floor(k.y + .5)
    if k.alive then for j = 1, 6 do plot(x + cos(a) * j, y - 4 - sin(a) * j, LG) end end
    for dx = -4, 4 do plot(x + dx, y - 6 + max(abs(dx), 1), BK) end
    for dx = -3, 3 do
      plot(x + dx, y - 1, abs(dx) < 3 and GY or BK) plot(x + dx, y - 2, c)
      if abs(dx) < 3 then plot(x + dx, y - 3, c) end
      if abs(dx) < 2 then plot(x + dx, y - 4, c) end
    end
    plot(x - 1, y - 4, k.alive and WH or BK) plot(x + 3, y - 2, BK)
    if i == st.cur and k.alive and not (sh and sh.proj and sh.proj[1]) then
      local by = y - 9 - floor(now * 3 % 2)
      plot(x - 1, by, c) plot(x + 1, by, c) plot(x, by + 1, c)
    end
    if (not k.alive or k.hp < 40) and rnd() < dt * 6 then part(self, x, y - 3, st.wind * 3, -4, 2.5, 3) end
  end
  for j, p in ipairs(view.preview or {}) do if (j + floor(now * 10)) % 3 > 0 then local c = (j + floor(now * 10)) % 3 == 1 and YE or WH plot(p[1], p[2], c) plot(p[1] + 1, p[2], c) end end
  for _, p in ipairs(sh and sh.proj or {}) do
    part(self, p.x, p.y, rnd() - .5, -1, 1 + rnd(), 3)
    if rnd() < .5 then part(self, p.x, p.y, -p.vx, -p.vy, .4, 2) end
    plot(p.x - p.vx * .5, p.y - p.vy * .5, OR) plot(p.x, p.y, WH)
    if p.y < cy then plot(p.x, cy, YE) plot(p.x, cy + 1 / s, OR) end
  end
  -- fireballs: white core to red rim, orange light spill on terrain, shockwave ring in air
  for i = #self.booms, 1, -1 do
    local b = self.booms[i]
    local a = (now - b.t0) / b.d
    if a > 1 then table.remove(self.booms, i)
    elseif a >= 0 then
      local rr = b.r * (.5 + min(a * 3, 1) * .8)
      local L = rr * max(2.4, 2 + a * 3.5) + 1
      for y = floor(b.y - L), b.y + L do
        for x = floor(b.x - L), b.x + L do
          local d, bv, air = sqrt((x - b.x) ^ 2 + (y - b.y) ^ 2) / rr, bay(x, y), y < gnd(x)
          if d < 1 then
            if bv > a * a then plot(x, y, d < .45 - a * .4 and WH or d < .7 - a * .3 and YE or d < .9 and OR or RD) end
          elseif not air and d < 1.8 and bv < (1 - a) * (1.8 - d) * .7 then plot(x, y, d < 1.3 and YE or OR)
          elseif air and a < .4 and abs(d - 1 - a * 3.5) < .25 and bv < .6 then plot(x, y, WH) end
        end
      end
    end
  end
  local P, wind = self.parts, st.wind
  for i = #P, 1, -1 do
    local p = P[i]
    local k = p.k
    p.l = p.l - dt
    if k == 3 then p.vx, p.vy = p.vx + (wind * 8 - p.vx) * dt, p.vy + (-5 - p.vy) * dt
    elseif k ~= 5 then p.vy = p.vy + (k == 2 and 40 or 90) * dt end
    p.x, p.y = p.x + p.vx * dt, p.y + p.vy * dt
    local gy = gnd(p.x)
    if k ~= 3 and p.y >= gy then
      if k == 1 then p.y, p.vx, p.vy, p.l = gy - 1, 0, 0, min(p.l, .6) else p.l = 0 end
    end
    if k == 4 and p.y > WA and p.vy > 0 then p.l = 0 end
    if p.l <= 0 then P[i] = P[#P] P[#P] = nil
    else
      local u = p.l / p.l0
      local c = p.c or ({ ({ GR, GY, BR })[i % 3 + 1], u > .6 and YE or u > .3 and OR or RD, u > .7 and LG or GY, i % 2 == 0 and WH or LB, WH })[k]
      if k ~= 3 or bay(floor(p.x), floor(p.y)) < u * 1.3 then
        plot(p.x, p.y, c)
        if k == 3 and u > .4 then plot(p.x + 1, p.y, c) plot(p.x, p.y - 1, c) end
      end
    end
  end
  -- ambient: wind-blown leaves by day, fireflies + shooting stars by night
  for _, m in ipairs(self.motes) do
    m.x, m.y = (m.x + (wind * 14 + sin(now * .7 + m.p) * 4) * dt) % W, m.y + sin(now * 1.3 + m.p) * 3 * dt
    if m.y < gnd(m.x) - 1 then
      if nf > .3 then if sin(now * 2 + m.p * 3) > .4 then plot(m.x, m.y, YE) end
      elseif el > .05 then plot(m.x, m.y, m.c) end
    end
  end
  if nf > .5 and rnd() < dt * .15 then part(self, cx + rnd() * vw, cy + 2, 60 * (rnd() - .5), 20, .5, 5) end
  -- water: rippled mirror of the rows above, deeper = darker, sun glitter, foam line
  local y0 = max(0, floor(pyW + .5))
  for py = y0, PH - 1 do
    local row, my, wv, brow = py * PW, 2 * y0 - py - 1, now * 3 + py * .8, py % 4 * 4 + 1
    for px = 1, PW do
      local i = row + px
      local c = F[i]
      if c >= 16 and c < 32 then
        local dd = c - 16
        local src = my >= 0 and F[my * PW + min(PW, max(1, px + floor(sin(wv + px * .05) * min(2, dd * .4) + .5)))] or CY
        c = REFL[src < 16 and src or CY]
        local wave = sin(px * .4 / s - now * 2 + sin(px * .13) + dd)
        if dd < 2 then c = wave > .4 + dd * .3 and WH or LB
        elseif wave > .9 then c = LB
        elseif BAY[brow + px % 4] < (dd - 4) / 16 then c = dd > 10 and PU or BL end
        if el > 0 and abs(px - sux) < 2 + dd * 1.2 and hash(i + floor(now * 6) * .13) > .85 then c = dd < 4 and WH or YE end
      end
      F[i] = c
    end
  end
  -- floating damage numbers
  local tx, cnt, w, buf = {}, {}, self.w, self.buf
  for i = #self.texts, 1, -1 do
    local t = self.texts[i]
    local a = now - t.t0
    if a > 1.5 then table.remove(self.texts, i)
    else
      local X, Y = self:screen(t.x, t.y - a * 6)
      tx[Y] = tx[Y] or {}
      for j = 1, #t.s do tx[Y][X + j - 1] = t.s:sub(j, j) end
    end
  end
  -- sextants: keep the two most common colours of each 2x3 cell; pixel 6 is always background
  for cy = 1, self.h do
    local ts, fs, bs, o0 = {}, {}, {}, (cy - 1) * 3 * PW
    for x = 1, w do
      local o = o0 + x * 2 - 1
      local a, b, c, d, e, f = F[o], F[o + 1], F[o + PW], F[o + PW + 1], F[o + 2 * PW], F[o + 2 * PW + 1]
      local p = (a ~= f and a) or (b ~= f and b) or (c ~= f and c) or (d ~= f and d) or e
      if (a ~= p and a ~= f) or (b ~= p and b ~= f) or (c ~= p and c ~= f) or (d ~= p and d ~= f) or (e ~= p and e ~= f) then
        local v = { a, b, c, d, e, f }
        for j = 1, 6 do cnt[v[j]] = 0 end
        local oi = { o, o + 1, o + PW, o + PW + 1, o + 2 * PW, o + 2 * PW + 1 }
        for j = 1, 6 do cnt[v[j]] = cnt[v[j]] + (SP[oi[j]] and 4 or 1) end
        local q
        for j = 1, 6 do if cnt[v[j]] > cnt[p] then p = v[j] end end
        for j = 1, 6 do if v[j] ~= p and (not q or cnt[v[j]] > cnt[q]) then q = v[j] end end
        for j = 1, 6 do if v[j] ~= p and v[j] ~= q then v[j] = abs(LUM[v[j]] - LUM[p]) <= abs(LUM[v[j]] - LUM[q]) and p or q end end
        a, b, c, d, e, f = v[1], v[2], v[3], v[4], v[5], v[6]
        if p == f then p = q end
      end
      local n = (a == p and 1 or 0) + (b == p and 2 or 0) + (c == p and 4 or 0) + (d == p and 8 or 0) + (e == p and 16 or 0)
      ts[x], fs[x], bs[x] = CH[n], HX[p], HX[f]
      if tx[cy] and tx[cy][x] then ts[x], fs[x] = tx[cy][x], HX[RD] end
    end
    buf.setCursorPos(1, cy)
    buf.blit(table.concat(ts), table.concat(fs), table.concat(bs))
  end
end

return M

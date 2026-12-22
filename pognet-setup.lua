-- pognet setup: pognet-setup [customer|pop|dc|disk]. Built by tools/pack.lua; don't edit.
local files = {
["pog/sha256.lua"] = "local band, bxor, bnot, rshift, rrotate = bit32.band, bit32.bxor, bit32.bnot, bit32.rshift, bit32.rrotate\
local M = 2 ^ 32\
local K = {\
0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,\
0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,\
0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,\
0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,\
0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,\
0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,\
0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,\
0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,\
}\
local function raw(msg)\
local H = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }\
local bits, len = #msg * 8, {}\
for i = 8, 1, -1 do len[i] = string.char(bits % 256) bits = math.floor(bits / 256) end\
msg = msg .. \"\\128\" .. (\"\\0\"):rep((55 - #msg) % 64) .. table.concat(len)\
local w = {}\
for i = 1, #msg, 64 do\
for j = 0, 15 do\
local a, b, c, d = msg:byte(i + j * 4, i + j * 4 + 3)\
w[j] = ((a * 256 + b) * 256 + c) * 256 + d\
end\
for j = 16, 63 do\
local v15, v2 = w[j - 15], w[j - 2]\
local s0 = bxor(rrotate(v15, 7), rrotate(v15, 18), rshift(v15, 3))\
local s1 = bxor(rrotate(v2, 17), rrotate(v2, 19), rshift(v2, 10))\
w[j] = (w[j - 16] + s0 + w[j - 7] + s1) % M\
end\
local a, b, c, d, e, f, g, h = table.unpack(H)\
for j = 0, 63 do\
local t1 = (h + bxor(rrotate(e, 6), rrotate(e, 11), rrotate(e, 25))\
+ bxor(band(e, f), band(bnot(e), g)) + K[j + 1] + w[j]) % M\
local t2 = (bxor(rrotate(a, 2), rrotate(a, 13), rrotate(a, 22))\
+ bxor(band(a, b), band(a, c), band(b, c))) % M\
h, g, f, e, d, c, b, a = g, f, e, (d + t1) % M, c, b, a, (t1 + t2) % M\
end\
H[1], H[2], H[3], H[4] = (H[1] + a) % M, (H[2] + b) % M, (H[3] + c) % M, (H[4] + d) % M\
H[5], H[6], H[7], H[8] = (H[5] + e) % M, (H[6] + f) % M, (H[7] + g) % M, (H[8] + h) % M\
end\
local out = {}\
for i = 1, 8 do\
local v = H[i]\
out[i] = string.char(rshift(v, 24), band(rshift(v, 16), 255), band(rshift(v, 8), 255), band(v, 255))\
end\
return table.concat(out)\
end\
local function hex(s) return (s:gsub(\".\", function(c) return (\"%02x\"):format(c:byte()) end)) end\
local function xorPad(key, byte) return (key:gsub(\".\", function(c) return string.char(bxor(c:byte(), byte)) end)) end\
local function hmac(key, msg)\
if #key > 64 then key = raw(key) end\
key = key .. (\"\\0\"):rep(64 - #key)\
return hex(raw(xorPad(key, 0x5c) .. raw(xorPad(key, 0x36) .. msg)))\
end\
return { digest = function(msg) return hex(raw(msg)) end, hmac = hmac }\
",
["pog/chacha20.lua"] = "local bxor, lrot = bit32.bxor, bit32.lrotate\
local M = 2 ^ 32\
local function words(s, n)\
local w = {}\
for i = 1, n do\
local a, b, c, d = s:byte(i * 4 - 3, i * 4)\
w[i] = a + b * 256 + c * 65536 + d * 16777216\
end\
return w\
end\
local function qr(x, a, b, c, d)\
x[a] = (x[a] + x[b]) % M x[d] = lrot(bxor(x[d], x[a]), 16)\
x[c] = (x[c] + x[d]) % M x[b] = lrot(bxor(x[b], x[c]), 12)\
x[a] = (x[a] + x[b]) % M x[d] = lrot(bxor(x[d], x[a]), 8)\
x[c] = (x[c] + x[d]) % M x[b] = lrot(bxor(x[b], x[c]), 7)\
end\
local function crypt(key, nonce, data, counter)\
assert(#key == 32 and #nonce == 12, \"chacha20: key must be 32 bytes, nonce 12\")\
local k, n = words(key, 8), words(nonce, 3)\
local s = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, k[1], k[2], k[3], k[4], k[5], k[6], k[7], k[8],\
counter or 1, n[1], n[2], n[3] }\
local out, x, char = {}, {}, string.char\
for pos = 1, #data, 64 do\
for i = 1, 16 do x[i] = s[i] end\
for _ = 1, 10 do\
qr(x, 1, 5, 9, 13) qr(x, 2, 6, 10, 14) qr(x, 3, 7, 11, 15) qr(x, 4, 8, 12, 16)\
qr(x, 1, 6, 11, 16) qr(x, 2, 7, 12, 13) qr(x, 3, 8, 9, 14) qr(x, 4, 5, 10, 15)\
end\
for i = 1, 16 do\
local p = pos + i * 4 - 4\
if p > #data then break end\
local ks = (x[i] + s[i]) % M\
local a, b, c, d = data:byte(p, p + 3)\
local w = bxor(a + (b or 0) * 256 + (c or 0) * 65536 + (d or 0) * 16777216, ks)\
local bytes = char(w % 256, math.floor(w / 256) % 256, math.floor(w / 65536) % 256, math.floor(w / 16777216))\
out[#out + 1] = bytes:sub(1, #data - p + 1)\
end\
s[13] = s[13] + 1\
end\
return table.concat(out)\
end\
return { crypt = crypt }\
",
["pog/net.lua"] = "local sha = require(\"pog.sha256\")\
local chacha = require(\"pog.chacha20\")\
local net = {}\
net.UP, net.DOWN, net.PEER, net.SIB = 4200, 4201, 4210, 4211\
net.KINDS = { data = true, ping = true, pong = true, err = true, route = true }\
function net.label(s) return type(s) == \"string\" and #s <= 16 and s:match(\"^[a-z0-9%-]+$\") ~= nil end\
function net.split(name)\
if type(name) ~= \"string\" then return nil end\
local labels = {}\
for l in (name .. \".\"):gmatch(\"(.-)%.\") do\
if not net.label(l) or #labels == 3 then return nil end\
labels[#labels + 1] = l\
end\
return labels\
end\
function net.isp(name) local l = net.split(name) return l and l[#l] end\
function net.account(name)\
local l = net.split(name)\
return l and (#l == 1 and l[1] or l[#l - 1] .. \".\" .. l[#l])\
end\
function net.name(host, user, isp) return (host ~= \"\" and host .. \".\" or \"\") .. user .. \".\" .. isp end\
function net.service(svc) return settings.get(\"pog.svc.\" .. svc) or svc .. \".dc.pognet\" end\
function net.userKey(user, password) return sha.digest(user .. \":\" .. password) end\
function net.bytes(hex) return (hex:gsub(\"..\", function(h) return string.char(tonumber(h, 16)) end)) end\
local last = 0\
function net.seq() last = math.max(last + 1, os.epoch(\"utc\") * 1000) return last end\
local function nonce(seq)\
return ((\"%024d\"):format(seq):gsub(\"%d%d\", function(d) return string.char(tonumber(d)) end))\
end\
local cipherKeys, nKeys = {}, 0\
local function cipherKey(key)\
local k = cipherKeys[key]\
if not k then\
if nKeys > 256 then cipherKeys, nKeys = {}, 0 end\
k = net.bytes(sha.hmac(key, \"enc\"))\
cipherKeys[key], nKeys = k, nKeys + 1\
end\
return k\
end\
local function macInput(p) return table.concat({ p.k, p.src, p.dst, (\"%d\"):format(p.seq), p.body }, \"\\0\") end\
function net.seal(key, p)\
p.pog, p.seq = 1, net.seq()\
p.body = chacha.crypt(cipherKey(key), nonce(p.seq), p.body)\
p.mac = sha.hmac(key, macInput(p))\
return p\
end\
function net.packet(key, kind, src, dst, data)\
return net.seal(key, { k = kind, src = src, dst = dst, body = textutils.serialize(data, { compact = true }) })\
end\
function net.verify(key, p, lastSeq)\
if net.KINDS[p.k] and type(p.src) == \"string\" and type(p.dst) == \"string\" and type(p.body) == \"string\"\
and type(p.seq) == \"number\" and p.seq > lastSeq and sha.hmac(key, macInput(p)) == p.mac then\
return chacha.crypt(cipherKey(key), nonce(p.seq), p.body)\
end\
end\
return net\
",
["pog/client.lua"] = "local sha = require(\"pog.sha256\")\
local net = require(\"pog.net\")\
local Session = {}\
Session.__index = Session\
local function transmit(s, p) for _, m in ipairs(s.modems) do m.transmit(net.UP, net.DOWN, p) end end\
local function await(pred, timeout)\
local timer = timeout and os.startTimer(timeout)\
while true do\
local ev, a, ch, _, m = os.pullEvent()\
if ev == \"timer\" and a == timer then return nil end\
if ev == \"modem_message\" and ch == net.DOWN and type(m) == \"table\" and m.pog == 1 and pred(m) then\
if timer then os.cancelTimer(timer) end\
return m\
end\
end\
end\
function Session:login()\
local cn = sha.digest((\"%d:%s:%d\"):format(net.seq(), math.random(), os.getComputerID()))\
local function mine(m) return m.isp == self.isp and m.user == self.user and m.host == self.host end\
transmit(self, { pog = 1, k = \"hello\", isp = self.isp, user = self.user, host = self.host, cn = cn })\
local c = await(function(m) return mine(m) and (m.k == \"chal\" and m.cn == cn or m.k == \"denied\") end, 5)\
if not c then return nil, \"no answer from \" .. self.isp .. \" (no POP in range?)\" end\
if c.k == \"denied\" then return nil, \"unknown customer \" .. self.user end\
local t = table.concat({ self.user, self.host, c.sn, cn }, \"\\0\")\
transmit(self, { pog = 1, k = \"auth\", isp = self.isp, user = self.user, host = self.host, sn = c.sn,\
proof = sha.hmac(self.key, \"auth\\0\" .. t) })\
local ok = await(function(m) return mine(m) and (m.k == \"ok\" or m.k == \"denied\") end, 5)\
if not ok or ok.k ~= \"ok\" then return nil, \"wrong password\" end\
if ok.proof ~= sha.hmac(self.key, \"srv\\0\" .. t) then return nil, \"POP failed its proof (fake POP?)\" end\
local skey = sha.hmac(self.key, \"sess\\0\" .. t)\
self.tx, self.rx, self.down = sha.hmac(skey, \"up\"), sha.hmac(skey, \"down\"), 0\
return true\
end\
function Session:send(dst, data, kind)\
transmit(self, net.packet(self.tx, kind or \"data\", self.name, dst, data))\
end\
function Session:receive(timeout)\
local deadline = timeout and os.clock() + timeout\
while true do\
local m = await(function(m) return m.dst == self.name end, deadline and math.max(0, deadline - os.clock()))\
if not m then return nil end\
if m.k == \"reauth\" then\
local ok, e = self:login()\
if not ok then return nil, e end\
else\
local body = net.verify(self.rx, m, self.down)\
if body then\
self.down = m.seq\
local data = textutils.unserialize(body)\
if m.k == \"ping\" then self:send(m.src, data, \"pong\") else return m.src, data, m.k end\
end\
end\
end\
end\
local function connect(o)\
if not o and pogos and pogos.net then return pogos.net.session() end\
o = o or {}\
local s = setmetatable({\
isp = o.isp or settings.get(\"pog.isp\", \"pognet\"),\
user = o.user or settings.get(\"pog.user\"),\
host = o.host or settings.get(\"pog.host\", \"\"),\
key = o.key or settings.get(\"pog.key\"),\
modems = { peripheral.find(\"modem\") },\
}, Session)\
if not (s.user and s.key) then return nil, \"not set up: run pogsetup\" end\
if #s.modems == 0 then return nil, \"no modem attached\" end\
for _, m in ipairs(s.modems) do m.open(net.DOWN) end\
s.name = net.name(s.host, s.user, s.isp)\
local ok, e = s:login()\
if not ok then return nil, e end\
return s\
end\
return { connect = connect }\
",
["pog/rpc.lua"] = "local rpc = {}\
local n = 0\
function rpc.call(s, dst, req, timeout)\
n = n + 1\
req.id = (\"%d-%d\"):format(os.epoch(\"utc\"), n)\
s:send(dst, req)\
local deadline = os.clock() + (timeout or 5)\
while true do\
local src, data, kind = s:receive(math.max(0, deadline - os.clock()))\
if not src then return nil, data or (dst .. \" did not answer\") end\
if kind == \"err\" and type(data) == \"table\" and data.dst == dst then return nil, tostring(data.reason) end\
if src == dst and type(data) == \"table\" and data.re == req.id then\
if data.err then return nil, tostring(data.err) end\
return data\
end\
end\
end\
function rpc.serve(s, handlers, other)\
while true do\
local src, data, kind = s:receive()\
if src and kind == \"data\" and type(data) == \"table\" and type(data.op) == \"string\" and data.id ~= nil then\
local h = handlers[data.op]\
local ok, r = false, \"unknown op \" .. data.op\
if h then ok, r = pcall(h, src, data) end\
r = ok and (r or {}) or { err = (tostring(r):gsub(\"^[^:]+:%d+: \", \"\")) }\
r.re = data.id\
s:send(src, r)\
elseif src and other then\
other(src, data, kind)\
end\
end\
end\
return rpc\
",
["pog/box.lua"] = "local sha = require(\"pog.sha256\")\
local chacha = require(\"pog.chacha20\")\
local net = require(\"pog.net\")\
local box = {}\
local n = 0\
function box.random()\
n = n + 1\
return sha.digest(table.concat({ os.epoch(\"utc\"), os.clock(), math.random(), math.random(), os.getComputerID(), n,\
tostring({}) }, \":\"))\
end\
local function hex(s) return (s:gsub(\".\", function(c) return (\"%02x\"):format(c:byte()) end)) end\
local function keys(key) return net.bytes(sha.hmac(key, \"box-enc\")), sha.hmac(key, \"box-mac\") end\
function box.seal(key, plain)\
local ek, mk = keys(key)\
local nonce = box.random():sub(1, 24)\
local c = hex(chacha.crypt(ek, net.bytes(nonce), plain))\
return { n = nonce, c = c, m = sha.hmac(mk, nonce .. c) }\
end\
function box.open(key, b)\
if type(b) ~= \"table\" or type(b.n) ~= \"string\" or type(b.c) ~= \"string\" or #b.n ~= 24 or not b.n:match(\"^%x+$\")\
or not b.c:match(\"^%x*$\") or #b.c % 2 == 1 then return nil end\
local ek, mk = keys(key)\
if sha.hmac(mk, b.n .. b.c) ~= b.m then return nil end\
return chacha.crypt(ek, net.bytes(b.n), net.bytes(b.c))\
end\
return box\
",
["pog/e2e.lua"] = "local net = require(\"pog.net\")\
local box = require(\"pog.box\")\
local rpc = require(\"pog.rpc\")\
local e2e = {}\
function e2e.key(create)\
local k = settings.get(\"pog.e2e\")\
if not k and create then\
k = box.random()\
settings.set(\"pog.e2e\", k)\
settings.save()\
end\
return k\
end\
function e2e.register(s)\
local old, new = e2e.key(), e2e.key(true)\
return rpc.call(s, net.service(\"registry\"), { op = \"register\", key = new, had = old ~= nil })\
end\
local function unbox(key, b)\
local plain = key and box.open(key, b)\
return plain and textutils.unserialize(plain)\
end\
function e2e.seal(s, to, data)\
local me, peer = e2e.key(), net.account(to)\
if not me then return nil, \"you are not registered: run pogreg\" end\
local r, err = rpc.call(s, net.service(\"registry\"), { op = \"ticket\", peer = peer })\
if not r then return nil, err end\
local t = unbox(me, r.box)\
if type(t) ~= \"table\" or t.peer ~= peer or type(t.key) ~= \"string\" then return nil, \"bad answer from registry\" end\
return { ticket = t.ticket, box = box.seal(t.key, textutils.serialize(data)) }\
end\
function e2e.open(env)\
if type(env) ~= \"table\" then return nil end\
local t = unbox(e2e.key(), env.ticket)\
if type(t) ~= \"table\" or type(t.key) ~= \"string\" then return nil end\
local plain = box.open(t.key, env.box)\
if not plain then return nil end\
return t.peer, textutils.unserialize(plain)\
end\
return e2e\
",
["pog/page.lua"] = "local net = require(\"pog.net\")\
local page = {}\
function page.split(address)\
local host, path = tostring(address):match(\"^([^/]+)(.*)$\")\
if not net.split(host) then return nil end\
return host, path == \"\" and \"/\" or path\
end\
function page.resolve(host, target) return target:sub(1, 1) == \"/\" and host .. target or target end\
function page.layout(text, w)\
local lines, links = {}, {}\
local function add(cells, s, id, dim)\
for c in s:gmatch(\".\") do cells[#cells + 1] = { c, id, dim } end\
end\
local function inline(src)\
local cells, pos = {}, 1\
while true do\
local a, b, label, target = src:find(\"%[([^%]]*)%]%(([^%)]*)%)\", pos)\
local plain, p = src:sub(pos, (a or #src + 1) - 1), 1\
for x, dim, y in plain:gmatch(\"()~([^~]+)~()\") do add(cells, plain:sub(p, x - 1)) add(cells, dim, nil, \"dim\") p = y end\
add(cells, plain:sub(p))\
if not a then return cells end\
local bang, ask, rest = label:match(\"^(!?)(%??)(.*)$\")\
links[#links + 1] = { target = target, input = ask == \"?\" or nil, button = bang == \"!\" or nil }\
add(cells, bang == \"!\" and \" \" .. rest .. \" \" or rest, #links)\
pos = b + 1\
end\
end\
local function emit(kind, cells, indent, alt)\
local i = 1\
repeat\
local j = math.min(#cells, i + w - 1 - (i > 1 and indent or 0))\
if j < #cells then for k = j, i + 1, -1 do if cells[k][1] == \" \" then j = k break end end end\
local line = { kind = kind, heading = kind == \"h1\" or kind == \"h2\", alt = alt, cells = {} }\
for _ = 1, i > 1 and indent or 0 do line.cells[#line.cells + 1] = { \" \" } end\
for k = i, j do\
line.cells[#line.cells + 1] = cells[k]\
local id = cells[k][2]\
if id and not links[id].line then links[id].line = #lines + 1 end\
end\
lines[#lines + 1] = line\
i = j + 1\
until i > #cells\
end\
local rows = {}\
local function flush()\
if #rows == 0 then return end\
local widths, total = {}, -1\
for _, r in ipairs(rows) do for c, cells in ipairs(r) do widths[c] = math.max(widths[c] or 0, #cells) end end\
for _, n in ipairs(widths) do total = total + n + 1 end\
while total > w do\
local big = 1\
for c, n in ipairs(widths) do if n > widths[big] then big = c end end\
if widths[big] <= 3 then break end\
widths[big], total = widths[big] - 1, total - 1\
end\
local body = 0\
for _, r in ipairs(rows) do\
local cells = {}\
for c, width in ipairs(widths) do\
for k = 1, width do cells[#cells + 1] = (r[c] or {})[k] or { \" \" } end\
if c < #widths then cells[#cells + 1] = { \" \" } end\
end\
while #cells > w do table.remove(cells) end\
body = r.head and body or body + 1\
emit(r.head and \"head\" or \"row\", cells, 0, not r.head and body % 2 == 0 or nil)\
end\
rows = {}\
end\
for raw in (text:gsub(\"\\r\", \"\") .. \"\\n\"):gmatch(\"(.-)\\n\") do\
local row = raw:match(\"^%s*|(.*)$\")\
if row and row:find(\"-\", 1, true) and row:match(\"^[%s|:%-]+$\") then\
if #rows > 0 then rows[#rows].head = true end\
elseif row then\
local r = {}\
for cell in (row:gsub(\"|%s*$\", \"\") .. \"|\"):gmatch(\"([^|]*)|\") do r[#r + 1] = inline(cell:match(\"^%s*(.-)%s*$\")) end\
rows[#rows + 1] = r\
else\
flush()\
local h, title = raw:match(\"^(#+)%s*(.*)$\")\
local item = raw:match(\"^%s*[%*%-]%s+(.*)$\")\
if h then emit(#h == 1 and \"h1\" or \"h2\", inline(title), 0)\
elseif raw:match(\"^%s*%-%-%-+%s*$\") then\
local cells = {} for k = 1, w do cells[k] = { \"\\140\" } end\
lines[#lines + 1] = { kind = \"rule\", heading = false, cells = cells }\
elseif item then\
local cells = inline(item)\
table.insert(cells, 1, { \" \" }) table.insert(cells, 1, { \"\\7\" })\
emit(\"item\", cells, 2)\
elseif raw:match(\"^>\") then\
local cells = inline(raw:match(\"^>%s?(.*)$\"))\
table.insert(cells, 1, { \" \" })\
emit(\"quote\", cells, 1)\
else emit(nil, inline(raw), 0) end\
end\
end\
flush()\
for _, l in ipairs(links) do l.line = l.line or #lines end\
return lines, links\
end\
function page.pay(target)\
local to, amount, memo = tostring(target):match(\"^pay:([^/]+)/(%d+)/?(.*)$\")\
if to and net.split(to) then return to, tonumber(amount), memo end\
end\
function page.encode(s)\
return (tostring(s):gsub(\"[^%w%-_%.~ ]\", function(c) return (\"%%%02X\"):format(c:byte()) end):gsub(\" \", \"+\"))\
end\
function page.query(qs)\
local q = {}\
for k, v in tostring(qs or \"\"):gmatch(\"([^&=]+)=?([^&]*)\") do\
local function dec(x) return (x:gsub(\"+\", \" \"):gsub(\"%%(%x%x)\", function(h) return string.char(tonumber(h, 16)) end)) end\
q[dec(k)] = dec(v)\
end\
return q\
end\
local aliases = {}\
function page.alias(s, address)\
local host, path = page.split(address)\
if not host or host:find(\".\", 1, true) then return nil end\
if aliases[host] == nil then\
local r = require(\"pog.rpc\").call(s, net.service(\"registry\"), { op = \"alias\", name = host }, 3)\
if not r then return nil end\
aliases[host] = r.to or false\
end\
return aliases[host] and aliases[host] .. (path == \"/\" and \"\" or path) or nil\
end\
return page\
",
["pog/db.lua"] = "local db = {}\
local warned = {}\
local function backup(path) local dir = settings.get(\"pog.backup\") return dir and fs.combine(dir, path) end\
local function read(path)\
local f = fs.open(path, \"r\")\
if not f then return nil end\
local t = textutils.unserialize(f.readAll())\
f.close()\
return type(t) == \"table\" and t or nil\
end\
function db.load(path)\
local t = read(path) or read(path .. \".new\")\
if t then return t end\
local b = backup(path)\
t = b and read(b)\
if t then print(\"restored /\" .. fs.combine(path, \"\") .. \" from /\" .. b) end\
return t or {}\
end\
function db.save(path, t)\
local text = textutils.serialize(t)\
local f = fs.open(path .. \".new\", \"w\")\
f.write(text)\
f.close()\
fs.delete(path)\
fs.move(path .. \".new\", path)\
local b = backup(path)\
if not b then return end\
local drive = fs.getDrive(b:match(\"^[^/]+\"))\
if drive == nil or drive == \"hdd\" then\
if not warned[path] then warned[path] = true print(\"backup of /\" .. fs.combine(path, \"\") .. \" failed: no disk at /\" .. b:match(\"^[^/]+\")) end\
return\
end\
local ok, err = pcall(function()\
local bf = assert(fs.open(b, \"w\"))\
bf.write(text)\
bf.close()\
end)\
if not ok and not warned[path] then warned[path] = true print(\"backup of /\" .. fs.combine(path, \"\") .. \" failed: \" .. tostring(err)) end\
end\
function db.update(path, f)\
local t = db.load(path)\
local r = table.pack(f(t))\
db.save(path, t)\
return table.unpack(r, 1, r.n)\
end\
return db\
",
["pogsetup.lua"] = "local net = require(\"pog.net\")\
local function ask(q, default)\
write(q .. (default and \" [\" .. default .. \"]\" or \"\") .. \": \")\
local a = read()\
return a ~= \"\" and a or default\
end\
local isp = ask(\"ISP\", settings.get(\"pog.isp\", \"pognet\"))\
local user = ask(\"Customer name\", settings.get(\"pog.user\"))\
write(\"Password: \")\
local password = read(\"*\")\
local host = ask(\"Host name for this computer (blank = none)\", \"\")\
assert(net.label(isp) and net.label(user) and (host == \"\" or net.label(host)),\
\"names: lowercase letters, digits or -, max 16\")\
settings.set(\"pog.isp\", isp)\
settings.set(\"pog.user\", user)\
settings.set(\"pog.host\", host)\
settings.set(\"pog.key\", net.userKey(user, password))\
settings.save()\
print(\"This computer is \" .. net.name(host, user, isp))\
",
["pogping.lua"] = "local dst = ...\
if not dst then return print(\"usage: pogping <name>\") end\
local s = assert(require(\"pog.client\").connect())\
print(\"I am \" .. s.name)\
for i = 1, 4 do\
local t0 = os.epoch(\"utc\")\
s:send(dst, i, \"ping\")\
local src, data, kind\
repeat src, data, kind = s:receive(3) until not src or kind ~= \"data\"\
if kind == \"pong\" then print((\"reply from %s: %d ms\"):format(src, os.epoch(\"utc\") - t0))\
elseif kind == \"err\" then print(data.reason .. \": \" .. tostring(data.dst))\
else print(\"timeout\") end\
sleep(1)\
end\
",
["pogbench.lua"] = "local net = require(\"pog.net\")\
local s = assert(require(\"pog.client\").connect())\
local dst, size = ...\
dst, size = dst or s.isp, tonumber(size) or 1024\
local payload = (\"x\"):rep(size)\
local t0, key = os.epoch(\"utc\"), (\"0\"):rep(64)\
net.verify(key, net.packet(key, \"data\", \"a\", \"b\", payload), 0)\
print((\"encrypt+check %d bytes here: %d ms (every hop pays this)\"):format(size, os.epoch(\"utc\") - t0))\
local total, got = 0, 0\
for i = 1, 5 do\
local t = os.epoch(\"utc\")\
s:send(dst, payload, \"ping\")\
while true do\
local src, data, kind = s:receive(5)\
if not src then print(i .. \": no reply\") break end\
if kind == \"err\" and type(data) == \"table\" and data.dst == dst then print(i .. \": \" .. tostring(data.reason)) break end\
if src == dst and kind == \"pong\" then\
local ms = os.epoch(\"utc\") - t\
total, got = total + ms, got + 1\
print((\"%d: %d ms\"):format(i, ms))\
break\
end\
end\
sleep(0.25)\
end\
if got > 0 then\
local avg = total / got\
print((\"%s: %d/5 replies, avg %d ms, about %.1f KB/s\"):format(dst, got, avg, avg > 0 and size * 2 / avg or 0))\
end\
",
["pogweb.lua"] = "local page = require(\"pog.page\")\
local s = assert(require(\"pog.client\").connect())\
local w, h = term.getSize()\
local addr, back, goHistory = nil, {}, {}\
local lines, links, scroll, sel = {}, {}, 0, nil\
local function fetch(address)\
local host, path = page.split(address)\
if not host then return \"# Bad address\\n\" .. address end\
s:send(host, { pogweb = \"get\", path = path })\
local deadline = os.clock() + 5\
while true do\
local src, data, kind = s:receive(math.max(0, deadline - os.clock()))\
if not src then return \"# No answer\\n\" .. host .. \" did not reply. Is it hosting a site?\" end\
if kind == \"err\" and type(data) == \"table\" and data.dst == host then\
return \"# Can't reach \" .. host .. \"\\n\" .. tostring(data.reason)\
end\
if src == host and type(data) == \"table\" and data.pogweb == \"page\" and data.path == path then\
if data.status == 200 then return tostring(data.body) end\
return \"# \" .. tostring(data.status) .. \"\\n\" .. tostring(data.body or address)\
end\
end\
end\
local function bar(row, text)\
term.setCursorPos(1, row)\
term.setBackgroundColour(colours.grey)\
term.setTextColour(colours.white)\
term.clearLine()\
term.write(text:sub(1, w))\
term.setBackgroundColour(colours.black)\
end\
local function show(text)\
lines, links = page.layout(text, w)\
scroll, sel = 0, nil\
end\
local function open(address, remember)\
if remember and addr then back[#back + 1] = addr end\
bar(1, \" loading \" .. address .. \" ...\")\
local host = page.split(address)\
local real = host and (host:find(\".\", 1, true) and address or page.alias(s, address))\
if not real then\
address = require(\"pog.net\").service(\"search\") .. \"/find?q=\" .. page.encode(address)\
real = address\
end\
addr = address\
show(fetch(real))\
end\
local function clamp(v) return math.max(0, math.min(v, #lines - (h - 2))) end\
local LOOK = { h1 = { \"0\", \"b\" }, h2 = { \"b\", \"0\" }, rule = { \"8\", \"0\" }, quote = { \"f\", \"8\" }, head = { \"0\", \"7\" } }\
local function draw()\
bar(1, \" \" .. (addr or \"\"))\
for row = 1, h - 2 do\
local line = lines[scroll + row] or { cells = {} }\
local look = LOOK[line.kind] or { \"f\", line.alt and \"8\" or \"0\" }\
local text, fg, bg = {}, {}, {}\
for _, cell in ipairs(line.cells) do\
local id = cell[2]\
text[#text + 1] = cell[1]\
fg[#fg + 1] = id == sel and id and \"f\" or id and (links[id].button and \"0\" or \"b\") or cell[3] and \"7\" or look[1]\
bg[#bg + 1] = id == sel and id and \"4\" or id and links[id].button and \"d\" or look[2]\
end\
local pad = w - #text\
term.setCursorPos(1, row + 1)\
term.blit(table.concat(text) .. (\" \"):rep(pad), table.concat(fg) .. look[1]:rep(pad), table.concat(bg) .. look[2]:rep(pad))\
end\
bar(h, \" g go  b back  r reload  tab/enter link  q quit\")\
end\
local function ask(prompt)\
bar(h, prompt)\
term.setCursorPos(#prompt + 1, h)\
return read()\
end\
local function pay(target)\
local to, amount, memo = page.pay(target)\
if not to then return show(\"# Bad payment link\\n\" .. target) end\
if ask((\" Pay %d pog to %s? y/n \"):format(amount, to)):lower() ~= \"y\" then return end\
local r, err = require(\"pog.rpc\").call(s, require(\"pog.net\").service(\"bank\"), { op = \"pay\", to = to, amount = amount, memo = memo })\
show(r and (\"# Paid\\n%d pog to %s, receipt #%d. Balance %d.\\n[Back to %s](%s)\"):format(amount, to, r.id, r.balance, addr, addr)\
or \"# Payment failed\\n\" .. tostring(err) .. \"\\n[Back](\" .. tostring(addr) .. \")\")\
end\
local function follow(linkId)\
local l = links[linkId]\
local target = l.target\
if l.input then target = target .. page.encode(ask(\" Type, then enter: \")) end\
if target:match(\"^pay:\") then return pay(target) end\
open(page.resolve(page.split(addr) or \"\", target), true)\
end\
if ... then open(...) else show(\"# pogweb\\nPress g and type an address, e.g. www.robf.pognet, or words to search\") end\
while true do\
draw()\
local ev, a, x, y = os.pullEvent()\
if ev == \"char\" then\
if a == \"q\" then break\
elseif a == \"g\" then\
bar(1, \"Go: \")\
term.setCursorPos(5, 1)\
local to = read(nil, goHistory)\
if to ~= \"\" then goHistory[#goHistory + 1] = to open(to, true) end\
elseif a == \"b\" and #back > 0 then open(table.remove(back))\
elseif a == \"r\" and addr then open(addr)\
end\
elseif ev == \"key\" then\
if a == keys.up then scroll = clamp(scroll - 1)\
elseif a == keys.down then scroll = clamp(scroll + 1)\
elseif a == keys.pageUp then scroll = clamp(scroll - (h - 2))\
elseif a == keys.pageDown then scroll = clamp(scroll + (h - 2))\
elseif a == keys.tab and #links > 0 then\
sel = sel and sel % #links + 1 or 1\
local l = links[sel].line\
if l <= scroll or l > scroll + h - 2 then scroll = clamp(l - 1) end\
elseif a == keys.enter and sel then follow(sel)\
end\
elseif ev == \"mouse_scroll\" then scroll = clamp(scroll + a)\
elseif ev == \"mouse_click\" and x and y > 1 and y < h then\
local line = lines[scroll + y - 1]\
local cell = line and line.cells[x]\
if cell and cell[2] then follow(cell[2]) end\
end\
end\
term.setBackgroundColour(colours.black)\
term.clear()\
term.setCursorPos(1, 1)\
",
["pogserve.lua"] = "local page = require(\"pog.page\")\
local dir = fs.combine(... or \"srv/www\", \"\")\
local MAX = 16 * 1024\
local s = assert(require(\"pog.client\").connect())\
if not fs.exists(fs.combine(dir, \"index.txt\")) and not fs.exists(fs.combine(dir, \"index.lua\")) then\
print(\"warning: no /\" .. fs.combine(dir, \"index.txt\"))\
end\
print(\"serving /\" .. dir .. \" as \" .. s.name)\
local function run(file, src, qs)\
local env = setmetatable({ query = page.query(qs), src = src, page = page }, { __index = _ENV })\
local f, err = loadfile(file, \"t\", env)\
local ok, body = false, err\
if f then ok, body = pcall(f) end\
if ok and type(body) == \"string\" then return 200, body end\
print(\"page error in /\" .. file .. \": \" .. tostring(body))\
return 500, \"Page error.\"\
end\
while true do\
local src, req = s:receive()\
if src and type(req) == \"table\" and req.pogweb == \"get\" then\
local path, qs = tostring(req.path or \"\"):match(\"^([^?]*)%??(.*)$\")\
local file = fs.combine(dir, path)\
local reply = { pogweb = \"page\", path = req.path, status = 200 }\
if file ~= dir and file:sub(1, #dir + 1) ~= dir .. \"/\" then\
reply.status, reply.body = 403, \"Forbidden.\"\
else\
if fs.isDir(file) then\
file = fs.combine(file, fs.exists(fs.combine(file, \"index.txt\")) and \"index.txt\" or \"index.lua\")\
end\
if not fs.exists(file) then\
reply.status, reply.body = 404, \"Page not found: /\" .. file:sub(#dir + 2)\
elseif file:match(\"%.lua$\") then\
reply.status, reply.body = run(file, src, qs)\
else\
local f = fs.open(file, \"r\")\
reply.body = f.readAll() or \"\"\
f.close()\
end\
if #reply.body > MAX then reply.status, reply.body = 413, \"Page too big.\" end\
end\
s:send(src, reply)\
print(src .. \" \" .. tostring(req.path) .. \" \" .. reply.status)\
end\
end\
",
["pogbank.lua"] = "local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local s = assert(require(\"pog.client\").connect())\
local BANK = net.service(\"bank\")\
local cmd, a, b = ...\
local function call(req, dst)\
local r, err = rpc.call(s, dst or BANK, req)\
if not r then print(\"failed: \" .. err) end\
return r\
end\
if not cmd then\
local r = call({ op = \"balance\" })\
if r then print(r.account .. \": \" .. r.balance .. \" pog\") end\
elseif cmd == \"pay\" and a and tonumber(b) then\
local r = call({ op = \"pay\", to = a, amount = tonumber(b), memo = table.concat({ select(4, ...) }, \" \") })\
if r then print((\"paid %s %s pog, receipt #%d, balance %d\"):format(a, b, r.id, r.balance)) end\
elseif cmd == \"history\" then\
local r = call({ op = \"history\" })\
for _, h in ipairs(r and r.history or {}) do\
print((\"#%d %s -> %s %d %s\"):format(h.id, h.from or \"(in)\", h.to or \"(out)\", h.amount, h.memo or \"\"))\
end\
elseif cmd == \"withdraw\" and tonumber(a) then\
local r = call({ op = \"withdraw\", amount = tonumber(a) })\
if r then print((\"code %s: collect %d %s at the bank kiosk\"):format(r.code, r.items, r.item)) end\
elseif cmd == \"bill\" then\
local r = call({ op = \"bill\" }, s.isp)\
if r then\
if r.price <= 0 then print(r.plan .. \" plan: free\")\
else print((\"%s plan: %d pog per %d days, paid %.1f days ahead. Pay with: pogbank pay %s <amount>\")\
:format(r.plan, r.price, r.period, r.days, r.payTo)) end\
end\
else\
print(\"usage: pogbank [pay <to> <amount> [memo] | history | withdraw <amount> | bill]\")\
end\
",
["pogmail.lua"] = "local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local e2e = require(\"pog.e2e\")\
local page = require(\"pog.page\")\
local s = assert(require(\"pog.client\").connect())\
local HOME, ME = net.service(\"mail\"), net.account(s.name)\
local ADDRS = settings.get(\"pog.mail.addrs\", {})\
local cmd, a = ...\
local function domain(addr) return tostring(addr):match(\"^[^@]+@(.+)$\") end\
local function server(addr) local d = domain(addr) if d then return page.alias(s, d) end return HOME end\
local function call(dst, req)\
if not dst then return print(\"failed: no such mail domain\") end\
local r, err = rpc.call(s, dst, req)\
if not r then print(\"failed: \" .. err) end\
return r\
end\
local function servers()\
local out, seen = { { HOME, \"\" } }, { [HOME] = true }\
for _, x in ipairs(ADDRS) do\
local h = server(x)\
if h and not seen[h] then seen[h] = true out[#out + 1] = { h, \"@\" .. domain(x) } end\
end\
return out\
end\
local function remember(addr, keep)\
local out = {}\
for _, x in ipairs(ADDRS) do if x ~= addr then out[#out + 1] = x end end\
if keep then out[#out + 1] = addr end\
settings.set(\"pog.mail.addrs\", out)\
settings.save()\
end\
local function at(n)\
local mid, d = tostring(n):match(\"^(%d+)@?(.*)$\")\
return d == \"\" and HOME or d and page.alias(s, d), tonumber(mid)\
end\
if not cmd then\
local any = false\
for _, x in ipairs(servers()) do\
local r = call(x[1], { op = \"list\" })\
for _, m in ipairs(r and r.mail or {}) do\
any = true\
print((\"%s  %s  %s%s\"):format(m.id .. x[2], m.from, m.sealed and \"(encrypted: pogmail read \" .. m.id .. x[2] .. \")\" or m.subject,\
m.to and m.to ~= ME and \" (to \" .. m.to .. \")\" or \"\"))\
end\
end\
if not any then print(\"no mail\") end\
elseif cmd == \"read\" and a then\
local dst, mid = at(a)\
local r = mid and call(dst, { op = \"read\", mid = mid })\
if not r then return end\
local m = r.mail\
if m.env then\
local from, data = e2e.open(m.env)\
if not from then return print(\"can't decrypt (wrong pog.e2e key on this computer?)\") end\
local by = m.acct or m.from\
if from ~= by then print(\"WARNING: sealed by \" .. from .. \" but sent by \" .. by) end\
print(\"From: \" .. m.from .. (m.from ~= from and \" (\" .. from .. \")\" or \"\") .. \"  (end-to-end encrypted)\")\
print(\"Subject: \" .. tostring(data.subject))\
print(tostring(data.body))\
else\
print(\"From: \" .. m.from .. \"  (not end-to-end encrypted)\")\
print(\"Subject: \" .. m.subject)\
print(m.body)\
end\
elseif cmd == \"send\" and a and (domain(a) or net.account(a)) then\
local to = domain(a) and a or net.account(a)\
local from = settings.get(\"pog.mail.from\")\
local subject = table.concat({ select(3, ...) }, \" \")\
print(\"Message to \" .. to .. \", end with a line holding just \\\".\\\":\")\
local lines = {}\
while true do local l = read() if l == \".\" then break end lines[#lines + 1] = l end\
local data = { subject = subject, body = table.concat(lines, \"\\n\") }\
local who = domain(to) and call(server(to), { op = \"owner\", addr = to })\
if domain(to) and not who then return end\
local env, why = e2e.seal(s, who and who.account or to, data)\
local req = { op = \"send\", to = to, from = from, env = env }\
if not env then\
print(\"not end-to-end encrypted: \" .. why)\
req.subject, req.body = data.subject, data.body\
end\
local r = call(server(from), req)\
if r then print((r.queued and \"on its way\" or \"sent\") .. (env and \", end-to-end encrypted\" or \"\")) end\
elseif cmd == \"del\" and a then\
local dst, mid = at(a)\
if mid and call(dst, { op = \"del\", mid = mid }) then print(\"deleted\") end\
elseif cmd == \"addrs\" then\
for _, x in ipairs(servers()) do\
local r = call(x[1], { op = \"mine\" })\
for _, ad in ipairs(r and r.addrs or {}) do print(ad .. (ad == (settings.get(\"pog.mail.from\") or ME) and \"  (sending from)\" or \"\")) end\
end\
elseif cmd == \"add\" and domain(a) then\
if call(server(a), { op = \"register\", addr = a }) then remember(a, true) print(a .. \" is yours\") end\
elseif cmd == \"drop\" and domain(a) then\
if call(server(a), { op = \"drop\", addr = a }) then remember(a, false) print(\"deleted \" .. a) end\
elseif cmd == \"from\" and a then\
settings.set(\"pog.mail.from\", a ~= \"me\" and a or nil)\
settings.save()\
print(\"sending from \" .. (a ~= \"me\" and a or ME))\
else\
print(\"usage: pogmail [read <n> | send <to> [subject] | del <n> | addrs | add <name@domain> | drop <name@domain> | from <address|me>]\")\
end\
",
["pogfiles.lua"] = "local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local box = require(\"pog.box\")\
local sha = require(\"pog.sha256\")\
local s = assert(require(\"pog.client\").connect())\
local FILES, MAX = net.service(\"files\"), 8 * 1024\
local key = sha.hmac(require(\"pog.e2e\").key(true), \"files\")\
local cmd, a, b = ...\
local function call(req)\
local r, err = rpc.call(s, FILES, req, 10)\
if not r then print(\"failed: \" .. err) end\
return r\
end\
if not cmd then\
local r = call({ op = \"list\" })\
if not r then return end\
for _, f in ipairs(r.files) do print(f.name, f.size) end\
print((\"%d of %d KB used, %s plan%s\"):format(math.ceil(r.used / 1024), r.quota / 1024, r.plan or \"free\",\
r.expires and os.date(\" until %Y-%m-%d\", math.floor(r.expires / 1000)) or \"\"))\
elseif cmd == \"plans\" or cmd == \"buy\" and a then\
local r = call({ op = \"plans\" })\
if not r then return end\
for _, p in ipairs(r.plans) do\
if cmd == \"plans\" then print((\"%s%s: %d KB, %s\"):format(p.id, p.id == r.current and \"*\" or \"\", p.quota / 1024,\
p.price > 0 and p.price .. \" pog per \" .. p.days .. \" days\" or \"free\"))\
elseif p.id == a and p.price > 0 then\
local ok, err = rpc.call(s, net.service(\"bank\"), { op = \"pay\", to = FILES, amount = p.price, memo = \"plan:\" .. p.id }, 10)\
return print(ok and (\"paid %d pog: %s plan for %d days\"):format(p.price, p.name, p.days) or \"failed: \" .. err)\
end\
end\
if cmd == \"buy\" then print(\"no plan to buy called \" .. a) end\
elseif cmd == \"put\" and a then\
local f = fs.open(shell and shell.resolve(a) or a, \"r\")\
if not f then return print(\"no such file: \" .. a) end\
local data = f.readAll() or \"\"\
f.close()\
if #data > MAX then return print(\"too big: max \" .. MAX / 1024 .. \" KB per file\") end\
local r = call({ op = \"put\", name = b or fs.getName(a), data = box.seal(key, data) })\
if r then print((\"stored, %d of %d KB used\"):format(math.ceil(r.used / 1024), r.quota / 1024)) end\
elseif cmd == \"get\" and a then\
local r = call({ op = \"get\", name = a })\
if not r then return end\
local data = box.open(key, r.data)\
if not data then return print(\"can't decrypt: this computer has a different pog.e2e key\") end\
local f = fs.open(shell and shell.resolve(b or a) or b or a, \"w\")\
f.write(data)\
f.close()\
print(\"saved \" .. (b or a))\
elseif cmd == \"rm\" and a then\
if call({ op = \"del\", name = a }) then print(\"removed \" .. a) end\
else\
print(\"usage: pogfiles [put <file> [name] | get <name> [file] | rm <name> | plans | buy <plan>]\")\
end\
",
["pogreg.lua"] = "local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local s = assert(require(\"pog.client\").connect())\
local cmd, a, b = ...\
local REG = net.service(\"registry\")\
if cmd == \"check\" and a then\
local r, err = rpc.call(s, REG, { op = \"has\", peer = a })\
print(r and (net.account(a) .. (r.registered and \" is registered\" or \" is not registered\")) or err)\
elseif cmd == \"isps\" then\
local r, err = rpc.call(s, REG, { op = \"isps\" })\
if not r then return print(err) end\
for name in pairs(r.isps) do print(name) end\
elseif cmd == \"alias\" and a and b then\
local r, err = rpc.call(s, REG, { op = \"setAlias\", name = a, to = b })\
print(r and (a .. \" -> \" .. b) or err)\
elseif cmd == \"unalias\" and a then\
local r, err = rpc.call(s, REG, { op = \"delAlias\", name = a })\
print(r and (\"removed \" .. a) or err)\
elseif cmd == \"aliases\" then\
local r, err = rpc.call(s, REG, { op = \"aliases\" })\
if not r then return print(err) end\
for name, x in pairs(r.aliases) do print(name .. \" -> \" .. x.to .. \"  (\" .. x.owner .. \")\") end\
elseif not cmd then\
local r, err = require(\"pog.e2e\").register(s)\
if not r then return print(\"failed: \" .. err) end\
print(\"registered \" .. r.account .. \". Mail and files are now end-to-end encrypted.\")\
print(\"Keep the setting pog.e2e safe: lose it and your cloud files can't be decrypted.\")\
else\
print(\"usage: pogreg [check <name> | isps | alias <name> <address> | unalias <name> | aliases]\")\
end\
",
["pogshop.lua"] = "local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local DB = \"/pog/shop.db\"\
local cmd, item, p = ...\
if cmd then\
if cmd == \"price\" and item and tonumber(p) then\
local name = table.concat({ select(4, ...) }, \" \")\
db.update(DB, function(t)\
t.items = t.items or {}\
t.items[item] = tonumber(p) > 0 and { price = math.floor(tonumber(p)), label = name } or nil\
end)\
print(tonumber(p) > 0 and (\"selling %s at %d\"):format(item, p) or \"stopped selling \" .. item)\
else print(\"usage: pogshop [price <item> <price> [label]]\") end\
return\
end\
local STOCK, PICKUP = settings.get(\"pog.shop.stock\"), settings.get(\"pog.shop.pickup\")\
assert(STOCK and PICKUP, \"set pog.shop.stock and pog.shop.pickup to the chests' peripheral names\")\
local s = assert(require(\"pog.client\").connect())\
local BANK = net.service(\"bank\")\
print(\"shop up at \" .. s.name)\
local function shop(f) return db.update(DB, function(t) t.items, t.orders, t.seen = t.items or {}, t.orders or {}, t.seen or {} return f(t) end) end\
local function label(t, name) return t.items[name] and t.items[name].label ~= \"\" and t.items[name].label or name end\
local function inStock()\
local n = {}\
for _, it in pairs(peripheral.wrap(STOCK).list()) do n[it.name] = (n[it.name] or 0) + it.count end\
return n\
end\
local function pageFor(src, path)\
return shop(function(t)\
local out = {}\
if path == \"/orders\" then\
out[1] = \"# Your orders\"\
for code, o in pairs(t.orders) do\
if o.acct == net.account(src) then out[#out + 1] = (\"code %s: %d x %s, type it at the shop to collect\"):format(code, o.qty, label(t, o.item)) end\
end\
if #out == 1 then out[2] = \"~None waiting.~\" end\
out[#out + 1] = \"\"\
out[#out + 1] = \"[!Back to the shop](/)\"\
else\
local n = inStock()\
out[1] = \"# Shop at \" .. s.name\
for name, it in pairs(t.items) do\
local line = (\"* %s: %d pog each, %d in stock \"):format(label(t, name), it.price, n[name] or 0)\
for _, q in ipairs({ 1, 16, 64 }) do\
if (n[name] or 0) >= q then line = line .. (\" [!Buy %d](pay:%s/%d/buy %s %d)\"):format(q, s.name, it.price * q, name, q) end\
end\
out[#out + 1] = line\
end\
out[#out + 1] = \"\"\
out[#out + 1] = \"> After paying, see [your orders](/orders) for the pickup code.\"\
end\
return table.concat(out, \"\\n\")\
end)\
end\
local function paid(m)\
local refund = shop(function(t)\
if t.seen[m.id] then return end\
t.seen[m.id] = true\
local name, qty = tostring(m.memo):match(\"^buy (%S+) (%d+)$\")\
local it = name and t.items[name]\
qty = tonumber(qty)\
if not (it and qty and qty >= 1 and m.amount >= it.price * qty) then return m.amount end\
local code\
repeat code = (\"%06d\"):format(math.random(0, 999999)) until not t.orders[code]\
t.orders[code] = { acct = m.from, item = name, qty = qty }\
print((\"order %s: %d x %s for %s\"):format(code, qty, name, m.from))\
end)\
if refund then\
print(\"refunding \" .. refund .. \" to \" .. m.from)\
require(\"pog.rpc\").call(s, BANK, { op = \"pay\", to = m.from, amount = refund, memo = \"refund #\" .. m.id })\
end\
end\
local function server()\
while true do\
local src, data = s:receive()\
if src and type(data) == \"table\" then\
if data.pogweb == \"get\" then\
local path = tostring(data.path or \"/\"):match(\"^[^?]*\")\
s:send(src, { pogweb = \"page\", path = data.path, status = 200, body = pageFor(src, path) })\
elseif src == BANK and data.bank == \"paid\" and data.to == s.name and type(data.amount) == \"number\" then\
paid(data)\
end\
end\
end\
end\
local function kiosk()\
while true do\
write(\"Pickup code: \")\
local code = read()\
local o = shop(function(t) local o = t.orders[code] t.orders[code] = nil return o end)\
if not o then print(\"unknown code\")\
else\
local stock, moved = peripheral.wrap(STOCK), 0\
for slot, it in pairs(stock.list()) do\
if it.name == o.item and moved < o.qty then moved = moved + stock.pushItems(PICKUP, slot, o.qty - moved) end\
end\
if moved < o.qty then\
shop(function(t) t.orders[code] = { acct = o.acct, item = o.item, qty = o.qty - moved } end)\
print((\"only %d in stock; the code still holds %d more\"):format(moved, o.qty - moved))\
else print((\"here you go: %d x %s\"):format(moved, o.item)) end\
end\
end\
end\
parallel.waitForAny(server, kiosk)\
",
["pogget.lua"] = "local net = require(\"pog.net\")\
local sha = require(\"pog.sha256\")\
local rpc = require(\"pog.rpc\")\
local db = require(\"pog.db\")\
local INST, APPS = \"/pog/installed.db\", net.service(\"apps\")\
local cmd, a, b = ...\
local function official(name) return name == \"pognet\" or name:sub(1, 7) == \"pognet-\" end\
local function systemPath(p)\
return p:match(\"^pog/[%w_]+%.lua$\") or p:match(\"^pog[%w_]*%.lua$\") or p:match(\"^examples/[%w_]+%.lua$\")\
end\
local function where(name, p) return official(name) and p or fs.combine(\"apps/\" .. name, p) end\
local function read(p) local f = fs.open(p, \"r\") if not f then return nil end local d = f.readAll() f.close() return d end\
local function write(p, d) local f = assert(fs.open(p, \"w\")) f.write(d) f.close() end\
if cmd == \"publish\" and a and b then\
local files, dir = {}, fs.combine(b, \"\")\
local function walk(d)\
for _, n in ipairs(fs.list(d)) do\
local p = fs.combine(d, n)\
if fs.isDir(p) then walk(p) else files[p:sub(#dir + 2)] = read(p) end\
end\
end\
walk(dir)\
local s = assert(require(\"pog.client\").connect())\
local r, err = rpc.call(s, APPS, { op = \"publish\", pkg = a, files = files, desc = table.concat({ select(4, ...) }, \" \") }, 20)\
return print(r and (\"published %s v%d. Others: pogget install %s\"):format(a, r.version, a) or \"failed: \" .. err)\
end\
local s = assert(require(\"pog.client\").connect())\
local installed = db.load(INST)\
local function sync(name, install)\
local m, err = rpc.call(s, APPS, { op = \"manifest\", pkg = name })\
if not m then return nil, err end\
local need = {}\
for p, sum in pairs(m.files) do\
if p:find(\"..\", 1, true) or official(name) and not systemPath(p) then return nil, \"refusing file \" .. p end\
if sha.digest(read(where(name, p)) or \"\") ~= sum then need[#need + 1] = p end\
end\
if #need > 0 then\
local r, e = rpc.call(s, APPS, { op = \"files\", pkg = name, paths = need, install = install }, 20)\
if not r then return nil, e end\
for _, p in ipairs(need) do\
if type(r.files[p]) ~= \"string\" or sha.digest(r.files[p]) ~= m.files[p] then return nil, \"bad download: \" .. p end\
end\
for _, p in ipairs(need) do write(where(name, p) .. \".new\", r.files[p]) end\
for _, p in ipairs(need) do fs.delete(where(name, p)) fs.move(where(name, p) .. \".new\", where(name, p)) end\
end\
local list = {}\
for p in pairs(m.files) do list[#list + 1] = p end\
for _, p in ipairs(installed[name] and installed[name].files or {}) do\
if not m.files[p] then fs.delete(where(name, p)) end\
end\
installed[name] = { version = m.version, files = list }\
db.save(INST, installed)\
return #need, m.version\
end\
if cmd == \"install\" and a then\
if official(a) and not installed[a] then return print(\"pognet packages come from pognet-setup\") end\
local n, v = sync(a, true)\
if not n then return print(\"failed: \" .. v) end\
print((\"installed %s v%d. Reboot, then run: %s\"):format(a, v, a))\
print(\"Its files are in /apps/\" .. a .. \". Only run apps from people you trust.\")\
elseif cmd == \"update\" then\
local any = false\
for name in pairs(installed) do\
local n, v\
if official(name) and fs.exists(\"/pogos\") then n, v = nil, \"PogOS Update looks after this one\"\
else n, v = sync(name) end\
if not n then print(name .. \": \" .. v)\
elseif n > 0 then any = true print((\"updated %s to v%d (%d files)\"):format(name, v, n)) end\
end\
print(any and \"Reboot to use the new versions.\" or \"everything is up to date\")\
elseif cmd == \"remove\" and a and installed[a] and not official(a) then\
fs.delete(\"apps/\" .. a)\
installed[a] = nil\
db.save(INST, installed)\
print(\"removed \" .. a)\
elseif cmd == \"unpublish\" and a then\
local r, err = rpc.call(s, APPS, { op = \"remove\", pkg = a })\
print(r and (\"unpublished \" .. a) or err)\
elseif cmd == \"info\" and a then\
local r, err = rpc.call(s, APPS, { op = \"manifest\", pkg = a })\
if not r then return print(err) end\
print((\"%s v%d by %s%s\"):format(a, r.version, r.owner, installed[a] and (\", installed v\" .. installed[a].version) or \"\"))\
print(r.desc)\
elseif not cmd or cmd == \"list\" then\
local r, err = rpc.call(s, APPS, { op = \"list\" })\
if not r then return print(err) end\
local names = {}\
for n, x in pairs(r.apps) do if not a or (n .. \" \" .. x.desc):lower():find(a:lower(), 1, true) then names[#names + 1] = n end end\
table.sort(names)\
for _, n in ipairs(names) do\
local x = r.apps[n]\
print((\"%s v%d%s  %s\"):format(n, x.version, installed[n] and \"*\" or \"\", x.desc))\
end\
if #names == 0 then print(\"no apps found\") end\
else\
print(\"usage: pogget [list [word] | info <app> | install <app> | remove <app> | update | publish <app> <folder> [description] | unpublish <app>]\")\
end\
",
["pogsite.lua"] = "local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local SITES = net.service(\"sites\")\
local s = assert(require(\"pog.client\").connect())\
local cmd, a = ...\
local home = SITES .. \"/\" .. net.account(s.name)\
if cmd == \"push\" then\
local dir, files = fs.combine(a or \"srv/www\", \"\"), {}\
local function walk(d)\
for _, n in ipairs(fs.list(d)) do\
local p = fs.combine(d, n)\
if fs.isDir(p) then walk(p) elseif p:match(\"%.lua$\") then print(\"skipped \" .. p .. \": hosted pages can't run code\")\
else local f = fs.open(p, \"r\") files[p:sub(#dir + 2)] = f.readAll() f.close() end\
end\
end\
walk(dir)\
for p, data in pairs(files) do\
local r, err = rpc.call(s, SITES, { op = \"put\", path = p, data = data })\
if not r then return print(p .. \": \" .. err) end\
print(\"uploaded \" .. p)\
end\
local r = rpc.call(s, SITES, { op = \"list\" })\
for p in pairs(r and r.pages or {}) do\
if not files[p] then rpc.call(s, SITES, { op = \"del\", path = p }) print(\"removed \" .. p) end\
end\
print(\"live at \" .. home)\
elseif cmd == \"rm\" and a then\
local r, err = rpc.call(s, SITES, { op = \"del\", path = a })\
print(r and (\"removed \" .. a) or err)\
elseif not cmd then\
local r, err = rpc.call(s, SITES, { op = \"list\" })\
if not r then return print(err) end\
for p, n in pairs(r.pages) do print((\"%s  %d bytes\"):format(p, n)) end\
print((\"%d of %d KB used. Site: %s\"):format(math.floor(r.used / 1024), math.floor(r.quota / 1024), home))\
else\
print(\"usage: pogsite [push [folder] | rm <page>]\")\
end\
",
["pogchat.lua"] = "local net = require(\"pog.net\")\
local CHAT = net.service(\"chat\")\
local s = assert(require(\"pog.client\").connect())\
local room = (... or \"lobby\"):lower()\
local w, h = term.getSize()\
local lines, input = {}, \"\"\
local function add(text)\
repeat lines[#lines + 1] = text:sub(1, w) text = text:sub(w + 1) until text == \"\"\
while #lines > h - 1 do table.remove(lines, 1) end\
end\
local function draw()\
term.clear()\
for i, l in ipairs(lines) do term.setCursorPos(1, i) term.write(l) end\
term.setCursorPos(1, h)\
term.write((\"> \" .. input):sub(-w))\
end\
local function receiver()\
local joinAt, joined = 0, false\
while true do\
if os.clock() >= joinAt then s:send(CHAT, { chat = \"join\", room = room, quiet = joined }) joinAt = os.clock() + 60 end\
local src, m = s:receive(math.max(0.1, joinAt - os.clock()))\
if src == CHAT and type(m) == \"table\" then\
if m.chat == \"history\" and not joined then\
joined = true\
add(\"# \" .. room .. \" on \" .. CHAT)\
for _, x in ipairs(m.log or {}) do add(x.from .. \": \" .. x.text) end\
elseif m.chat == \"msg\" and m.room == room then add(m.from .. \": \" .. m.text)\
elseif m.chat == \"err\" then add(\"! \" .. tostring(m.text)) end\
draw()\
elseif src == nil and m then add(\"! \" .. tostring(m)) draw() end\
end\
end\
local function typing()\
draw()\
while true do\
local ev, k = os.pullEvent()\
if ev == \"char\" then input = input .. k\
elseif ev == \"key\" and k == keys.backspace then input = input:sub(1, -2)\
elseif ev == \"key\" and k == keys.enter then\
if input == \"/quit\" then return end\
if input ~= \"\" then s:send(CHAT, { chat = \"say\", room = room, text = input }) end\
input = \"\"\
end\
if ev == \"char\" or ev == \"key\" then draw() end\
end\
end\
parallel.waitForAny(receiver, typing)\
s:send(CHAT, { chat = \"leave\", room = room })\
term.clear()\
term.setCursorPos(1, 1)\
",
["examples/forum.lua"] = "local DB, MAXPOSTS = \"/srv/forum.db\", 100\
local f = fs.open(DB, \"r\")\
local db = f and textutils.unserialize(f.readAll()) or { topics = {} }\
if f then f.close() end\
local function save() local out = fs.open(DB, \"w\") out.write(textutils.serialize(db)) out.close() end\
local function clean(s) return (tostring(s or \"\"):gsub(\"[%c%[%]%(%)~|]\", \"\"):sub(1, 200)) end\
if clean(query.new) ~= \"\" and #db.topics < MAXPOSTS then\
db.topics[#db.topics + 1] = { title = clean(query.new), by = src, posts = {} }\
query.t = tostring(#db.topics)\
save()\
end\
local id = tonumber(query.t)\
local topic = db.topics[id]\
local out = {}\
if topic then\
local say, last = clean(query.say), topic.posts[#topic.posts]\
if say ~= \"\" and #topic.posts < MAXPOSTS and not (last and last.by == src and last.text == say) then\
topic.posts[#topic.posts + 1] = { by = src, text = say }\
save()\
end\
out[#out + 1] = \"# \" .. topic.title\
out[#out + 1] = \"~started by \" .. topic.by .. \"~\"\
out[#out + 1] = \"---\"\
for _, p in ipairs(topic.posts) do out[#out + 1] = \"~\" .. p.by .. \":~ \" .. p.text end\
out[#out + 1] = \"---\"\
out[#out + 1] = (\"[!?Reply](/forum.lua?t=%d&say=)  [All topics](/forum.lua)\"):format(id)\
else\
out[#out + 1] = \"# Forum\"\
out[#out + 1] = \"[!?New topic](/forum.lua?new=)\"\
out[#out + 1] = \"\"\
out[#out + 1] = \"| Topic | By | Posts |\"\
out[#out + 1] = \"|---|---|---|\"\
for i, t in ipairs(db.topics) do out[#out + 1] = (\"| [%s](/forum.lua?t=%d) | %s | %d |\"):format(t.title, i, t.by, #t.posts) end\
if #db.topics == 0 then out[#out + 1] = \"~No topics yet.~\" end\
end\
return table.concat(out, \"\\n\")\
",
["pogregd.lua"] = "local net = require(\"pog.net\")\
local page = require(\"pog.page\")\
local box = require(\"pog.box\")\
local db = require(\"pog.db\")\
local DB = \"/pog/registry.db\"\
local DEFAULTS = { \"search\", \"apps\", \"sites\", \"market\", \"chat\" }\
local PER = 3\
local cmd, a, b, c = ...\
if cmd then\
db.update(DB, function(t)\
t.isps, t.keys, t.aliases = t.isps or {}, t.keys or {}, t.aliases or {}\
if cmd == \"isp\" and a == \"add\" and net.label(b) and t.aliases[b] then print(b .. \" is an alias: pogregd alias del \" .. b .. \" first\")\
elseif cmd == \"isp\" and a == \"add\" and net.label(b) then t.isps[b] = true print(\"registered ISP \" .. b)\
elseif cmd == \"alias\" and a == \"add\" and net.label(b) and not t.isps[b] and page.split(c or \"\") then\
t.aliases[b] = { to = c, owner = net.account(page.split(c)) } print(b .. \" -> \" .. c)\
elseif cmd == \"alias\" and a == \"del\" and t.aliases[b] then t.aliases[b] = nil print(\"removed alias \" .. b)\
elseif cmd == \"isp\" and a == \"del\" and t.isps[b] then t.isps[b] = nil print(\"removed ISP \" .. b)\
elseif cmd == \"forget\" and t.keys[a] then t.keys[a] = nil print(\"forgot key of \" .. a)\
elseif cmd == \"list\" then\
for name in pairs(t.isps) do print(\"isp\", name) end\
for name in pairs(t.keys) do print(\"key\", name) end\
for name, x in pairs(t.aliases) do print(\"alias\", name, x.to, x.owner) end\
else print(\"usage: pogregd [isp add <name> | isp del <name> | forget <account> | alias add <name> <address> | alias del <name> | list]\") end\
end)\
return\
end\
local s = assert(require(\"pog.client\").connect({ host = \"registry\" }))\
local DC = net.account(s.name)\
db.update(DB, function(t)\
t.isps, t.keys, t.aliases = t.isps or {}, t.keys or {}, t.aliases or {}\
t.isps[s.isp] = true\
for _, svc in ipairs(DEFAULTS) do\
if not t.aliases[svc] and not t.isps[svc] then t.aliases[svc] = { to = net.service(svc), owner = DC } end\
end\
end)\
print(\"registry up as \" .. s.name)\
local function aliasable(t, acct, name, to)\
if not net.label(name) then error(\"an alias is one word: lowercase letters, digits or -\", 0) end\
if t.isps[name] then error(name .. \" is an ISP\", 0) end\
local old = t.aliases[name]\
if old and old.owner ~= acct and acct ~= DC then error(name .. \" is taken\", 0) end\
local host, path = page.split(tostring(to))\
if not host or not host:find(\".\", 1, true) then error(\"point it at a full address, like www.robf.pognet\", 0) end\
local site = net.service(\"sites\") .. \"/\" .. acct\
if acct ~= DC and net.account(host) ~= acct and not (host .. path == site or (host .. path):sub(1, #site + 1) == site .. \"/\") then\
error(\"you can only point an alias at your own computers or \" .. site, 0)\
end\
local n = 0\
for _, x in pairs(t.aliases) do if x.owner == acct then n = n + 1 end end\
if not old and acct ~= DC and n >= PER then error(\"you already have \" .. PER .. \" aliases\", 0) end\
end\
require(\"pog.rpc\").serve(s, {\
isps = function() return { isps = db.load(DB).isps } end,\
alias = function(_, req) local x = db.load(DB).aliases[tostring(req.name)] return { to = x and x.to } end,\
aliases = function()\
local out = {}\
for name, x in pairs(db.load(DB).aliases) do out[name] = { to = x.to, owner = x.owner } end\
return { aliases = out }\
end,\
setAlias = function(src, req)\
return db.update(DB, function(t)\
aliasable(t, net.account(src), req.name, req.to)\
t.aliases[req.name] = { to = req.to, owner = net.account(src) }\
print(\"alias \" .. req.name .. \" -> \" .. req.to)\
end)\
end,\
delAlias = function(src, req)\
return db.update(DB, function(t)\
local x = t.aliases[tostring(req.name)]\
if not x then error(\"no alias \" .. tostring(req.name), 0) end\
if x.owner ~= net.account(src) and net.account(src) ~= DC then error(\"that alias isn't yours\", 0) end\
t.aliases[req.name] = nil\
end)\
end,\
has = function(_, req) return { registered = db.load(DB).keys[net.account(req.peer) or \"\"] ~= nil } end,\
register = function(src, req)\
local acct = net.account(src)\
if type(req.key) ~= \"string\" or not req.key:match(\"^%x+$\") or #req.key ~= 64 then error(\"bad key\", 0) end\
return db.update(DB, function(t)\
local old = t.keys[acct]\
if old and old ~= req.key then error(acct .. \" already has a different key (ask the DC to run: pogregd forget \" .. acct .. \")\", 0) end\
t.keys[acct] = req.key\
print((old and \"re-registered \" or \"registered \") .. acct)\
return { account = acct }\
end)\
end,\
ticket = function(src, req)\
local keys, me, peer = db.load(DB).keys, net.account(src), net.account(req.peer)\
if not keys[me] then error(\"you are not registered: run pogreg\", 0) end\
if not (peer and keys[peer]) then error(tostring(req.peer) .. \" is not registered\", 0) end\
local k = box.random()\
local ticket = box.seal(keys[peer], textutils.serialize({ key = k, peer = me, at = os.epoch(\"utc\") }))\
return { box = box.seal(keys[me], textutils.serialize({ key = k, peer = peer, ticket = ticket })) }\
end,\
})\
",
["pogbankd.lua"] = "local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local DB = \"/pog/bank.db\"\
local ITEM, RATE = settings.get(\"pog.bank.item\", \"minecraft:diamond\"), settings.get(\"pog.bank.rate\", 1)\
local function ledger(f)\
return db.update(DB, function(t)\
t.acct, t.log, t.codes, t.n = t.acct or {}, t.log or {}, t.codes or {}, t.n or 0\
return f(t)\
end)\
end\
local function move(t, from, to, amount, memo)\
if from then\
if (t.acct[from] or 0) < amount then error(\"not enough money: balance \" .. (t.acct[from] or 0), 0) end\
t.acct[from] = t.acct[from] - amount\
end\
if to then t.acct[to] = (t.acct[to] or 0) + amount end\
t.n = t.n + 1\
local r = { id = t.n, from = from, to = to, amount = amount, memo = memo, at = os.epoch(\"utc\") }\
table.insert(t.log, r)\
while #t.log > 500 do table.remove(t.log, 1) end\
return r\
end\
local function amountOk(n) return type(n) == \"number\" and n >= 1 and n == math.floor(n) and n <= 1e9 end\
local cmd, a, b = ...\
if cmd then\
if cmd == \"mint\" and net.account(a) and amountOk(tonumber(b)) then\
ledger(function(t) move(t, nil, net.account(a), tonumber(b), \"minted\") end)\
print((\"minted %s to %s\"):format(b, net.account(a)))\
elseif cmd == \"list\" then\
ledger(function(t) for name, n in pairs(t.acct) do print(name, n) end end)\
else print(\"usage: pogbankd [mint <account> <amount> | list]\") end\
return\
end\
local s = assert(require(\"pog.client\").connect({ host = \"bank\" }))\
print(\"bank up as \" .. s.name)\
local function server()\
require(\"pog.rpc\").serve(s, {\
balance = function(src) return ledger(function(t) return { account = net.account(src), balance = t.acct[net.account(src)] or 0 } end) end,\
pay = function(src, req)\
local to = net.account(req.to)\
if not to or not amountOk(req.amount) then error(\"pay needs a name and a whole amount\", 0) end\
local memo = tostring(req.memo or \"\"):sub(1, 64)\
local r, bal = ledger(function(t)\
local r = move(t, net.account(src), to, req.amount, memo)\
return r, t.acct[r.from]\
end)\
s:send(req.to, { bank = \"paid\", id = r.id, from = r.from, to = req.to, amount = r.amount, memo = memo })\
print((\"#%d %s -> %s %d %s\"):format(r.id, r.from, req.to, r.amount, memo))\
return { id = r.id, balance = bal }\
end,\
history = function(src)\
local me = net.account(src)\
return ledger(function(t)\
local out = {}\
for i = #t.log, 1, -1 do\
local r = t.log[i]\
if r.from == me or r.to == me then out[#out + 1] = r end\
if #out == 20 then break end\
end\
return { history = out }\
end)\
end,\
withdraw = function(src, req)\
if not amountOk(req.amount) or req.amount % RATE ~= 0 then error(\"amount must be a multiple of \" .. RATE, 0) end\
return ledger(function(t)\
move(t, net.account(src), nil, req.amount, \"withdraw\")\
local code\
repeat code = (\"%06d\"):format(math.random(0, 999999)) until not t.codes[code]\
t.codes[code] = { acct = net.account(src), items = req.amount / RATE }\
return { code = code, items = req.amount / RATE, item = ITEM }\
end)\
end,\
})\
end\
local function moveItems(from, to, limit)\
local src, moved = peripheral.wrap(from), 0\
for slot, item in pairs(src.list()) do\
if item.name == ITEM and (not limit or moved < limit) then\
moved = moved + src.pushItems(to, slot, limit and limit - moved or nil)\
end\
end\
return moved\
end\
local function kiosk()\
local IN, VAULT, OUT = settings.get(\"pog.bank.in\"), settings.get(\"pog.bank.vault\"), settings.get(\"pog.bank.out\")\
while true do\
print((\"Bank kiosk. 1 = deposit %s (%d pog each), 2 = collect a withdrawal\"):format(ITEM, RATE))\
local choice = read()\
if choice == \"1\" then\
write(\"Your account (e.g. robf.pognet): \")\
local acct = net.account(read())\
if not acct then print(\"not an account name\")\
else\
local n = moveItems(IN, VAULT)\
if n > 0 then ledger(function(t) move(t, nil, acct, n * RATE, \"deposit\") end) end\
print((\"deposited %d items: +%d pog to %s\"):format(n, n * RATE, acct))\
end\
elseif choice == \"2\" then\
write(\"Code: \")\
local code = read()\
local c = ledger(function(t) local c = t.codes[code] t.codes[code] = nil return c end)\
if not c then print(\"unknown code\")\
else\
local n = moveItems(VAULT, OUT, c.items)\
if n < c.items then\
ledger(function(t) t.codes[code] = { acct = c.acct, items = c.items - n } end)\
print((\"only %d of %d items in the vault; the code still holds the rest\"):format(n, c.items))\
else print(\"here you go: \" .. n .. \" items\") end\
end\
end\
end\
end\
if settings.get(\"pog.bank.in\") then parallel.waitForAny(server, kiosk) else server() end\
",
["pogmaild.lua"] = "local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local rpc = require(\"pog.rpc\")\
local page = require(\"pog.page\")\
local sha = require(\"pog.sha256\")\
local DB, KEEP, MAX, DAY = \"/pog/mail.db\", 50, 12 * 1024, 86400000\
local s = assert(require(\"pog.client\").connect({ host = \"mail\" }))\
local HOME, REG, BANK = net.service(\"mail\"), net.service(\"registry\"), net.service(\"bank\")\
local home = s.name == HOME\
local DOMAINS = settings.get(\"pog.mail.domains\", home and { \"pogmail\" } or {})\
if type(DOMAINS) == \"string\" then\
local l = {} for d in DOMAINS:gmatch(\"[^%s,]+\") do l[#l + 1] = d end DOMAINS = l\
end\
local FREE, PRICE = settings.get(\"pog.mail.free\", 1), settings.get(\"pog.mail.price\", 2)\
local mine = {}\
for _, d in ipairs(DOMAINS) do\
mine[d] = true\
local ok, err = rpc.call(s, REG, { op = \"setAlias\", name = d, to = s.name })\
print(ok and (\"domain \" .. d) or (\"can't claim domain \" .. d .. \": \" .. tostring(err)))\
end\
print(\"mail up as \" .. s.name)\
local function norm(t)\
t.addrs, t.boxes, t.out, t.n = t.addrs or {}, t.boxes or {}, t.out or {}, t.n or 0\
t.secret = t.secret or require(\"pog.box\").random()\
return t\
end\
local function load(f) return db.update(DB, function(t) return f(norm(t)) end) end\
load(function() end)\
local function split(addr)\
local n, d = tostring(addr):match(\"^([^@]+)@([^@]+)$\")\
if net.label(n) and net.label(d) then return n, d end\
end\
local function valid(addr) return split(addr) ~= nil or (type(addr) == \"string\" and net.account(addr) == addr) end\
local function owner(t, addr)\
if t.addrs[addr] then return t.addrs[addr] end\
if home and valid(addr) and not split(addr) then return addr end\
end\
local function letter(from, acct, r)\
local m = { from = from, acct = acct, at = os.epoch(\"utc\"), env = r.env,\
subject = r.env == nil and tostring(r.subject or \"\"):sub(1, 80) or nil, body = r.env == nil and tostring(r.body or \"\") or nil }\
if #textutils.serialize(m) > MAX then error(\"message too big\", 0) end\
return m\
end\
local function deliver(t, to, m)\
local b = t.boxes[to] or {}\
if #b >= KEEP then error(to .. \"'s mailbox is full\", 0) end\
t.n = t.n + 1\
m.id, m.to = t.n, to\
b[#b + 1] = m\
t.boxes[to] = b\
print((\"mail %s -> %s\"):format(m.from, to))\
end\
local function bounce(t, q, why)\
print(\"bounced \" .. q.msg.from .. \" -> \" .. q.to .. \": \" .. why)\
pcall(deliver, t, q.msg.from, letter(s.name, net.account(s.name), { subject = \"Not delivered to \" .. q.to, body = why }))\
end\
local function each(t, acct, f)\
for addr, b in pairs(t.boxes) do\
if owner(t, addr) == acct then for i, m in ipairs(b) do if f(i, addr, m) then return end end end\
end\
end\
local function find(t, acct, mid)\
local hit\
each(t, acct, function(i, addr, m) if m.id == mid then hit = { i, addr, m } return true end end)\
if not hit then error(\"no such mail\", 0) end\
return table.unpack(hit)\
end\
local function addrs(t, acct)\
local out = home and { acct } or {}\
for a, o in pairs(t.addrs) do if o == acct then out[#out + 1] = a end end\
table.sort(out)\
return out\
end\
local function register(acct, addr)\
return load(function(t)\
local _, d = split(addr)\
if not mine[d] then error(\"pick a name@\" .. table.concat(DOMAINS, \" or name@\") .. \" address\", 0) end\
if t.addrs[addr] == acct then return end\
if t.addrs[addr] then error(addr .. \" is taken\", 0) end\
if #addrs(t, acct) - (home and 1 or 0) >= FREE then\
error((\"costs %d pog: pay %s %d with memo addr:%s\"):format(PRICE, s.name, PRICE, addr), 0)\
end\
t.addrs[addr] = acct\
print(acct .. \" registered \" .. addr)\
end)\
end\
local function drop(acct, addr)\
return load(function(t)\
if t.addrs[addr] ~= acct then error(\"that address isn't yours\", 0) end\
t.addrs[addr], t.boxes[addr] = nil, nil\
print(acct .. \" deleted \" .. addr)\
end)\
end\
local hosts, asked, known, want = {}, 0, 0, true\
local function paid(m)\
local refund = load(function(t)\
if m.id <= (t.lastPaid or 0) then return end\
t.lastPaid = m.id\
local addr = tostring(m.memo):match(\"^addr:(.*)$\")\
local _, d = split(addr)\
if not mine[d] or t.addrs[addr] or m.amount ~= PRICE then return m.amount end\
t.addrs[addr] = m.from\
print(m.from .. \" bought \" .. addr)\
end)\
if refund then\
print(\"refunding \" .. refund .. \" to \" .. m.from)\
s:send(BANK, { op = \"pay\", id = \"mail-r\" .. m.id, to = m.from, amount = refund, memo = \"mail refund #\" .. m.id })\
end\
end\
local function web(src, path, q)\
local acct = net.account(src)\
local back = \"\\n\\n[!Back](/)\"\
if path == \"/new\" then\
local addr = tostring(q.name or \"\"):lower()\
if not addr:find(\"@\", 1, true) then addr = addr .. \"@\" .. tostring(DOMAINS[1]) end\
local ok, err = pcall(register, acct, addr)\
if ok then return \"# Done\\n\" .. addr .. \" is yours. Read and send with pogmail or PogOS Mail.\" .. back end\
if err:match(\"^costs\") then\
return (\"# %s\\n> You have your free addresses. This one costs %d pog, paid once.\\n\\n[!Pay %d pog](pay:%s/%d/addr:%s)%s\")\
:format(addr, PRICE, PRICE, s.name, PRICE, addr, back)\
end\
return \"# Can't register that\\n\" .. err .. back\
elseif path == \"/del\" then\
local addr = tostring(q.addr)\
local ok = sha.hmac(norm(db.load(DB)).secret, acct .. \" \" .. addr)\
if q.ok ~= ok then return (\"# Delete %s?\\nIts mail goes too.\\n\\n[!Delete it](/del?addr=%s&ok=%s)%s\"):format(addr, addr, ok, back) end\
local done, err = pcall(drop, acct, addr)\
return (done and \"# Deleted\\n\" .. addr .. \" is gone.\" or \"# Can't delete that\\n\" .. err) .. back\
elseif path ~= \"/\" then return nil end\
local t = norm(db.load(DB))\
local out = { \"# Mail at \" .. table.concat(DOMAINS, \", \"),\
(\"> Mail addresses like name@%s. %d free per account, then %d pog each.\"):format(tostring(DOMAINS[1]), FREE, PRICE),\
\"> Read and send mail with pogmail or PogOS Mail.\", \"\", \"## Your addresses\", \"| Address | Mails | |\", \"|---|---|---|\" }\
for _, a in ipairs(addrs(t, acct)) do\
out[#out + 1] = (\"| %s | %d | %s |\"):format(a, #(t.boxes[a] or {}), split(a) and \"[Delete](/del?addr=\" .. a .. \")\" or \"~yours always~\")\
end\
out[#out + 1] = \"\"\
out[#out + 1] = \"[!?New address](/new?name=) ~type a name~\"\
return table.concat(out, \"\\n\")\
end\
local function serve() rpc.serve(s, {\
send = function(src, req)\
local acct = net.account(src)\
local from, to = req.from or acct, req.to\
if not valid(to) then error(\"no such address: \" .. tostring(to), 0) end\
local m = letter(from, acct, req)\
return load(function(t)\
if owner(t, from) ~= acct then error(\"you can't send from \" .. tostring(from) .. \" here\", 0) end\
if owner(t, to) then deliver(t, to, m) return { id = m.id } end\
local _, d = split(to)\
if mine[d] or (home and not d) then error(\"no such address: \" .. to, 0) end\
t.n = t.n + 1\
t.out[#t.out + 1] = { n = t.n, to = to, msg = m, since = os.epoch(\"utc\"), next = 0 }\
return { queued = true }\
end)\
end,\
relay = function(src, req)\
local r = type(req.msg) == \"table\" and req.msg or {}\
local _, d = split(r.from)\
local ok = d and hosts[d] == src or not d and valid(r.from) and src == HOME and r.acct == r.from\
if not ok then want = true error(\"retry: can't check \" .. tostring(r.from) .. \" yet\", 0) end\
local m = letter(r.from, tostring(r.acct), r)\
load(function(t) if not owner(t, req.to) then error(\"no such address: \" .. tostring(req.to), 0) end deliver(t, req.to, m) end)\
end,\
list = function(src)\
local out = {}\
each(norm(db.load(DB)), net.account(src), function(_, to, m)\
out[#out + 1] = { id = m.id, to = to, from = m.from, acct = m.acct, at = m.at, subject = m.subject, sealed = m.env ~= nil }\
end)\
table.sort(out, function(a, b) return a.id < b.id end)\
return { mail = out }\
end,\
read = function(src, req) local _, _, m = find(norm(db.load(DB)), net.account(src), req.mid) return { mail = m } end,\
del = function(src, req)\
load(function(t) local i, addr = find(t, net.account(src), req.mid) table.remove(t.boxes[addr], i) end)\
end,\
mine = function(src)\
return { addrs = addrs(norm(db.load(DB)), net.account(src)), domains = DOMAINS, free = FREE, price = PRICE }\
end,\
register = function(src, req) register(net.account(src), tostring(req.addr):lower()) end,\
drop = function(src, req) drop(net.account(src), req.addr) end,\
owner = function(_, req)\
local o = owner(norm(db.load(DB)), req.addr)\
if not o then error(\"no such address: \" .. tostring(req.addr), 0) end\
return { account = o }\
end,\
}, function(src, data)\
if type(data) ~= \"table\" then return end\
if src == REG and data.re == \"mail-hosts\" and type(data.aliases) == \"table\" then\
hosts, known = {}, os.epoch(\"utc\")\
for name, x in pairs(data.aliases) do hosts[name] = (page.split(x.to)) end\
elseif type(data.re) == \"string\" and data.re:match(\"^relay%-%d+$\") then\
local n = tonumber(data.re:match(\"%d+$\"))\
load(function(t)\
for i, q in ipairs(t.out) do\
if q.n == n and q.host == src then\
if not data.err then table.remove(t.out, i) print(\"relayed \" .. q.msg.from .. \" -> \" .. q.to)\
elseif not data.err:match(\"^retry: \") then table.remove(t.out, i) bounce(t, q, data.err) end\
return\
end\
end\
end)\
elseif data.pogweb == \"get\" then\
local path, qs = tostring(data.path or \"/\"):match(\"^([^?]*)%??(.*)$\")\
local body = web(src, path, page.query(qs))\
s:send(src, { pogweb = \"page\", path = data.path, status = body and 200 or 404, body = body or \"# Not found\" })\
elseif src == BANK and data.bank == \"paid\" and data.to == s.name and type(data.id) == \"number\" and type(data.amount) == \"number\" then\
paid(data)\
end\
end) end\
local function relay()\
while true do\
local now = os.epoch(\"utc\")\
if want and now - asked > 10000 or now - asked > 300000 then\
s:send(REG, { op = \"aliases\", id = \"mail-hosts\" })\
asked, want = now, false\
end\
local due = false\
for _, q in ipairs(norm(db.load(DB)).out) do due = due or q.next <= now end\
local sends = {}\
if due then load(function(t)\
for i = #t.out, 1, -1 do\
local q = t.out[i]\
local _, d = split(q.to)\
local host = d and hosts[d] or not d and HOME\
if q.next > now then\
elseif now - q.since > DAY then table.remove(t.out, i) bounce(t, q, \"no answer from \" .. tostring(host) .. \" for a day\")\
elseif not host and known > q.since then table.remove(t.out, i) bounce(t, q, \"no such domain: \" .. d)\
elseif not host then want = true\
else\
q.host, q.tries = host, (q.tries or 0) + 1\
q.next = now + math.min(600000, 5000 * 2 ^ q.tries)\
sends[#sends + 1] = { host, { op = \"relay\", id = \"relay-\" .. q.n, to = q.to, msg = q.msg } }\
end\
end\
end) end\
for _, x in ipairs(sends) do s:send(x[1], x[2]) end\
sleep(2)\
end\
end\
parallel.waitForAny(serve, relay)\
",
["pogfilesd.lua"] = "local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local DAY, META = 86400000, \"/pog/files.db\"\
local PLANS = settings.get(\"pog.files.plans\", {\
{ id = \"free\", name = \"Free\", quota = 64 * 1024, price = 0 },\
{ id = \"plus\", name = \"Plus\", quota = 192 * 1024, price = 2, days = 30 },\
{ id = \"pro\", name = \"Pro\", quota = 384 * 1024, price = 5, days = 30 },\
})\
local s = assert(require(\"pog.client\").connect({ host = \"files\" }))\
local BANK = net.service(\"bank\")\
print(\"files up as \" .. s.name)\
local function store(src, f) return db.update(\"/pog/files/\" .. net.account(src) .. \".db\", f) end\
local function okName(n) return type(n) == \"string\" and #n <= 64 and n:match(\"^[%w%-_%.]+$\") ~= nil end\
local function used(t) local n = 0 for _, v in pairs(t) do n = n + #textutils.serialize(v) end return n end\
local function plan(id) for _, p in ipairs(PLANS) do if p.id == id then return p end end end\
local function current(acct)\
local m = (db.load(META).accts or {})[acct]\
local p = m and m.expires > os.epoch(\"utc\") and plan(m.plan)\
if p then return p, m.expires end\
return PLANS[1]\
end\
local function paid(m)\
local refund = db.update(META, function(t)\
if m.id <= (t.lastPaid or 0) then return end\
t.lastPaid = m.id\
local p = plan(tostring(m.memo):match(\"^plan:([%w%-_]+)$\"))\
if not p or not p.days or m.amount ~= p.price then return m.amount end\
t.accts = t.accts or {}\
local old, now = t.accts[m.from], os.epoch(\"utc\")\
local from = old and old.plan == p.id and old.expires > now and old.expires or now\
t.accts[m.from] = { plan = p.id, expires = from + p.days * DAY }\
print((\"%s bought %s until %s\"):format(m.from, p.id, os.date(\"%Y-%m-%d\", math.floor(t.accts[m.from].expires / 1000))))\
end)\
if refund then\
print(\"refunding \" .. refund .. \" to \" .. m.from)\
s:send(BANK, { op = \"pay\", id = \"files-r\" .. m.id, to = m.from, amount = refund, memo = \"files refund #\" .. m.id })\
end\
end\
require(\"pog.rpc\").serve(s, {\
put = function(src, req)\
if not okName(req.name) or type(req.data) ~= \"table\" then error(\"bad file name (letters, digits, - _ . only)\", 0) end\
local quota = current(net.account(src)).quota\
return store(src, function(t)\
local old = t[req.name]\
local grow = #textutils.serialize(req.data) - (old and #textutils.serialize(old) or 0)\
if grow > 0 and grow + 8 * 1024 > fs.getFreeSpace(\"/pog\") then error(\"the file server is full\", 0) end\
t[req.name] = req.data\
if grow > 0 and used(t) > quota then t[req.name] = old error(\"over your \" .. math.floor(quota / 1024) .. \" KB quota\", 0) end\
return { used = used(t), quota = quota }\
end)\
end,\
get = function(src, req)\
return store(src, function(t) if not t[req.name] then error(\"no such file\", 0) end return { data = t[req.name] } end)\
end,\
list = function(src)\
local p, expires = current(net.account(src))\
return store(src, function(t)\
local out = {} for name, v in pairs(t) do out[#out + 1] = { name = name, size = #textutils.serialize(v) } end\
table.sort(out, function(a, b) return a.name < b.name end)\
return { files = out, used = used(t), quota = p.quota, plan = p.id, expires = expires }\
end)\
end,\
del = function(src, req) return store(src, function(t) t[req.name] = nil end) end,\
plans = function(src)\
local p, expires = current(net.account(src))\
return { plans = PLANS, current = p.id, expires = expires }\
end,\
}, function(src, data)\
if src == BANK and type(data) == \"table\" and data.bank == \"paid\" and data.to == s.name and type(data.id) == \"number\"\
and type(data.amount) == \"number\" then\
paid(data)\
end\
end)\
",
["pogsearchd.lua"] = "local net = require(\"pog.net\")\
local page = require(\"pog.page\")\
local db = require(\"pog.db\")\
local DB = \"/pog/search.db\"\
local MAX, PER_HOST, WORDS = 200, 30, 60\
local EVERY, WAIT, STALE, FAILS = 3, 5, 3600 * 1000, 3\
local LEN = settings.get(\"pog.season.days\", 8)\
local cmd, n, d = ...\
if cmd == \"season\" and tonumber(n) and tonumber(n) >= 1 and tonumber(n) <= 12 then\
settings.set(\"pog.season.offset\", ((n - 1) * LEN + (tonumber(d) or 1) - 1 - (os.day() - 1)) % (12 * LEN))\
settings.save()\
return print(\"season set: the home page shows it from now on\")\
elseif cmd then return print(\"usage: pogsearchd [season <1-12, 1 = Early Spring> [day]]\") end\
local function world()\
local days = os.day() - 1 + settings.get(\"pog.season.offset\", 0)\
local sub, t = math.floor(days / LEN) % 12, os.time()\
local season = ({ \"Spring\", \"Summer\", \"Autumn\", \"Winter\" })[math.floor(sub / 3) + 1]\
return (\"%s %s %s, day %d of %d\"):format(({ \"\\5\", \"\\15\", \"\\6\", \"*\" })[math.floor(sub / 3) + 1], ({ \"Early\", \"Mid\", \"Late\" })[sub % 3 + 1],\
season, days % LEN + 1, LEN), (\"Day %d, %02d:%02d%s\"):format(os.day(), math.floor(t), math.floor(t % 1 * 60), (t < 6 or t >= 18) and \" (night)\" or \"\")\
end\
local s = assert(require(\"pog.client\").connect({ host = \"search\" }))\
local idx = db.load(DB)\
idx.pages, idx.queue, idx.banned = idx.pages or {}, idx.queue or {}, idx.banned or {}\
local pages, queue, banned = idx.pages, idx.queue, idx.banned\
local dirty, saveAt, nextCrawl, nextSeed, pending = false, 0, 0, 0, nil\
local REG, SITES = net.service(\"registry\"), net.service(\"sites\")\
print(\"search up as \" .. s.name)\
local function canon(address)\
local host, path = page.split(address)\
if not host then return nil end\
return path == \"/\" and host or host .. path, host, path\
end\
local function clean(t) return (tostring(t):gsub(\"[%[%]%(%)\\n~|]\", \" \"):gsub(\"%s+\", \" \"):match(\"^ ?(.-) ?$\")) end\
local function hostOf(a)\
return a:sub(1, #SITES + 1) == SITES .. \"/\" and a:match(\"^[^/]+/[^/]+\") or a:match(\"^[^/]+\")\
end\
local function count(host)\
local n = 0\
for a in pairs(pages) do if hostOf(a) == host then n = n + 1 end end\
for _, a in ipairs(queue) do if hostOf(a) == host then n = n + 1 end end\
return n\
end\
local function queued(a) for _, q in ipairs(queue) do if q == a then return true end end end\
local function size() local n = 0 for _ in pairs(pages) do n = n + 1 end return n + #queue end\
local function want(address, first)\
local a, host = canon(address)\
if not a then return false, \"not a pognet address\" end\
if host == s.name then return false, \"that's me\" end\
if not host:find(\".\", 1, true) then return false, \"use the full address, not an alias\" end\
if banned[host] then return false, \"that site is not searched\" end\
if pages[a] or queued(a) then return true end\
if size() >= MAX then return false, \"the index is full\" end\
if count(host) >= PER_HOST then return false, \"too many pages from \" .. host end\
table.insert(queue, first and 1 or #queue + 1, a)\
dirty = true\
return true\
end\
local function index(a, host, body)\
local title = body:match(\"^#+%s*([^\\n]+)\") or body:match(\"\\n#+%s*([^\\n]+)\") or a\
for label, target in body:gmatch(\"%[([^%]]*)%]%(([^%)]*)%)\") do\
if not label:match(\"^!?%?\") and not target:find(\"?\", 1, true) and not target:match(\"^pay:\") then\
want(page.resolve(host, target))\
end\
end\
local text = (\"\\n\" .. body):gsub(\"%[!?%??([^%]]*)%]%([^%)]*%)\", \"%1\"):gsub(\"\\n[#>%*%-]+%s*\", \"\\n\"):sub(2)\
local seen, words = {}, {}\
for w in text:lower():gmatch(\"%w+\") do\
if #w >= 2 and #w <= 20 then\
if not seen[w] then words[#words + 1] = w seen[w] = 0 end\
seen[w] = seen[w] + 1\
end\
end\
table.sort(words, function(x, y) return seen[x] > seen[y] or seen[x] == seen[y] and x < y end)\
local keep = {}\
for i = 1, math.min(WORDS, #words) do keep[words[i]] = seen[words[i]] end\
local snip = clean(text:sub(1, 400)):sub(1, 100)\
pages[a] = { title = clean(title):sub(1, 40), snip = snip, words = keep, at = os.epoch(\"utc\"), fails = 0 }\
dirty = true\
end\
local function drop(a) pages[a] = nil dirty = true end\
local function failed(a, gone)\
local p = pages[a]\
if gone or not p then return drop(a) end\
p.fails, p.at = p.fails + 1, os.epoch(\"utc\")\
if p.fails >= FAILS then drop(a) end\
dirty = true\
end\
local function seed()\
for _, svc in ipairs({ \"sites\", \"apps\", \"market\", \"chat\" }) do\
local a = canon(net.service(svc))\
if a and not queued(a) then queue[#queue + 1] = a end\
end\
s:send(REG, { op = \"aliases\", id = \"seed\" })\
end\
local function crawl()\
local a = table.remove(queue, 1)\
if a then dirty = true else\
local now, old = os.epoch(\"utc\"), nil\
for k, p in pairs(pages) do if now - p.at > STALE and (not old or p.at < pages[old].at) then old = k end end\
a = old\
end\
if not a then return end\
local _, host, path = canon(a)\
if not host or banned[host] then return end\
s:send(host, { pogweb = \"get\", path = path })\
pending = { a = a, host = host, path = path, deadline = os.clock() + WAIT }\
end\
local function find(q)\
local terms = {}\
for w in q:lower():gmatch(\"%w+\") do terms[#terms + 1] = w end\
local hits = {}\
for a, p in pairs(pages) do\
local score, title = 0, p.title:lower()\
for _, w in ipairs(terms) do\
score = score + (p.words[w] or 0) + (title:find(w, 1, true) and 5 or 0) + (a:find(w, 1, true) and 3 or 0)\
end\
if score > 0 then hits[#hits + 1] = { a = a, p = p, score = score } end\
end\
table.sort(hits, function(x, y) return x.score > y.score or x.score == y.score and x.a < y.a end)\
return hits, terms\
end\
local function home()\
local sites = {}\
for a in pairs(pages) do sites[hostOf(a)] = true end\
local n = 0 for _ in pairs(sites) do n = n + 1 end\
local np = 0 for _ in pairs(pages) do np = np + 1 end\
local season, clock = world()\
local go = {}\
for _, x in ipairs({ \"apps\", \"market\", \"chat\", \"sites\" }) do go[#go + 1] = (\"[!%s](%s)\"):format(x:sub(1, 1):upper() .. x:sub(2), net.service(x)) end\
return table.concat({ \"# PogSearch\", \"> \" .. season, \"> \" .. clock, \"\", \"[!?  Search pognet  ](/find?q=)\", \"\",\
\"## Explore\", table.concat(go, \" \"), \"\", \"---\",\
(\"~%d pages from %d sites.%s~ [?Add your site](/add?site=)\"):format(np, n, np == 0 and \" Nothing yet: add a site!\" or \"\") }, \"\\n\")\
end\
local function serve(src, path, q)\
local owner = net.account(src) == net.account(s.name)\
if path == \"/\" then return 200, home()\
elseif path == \"/find\" then\
local hits, terms = find(q.q or \"\")\
if #terms == 0 then return 200, home() end\
local out = { \"# PogSearch\", (\"[!?Search again](/find?q=)  ~%d results for %s~\"):format(#hits, clean(q.q)), \"---\" }\
for i = 1, math.min(10, #hits) do\
local h = hits[i]\
out[#out + 1] = (\"[%s](%s)\"):format(h.p.title ~= \"\" and h.p.title or h.a, h.a)\
out[#out + 1] = h.p.snip\
out[#out + 1] = \"~\" .. h.a .. \"~\"\
out[#out + 1] = \"\"\
end\
if #hits == 0 then out[#out + 1] = \"Nothing found. [?Add a site](/add?site=)\" end\
return 200, table.concat(out, \"\\n\")\
elseif path == \"/add\" then\
local _, host = canon(q.site or \"\")\
if owner and host then banned[host] = nil end\
local ok, why = want(q.site or \"\", true)\
return 200, ok and (\"# Thanks\\n> %s will be in PogSearch in a minute or two.\\n\\n[!Back](/)\"):format(clean(q.site))\
or (\"# Can't add that\\n> %s: %s\\n\\n[!Back](/)\"):format(clean(q.site or \"\"), why)\
elseif path == \"/forget\" and owner then\
local _, host = canon(q.site or \"\")\
if not host then return 200, \"# Not a pognet address\\n[Back](/)\" end\
banned[host] = true\
for a in pairs(pages) do if hostOf(a) == host then pages[a] = nil end end\
for i = #queue, 1, -1 do if hostOf(queue[i]) == host then table.remove(queue, i) end end\
dirty = true\
print(\"forgot \" .. host)\
return 200, \"# Forgotten\\n\" .. host .. \" is out of PogSearch.\\n[Back](/)\"\
end\
return 404, \"No such page.\"\
end\
while true do\
local src, data, kind = s:receive(1)\
if src and type(data) == \"table\" then\
local p = pending\
if data.pogweb == \"get\" then\
local path, qs = tostring(data.path or \"/\"):match(\"^([^?]*)%??(.*)$\")\
local status, body = serve(src, path, page.query(qs))\
s:send(src, { pogweb = \"page\", path = data.path, status = status, body = body })\
elseif p and src == p.host and data.pogweb == \"page\" and data.path == p.path then\
if data.status == 200 and type(data.body) == \"string\" then index(p.a, p.host, data.body)\
else failed(p.a, data.status == 404) end\
pending = nil\
elseif src == REG and type(data.aliases) == \"table\" then\
for _, x in pairs(data.aliases) do if type(x) == \"table\" then want(tostring(x.to)) end end\
elseif p and kind == \"err\" and data.dst == p.host then\
failed(p.a)\
pending = nil\
end\
end\
local now = os.clock()\
if pending and now > pending.deadline then failed(pending.a) pending = nil end\
if now >= nextSeed then nextSeed = now + 600 seed() end\
if not pending and now >= nextCrawl then nextCrawl = now + EVERY crawl() end\
if dirty and now >= saveAt then db.save(DB, idx) dirty, saveAt = false, now + 60 end\
end\
",
["pogappsd.lua"] = "local net = require(\"pog.net\")\
local sha = require(\"pog.sha256\")\
local db = require(\"pog.db\")\
local DB, DIR = \"/pog/apps.db\", \"/pog/apps/\"\
local APP_MAX, OFFICIAL_MAX, STORE_MAX, PER = 32 * 1024, 200 * 1024, 700 * 1024, 5\
local cmd, a = ...\
if cmd == \"remove\" and a then\
db.update(DB, function(t) t.apps = t.apps or {} t.apps[a] = nil end)\
fs.delete(DIR .. a .. \".db\")\
return print(\"removed \" .. a)\
elseif cmd then return print(\"usage: pogappsd [remove <app>]\") end\
local s = assert(require(\"pog.client\").connect({ host = \"apps\" }))\
local DC = net.account(s.name)\
print(\"apps up as \" .. s.name)\
local function official(name) return name == \"pognet\" or name:sub(1, 7) == \"pognet-\" end\
local function okPath(p) return type(p) == \"string\" and #p <= 64 and p:match(\"^[%w_%-][%w_%-%./]*$\") ~= nil and not p:find(\"..\", 1, true) end\
local function apps(f) return db.update(DB, function(t) t.apps = t.apps or {} return f(t.apps) end) end\
local function get(name) return (db.load(DB).apps or {})[tostring(name)] or error(\"no app called \" .. tostring(name), 0) end\
local function clean(t) return (tostring(t):gsub(\"[%[%]%(%)\\n~|]\", \" \")) end\
local function store(acct, req, gh)\
local name = req.pkg\
if not net.label(name) then error(\"app names are one word: lowercase letters, digits or -\", 0) end\
if official(name) and acct ~= DC then error(\"pognet* names are for pognet's own programs\", 0) end\
if type(req.files) ~= \"table\" or next(req.files) == nil then error(\"no files\", 0) end\
local sums, size = {}, 0\
for p, data in pairs(req.files) do\
if not okPath(p) or type(data) ~= \"string\" then error(\"bad file name \" .. tostring(p), 0) end\
sums[p], size = sha.digest(data), size + #data\
end\
if not official(name) and not req.files[name .. \".lua\"] then error(\"an app needs \" .. name .. \".lua: that's what runs\", 0) end\
if size > ((official(name) or acct == DC) and OFFICIAL_MAX or APP_MAX) then error((\"too big: %d KB\"):format(math.floor(size / 1024)), 0) end\
return apps(function(t)\
local old, mine, total = t[name], 0, size\
if old and old.owner ~= acct and acct ~= DC then error(name .. \" belongs to \" .. old.owner, 0) end\
for n, x in pairs(t) do\
if n ~= name then total = total + x.size end\
if x.owner == acct and n ~= name then mine = mine + 1 end\
end\
if total > STORE_MAX then error(\"the app store is full\", 0) end\
if mine >= PER and acct ~= DC then error(\"you already have \" .. PER .. \" apps\", 0) end\
local same = old ~= nil\
for p, sum in pairs(sums) do same = same and old.files[p] == sum end\
for p in pairs(old and old.files or {}) do same = same and sums[p] ~= nil end\
db.save(DIR .. name .. \".db\", req.files)\
t[name] = { owner = old and old.owner or acct, desc = clean(req.desc ~= \"\" and req.desc or old and old.desc or \"\"):sub(1, 80), files = sums,\
size = size, version = (old and old.version or 0) + (same and 0 or 1), at = os.epoch(\"utc\"), downloads = old and old.downloads or 0, gh = gh }\
print((\"published %s v%d (%s)\"):format(name, t[name].version, acct))\
return { version = t[name].version }\
end)\
end\
local function publish(src, req) return store(net.account(src), req) end\
local REPO = settings.get(\"pog.apps.github\", \"ANRKJosh/cc-PogOS\")\
local seen\
local function fetch(url, headers)\
local h, err = http.get(url, headers)\
if not h then error(url .. \": \" .. tostring(err), 0) end\
local d = h.readAll()\
h.close()\
return d\
end\
local function fromApi()\
local commit = fetch(\"https://api.github.com/repos/\" .. REPO .. \"/commits/HEAD\", { Accept = \"application/vnd.github.sha\" })\
commit = commit:match(\"^%s*(%x+)%s*$\") or error(\"odd answer for the latest commit: \" .. commit:sub(1, 40), 0)\
if commit == seen then return end\
local tree = textutils.unserializeJSON(fetch(\"https://api.github.com/repos/\" .. REPO .. \"/git/trees/\" .. commit .. \"?recursive=1\"))\
if type(tree) ~= \"table\" or type(tree.tree) ~= \"table\" or tree.truncated then error(\"can't read the repo's file list\", 0) end\
local list = {}\
for _, e in ipairs(tree.tree) do\
if e.type == \"blob\" then list[#list + 1] = { path = tostring(e.path), id = e.sha, url = \"https://raw.githubusercontent.com/\" .. REPO .. \"/\" .. commit .. \"/\" .. tostring(e.path) } end\
end\
return commit, list\
end\
local B64 = \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\"\
local function hex(b64)\
local bits, out = {}, {}\
for c in b64:gmatch(\"[%w%+/]\") do local n = B64:find(c, 1, true) - 1 for i = 5, 0, -1 do bits[#bits + 1] = math.floor(n / 2 ^ i) % 2 end end\
for i = 1, #bits - 3, 4 do out[#out + 1] = (\"%x\"):format(bits[i] * 8 + bits[i + 1] * 4 + bits[i + 2] * 2 + bits[i + 3]) end\
return table.concat(out)\
end\
local gitWarned\
local function fromCdn()\
local ok, refs = pcall(fetch, \"https://github.com/\" .. REPO .. \".git/info/refs?service=git-upload-pack\")\
local at = ok and refs:match(\"(\" .. (\"%x\"):rep(40) .. \") HEAD\")\
if not at and not gitWarned then print(\"github: no latest commit from github.com (\" .. tostring(ok and \"odd answer\" or refs) .. \"): jsDelivr's main may be hours old\") gitWarned = true end\
if at and at == seen then return end\
local ver = \"@\" .. (at or \"main\")\
local body = fetch(\"https://data.jsdelivr.com/v1/packages/gh/\" .. REPO .. ver .. \"?structure=flat\")\
local t = textutils.unserializeJSON(body)\
if type(t) ~= \"table\" or type(t.files) ~= \"table\" then error(\"can't read jsDelivr's copy of the repo\", 0) end\
local mark = at or sha.digest(body)\
if mark == seen then return end\
local list = {}\
for _, f in ipairs(t.files) do\
local p = tostring(f.name):sub(2)\
list[#list + 1] = { path = p, id = hex(tostring(f.hash)), url = \"https://cdn.jsdelivr.net/gh/\" .. REPO .. ver .. \"/\" .. p }\
end\
return mark, list\
end\
local function fromRaw()\
local body = fetch(\"https://raw.githubusercontent.com/\" .. REPO .. \"/main/apps.txt\")\
local commit = body:match(\"^commit (%x+)\") or error(\"apps.txt has no commit line\", 0)\
if commit == seen then return end\
local list = {}\
for id, p in body:gmatch(\"blob (%x+)\\t([^\\n]+)\") do\
list[#list + 1] = { path = p, id = id, url = \"https://raw.githubusercontent.com/\" .. REPO .. \"/\" .. commit .. \"/\" .. p }\
end\
return commit, list\
end\
local warned, rawWarned\
local function github()\
local ok, mark, list = pcall(fromApi)\
if not ok then\
if not warned then print(\"github: \" .. tostring(mark) .. \": using the repo's apps.txt\") warned = true end\
ok, mark, list = pcall(fromRaw)\
if not ok then\
if not rawWarned then print(\"github: no apps.txt (\" .. tostring(mark) .. \"): using jsDelivr's copy\") rawWarned = true end\
mark, list = fromCdn()\
end\
end\
if not mark then return end\
local found = {}\
for _, e in ipairs(list) do\
local rest = e.path:match(\"^apps/(.+)$\")\
local name, p = rest and rest:match(\"^([^/]+)%.lua$\")\
if name then p = name .. \".lua\" elseif rest then name, p = rest:match(\"^([^/]+)/(.+)$\") end\
if name and net.label(name) and not official(name) and okPath(p) then\
found[name] = found[name] or { ids = {}, urls = {} }\
found[name].ids[p], found[name].urls[p] = e.id, e.url\
end\
end\
local cur = db.load(DB).apps or {}\
for name, f in pairs(found) do\
local x, same = cur[name], cur[name] and cur[name].gh and true\
for p, id in pairs(f.ids) do same = same and x.gh[p] == id end\
for p in pairs(x and x.gh or {}) do same = same and f.ids[p] ~= nil end\
if x and x.owner ~= DC then print(\"github: skipped \" .. name .. \", \" .. x.owner .. \" has that name\")\
elseif not same then\
local files = {}\
for p, url in pairs(f.urls) do files[p] = fetch(url) end\
local ok, err = pcall(store, DC, { pkg = name, files = files,\
desc = (files[name .. \".lua\"] or \"\"):match(\"^%-%-%s*([^\\n]*)\") or \"from github.com/\" .. REPO }, f.ids)\
print(ok and \"github: \" .. name .. \" updated\" or \"github: \" .. name .. \": \" .. err)\
end\
end\
for name, x in pairs(cur) do\
if x.gh and not found[name] then\
apps(function(t) t[name] = nil end)\
fs.delete(DIR .. name .. \".db\")\
print(\"github: removed \" .. name)\
end\
end\
local n = 0 for _ in pairs(found) do n = n + 1 end\
print((\"github: %s at %s, %d apps\"):format(REPO, mark:sub(1, 7), n))\
seen = mark\
end\
local function page(path, q)\
if path == \"/\" then\
local names = {}\
for k in pairs(db.load(DB).apps or {}) do names[#names + 1] = k end\
table.sort(names)\
local out = { \"# PogApps\", \"> Install from any computer: pogget install <app>\", \"> Publish yours: pogget publish\", \"\",\
\"| App | Version | By | About |\", \"|---|---|---|---|\" }\
for _, n in ipairs(names) do\
local x = get(n)\
out[#out + 1] = (\"| [%s](/app?n=%s) | v%d | %s | %s |\"):format(n, n, x.version, x.owner, x.desc)\
end\
if #names == 0 then out[#out + 1] = \"~No apps yet.~\" end\
return 200, table.concat(out, \"\\n\")\
elseif path == \"/app\" and q.n then\
local ok, x = pcall(get, q.n)\
if not ok then return 404, \"No app called \" .. clean(q.n) end\
local files = {}\
for p in pairs(x.files) do files[#files + 1] = p end\
table.sort(files)\
return 200, (\"# %s\\n%s\\n\\n| Version | v%d by %s |\\n| Downloads | %d |\\n| Size | %.1f KB |\\n| Files | %s |\\n\\n> Install: pogget install %s\\n\\n[!All apps](/)\")\
:format(q.n, x.desc, x.version, x.owner, x.downloads, x.size / 1024, table.concat(files, \", \"), q.n)\
end\
return 404, \"No such page.\"\
end\
local function serve() require(\"pog.rpc\").serve(s, {\
list = function()\
local out = {}\
for n, x in pairs(db.load(DB).apps or {}) do out[n] = { owner = x.owner, desc = x.desc, version = x.version, downloads = x.downloads, size = x.size } end\
return { apps = out }\
end,\
manifest = function(_, req) local x = get(req.pkg) return { version = x.version, files = x.files, owner = x.owner, desc = x.desc } end,\
files = function(_, req)\
get(req.pkg)\
local all, out = db.load(DIR .. req.pkg .. \".db\"), {}\
for _, p in ipairs(type(req.paths) == \"table\" and req.paths or {}) do out[p] = all[p] end\
if req.install then apps(function(t) t[req.pkg].downloads = t[req.pkg].downloads + 1 end) end\
return { files = out }\
end,\
publish = publish,\
remove = function(src, req)\
local x = get(req.pkg)\
if x.owner ~= net.account(src) and net.account(src) ~= DC then error(\"that app isn't yours\", 0) end\
apps(function(t) t[req.pkg] = nil end)\
fs.delete(DIR .. req.pkg .. \".db\")\
print(\"removed \" .. req.pkg)\
end,\
}, function(src, data)\
if type(data) == \"table\" and data.pogweb == \"get\" then\
local path, qs = tostring(data.path or \"/\"):match(\"^([^?]*)%??(.*)$\")\
local status, body = page(path, require(\"pog.page\").query(qs))\
s:send(src, { pogweb = \"page\", path = data.path, status = status, body = body })\
end\
end) end\
if REPO == \"\" or not http then return serve() end\
parallel.waitForAny(serve, function()\
while true do\
local ok, err = pcall(github)\
if not ok then print(\"github: \" .. tostring(err) .. \", trying again in 2 minutes\") end\
sleep(ok and 900 or 120)\
end\
end)\
",
["pogsitesd.lua"] = "local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local page = require(\"pog.page\")\
local QUOTA, SITES = 32 * 1024, 30\
local s = assert(require(\"pog.client\").connect({ host = \"sites\" }))\
print(\"sites up as \" .. s.name)\
local function file(acct) return \"/pog/sites/\" .. acct .. \".db\" end\
local function okPath(p) return type(p) == \"string\" and #p <= 48 and p:match(\"^[%w_%-][%w_%-%./]*$\") ~= nil and not p:find(\"..\", 1, true) end\
local function used(t) local n = 0 for _, v in pairs(t) do n = n + #v end return n end\
local function serve(path)\
if path == \"/\" then\
local out = { \"# Hosted sites\", \"> Host yours here: pogsite push (uploads /srv/www).\", \"\" }\
for _, f in ipairs(fs.exists(\"/pog/sites\") and fs.list(\"/pog/sites\") or {}) do\
local acct = f:match(\"^(.+)%.db$\")\
if acct then out[#out + 1] = (\"* [%s](/%s)\"):format(acct, acct) end\
end\
if #out == 3 then out[4] = \"~No sites yet.~\" end\
return 200, table.concat(out, \"\\n\")\
end\
local acct, rest = path:match(\"^/([^/]+)/?(.*)$\")\
if not (acct and net.split(acct) and fs.exists(file(acct))) then return 404, \"No site here.\" end\
local site = db.load(file(acct))\
local body = site[rest ~= \"\" and rest or \"index.txt\"] or site[fs.combine(rest, \"index.txt\")]\
if not body then return 404, \"Page not found: /\" .. rest end\
return 200, (body:gsub(\"%]%(/\", \"](\" .. s.name .. \"/\" .. acct .. \"/\"))\
end\
require(\"pog.rpc\").serve(s, {\
put = function(src, req)\
local acct = net.account(src)\
if not okPath(req.path) or type(req.data) ~= \"string\" then error(\"bad page name (letters, digits, - _ . / only)\", 0) end\
if not fs.exists(file(acct)) and #(fs.exists(\"/pog/sites\") and fs.list(\"/pog/sites\") or {}) >= SITES then\
error(\"hosting is full\", 0)\
end\
return db.update(file(acct), function(t)\
local old = t[req.path]\
t[req.path] = req.data\
if used(t) > QUOTA then t[req.path] = old error(\"over your \" .. math.floor(QUOTA / 1024) .. \" KB\", 0) end\
return { used = used(t), quota = QUOTA }\
end)\
end,\
del = function(src, req) return db.update(file(net.account(src)), function(t) t[tostring(req.path)] = nil end) end,\
list = function(src)\
local t, out = db.load(file(net.account(src))), {}\
for p, v in pairs(t) do out[p] = #v end\
return { pages = out, used = used(t), quota = QUOTA }\
end,\
}, function(src, data)\
if type(data) == \"table\" and data.pogweb == \"get\" then\
local status, body = serve((tostring(data.path or \"/\"):match(\"^[^?]*\")))\
s:send(src, { pogweb = \"page\", path = data.path, status = status, body = body })\
end\
end)\
",
["pogmarketd.lua"] = "local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local page = require(\"pog.page\")\
local DB, DAY, OPEN, KEEP = \"/pog/market.db\", 24 * 3600 * 1000, 10, 7\
local s = assert(require(\"pog.client\").connect({ host = \"market\" }))\
local BANK, MAIL, DC = net.service(\"bank\"), net.service(\"mail\"), net.account(s.name)\
print(\"market up as \" .. s.name)\
local function market(f) return db.update(DB, function(t) t.items, t.n = t.items or {}, t.n or 0 return f(t) end) end\
local function clean(x, n) return (tostring(x or \"\"):gsub(\"[%[%]%(%)|~\\n]\", \" \"):match(\"^%s*(.-)%s*$\"):sub(1, n or 60)) end\
local function whole(n) n = tonumber(n) return n and n >= 1 and n <= 1e9 and n == math.floor(n) and n or nil end\
local mails = 0\
local function mail(to, subject, body)\
mails = mails + 1\
s:send(MAIL, { op = \"send\", id = \"mkt-\" .. mails, to = to, subject = subject, body = body })\
end\
local function settle(t)\
local now = os.epoch(\"utc\")\
for id, it in pairs(t.items) do\
if it.state == \"open\" and now >= it.ends then\
if it.kind == \"auction\" and it.bidder then\
it.state = \"won\"\
mail(it.bidder, \"You won: \" .. it.title, (\"Pay %d pog on %s/item?id=%d within a day.\"):format(it.bid, s.name, id))\
mail(it.seller, \"Auction ended: \" .. it.title, (\"%s won at %d pog. You'll be mailed when they pay.\"):format(it.bidder, it.bid))\
else it.state = \"expired\" end\
it.closed = now\
elseif it.state == \"won\" and now >= it.ends + DAY then\
it.state, it.closed = \"unpaid\", now\
mail(it.seller, \"Not paid: \" .. it.title, it.bidder .. \" didn't pay in time. List it again if you like.\")\
elseif it.closed and now >= it.closed + KEEP * DAY then t.items[id] = nil end\
end\
end\
local function price(it) return it.kind == \"auction\" and (it.bid or it.start) or it.price end\
local function line(id, it, extra)\
return (\"| [%s](/item?id=%d) | %s %d pog | %s |%s\"):format(it.title, id, it.kind == \"auction\" and (it.bid and \"bid\" or \"from\") or \"for\",\
price(it), it.seller, extra or \"\")\
end\
local HEAD = \"| Item | Price | Seller |\\n|---|---|---|\"\
local function list(src, kind, l)\
local acct = net.account(src)\
local f = {}\
for x in (tostring(l or \"\") .. \"|\"):gmatch(\"([^|]*)|\") do f[#f + 1] = x end\
local title, p = clean(f[1], 40), whole(f[2])\
local hours = kind == \"auction\" and whole(f[3])\
local text = clean(table.concat(f, \" \", kind == \"auction\" and 4 or 3), 300)\
if title == \"\" or not p or kind == \"auction\" and not (hours and hours <= 168) then\
return (\"# Can't list that\\n> Type: title | %s\\n\\n[!Back](/)\"):format(kind == \"auction\" and \"start price | hours (up to 168) | details\" or \"price | details\")\
end\
return market(function(t)\
settle(t)\
local n = 0\
for _, it in pairs(t.items) do if it.seller == acct and it.state == \"open\" then n = n + 1 end end\
if n >= OPEN then return \"# Too many listings\\n> You have \" .. OPEN .. \" open. Close one first.\\n\\n[!Your listings](/mine)\" end\
t.n = t.n + 1\
local now = os.epoch(\"utc\")\
t.items[t.n] = { kind = kind, seller = acct, title = title, text = text, at = now, state = \"open\",\
price = kind == \"sell\" and p or nil, start = kind == \"auction\" and p or nil,\
ends = now + (kind == \"auction\" and hours * 3600 * 1000 or KEEP * DAY) }\
print((\"listed #%d %s by %s\"):format(t.n, title, acct))\
return (\"# Listed\\n> %s\\n\\n[!See it](/item?id=%d)\"):format(title, t.n)\
end)\
end\
local function item(src, id)\
local acct = net.account(src)\
return market(function(t)\
settle(t)\
local it = t.items[id]\
if not it then return \"# No such listing\\n[!Back](/)\" end\
local out = { \"# \" .. it.title, it.text ~= \"\" and \"> \" .. it.text or nil }\
out[#out + 1] = \"\"\
out[#out + 1] = (\"| %s | by %s |\"):format(it.kind == \"auction\" and \"Auction\" or \"For sale\", it.seller)\
out[#out + 1] = \"| State | \" .. it.state .. \" |\"\
if it.kind == \"auction\" then\
out[#out + 1] = it.bid and (\"| Top bid | %d by %s |\"):format(it.bid, it.bidder) or (\"| Starts at | %d, no bids yet |\"):format(it.start)\
if it.state == \"open\" then out[#out + 1] = (\"| Ends in | %.1f hours |\"):format((it.ends - os.epoch(\"utc\")) / 3600000) end\
else out[#out + 1] = (\"| Price | %d pog |\"):format(it.price) end\
out[#out + 1] = \"\"\
local act = {}\
if it.state == \"open\" and it.kind == \"sell\" and acct ~= it.seller then\
act[#act + 1] = (\"[!Buy for %d pog](pay:%s/%d/item %d)\"):format(it.price, s.name, it.price, id)\
elseif it.state == \"open\" and acct ~= it.seller then\
act[#act + 1] = (\"[!?Bid more than %d](/bid?id=%d&amount=)\"):format(it.bid or it.start - 1, id)\
elseif it.state == \"won\" and acct == it.bidder then\
act[#act + 1] = (\"[!Pay %d pog](pay:%s/%d/item %d)\"):format(it.bid, s.name, it.bid, id)\
end\
if (it.state == \"open\" or it.state == \"won\") and (acct == it.seller or acct == DC) then act[#act + 1] = (\"[!Close it](/close?id=%d)\"):format(id) end\
act[#act + 1] = \"[All listings](/)\"\
out[#out + 1] = table.concat(act, \" \")\
return table.concat(out, \"\\n\")\
end)\
end\
local function bid(src, id, amount)\
local acct = net.account(src)\
return market(function(t)\
settle(t)\
local it = t.items[id]\
if not (it and it.kind == \"auction\" and it.state == \"open\") then return \"# That auction isn't open\\n[!Back](/)\" end\
if acct == it.seller then return \"# You can't bid on your own auction\\n[!Back](/)\" end\
local min = it.bid and it.bid + 1 or it.start\
if not whole(amount) or amount < min then return (\"# Bid at least %d\\n[!Back](/item?id=%d)\"):format(min, id) end\
if it.bidder and it.bidder ~= acct then mail(it.bidder, \"Outbid: \" .. it.title, (\"%s bid %d on %s/item?id=%d\"):format(acct, amount, s.name, id)) end\
it.bid, it.bidder = amount, acct\
return (\"# You're the top bidder\\n> %d pog on %s. You pay only if you win.\\n\\n[!Back](/item?id=%d)\"):format(amount, it.title, id)\
end)\
end\
local function mine(src)\
local acct = net.account(src)\
return market(function(t)\
settle(t)\
local out = { \"# Your market\", \"| Item | Price | Seller | You | State |\", \"|---|---|---|---|---|\" }\
for id, it in pairs(t.items) do\
local you = it.seller == acct and \"selling\" or it.bidder == acct and \"bid\" or it.buyer == acct and \"bought\"\
if you then out[#out + 1] = line(id, it, (\" %s | %s |\"):format(you, it.state)) end\
end\
if #out == 3 then out[4] = \"~Nothing yet.~\" end\
out[#out + 1] = \"\"\
out[#out + 1] = \"[!All listings](/)\"\
return table.concat(out, \"\\n\")\
end)\
end\
local function home()\
return market(function(t)\
settle(t)\
local out = { \"# PogMarket\", \"[!?Sell](/sell?l=) ~title | price | details~\",\
\"[!?Auction](/auction?l=) ~title | start price | hours | details~\", \"[Your listings and bids](/mine)\", \"\", HEAD }\
local ids = {}\
for id, it in pairs(t.items) do if it.state == \"open\" then ids[#ids + 1] = id end end\
table.sort(ids, function(a, b) return a > b end)\
for _, id in ipairs(ids) do out[#out + 1] = line(id, t.items[id]) end\
if #ids == 0 then out[#out + 1] = \"~Nothing for sale yet.~\" end\
return table.concat(out, \"\\n\")\
end)\
end\
local function paid(m)\
local refund, sold = market(function(t)\
settle(t)\
if m.id <= (t.lastPaid or 0) then return end\
t.lastPaid = m.id\
local id = tonumber(tostring(m.memo):match(\"^item (%d+)$\"))\
local it = id and t.items[id]\
if not it then return m.amount end\
local ok = it.kind == \"sell\" and it.state == \"open\" and m.amount == it.price\
or it.state == \"won\" and m.from == it.bidder and m.amount == it.bid\
if not ok then return m.amount end\
it.state, it.buyer, it.closed = \"sold\", m.from, os.epoch(\"utc\")\
return nil, { id = id, it = it }\
end)\
if refund then\
print(\"refunding \" .. refund .. \" to \" .. m.from)\
s:send(BANK, { op = \"pay\", id = \"mkt-r\" .. m.id, to = m.from, amount = refund, memo = \"market refund #\" .. m.id })\
elseif sold then\
local it = sold.it\
print((\"sold #%d to %s for %d\"):format(sold.id, it.buyer, m.amount))\
s:send(BANK, { op = \"pay\", id = \"mkt-p\" .. m.id, to = it.seller, amount = m.amount, memo = \"sold: \" .. it.title })\
mail(it.seller, \"Sold: \" .. it.title, (\"%s paid %d pog, now in your bank. Mail them to hand it over.\"):format(it.buyer, m.amount))\
mail(it.buyer, \"Bought: \" .. it.title, (\"Paid %d pog to %s. Mail them to collect it.\"):format(m.amount, it.seller))\
end\
end\
local function serve(src, path, q)\
local id = tonumber(q.id)\
if path == \"/\" then return home()\
elseif path == \"/sell\" or path == \"/auction\" then return list(src, path == \"/sell\" and \"sell\" or \"auction\", q.l)\
elseif path == \"/item\" and id then return item(src, id)\
elseif path == \"/bid\" and id then return bid(src, id, whole(q.amount))\
elseif path == \"/mine\" then return mine(src)\
elseif path == \"/close\" and id then\
return market(function(t)\
local it, acct = t.items[id], net.account(src)\
if not (it and (it.state == \"open\" or it.state == \"won\") and (acct == it.seller or acct == DC)) then return \"# Can't close that\\n[Back](/)\" end\
it.state, it.closed = \"closed\", os.epoch(\"utc\")\
if it.bidder then mail(it.bidder, \"Closed: \" .. it.title, \"The seller closed it; nothing to pay.\") end\
return \"# Closed\\n\" .. it.title .. \"\\n[Back](/)\"\
end)\
end\
end\
while true do\
local src, data = s:receive(300)\
if not src then market(settle)\
elseif type(data) == \"table\" then\
if data.pogweb == \"get\" then\
local path, qs = tostring(data.path or \"/\"):match(\"^([^?]*)%??(.*)$\")\
local body = serve(src, path, page.query(qs))\
s:send(src, { pogweb = \"page\", path = data.path, status = body and 200 or 404, body = body or \"No such page.\" })\
elseif src == BANK and data.bank == \"paid\" and data.to == s.name and type(data.id) == \"number\" and whole(data.amount) then\
paid(data)\
end\
end\
end\
",
["pogchatd.lua"] = "local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local page = require(\"pog.page\")\
local DB, KEEP, IDLE, ROOMS, LEN = \"/pog/chat.db\", 50, 300, 30, 200\
local s = assert(require(\"pog.client\").connect({ host = \"chat\" }))\
local rooms = db.load(DB)\
local members, last = {}, {}\
local dirty, saveAt = false, 0\
print(\"chat up as \" .. s.name)\
local function clean(t) return (tostring(t or \"\"):gsub(\"[%[%]%(%)\\n\\r~|]\", \" \"):match(\"^%s*(.-)%s*$\"):sub(1, LEN)) end\
local function count(t) local n = 0 for _ in pairs(t) do n = n + 1 end return n end\
local function say(src, room, text)\
text = clean(text)\
if text == \"\" then return \"say something\" end\
if os.clock() - (last[src] or -1) < 1 then return \"slow down: one message a second\" end\
if not rooms[room] and count(rooms) >= ROOMS then return \"too many rooms: use an existing one\" end\
last[src] = os.clock()\
local m = { from = src, text = text, at = os.epoch(\"utc\") }\
rooms[room] = rooms[room] or {}\
table.insert(rooms[room], m)\
while #rooms[room] > KEEP do table.remove(rooms[room], 1) end\
dirty = true\
for who, seen in pairs(members[room] or {}) do\
if os.clock() - seen > IDLE then members[room][who] = nil\
else s:send(who, { chat = \"msg\", room = room, from = m.from, text = m.text, at = m.at }) end\
end\
end\
local function web(src, path, q)\
local room = q.room and q.room:lower()\
if path == \"/\" then\
local out = { \"# PogChat\", \"> Chat from any computer: pogchat [room]. Or here:\", \"\", \"[!?Open a room](/r?room=)\", \"\",\
\"| Room | Here | Messages |\", \"|---|---|---|\" }\
local names = {}\
for r in pairs(rooms) do names[#names + 1] = r end\
table.sort(names)\
for _, r in ipairs(names) do out[#out + 1] = (\"| [%s](/r?room=%s) | %d | %d |\"):format(r, r, count(members[r] or {}), #rooms[r]) end\
if #names == 0 then out[#out + 1] = \"~No rooms yet:~ [lobby](/r?room=lobby)\" end\
return table.concat(out, \"\\n\")\
end\
if not (room and net.label(room)) then return \"# Room names are one word: letters, digits or -\\n[Back](/)\" end\
local note = \"\"\
if path == \"/say\" then note = say(src, room, q.m) or \"\" end\
if path ~= \"/r\" and path ~= \"/say\" then return nil end\
local out = { \"# \" .. room, note ~= \"\" and \"> \" .. note or nil }\
local log = rooms[room] or {}\
for i = math.max(1, #log - 14), #log do out[#out + 1] = \"~\" .. log[i].from .. \":~ \" .. log[i].text end\
if #log == 0 then out[#out + 1] = \"~Nobody has said anything yet.~\" end\
out[#out + 1] = \"---\"\
out[#out + 1] = (\"[!?Say](/say?room=%s&m=) [!Refresh](/r?room=%s)  [All rooms](/)\"):format(room, room)\
return table.concat(out, \"\\n\")\
end\
while true do\
local src, data = s:receive(30)\
if src and type(data) == \"table\" then\
if data.pogweb == \"get\" then\
local path, qs = tostring(data.path or \"/\"):match(\"^([^?]*)%??(.*)$\")\
local body = web(src, path, page.query(qs))\
s:send(src, { pogweb = \"page\", path = data.path, status = body and 200 or 404, body = body or \"No such page.\" })\
elseif data.chat then\
local room = tostring(data.room or \"\"):lower()\
if not net.label(room) then s:send(src, { chat = \"err\", text = \"room names are one word: letters, digits or -\" })\
elseif data.chat == \"join\" then\
members[room] = members[room] or {}\
members[room][src] = os.clock()\
if not data.quiet then s:send(src, { chat = \"history\", room = room, log = rooms[room] or {} }) end\
elseif data.chat == \"leave\" then\
if members[room] then members[room][src] = nil end\
elseif data.chat == \"say\" then\
local why = say(src, room, data.text)\
if why then s:send(src, { chat = \"err\", room = room, text = why }) end\
end\
end\
end\
if dirty and os.clock() >= saveAt then db.save(DB, rooms) dirty, saveAt = false, os.clock() + 60 end\
end\
",
["pop.lua"] = "local sha = require(\"pog.sha256\")\
local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local ISP = settings.get(\"pog.isp\", \"pognet\")\
local PLANS = { basic = 5, fibre = 50, datacenter = 500 }\
local USERS, PEERS, SESSIONS, POLICY, REGDB = \"/pog/users.db\", \"/pog/peers.db\", \"/pog/sessions.db\", \"/pog/policy.db\", \"/pog/registry.db\"\
local DAY = 86400000\
local PERIOD = settings.get(\"pog.period\", 7) * DAY\
local function price(plan) return tonumber(settings.get(\"pog.price.\" .. plan, 0)) or 0 end\
local BANK = net.service(\"bank\")\
local REGISTRY = settings.get(\"pog.registry\", net.service(\"registry\"))\
local POPID, POPSECRET = tonumber(settings.get(\"pog.pop.id\", 1)) or 1, settings.get(\"pog.pop.secret\")\
local REVS = \"/pog/revs.db\"\
local REPL = { users = USERS, peers = PEERS, policy = POLICY, reg = REGDB }\
local HB, DEAD = 2, 6\
local ANNOUNCE, HOLD, MAXHOPS = 10, 30, 8\
local APPS = net.service(\"apps\")\
local UPDATE = settings.get(\"pog.autoupdate\", net.isp(APPS) == ISP and \"on\" or \"off\") ~= \"off\"\
local readDb, writeDb = db.load, db.save\
local cmd, a, b, c = ...\
if cmd then\
local users, peers, policy = readDb(USERS), readDb(PEERS), readDb(POLICY)\
policy.block = policy.block or {}\
if cmd == \"add\" and net.label(a) and b and PLANS[c or \"basic\"] then\
local old = users[a] or { paid = os.epoch(\"utc\") + PERIOD }\
users[a] = { key = net.userKey(a, b), plan = c or \"basic\", paid = old.paid }\
print(\"added \" .. net.name(\"\", a, ISP) .. \" on \" .. (c or \"basic\"))\
elseif cmd == \"credit\" and users[a] and tonumber(b) then\
users[a].paid = math.max(users[a].paid or 0, os.epoch(\"utc\")) + tonumber(b) * DAY\
print((\"%s paid for %.1f more days\"):format(a, (users[a].paid - os.epoch(\"utc\")) / DAY))\
elseif cmd == \"del\" and users[a] then\
users[a] = nil\
print(\"removed \" .. a)\
elseif cmd == \"peer\" and net.label(a) and a ~= ISP and b and (c == nil or c == \"transit\" or c == \"peer\") then\
peers[a] = { secret = b, mode = c or \"transit\" }\
print(\"peering (\" .. (c or \"transit\") .. \") with \" .. a .. \". They need: pop peer \" .. ISP .. \" <same secret>\")\
elseif cmd == \"unpeer\" and peers[a] then\
peers[a] = nil\
print(\"stopped peering with \" .. a)\
elseif cmd == \"block\" and net.label(a) and a ~= ISP then\
policy.block[a] = true\
print(\"blocked \" .. a)\
elseif cmd == \"unblock\" and policy.block[a] then\
policy.block[a] = nil\
print(\"unblocked \" .. a)\
elseif cmd == \"list\" then\
for name, u in pairs(users) do\
print(\"customer\", name, u.plan, (\"%.1f days paid\"):format(((u.paid or 0) - os.epoch(\"utc\")) / DAY))\
end\
for name, p in pairs(peers) do print(\"peer\", name, type(p) == \"table\" and p.mode or \"transit\") end\
for name in pairs(policy.block) do print(\"blocked\", name) end\
return\
else\
print(\"usage: pop [add <user> <password> [basic|fibre|datacenter] | del <user> | credit <user> <days> |\")\
print(\"  peer <isp> <secret> [transit|peer] | unpeer <isp> | block <isp> | unblock <isp> | list]\")\
return\
end\
writeDb(USERS, users)\
writeDb(PEERS, peers)\
writeDb(POLICY, policy)\
return\
end\
assert(net.label(ISP), \"pog.isp must be lowercase letters, digits or -\")\
local modems = { peripheral.find(\"modem\") }\
assert(#modems > 0, \"no modem attached\")\
for _, m in ipairs(modems) do m.open(net.UP) m.open(net.PEER) if POPSECRET then m.open(net.SIB) end end\
local boot = os.epoch(\"utc\") * 1000\
local warm = os.clock() + DEAD\
local sessions = readDb(SESSIONS)\
for name, s in pairs(sessions) do if s.rx then s.seq, s.loaded = boot, true else sessions[name] = nil end end\
local users, peers, blocked, dbMod = {}, {}, {}, nil\
local registered = readDb(REGDB)\
local links = {}\
local pending = {}\
local rate = {}\
local shown = {}\
local traffic = 0\
local SIBKEY = POPSECRET and sha.hmac(POPSECRET, ISP .. \":pops\")\
local sibs = {}\
local standby = {}\
local revs = readDb(REVS)\
local later = {}\
local upd, restartAt\
local function modified(path)\
local attr = fs.exists(path) and fs.attributes(path)\
return attr and attr.modified or 0\
end\
local function bumpRevs()\
local changed\
for k, path in pairs(REPL) do\
local mod, r = modified(path), revs[k]\
if not r or r.mod ~= mod then revs[k], changed = { rev = mod == 0 and 0 or os.epoch(\"utc\"), mod = mod }, true end\
end\
if changed then writeDb(REVS, revs) end\
end\
local function refresh()\
if POPSECRET then bumpRevs() end\
local mod = modified(USERS) .. \"/\" .. modified(PEERS) .. \"/\" .. modified(POLICY)\
if mod == dbMod then return end\
users, peers, blocked, dbMod = readDb(USERS), readDb(PEERS), readDb(POLICY).block or {}, mod\
for name, s in pairs(sessions) do if not users[s.user] then sessions[name] = nil end end\
for name in pairs(links) do if not peers[name] then links[name] = nil end end\
for name, p in pairs(peers) do\
local secret = type(p) == \"table\" and p.secret or p\
local l = links[name] or { seq = boot, heard = -math.huge, routes = {} }\
l.mode = type(p) == \"table\" and p.mode or \"transit\"\
l.out, l.inn = sha.hmac(secret, ISP .. \">\" .. name), sha.hmac(secret, name .. \">\" .. ISP)\
links[name] = l\
end\
end\
local function reply(side, p)\
if side then return peripheral.call(side, \"transmit\", net.DOWN, net.UP, p) end\
for _, m in ipairs(modems) do m.transmit(net.DOWN, net.UP, p) end\
end\
local function alive(x) return os.clock() - x.heard <= DEAD end\
local function live()\
local ids = { POPID }\
for id, x in pairs(sibs) do if alive(x) then ids[#ids + 1] = id end end\
table.sort(ids)\
return ids\
end\
local function border() return not POPSECRET or live()[1] == POPID end\
local function ownerOf(name) for id, x in pairs(sibs) do if alive(x) and x.owns[name] then return id end end end\
local function newer(since, id, since2, id2) return since > since2 or since == since2 and id < id2 end\
local function sib(msg)\
local p = net.packet(SIBKEY, \"data\", tostring(POPID), ISP, msg)\
for _, m in ipairs(modems) do m.transmit(net.SIB, net.SIB, p) end\
end\
local function share(name)\
local s = sessions[name]\
sib({ t = \"sess\", name = name, user = s.user, rx = s.rx, tx = s.tx, since = s.since or 0 })\
end\
local function adopt(name, b)\
sessions[name] = { user = b.user, rx = b.rx, tx = b.tx, seq = os.epoch(\"utc\") * 1000, since = os.epoch(\"utc\") }\
standby[name] = nil\
share(name)\
print(\"took over \" .. name .. \" from pop \" .. b.owner)\
end\
local function heartbeat()\
local owns, rv = {}, {}\
for name, s in pairs(sessions) do owns[name] = s.since or 0 end\
for k, r in pairs(revs) do rv[k] = r.rev end\
sib({ t = \"hb\", owns = owns, revs = rv })\
local n = 0\
for name, b in pairs(standby) do\
if not (sibs[b.owner] and alive(sibs[b.owner])) then adopt(name, b) n = n + 1 end\
end\
if n > 0 then writeDb(SESSIONS, sessions) end\
end\
local function best(dest)\
if blocked[dest] then return nil end\
local via, path\
for name, l in pairs(links) do\
local p = os.clock() - l.heard <= HOLD and l.routes[dest]\
if p and (not path or #p < #path or #p == #path and name < via) then via, path = name, p end\
end\
return via, path\
end\
local fail, onSelf\
local function forward(p)\
traffic = traffic + 1\
if p.dst == ISP then\
if p.k == \"ping\" then forward({ k = \"pong\", src = ISP, dst = p.src, body = p.body, ttl = MAXHOPS })\
elseif p.k == \"data\" then onSelf(p) end\
return\
end\
if net.isp(p.dst) == ISP then\
local d = sessions[p.dst]\
if d then return reply(d.side, net.seal(d.tx, p)) end\
local o = not p.sib and ownerOf(p.dst)\
if o then return sib({ t = \"fwd\", to = o, p = p }) end\
return fail(p, \"no such host\")\
end\
if not border() then\
if p.sib then return fail(p, \"unreachable\") end\
return sib({ t = \"fwd\", to = live()[1], p = p })\
end\
local via = best(net.isp(p.dst))\
if not via then return fail(p, \"unreachable\") end\
local l = links[via]\
p.via = ISP\
peripheral.call(l.side, \"transmit\", net.PEER, net.PEER, net.seal(l.out, p))\
end\
function fail(p, reason)\
if p.k == \"err\" or p.src == ISP then return end\
forward({ k = \"err\", src = ISP, dst = p.src, ttl = MAXHOPS,\
body = textutils.serialize({ reason = reason, dst = p.dst }, { compact = true }) })\
end\
local function send(dst, data)\
forward({ k = \"data\", src = ISP, dst = dst, ttl = MAXHOPS, body = textutils.serialize(data, { compact = true }) })\
end\
local function okPath(p) return type(p) == \"string\" and (p == \"pop.lua\" or p:match(\"^pog/[%w_]+%.lua$\") ~= nil) end\
local function readFile(p) local f = fs.open(p, \"r\") if not f then return \"\" end local d = f.readAll() f.close() return d or \"\" end\
local function install(sums, files, from)\
local n = 0\
for path, data in pairs(files) do\
if not (okPath(path) and type(data) == \"string\" and sums[path] and sha.digest(data) == sums[path]) then\
return print(\"update refused: bad \" .. tostring(path))\
end\
n = n + 1\
end\
for path, data in pairs(files) do local f = fs.open(path .. \".new\", \"w\") f.write(data) f.close() end\
for path in pairs(files) do fs.delete(path) fs.move(path .. \".new\", path) end\
if POPSECRET and not from then sib({ t = \"code\", sums = sums, files = files }) end\
restartAt = os.clock() + 5 + (POPID - 1) * 20\
print((\"updated %d files%s: restarting\"):format(n, from or \"\"))\
end\
local function checkUpdate() if UPDATE and live()[1] == POPID then send(APPS, { op = \"manifest\", pkg = \"pognet-pop\", id = \"pop-upd\" }) end end\
function onSelf(p)\
local m = textutils.unserialize(p.body)\
if type(m) ~= \"table\" then return end\
if p.src == REGISTRY and m.re == \"pop-isps\" and type(m.isps) == \"table\" then\
local n, got = 0, {}\
for name in pairs(m.isps) do if net.label(name) then got[name], n = true, n + 1 end end\
if n > 0 then registered = got writeDb(REGDB, got) refresh() end\
elseif p.src == BANK and m.bank == \"paid\" and m.to == ISP and type(m.amount) == \"number\" and m.amount > 0 then\
local user = net.isp(m.from) == ISP and net.split(m.from)[1]\
local u = users[user]\
if not u or price(u.plan) <= 0 then return print(\"payment \" .. tostring(m.amount) .. \" from \" .. tostring(m.from) .. \" (no bill)\") end\
u.paid = math.max(u.paid or 0, os.epoch(\"utc\")) + m.amount / price(u.plan) * PERIOD\
writeDb(USERS, users)\
print((\"payment %d from %s: paid %.1f days ahead\"):format(m.amount, user, (u.paid - os.epoch(\"utc\")) / DAY))\
elseif UPDATE and p.src == APPS and m.re == \"pop-upd\" and type(m.files) == \"table\" then\
local need = {}\
for path, sum in pairs(m.files) do\
if not okPath(path) then return print(\"update refused: \" .. tostring(path)) end\
if sha.digest(readFile(path)) ~= sum then need[#need + 1] = path end\
end\
if #need > 0 then upd = m.files send(APPS, { op = \"files\", pkg = \"pognet-pop\", paths = need, id = \"pop-files\" }) end\
elseif UPDATE and p.src == APPS and m.re == \"pop-files\" and upd and type(m.files) == \"table\" then\
install(upd, m.files)\
upd = nil\
elseif m.op == \"bill\" and m.id and net.isp(p.src) == ISP then\
local u = users[net.split(p.src)[#net.split(p.src) - 1]]\
if u then send(p.src, { re = m.id, plan = u.plan, price = price(u.plan), period = PERIOD / DAY,\
days = ((u.paid or 0) - os.epoch(\"utc\")) / DAY, payTo = ISP }) end\
end\
end\
local function askRegistry() if REGISTRY ~= \"off\" then send(REGISTRY, { op = \"isps\", id = \"pop-isps\" }) end end\
local function allowed(isp) return not blocked[isp] and (next(registered) == nil or registered[isp] or isp == ISP) end\
local function announce()\
if not border() then return end\
local routes, dests = { [ISP] = { ISP } }, {}\
for _, l in pairs(links) do for d in pairs(l.routes) do dests[d] = true end end\
for d in pairs(shown) do dests[d] = true end\
for d in pairs(dests) do\
local via, path = best(d)\
if path then routes[d] = { ISP, table.unpack(path) } end\
local now = path and table.concat(path, \" > \")\
if now ~= shown[d] then print(now and \"route \" .. d .. \": \" .. now or \"lost \" .. d) end\
shown[d] = now\
end\
for name, l in pairs(links) do\
local p = net.packet(l.out, \"route\", ISP, name, { routes = l.mode == \"peer\" and { [ISP] = { ISP } } or routes })\
p.via = ISP\
for _, m in ipairs(modems) do m.transmit(net.PEER, net.PEER, p) end\
end\
end\
local function noc()\
local mon = peripheral.find(\"monitor\")\
if not mon then return end\
local out = { { ISP .. \" NOC\", colours.yellow }, { (\"traffic: %d packets / %d s\"):format(traffic, ANNOUNCE) }, { \"\" },\
{ \"Active customers (5 min)\", colours.lightBlue } }\
traffic = 0\
if POPSECRET then\
local n = 0\
for _ in pairs(sessions) do n = n + 1 end\
table.insert(out, 3, { (\"POP %d%s, %d customers\"):format(POPID, border() and \" (border)\" or \"\", n) })\
for id, x in pairs(sibs) do\
local k = 0\
for _ in pairs(x.owns) do k = k + 1 end\
table.insert(out, 4, { (\"  POP %d %s, %d customers\"):format(id, alive(x) and \"up\" or \"DOWN\", k), alive(x) and colours.lime or colours.red })\
end\
end\
for name, s in pairs(sessions) do if s.seen and os.clock() - s.seen < 300 then out[#out + 1] = { \"  \" .. name } end end\
out[#out + 1] = { \"\" }\
out[#out + 1] = { \"Peers\", colours.lightBlue }\
for name, l in pairs(links) do\
local up = os.clock() - l.heard <= HOLD\
out[#out + 1] = { (\"  %s %s\"):format(name, up and \"up\" or \"DOWN\"), up and colours.lime or colours.red }\
end\
out[#out + 1] = { \"\" }\
local nreg = 0\
for _ in pairs(registered) do nreg = nreg + 1 end\
out[#out + 1] = { \"Routes (registry: \" .. (nreg > 0 and nreg .. \" ISPs\" or \"not heard\") .. \")\", colours.lightBlue }\
for d, path in pairs(shown) do out[#out + 1] = { \"  \" .. d .. \": \" .. path } end\
mon.setBackgroundColour(colours.black)\
mon.clear()\
for i, line in ipairs(out) do\
mon.setCursorPos(1, i)\
mon.setTextColour(mon.isColour() and line[2] or colours.white)\
mon.write(line[1])\
end\
end\
local function onPeer(side, p)\
if not border() then return end\
local l = links[p.via]\
local plain = l and net.verify(l.inn, p, l.seq)\
if not plain then return end\
l.seq, l.side = p.seq, side\
if p.k == \"route\" then\
local body = textutils.unserialize(plain)\
l.routes, l.heard = {}, os.clock()\
for dest, path in pairs(type(body) == \"table\" and type(body.routes) == \"table\" and body.routes or {}) do\
local ok = net.label(dest) and allowed(dest) and type(path) == \"table\" and #path <= MAXHOPS and path[1] == p.via and path[#path] == dest\
for _, hop in ipairs(ok and path or {}) do if hop == ISP or not net.label(hop) or blocked[hop] then ok = false end end\
if ok then l.routes[dest] = path end\
end\
elseif net.isp(p.src) ~= ISP and not blocked[net.isp(p.src)] then\
if l.mode == \"peer\" and net.isp(p.dst) ~= ISP then return fail({ k = p.k, src = p.src, dst = p.dst }, \"no transit via \" .. ISP) end\
local ttl = (tonumber(p.ttl) or 0) - 1\
if ttl > 0 then forward({ k = p.k, src = p.src, dst = p.dst, body = plain, ttl = ttl }) end\
end\
end\
local function onSib(p)\
local id = tonumber(p.src)\
if not POPSECRET or not id or id == POPID then return end\
local x = sibs[id] or { seq = 0, heard = -math.huge, owns = {}, revs = {} }\
local plain = net.verify(SIBKEY, p, x.seq)\
local m = plain and textutils.unserialize(plain)\
if type(m) ~= \"table\" then return end\
local back = not alive(x)\
x.seq, x.heard, sibs[id] = p.seq, os.clock(), x\
if back then\
print(\"pop \" .. id .. \" up\")\
for name in pairs(sessions) do share(name) end\
end\
if m.t == \"hb\" and type(m.owns) == \"table\" and type(m.revs) == \"table\" then\
x.owns, x.revs = m.owns, m.revs\
local lost = 0\
for name, since in pairs(m.owns) do\
local s = sessions[name]\
if s and type(since) == \"number\" and newer(since, id, s.since or 0, POPID) then sessions[name], lost = nil, lost + 1 end\
end\
if lost > 0 then writeDb(SESSIONS, sessions) end\
for name, b in pairs(standby) do\
if b.owner == id and not m.owns[name] then\
b.missed = (b.missed or 0) + 1\
if b.missed >= 2 then adopt(name, b) writeDb(SESSIONS, sessions) end\
elseif b.owner == id then b.missed = nil end\
end\
for k, r in pairs(revs) do\
if (tonumber(m.revs[k]) or 0) < r.rev then sib({ t = \"db\", k = k, rev = r.rev, data = readDb(REPL[k]) }) end\
end\
elseif m.t == \"sess\" and net.split(m.name) and type(m.since) == \"number\" and type(m.rx) == \"string\" and type(m.tx) == \"string\" then\
local s = sessions[m.name]\
if s and not newer(m.since, id, s.since or 0, POPID) then return end\
if s then sessions[m.name] = nil writeDb(SESSIONS, sessions) end\
standby[m.name] = { owner = id, user = m.user, rx = m.rx, tx = m.tx, since = m.since }\
elseif m.t == \"db\" and REPL[m.k] and type(m.data) == \"table\" and type(m.rev) == \"number\"\
and m.rev > (revs[m.k] and revs[m.k].rev or 0) then\
writeDb(REPL[m.k], m.data)\
revs[m.k] = { rev = m.rev, mod = modified(REPL[m.k]) }\
writeDb(REVS, revs)\
if m.k == \"reg\" then registered = m.data end\
print(\"copied \" .. m.k .. \" from pop \" .. id)\
elseif m.t == \"code\" and UPDATE and type(m.sums) == \"table\" and type(m.files) == \"table\" then\
install(m.sums, m.files, \" from pop \" .. id)\
elseif m.t == \"fwd\" and m.to == POPID and type(m.p) == \"table\" and type(m.p.body) == \"string\" then\
local q = m.p\
if net.KINDS[q.k] and net.split(q.src) and net.split(q.dst) then\
forward({ k = q.k, src = q.src, dst = q.dst, body = q.body, ttl = tonumber(q.ttl) or MAXHOPS, sib = true })\
end\
end\
end\
local function transcript(m, c) return table.concat({ m.user, m.host, c.sn, c.cn }, \"\\0\") end\
local function onHello(side, m)\
local now = os.clock()\
for k, c in pairs(pending) do if now - c.t > 10 then pending[k] = nil end end\
if not (net.label(m.user) and (m.host == \"\" or net.label(m.host)) and type(m.cn) == \"string\" and #m.cn <= 64) then return end\
local id = { pog = 1, isp = ISP, user = m.user, host = m.host }\
if not users[m.user] then id.k = \"denied\" return reply(side, id) end\
local c = { cn = m.cn, sn = sha.digest((\"%d:%s:%d\"):format(net.seq(), math.random(), os.getComputerID())), t = now }\
pending[m.user .. \"/\" .. m.host] = c\
id.k, id.cn, id.sn = \"chal\", c.cn, c.sn\
if POPSECRET then\
local ids, h = live(), 0\
for i = 1, #m.user + #m.host do h = h + (m.user .. m.host):byte(i) end\
if ids[h % #ids + 1] ~= POPID then later[os.startTimer(0.5)] = { side, id } return end\
end\
reply(side, id)\
end\
local function onAuth(side, m)\
local key = tostring(m.user) .. \"/\" .. tostring(m.host)\
local c, u = pending[key], users[m.user]\
if not (c and m.sn == c.sn) then return end\
pending[key] = nil\
local id = { pog = 1, isp = ISP, user = m.user, host = m.host, k = \"denied\" }\
if not (u and os.clock() - c.t <= 10) then return reply(side, id) end\
local t = transcript(m, c)\
if sha.hmac(u.key, \"auth\\0\" .. t) ~= m.proof then return reply(side, id) end\
local name = net.name(m.host, m.user, ISP)\
local skey = sha.hmac(u.key, \"sess\\0\" .. t)\
sessions[name] = { user = m.user, rx = sha.hmac(skey, \"up\"), tx = sha.hmac(skey, \"down\"), side = side, seq = 0,\
since = os.epoch(\"utc\") }\
standby[name] = nil\
writeDb(SESSIONS, sessions)\
if POPSECRET then share(name) end\
id.k, id.proof = \"ok\", sha.hmac(u.key, \"srv\\0\" .. t)\
reply(side, id)\
print(\"login \" .. name)\
end\
local function onPacket(side, p)\
if net.isp(p.src) ~= ISP then return end\
local s = sessions[p.src]\
if not s and (standby[p.src] or ownerOf(p.src)) then return end\
if not s then return reply(side, { pog = 1, k = \"reauth\", dst = p.src }) end\
if s.loaded and POPSECRET and os.clock() < warm then return end\
local plain = p.k ~= \"route\" and net.verify(s.rx, p, s.seq)\
if not plain then return end\
s.seq, s.side, s.seen = p.seq, side, os.clock()\
local now = math.floor(os.clock())\
local r = rate[s.user]\
if not r or r.t ~= now then r = { t = now, n = 0 } rate[s.user] = r end\
r.n = r.n + 1\
local u = users[s.user]\
if r.n > PLANS[u.plan] then return end\
if blocked[net.isp(p.dst)] then return fail(p, \"blocked by \" .. ISP) end\
if price(u.plan) > 0 and (u.paid or 0) < os.epoch(\"utc\") and p.dst ~= ISP and p.dst ~= BANK then\
return fail(p, \"bill overdue: pogbank pay \" .. ISP .. \" <amount>\")\
end\
forward({ k = p.k, src = p.src, dst = p.dst, body = plain, ttl = MAXHOPS })\
end\
local handlers = { hello = onHello, auth = onAuth }\
local function guard(f, ...)\
local ok, e = pcall(f, ...)\
if not ok then print(\"error: \" .. tostring(e)) end\
end\
refresh()\
local npeers = 0\
for _ in pairs(peers) do npeers = npeers + 1 end\
print(ISP .. \" POP up on \" .. #modems .. \" modem(s), \" .. npeers .. \" peer(s)\")\
if POPSECRET then print(\"POP \" .. POPID .. \": looking for the other \" .. ISP .. \" POPs\") end\
local tick, ticks = os.startTimer(0), 0\
local hb = POPSECRET and os.startTimer(0)\
while true do\
local ev, side, ch, _, m = os.pullEvent()\
refresh()\
if ev == \"timer\" and later[side] then\
guard(reply, table.unpack(later[side]))\
later[side] = nil\
elseif ev == \"timer\" and side == hb then\
guard(heartbeat)\
hb = os.startTimer(HB)\
elseif ev == \"timer\" and side == tick then\
guard(announce)\
guard(noc)\
if ticks % 6 == 0 then guard(askRegistry) end\
if ticks % 60 == 3 then guard(checkUpdate) end\
if restartAt and os.clock() >= restartAt then writeDb(SESSIONS, sessions) os.reboot() end\
tick, ticks = os.startTimer(ANNOUNCE), ticks + 1\
elseif ev == \"modem_message\" and type(m) == \"table\" and m.pog == 1 then\
if ch == net.PEER then\
guard(onPeer, side, m)\
elseif ch == net.SIB then\
guard(onSib, m)\
elseif ch == net.UP and handlers[m.k] then\
if m.isp == ISP then guard(handlers[m.k], side, m) end\
elseif ch == net.UP then\
guard(onPacket, side, m)\
end\
end\
end\
",
}
local roles = {
  customer = { "pog/sha256.lua", "pog/chacha20.lua", "pog/net.lua", "pog/client.lua", "pog/rpc.lua", "pog/box.lua", "pog/e2e.lua", "pog/page.lua", "pog/db.lua", "pogsetup.lua", "pogping.lua", "pogbench.lua", "pogweb.lua", "pogserve.lua", "pogbank.lua", "pogmail.lua", "pogfiles.lua", "pogreg.lua", "pogshop.lua", "pogget.lua", "pogsite.lua", "pogchat.lua", "examples/forum.lua" },
  pop = { "pog/sha256.lua", "pog/chacha20.lua", "pog/net.lua", "pog/db.lua", "pop.lua" },
  dc = { "pog/sha256.lua", "pog/chacha20.lua", "pog/net.lua", "pog/client.lua", "pog/rpc.lua", "pog/box.lua", "pog/e2e.lua", "pog/page.lua", "pog/db.lua", "pogsetup.lua", "pogping.lua", "pogbench.lua", "pogweb.lua", "pogserve.lua", "pogbank.lua", "pogmail.lua", "pogfiles.lua", "pogreg.lua", "pogshop.lua", "pogget.lua", "pogsite.lua", "pogchat.lua", "examples/forum.lua", "pogregd.lua", "pogbankd.lua", "pogmaild.lua", "pogfilesd.lua", "pogsearchd.lua", "pogappsd.lua", "pogsitesd.lua", "pogmarketd.lua", "pogchatd.lua" },
}
local SERVICES = { registry = "pogregd", bank = "pogbankd", mail = "pogmaild", files = "pogfilesd", search = "pogsearchd",
apps = "pogappsd", sites = "pogsitesd", market = "pogmarketd", chat = "pogchatd" }
local ALL = { "registry", "bank", "mail", "files", "search", "apps", "sites", "market", "chat" }
local APPS = 'if fs.isDir("/apps") then for _, d in ipairs(fs.list("/apps")) do shell.setPath(shell.path() .. ":/apps/" .. d) end end\n'
.. 'if settings.get("pog.autoupdate") ~= "off" and settings.get("pog.user") and not (fs.exists("/startup/pognet.lua") and fs.open("/startup/pognet.lua", "r").readAll():find("pogappsd")) then shell.run("pogget update") end\n' -- the store\'s own computer: not up yet, publish updates it
local KEEP = 'local p = ...\nwhile true do\n  shell.run(p)\n  print(p .. " stopped: starting again in 5 s (Ctrl+T now to stop)")\n  sleep(5)\nend\n'
local STARTUP = { pop = 'shell.run("/pog/keep.lua", "pop")\n' }
local NEXT = {
customer = { "Next: run pogsetup. Then try pogweb, pogchat, pogget, pogbank, pogmail.",
"Host a site: pages in /srv/www, then pogserve (or pogsite push). Forum example: /examples/forum.lua" },
pop = { "Next: set pog.isp <name> (default pognet), pop add <user> <password> [basic|fibre], then reboot.",
"pop starts on boot from /startup/pognet.lua." },
dc = { "Next: pogsetup as the DC account (customer dc on pognet), then reboot.",
"Services start on boot from /startup/pognet.lua. New installer later: pognet-setup publish." },
}
local role, svc = ..., { select(2, ...) }
if not role then
print("pognet setup")
print(" 1 customer (browse, mail, bank, files, host a site or shop)")
print(" 2 ISP POP")
print(" 3 datacenter: all services (or some: pognet-setup dc bank mail)")
print(" 4 copy this installer to a floppy disk")
write("> ")
role = ({ "customer", "pop", "dc", "disk" })[tonumber(read())]
end
if role == "disk" then
local d = peripheral.find("drive")
local mount = d and d.getMountPath()
if not mount then return print("put a floppy disk in an attached disk drive") end
local to = fs.combine(mount, "pognet-setup.lua")
fs.delete(to)
d.setDiskLabel("pognet installer")
if pcall(fs.copy, shell.getRunningProgram(), to) then return print("copied. On any computer: " .. mount .. "/pognet-setup") end
fs.delete(to)
local repo = settings.get("pog.apps.github", "ANRKJosh/cc-PogOS")
local f = fs.open(to, "w")
f.write(("-- pognet installer: downloads the latest pognet-setup, then runs it\nfor _, u in ipairs({ %q, %q }) do\n"
.. "  local h = http and http.get(u)\n  if h then\n    local d = h.readAll() h.close()\n"
.. "    local f = fs.open(\"/pognet-setup.lua\", \"w\") f.write(d) f.close()\n    return shell.run(\"/pognet-setup\", ...)\n  end\nend\n"
.. "print(\"can't download pognet-setup: this needs CC's http API\")\n"):format(
"https://raw.githubusercontent.com/" .. repo .. "/main/pognet-setup.lua", "https://cdn.jsdelivr.net/gh/" .. repo .. "@main/pognet-setup.lua"))
f.close()
return print("The installer is too big for a floppy, so this one downloads it from GitHub. On any computer: " .. mount .. "/pognet-setup")
end
if role == "publish" then
for _, p in ipairs(roles.dc) do
if fs.exists("/" .. p) then local f = fs.open("/" .. p, "w") f.write(files[p]) f.close() end
end
package.path = "/?.lua;" .. package.path
local s = assert(require("pog.client").connect())
local apps, inCustomer = require("pog.net").service("apps"), {}
for _, p in ipairs(roles.customer) do inCustomer[p] = true end
local pkgs = { pognet = roles.customer, ["pognet-pop"] = roles.pop, ["pognet-dc"] = {} }
for _, p in ipairs(roles.dc) do if not inCustomer[p] then table.insert(pkgs["pognet-dc"], p) end end
for name, list in pairs(pkgs) do
local t = {} for _, p in ipairs(list) do t[p] = files[p] end
local r, err = require("pog.rpc").call(s, apps, { op = "publish", pkg = name, files = t, desc = "pognet's own programs" }, 20)
print(r and ("published %s v%d"):format(name, r.version) or ("%s failed: %s"):format(name, err))
end
return print("This computer has the new files too: reboot it.")
end
if role == "dc" then
if #svc == 0 then svc = ALL end
local progs = {}
for _, s in ipairs(svc) do
if not SERVICES[s] then return print("unknown service " .. s .. ": use " .. table.concat(ALL, ", ")) end
progs[#progs + 1] = ("%q"):format(SERVICES[s])
end
STARTUP.dc = #progs == 1 and ('shell.run("/pog/keep.lua", %s)\n'):format(progs[1]) -- tabs need an advanced computer
or "for _, p in ipairs({ " .. table.concat(progs, ", ") .. ' }) do multishell.setTitle(shell.openTab("/pog/keep.lua " .. p), p) end\n' -- openTab reads only its 1st argument
end
if not roles[role] then return print("usage: pognet-setup [customer | pop | dc [" .. table.concat(ALL, " ") .. "] | disk | publish]") end
for _, p in ipairs(roles[role]) do
local f = fs.open("/" .. p, "w")
f.write(files[p])
f.close()
end
if STARTUP[role] then
local f = fs.open("/startup/pognet.lua", "w")
f.write(STARTUP[role])
f.close()
f = fs.open("/pog/keep.lua", "w")
f.write(KEEP)
f.close()
end
if role ~= "pop" then
local f = fs.open("/startup/pogapps.lua", "w")
f.write(APPS)
f.close()
f = fs.open("/pog/installed.db", "r")
local inst = f and textutils.unserialize(f.readAll()) or {}
if f then f.close() end
inst.pognet = { version = 0, files = roles.customer }
if role == "dc" then
local dcOnly, inCustomer = {}, {}
for _, p in ipairs(roles.customer) do inCustomer[p] = true end
for _, p in ipairs(roles.dc) do if not inCustomer[p] then dcOnly[#dcOnly + 1] = p end end
inst["pognet-dc"] = { version = 0, files = dcOnly }
end
f = fs.open("/pog/installed.db", "w")
f.write(textutils.serialize(inst))
f.close()
end
print(("installed %d files for %s"):format(#roles[role], role))
for _, l in ipairs(NEXT[role]) do print(l) end

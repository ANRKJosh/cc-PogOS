local FILES = {
["pog/box.lua"] = "-- Sealed boxes: ChaCha20 + HMAC-SHA256 with a random nonce, for data that is stored or travels end to end.\
--   local b = box.seal(key, \"text\")   -- key: any string (hex keys from box.random() are fine)\
--   box.open(key, b) -> \"text\", or nil if the key is wrong or b was changed\
-- Boxes are hex inside, so they survive files and serialization untouched.\
local sha = require(\"pog.sha256\")\
local chacha = require(\"pog.chacha20\")\
local net = require(\"pog.net\")\
local box = {}\
\
local n = 0\
-- shortcut: CC has no secure random source; this mixes clock, ids and math.random. Fine for a game.\
function box.random()\
  n = n + 1\
  return sha.digest(table.concat({ os.epoch(\"utc\"), os.clock(), math.random(), math.random(), os.getComputerID(), n,\
    tostring({}) }, \":\"))\
end\
\
local function hex(s) return (s:gsub(\".\", function(c) return (\"%02x\"):format(c:byte()) end)) end\
local function keys(key) return net.bytes(sha.hmac(key, \"box-enc\")), sha.hmac(key, \"box-mac\") end\
\
function box.seal(key, plain)\
  local ek, mk = keys(key)\
  local nonce = box.random():sub(1, 24)\
  local c = hex(chacha.crypt(ek, net.bytes(nonce), plain))\
  return { n = nonce, c = c, m = sha.hmac(mk, nonce .. c) }\
end\
\
function box.open(key, b)\
  if type(b) ~= \"table\" or type(b.n) ~= \"string\" or type(b.c) ~= \"string\" or #b.n ~= 24 or not b.n:match(\"^%x+$\")\
    or not b.c:match(\"^%x*$\") or #b.c % 2 == 1 then return nil end\
  local ek, mk = keys(key)\
  if sha.hmac(mk, b.n .. b.c) ~= b.m then return nil end\
  return chacha.crypt(ek, net.bytes(b.n), net.bytes(b.c))\
end\
\
return box\
",
["pog/chacha20.lua"] = "-- ChaCha20 stream cipher (RFC 8439) on bit32, for CC:Tweaked.\
--   chacha20.crypt(key, nonce, data[, counter]) -> data XOR keystream (same call encrypts and decrypts)\
--   key: 32 bytes, nonce: 12 bytes, both raw strings. counter defaults to 1, as in RFC 8439.\
local bxor, lrot = bit32.bxor, bit32.lrotate\
local M = 2 ^ 32\
\
local function words(s, n)\
  local w = {}\
  for i = 1, n do\
    local a, b, c, d = s:byte(i * 4 - 3, i * 4)\
    w[i] = a + b * 256 + c * 65536 + d * 16777216\
  end\
  return w\
end\
\
local function qr(x, a, b, c, d)\
  x[a] = (x[a] + x[b]) % M x[d] = lrot(bxor(x[d], x[a]), 16)\
  x[c] = (x[c] + x[d]) % M x[b] = lrot(bxor(x[b], x[c]), 12)\
  x[a] = (x[a] + x[b]) % M x[d] = lrot(bxor(x[d], x[a]), 8)\
  x[c] = (x[c] + x[d]) % M x[b] = lrot(bxor(x[b], x[c]), 7)\
end\
\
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
\
return { crypt = crypt }\
",
["pog/client.lua"] = "-- Connect a computer to its ISP.\
--   local s = assert(require(\"pog.client\").connect())   -- uses settings from `pogsetup`\
--   s:send(\"xyz.robf.pognet\", { any = \"table\" })\
--   local src, data, kind = s:receive(5)                 -- nil on timeout; answers pings itself\
local sha = require(\"pog.sha256\")\
local net = require(\"pog.net\")\
\
local Session = {}\
Session.__index = Session\
\
local function transmit(s, p) for _, m in ipairs(s.modems) do m.transmit(net.UP, net.DOWN, p) end end\
\
-- Wait for a pognet message on the DOWN channel that pred accepts. timeout nil = forever.\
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
\
function Session:login()\
  local cn = sha.digest((\"%d:%s:%d\"):format(net.seq(), math.random(), os.getComputerID()))\
  local function mine(m) return m.isp == self.isp and m.user == self.user and m.host == self.host end\
  transmit(self, { pog = 1, k = \"hello\", isp = self.isp, user = self.user, host = self.host, cn = cn })\
  local c = await(function(m) return mine(m) and (m.k == \"chal\" and m.cn == cn or m.k == \"denied\") end, 5)\
  if not c then return nil, \"no answer from \" .. self.isp .. \" (no POP in range?)\" end\
  if c.k == \"denied\" then return nil, \"unknown customer \" .. self.user end\
\
  local t = table.concat({ self.user, self.host, c.sn, cn }, \"\\0\")\
  transmit(self, { pog = 1, k = \"auth\", isp = self.isp, user = self.user, host = self.host, sn = c.sn,\
    proof = sha.hmac(self.key, \"auth\\0\" .. t) })\
  local ok = await(function(m) return mine(m) and (m.k == \"ok\" or m.k == \"denied\") end, 5)\
  if not ok or ok.k ~= \"ok\" then return nil, \"wrong password\" end\
  if ok.proof ~= sha.hmac(self.key, \"srv\\0\" .. t) then return nil, \"POP failed its proof (fake POP?)\" end\
  local skey = sha.hmac(self.key, \"sess\\0\" .. t)\
  self.tx, self.rx, self.down = sha.hmac(skey, \"up\"), sha.hmac(skey, \"down\"), 0 -- one key per direction\
  return true\
end\
\
function Session:send(dst, data, kind)\
  transmit(self, net.packet(self.tx, kind or \"data\", self.name, dst, data))\
end\
\
-- Returns src, data, kind (\"data\", \"pong\" or \"err\"), or nil on timeout.\
function Session:receive(timeout)\
  local deadline = timeout and os.clock() + timeout\
  while true do\
    local m = await(function(m) return m.dst == self.name end, deadline and math.max(0, deadline - os.clock()))\
    if not m then return nil end\
    if m.k == \"reauth\" then -- POP lost our session\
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
\
-- o (all optional): isp, user, host, key. Defaults come from settings written by pogsetup.\
local function connect(o)\
  if not o and pogos and pogos.net then return pogos.net.session() end -- under PogOS: share its login\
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
\
return { connect = connect }\
",
["pog/db.lua"] = "-- Tables saved as files. db.load(path) -> table ({} if missing); db.save(path, t).\
-- Backups: `set pog.backup disk/bank` also writes every saved file under that folder (e.g. a floppy you can\
-- copy and keep somewhere safe). A missing or damaged file is read back from the backup.\
local db = {}\
local warned = {}\
\
local function backup(path) local dir = settings.get(\"pog.backup\") return dir and fs.combine(dir, path) end\
\
local function read(path)\
  local f = fs.open(path, \"r\")\
  if not f then return nil end\
  local t = textutils.unserialize(f.readAll())\
  f.close()\
  return type(t) == \"table\" and t or nil\
end\
\
function db.load(path)\
  local t = read(path) or read(path .. \".new\") -- .new: a save was cut off before its last step\
  if t then return t end\
  local b = backup(path)\
  t = b and read(b)\
  if t then print(\"restored /\" .. fs.combine(path, \"\") .. \" from /\" .. b) end\
  return t or {}\
end\
\
function db.save(path, t)\
  local text = textutils.serialize(t)\
  local f = fs.open(path .. \".new\", \"w\") -- write a copy, then swap it in, so a crash never leaves half a file\
  f.write(text)\
  f.close()\
  fs.delete(path)\
  fs.move(path .. \".new\", path)\
  local b = backup(path)\
  if not b then return end\
  local drive = fs.getDrive(b:match(\"^[^/]+\"))\
  if drive == nil or drive == \"hdd\" then -- no disk in the drive: don't fake a backup on this same computer\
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
\
-- Load, change, save in one go. Nothing in between yields, so other tabs never see half a change.\
function db.update(path, f)\
  local t = db.load(path)\
  local r = table.pack(f(t))\
  db.save(path, t)\
  return table.unpack(r, 1, r.n)\
end\
return db\
",
["pog/e2e.lua"] = "-- End-to-end encryption through the key registry (registry.dc.pognet), Kerberos style.\
-- Each account shares a secret key with the registry (`pogreg`). To write to another account, the registry\
-- hands out a fresh key for the pair, plus a \"ticket\" only the other account can open. ISPs only ever see boxes.\
--   local env, err = e2e.seal(s, \"alice.pognet\", data)   -- nil + reason if either side isn't registered\
--   local from, data = e2e.open(env)                     -- from = sender's account, checked by the registry\
local net = require(\"pog.net\")\
local box = require(\"pog.box\")\
local rpc = require(\"pog.rpc\")\
local e2e = {}\
\
-- This account's registry key, from `set pog.e2e`. create = make one if missing.\
function e2e.key(create)\
  local k = settings.get(\"pog.e2e\")\
  if not k and create then\
    k = box.random()\
    settings.set(\"pog.e2e\", k)\
    settings.save()\
  end\
  return k\
end\
\
function e2e.register(s)\
  local old, new = e2e.key(), e2e.key(true)\
  return rpc.call(s, net.service(\"registry\"), { op = \"register\", key = new, had = old ~= nil })\
end\
\
local function unbox(key, b)\
  local plain = key and box.open(key, b)\
  return plain and textutils.unserialize(plain)\
end\
\
function e2e.seal(s, to, data)\
  local me, peer = e2e.key(), net.account(to)\
  if not me then return nil, \"you are not registered: run pogreg\" end\
  local r, err = rpc.call(s, net.service(\"registry\"), { op = \"ticket\", peer = peer })\
  if not r then return nil, err end\
  local t = unbox(me, r.box)\
  if type(t) ~= \"table\" or t.peer ~= peer or type(t.key) ~= \"string\" then return nil, \"bad answer from registry\" end\
  return { ticket = t.ticket, box = box.seal(t.key, textutils.serialize(data)) }\
end\
\
function e2e.open(env)\
  if type(env) ~= \"table\" then return nil end\
  local t = unbox(e2e.key(), env.ticket)\
  if type(t) ~= \"table\" or type(t.key) ~= \"string\" then return nil end\
  local plain = box.open(t.key, env.box)\
  if not plain then return nil end\
  return t.peer, textutils.unserialize(plain)\
end\
\
return e2e\
",
["pog/net.lua"] = "-- Shared pognet bits: names, packet sealing (ChaCha20 + HMAC-SHA256), replay protection.\
local sha = require(\"pog.sha256\")\
local chacha = require(\"pog.chacha20\")\
local net = {}\
\
net.UP, net.DOWN, net.PEER, net.SIB = 4200, 4201, 4210, 4211 -- modem channels: customer -> POP, POP -> customer,\
-- POP <-> other ISP's POP, POP <-> another POP of the same ISP\
net.KINDS = { data = true, ping = true, pong = true, err = true, route = true }\
\
-- Names read right to left: isp, customer, optional host. \"xyz.robf.pognet\", \"robf.pognet\", \"pognet\".\
function net.label(s) return type(s) == \"string\" and #s <= 16 and s:match(\"^[a-z0-9%-]+$\") ~= nil end\
\
function net.split(name)\
  if type(name) ~= \"string\" then return nil end\
  local labels = {}\
  for l in (name .. \".\"):gmatch(\"(.-)%.\") do\
    if not net.label(l) or #labels == 3 then return nil end\
    labels[#labels + 1] = l\
  end\
  return labels\
end\
\
function net.isp(name) local l = net.split(name) return l and l[#l] end\
\
-- The account a name belongs to: \"xyz.robf.pognet\" -> \"robf.pognet\". An ISP is its own account.\
function net.account(name)\
  local l = net.split(name)\
  return l and (#l == 1 and l[1] or l[#l - 1] .. \".\" .. l[#l])\
end\
\
function net.name(host, user, isp) return (host ~= \"\" and host .. \".\" or \"\") .. user .. \".\" .. isp end\
\
-- Where a datacenter service lives: bank, mail, files, registry. Override with `set pog.svc.<svc> <name>`.\
function net.service(svc) return settings.get(\"pog.svc.\" .. svc) or svc .. \".dc.pognet\" end\
\
function net.userKey(user, password) return sha.digest(user .. \":\" .. password) end\
\
function net.bytes(hex) return (hex:gsub(\"..\", function(h) return string.char(tonumber(h, 16)) end)) end\
\
-- Sequence numbers are ms clock * 1000, so they keep rising across reboots. They double as the cipher nonce.\
local last = 0\
function net.seq() last = math.max(last + 1, os.epoch(\"utc\") * 1000) return last end\
\
local function nonce(seq) -- 24 decimal digits packed two per byte: unique per seq\
  return ((\"%024d\"):format(seq):gsub(\"%d%d\", function(d) return string.char(tonumber(d)) end))\
end\
\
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
\
local function macInput(p) return table.concat({ p.k, p.src, p.dst, (\"%d\"):format(p.seq), p.body }, \"\\0\") end\
\
-- Encrypt and sign a packet whose body is a plain string (used when forwarding, so the body is never re-parsed).\
-- Each key must belong to one sender only: links use one key per direction.\
function net.seal(key, p)\
  p.pog, p.seq = 1, net.seq()\
  p.body = chacha.crypt(cipherKey(key), nonce(p.seq), p.body)\
  p.mac = sha.hmac(key, macInput(p))\
  return p\
end\
\
function net.packet(key, kind, src, dst, data)\
  return net.seal(key, { k = kind, src = src, dst = dst, body = textutils.serialize(data, { compact = true }) })\
end\
\
-- If p is well-formed, signed with key and newer than lastSeq: returns its decrypted body. Else nil.\
function net.verify(key, p, lastSeq)\
  if net.KINDS[p.k] and type(p.src) == \"string\" and type(p.dst) == \"string\" and type(p.body) == \"string\"\
    and type(p.seq) == \"number\" and p.seq > lastSeq and sha.hmac(key, macInput(p)) == p.mac then\
    return chacha.crypt(cipherKey(key), nonce(p.seq), p.body)\
  end\
end\
\
return net\
",
["pogos/apps/about.lua"] = "-- About PogOS.\
package.path = \"/?.lua;\" .. package.path\
local ui = pogos.ui\
local root = term.current()\
while true do\
  local w, h = root.getSize()\
  ui.fill(root, 1, 1, w, h, colors.lightGray)\
  ui.fill(root, 1, 1, w, 3, colors.blue)\
  local lw = ui.bigText(root, 2, 1, \"PogOS\", colors.white, colors.blue, 1)\
  ui.text(root, lw + 3, 2, pogos.edition == \"server\" and \"Server\" or pogos.mobile and \"Mobile\" or \"Home Edition\", colors.orange, colors.blue)\
  local free = math.floor(fs.getFreeSpace(\"/\") / 1024)\
  local lines = {\
    \"PogOS \" .. pogos.version .. \" for pognet, build \" .. tostring(require(\"pogos.update\").installed().build),\
    \"Computer #\" .. os.getComputerID() .. (os.getComputerLabel() and \" (\" .. os.getComputerLabel() .. \")\" or \"\"),\
    \"Logged on as \" .. pogos.user,\
    \"Network: \" .. (pogos.net.name() or pogos.net.status),\
    \"Disk: \" .. free .. \" KB free\",\
    _HOST,\
  }\
  for i, l in ipairs(lines) do ui.text(root, 2, 3 + i, ui.trunc(l, w - 2), colors.black, colors.lightGray) end\
  local ok = ui.button(root, w - 5, h, \"OK\", colors.black, colors.white)\
  local ev, _, x, y = os.pullEvent()\
  if (ev == \"mouse_click\" and ui.hit(ok, x, y)) or (ev == \"key\" and _ == keys.enter) then return end\
end\
",
["pogos/apps/bank.lua"] = "-- Pog Wallet: your account at bank.dc.pognet. Balance, pay someone, history, and your ISP bill.\
package.path = \"/?.lua;\" .. package.path\
local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local ui = pogos.ui\
local root = term.current()\
local BANK = net.service(\"bank\")\
\
local account, balance, msg = nil, nil, nil\
local panel, rows = \"history\", {} -- what the middle shows: \"history\" or \"bill\"\
local bill\
\
local function call(req, dst)\
  local s, e = pogos.net.session()\
  if not s then return nil, e end\
  return rpc.call(s, dst or BANK, req, 10)\
end\
\
local function refresh()\
  local r, err = call({ op = \"balance\" })\
  if not r then msg = \"Can't reach the bank: \" .. tostring(err) return end\
  account, balance = r.account, r.balance\
  local h = call({ op = \"history\" })\
  rows = {}\
  for i = #(h and h.history or {}), 1, -1 do -- newest first\
    local x = h.history[i]\
    local out = x.from == account\
    rows[#rows + 1] = { (\"%s%d  %s %s\"):format(out and \"-\" or \"+\", x.amount, out and \"to\" or \"from\", tostring(out and x.to or x.from or \"deposit\")),\
      out and colors.red or colors.green, x.memo }\
  end\
end\
\
local function ask(y, label, o)\
  local w = root.getSize()\
  ui.text(root, 2, y, label, colors.gray, colors.white)\
  return ui.input(root, 11, y, w - 12, o or { bg = colors.lightGray })\
end\
\
local function pay(to, amount, memo)\
  local w, h = root.getSize()\
  ui.fill(root, 1, 6, w, h - 7, colors.white)\
  ui.text(root, 2, 6, \"Pay someone\", colors.blue, colors.white)\
  to = ask(8, \"To:\", { default = to or \"\", bg = colors.lightGray })\
  if not to or to == \"\" then return end\
  amount = tonumber(ask(9, \"Amount:\", { default = amount and tostring(amount) or \"\", bg = colors.lightGray }))\
  if not amount then msg = \"Amount must be a number.\" return end\
  memo = ask(10, \"Memo:\", { default = memo or \"\", bg = colors.lightGray }) or \"\"\
  local r, err = call({ op = \"pay\", to = to, amount = amount, memo = memo })\
  if not r then msg = \"Payment failed: \" .. tostring(err) return end\
  msg = (\"Paid %d pog to %s, receipt #%d\"):format(amount, to, r.id)\
  refresh()\
end\
\
local buttons\
local function draw()\
  local w, h = root.getSize()\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  ui.text(root, 2, 1, ui.trunc(account or \"Pog Wallet\", w - 2), colors.white, colors.blue)\
  ui.text(root, 2, 3, \"Balance\", colors.gray, colors.white)\
  ui.text(root, 2, 4, balance and (balance .. \" pog\") or \"-\", colors.green, colors.white)\
  ui.fill(root, 1, 5, w, 1, colors.white, \"\\140\", colors.lightGray)\
  if panel == \"bill\" and bill then\
    ui.text(root, 2, 6, \"Your ISP bill\", colors.blue, colors.white)\
    ui.text(root, 2, 7, ui.trunc(\"Plan: \" .. bill.plan .. (bill.price <= 0 and \" (free)\" or (\" - %d pog per %d days\"):format(bill.price, bill.period)), w - 2), colors.black, colors.white)\
    ui.text(root, 2, 8, (\"Paid %.1f days ahead\"):format(bill.days), bill.days > 0 and colors.black or colors.red, colors.white)\
    ui.text(root, 2, 9, \"Pay to: \" .. bill.payTo, colors.black, colors.white)\
  else\
    for i = 1, h - 7 do\
      local r = rows[i]\
      if r then\
        ui.text(root, 2, 5 + i, ui.trunc(r[1], w - 2), r[2], colors.white)\
        if r[3] and r[3] ~= \"\" and #r[1] + 4 < w then ui.text(root, #r[1] + 4, 5 + i, ui.trunc(r[3], w - #r[1] - 4), colors.gray, colors.white) end\
      end\
    end\
    if #rows == 0 then ui.text(root, 2, 6, \"No payments yet.\", colors.gray, colors.white) end\
  end\
  ui.fill(root, 1, h - 1, w, 1, colors.lightGray)\
  buttons = {\
    { ui.button(root, 1, h - 1, \"Pay\", colors.white, colors.green), \"pay\" },\
    { ui.button(root, w < 37 and 6 or 7, h - 1, w < 37 and \"Log\" or \"History\", colors.black, colors.lightGray), \"history\" },\
    { ui.button(root, w < 37 and 11 or 17, h - 1, \"ISP bill\", colors.black, colors.lightGray), \"bill\" },\
    { ui.button(root, w < 37 and 21 or 28, h - 1, w < 37 and \"Sync\" or \"Refresh\", colors.black, colors.lightGray), \"refresh\" },\
  }\
  if panel == \"bill\" and bill and bill.price > 0 then\
    buttons[#buttons + 1] = { ui.button(root, 2, 11, (\"Pay %d pog\"):format(bill.price), colors.white, colors.green), \"paybill\" }\
  end\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, ui.trunc(msg or \"\", w - 2), colors.black, colors.lightGray)\
end\
\
pogos.setTitle(\"Pog Wallet\")\
if pogos.net.online() then refresh() else msg = \"Offline: open Network Connections\" end\
while true do\
  draw()\
  local ev, _, x, y = os.pullEvent()\
  if ev == \"mouse_click\" then\
    for _, b in ipairs(buttons) do\
      if ui.hit(b[1], x, y) then\
        msg = nil\
        local a = b[2]\
        if a == \"pay\" then pay()\
        elseif a == \"history\" then panel = \"history\" refresh()\
        elseif a == \"refresh\" then refresh()\
        elseif a == \"bill\" then\
          local s = pogos.net.session()\
          local r, err = call({ op = \"bill\" }, s and s.isp)\
          if r then bill, panel = r, \"bill\" else msg = \"No bill: \" .. tostring(err) end\
        elseif a == \"paybill\" then pay(bill.payTo, bill.price, \"ISP bill\") end\
        break\
      end\
    end\
  end\
end\
",
["pogos/apps/cloud.lua"] = "-- PogFiles: your cloud storage at files.dc.pognet, the same store as the pogfiles tool.\
-- Files are encrypted on this computer with your pog.e2e key first: the DC can't read them.\
package.path = \"/?.lua;\" .. package.path\
local net, rpc, box = require(\"pog.net\"), require(\"pog.rpc\"), require(\"pog.box\")\
local backup = require(\"pogos.backup\")\
local ui = pogos.ui\
local root = term.current()\
local FILES, MAX = net.service(\"files\"), backup.MAX\
local DOCS = pogos.home .. \"/Documents\"\
\
local files, used, quota, sel, top, armed = {}, 0, 0, nil, 0, nil\
local msg = \"Loading...\"\
local key -- made on first use: pog.e2e creates the key file if this computer has none\
local view, plans, plan, expires, buying = \"files\", {}, nil, nil, nil -- view: files | plans\
\
local function call(req, svc)\
  local s = pogos.net.session()\
  if not s then return nil, \"Offline: open Network Connections\" end\
  local r, err = rpc.call(s, svc or FILES, req, 10)\
  if not r then return nil, \"PogFiles: \" .. tostring(err) end\
  return r\
end\
\
local function loadPlans()\
  local r, err = call({ op = \"plans\" })\
  if not r then msg = err return end\
  plans, plan, expires, buying = type(r.plans) == \"table\" and r.plans or {}, r.current, tonumber(r.expires), nil\
end\
\
local function planName(id)\
  for _, p in ipairs(plans) do if p.id == id then return tostring(p.name) end end\
  return tostring(id or \"Free\")\
end\
\
-- Server names become local paths: a plain file name only.\
local function safe(n) return type(n) == \"string\" and n ~= \"\" and not n:find(\"[/\\\\:*?\\\"<>|]\") and not n:find(\"..\", 1, true) end\
\
local function refresh()\
  local r, err = call({ op = \"list\" })\
  if not r then msg = err return end\
  files, used, quota, plan, expires = {}, tonumber(r.used) or 0, tonumber(r.quota) or 0, r.plan, tonumber(r.expires)\
  for _, f in ipairs(type(r.files) == \"table\" and r.files or {}) do\
    if type(f) == \"table\" and safe(f.name) then files[#files + 1] = { name = f.name, size = tonumber(f.size) or 0 } end\
  end\
  table.sort(files, function(a, b) return a.name:lower() < b.name:lower() end)\
  sel, armed = nil, nil\
  msg = #files == 0 and \"No files yet: Upload one\" or nil\
end\
\
local function getKey()\
  key = key or backup.key()\
  return key\
end\
\
-- Pay the files server from Pog Wallet; it starts the plan when the bank tells it.\
local function buy(p)\
  local r, err = call({ op = \"pay\", to = FILES, amount = p.price, memo = \"plan:\" .. tostring(p.id) }, net.service(\"bank\"))\
  if not r then msg = err return end\
  sleep(1)\
  loadPlans()\
  msg = plan == p.id and (\"%s plan active. %d pog left.\"):format(tostring(p.name), tonumber(r.balance) or 0) or \"Paid: the plan starts in a moment. Press \\21.\"\
end\
\
local function backupNow(w, h)\
  local s = pogos.net.session()\
  if not s then msg = \"Offline: open Network Connections\" return end\
  local sent, skipped = backup.run(s, pogos.home, function(n)\
    ui.fill(root, 1, h, w, 1, colors.lightGray)\
    ui.text(root, 1, h, ui.trunc(\"Backing up \" .. n .. \"...\", w), colors.black, colors.lightGray)\
  end)\
  if not sent then msg = \"Backup stopped: \" .. tostring(skipped) return end\
  refresh() -- before the message: it sets its own\
  msg = (\"Backed up %d changed file(s)\"):format(sent) .. (#skipped > 0 and (\"; skipped %d (name or over 8 KB)\"):format(#skipped) or \"\")\
  view = \"plans\"\
end\
\
local function upload(w, h)\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 1, h, \"File:\", colors.black, colors.lightGray)\
  local path = ui.input(root, 7, h, w - 7, { default = DOCS .. \"/\" })\
  if not path or path == \"\" or fs.isDir(path) then msg = nil return end\
  local f = fs.open(path, \"rb\")\
  if not f then msg = \"No such file: \" .. path return end\
  local data = f.readAll() or \"\"\
  f.close()\
  if #data > MAX then msg = \"Too big: max \" .. MAX / 1024 .. \" KB per file\" return end\
  if not backup.okName(fs.getName(path)) then msg = \"PogFiles names: letters, digits, - _ . only\" return end\
  local r, err = call({ op = \"put\", name = fs.getName(path), data = box.seal(getKey(), data) })\
  if not r then msg = err return end\
  refresh()\
  msg = \"Uploaded \" .. fs.getName(path)\
end\
\
local function download(name)\
  local r, err = call({ op = \"get\", name = name })\
  if not r then msg = err return end\
  local data = box.open(getKey(), r.data) -- checks the box shape itself\
  if not data then msg = \"Can't decrypt: this computer has a different pog.e2e key\" return end\
  local path, n = DOCS .. \"/\" .. name, 1\
  while fs.exists(path) do n = n + 1 path = DOCS .. \"/\" .. name .. \".\" .. n end -- never overwrite a local file\
  local f = fs.open(path, \"wb\")\
  if not f then msg = \"Can't write \" .. path return end\
  f.write(data)\
  f.close()\
  msg = \"Saved to \" .. path:gsub(\"^\" .. pogos.home:gsub(\"%p\", \"%%%0\"), \"~\")\
end\
\
local function drawPlans(w, h, b)\
  b.back = ui.button(root, 1, 2, \"\\17 Back\", colors.black, colors.lightGray)\
  local y = 4\
  ui.text(root, 2, 3, ui.trunc(\"Plan: \" .. planName(plan) .. (expires and os.date(\" until %d %b\", math.floor(expires / 1000)) or \"\"), w - 2), colors.black, colors.white)\
  b.plans = {}\
  for i, p in ipairs(plans) do\
    local on = p.id == plan\
    local price = (tonumber(p.price) or 0) == 0 and \"free\" or (\"%s pog/%s days\"):format(tostring(p.price), tostring(p.days or 30))\
    local line = (\"%s %-5s %4d KB  %s\"):format(on and \"\\7\" or \" \", tostring(p.name), math.floor((tonumber(p.quota) or 0) / 1024), price)\
    ui.fill(root, 1, y, w, 1, buying == p.id and colors.cyan or colors.white)\
    ui.text(root, 1, y, ui.trunc(line, w), on and colors.green or colors.black, buying == p.id and colors.cyan or colors.white)\
    b.plans[i] = { x = 1, y = y, w = w, h = 1, p = p }\
    y = y + 1\
  end\
  y = y + 1\
  ui.text(root, 2, y, \"Back up My Documents\", colors.black, colors.white)\
  b.now = ui.button(root, 2, y + 1, \"Back up now\", colors.white, colors.green)\
  b.auto = ui.button(root, 16, y + 1, \"Auto: \" .. (settings.get(\"pogos.backup\", false) and \"On\" or \"Off\"), colors.black, colors.lightGray)\
  local last = settings.get(\"pogos.backupLast\")\
  ui.text(root, 2, y + 2, ui.trunc(last and os.date(\"Last backup %d %b %H:%M\", math.floor(last / 1000)) or \"Not backed up yet\", w - 2), colors.gray, colors.white)\
end\
\
refresh()\
while true do\
  local w, h = root.getSize()\
  local rows = h - 5\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  ui.text(root, 2, 1, \"PogFiles\", colors.white, colors.blue)\
  ui.fill(root, 1, 2, w, 1, colors.lightGray)\
  local b, x = {}, 1\
  if view == \"plans\" then drawPlans(w, h, b)\
  else\
    for _, k in ipairs({ { \"up\", \"Upload\" }, { \"down\", w < 39 and \"Get\" or \"Download\" }, { \"del\", armed and \"Sure?\" or \"Delete\" }, { \"ref\", \"\\21\" } }) do\
      b[k[1]] = ui.button(root, x, 2, k[2], (k[1] == \"up\" or k[1] == \"ref\" or sel) and colors.black or colors.gray, colors.lightGray)\
      x = x + #k[2] + 2\
    end\
    for i = 1, rows do\
      local f = files[top + i]\
      if not f then break end\
      local on = f.name == sel\
      local bg = on and colors.cyan or colors.white\
      local size = f.size < 1024 and f.size .. \" B\" or (\"%.1f KB\"):format(f.size / 1024)\
      ui.fill(root, 1, i + 2, w, 1, bg)\
      ui.text(root, 2, i + 2, ui.trunc(f.name, w - #size - 3), on and colors.white or colors.black, bg)\
      ui.text(root, w - #size, i + 2, size, on and colors.white or colors.gray, bg)\
    end\
    local more = w < 39 and \"More\" or \"Plans & backup\"\
    ui.text(root, 2, h - 1, ui.trunc((\"%d/%d KB used\"):format(math.ceil(used / 1024), math.floor(quota / 1024)), w - #more - 4), colors.gray, colors.white)\
    b.more = ui.button(root, w - #more - 1, h - 1, more, colors.white, colors.blue)\
  end\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 1, h, ui.trunc(msg or sel or \"\", w), colors.black, colors.lightGray)\
\
  local ev, a, cx, cy = os.pullEvent()\
  local wasArmed = armed\
  if ev == \"mouse_click\" and view == \"plans\" then\
    local hit\
    for _, r in ipairs(b.plans) do if ui.hit(r, cx, cy) then hit = r.p end end\
    if ui.hit(b.back, cx, cy) then view, msg = \"files\", nil\
    elseif ui.hit(b.now, cx, cy) then backupNow(w, h)\
    elseif ui.hit(b.auto, cx, cy) then\
      settings.set(\"pogos.backup\", not settings.get(\"pogos.backup\", false)) settings.save()\
      msg = settings.get(\"pogos.backup\") and \"My Documents backs up every 15 minutes\" or nil\
    elseif hit and hit.id ~= plan and (tonumber(hit.price) or 0) > 0 then\
      if buying ~= hit.id then buying, msg = hit.id, (\"Buy %s for %s pog? Click it again\"):format(tostring(hit.name), tostring(hit.price))\
      else msg = \"Paying...\" buy(hit) end\
    elseif hit and hit.id == plan and (tonumber(hit.price) or 0) > 0 then\
      if buying ~= hit.id then buying, msg = hit.id, (\"Add %s days for %s pog? Click it again\"):format(tostring(hit.days or 30), tostring(hit.price))\
      else msg = \"Paying...\" buy(hit) end\
    else buying = nil end\
  elseif ev == \"mouse_click\" then\
    if ui.hit(b.up, cx, cy) then upload(w, h)\
    elseif ui.hit(b.more, cx, cy) then view, msg = \"plans\", \"Loading...\" loadPlans() if msg == \"Loading...\" then msg = nil end\
    elseif ui.hit(b.ref, cx, cy) then msg = \"Loading...\" refresh()\
    elseif sel and ui.hit(b.down, cx, cy) then download(sel)\
    elseif sel and ui.hit(b.del, cx, cy) then\
      if armed ~= sel then armed, msg = sel, \"Delete \" .. sel .. \"? Click Sure?\"\
      else\
        local r, err = call({ op = \"del\", name = sel })\
        if r then local n = sel refresh() msg = \"Deleted \" .. n else msg = err end\
      end\
    elseif cy >= 3 and cy <= rows + 2 and files[top + cy - 2] then sel, msg = files[top + cy - 2].name, nil\
    end\
  elseif ev == \"mouse_scroll\" and view == \"files\" then top = math.max(0, math.min(top + a, #files - rows))\
  end\
  if ev == \"mouse_click\" and armed and armed == wasArmed then armed = nil end -- any other click disarms Delete\
end\
",
["pogos/apps/control.lua"] = "-- Control Panel, XP-style: pick a category, then a setting. Click a setting to change it.\
local ui = pogos.ui\
local root = term.current()\
local msg\
local COLORS = { colors.orange, colors.lime, colors.cyan, colors.red, colors.yellow, colors.green, colors.blue, colors.lightBlue }\
\
local function ask(label, o)\
  local w, h = root.getSize()\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, label, colors.black, colors.lightGray)\
  return ui.input(root, #label + 3, h, w - #label - 3, o)\
end\
\
local function saveUsers(users)\
  settings.set(\"pogos.users\", users)\
  settings.save()\
end\
\
local actions = {\
  { \"Wallpaper\", function()\
    local order = { \"bliss\", \"plasma\", \"server\" }\
    local cur = settings.get(\"pogos.wallpaper\", pogos.edition == \"server\" and \"server\" or \"bliss\")\
    local i = 1\
    for k, v in ipairs(order) do if v == cur then i = k end end\
    settings.set(\"pogos.wallpaper\", order[i % #order + 1])\
    settings.save()\
    pogos.settingsChanged()\
    msg = \"Wallpaper: \" .. order[i % #order + 1]\
  end, function() return settings.get(\"pogos.wallpaper\", pogos.edition == \"server\" and \"server\" or \"bliss\") end },\
  { \"Wallpaper picture\", function()\
    -- A Paint picture (or any .nfp), from a path or downloaded from a URL into My Documents.\
    -- Photos (JPEG, PNG) must be converted on a PC first: tools/img2nfp.py.\
    local notPaint = \"Not a Paint picture: convert photos to .nfp with tools/img2nfp.py\"\
    local src = ask(\"File or URL:\", { default = pogos.home .. \"/Documents/\" })\
    if not src or src == \"\" then return end\
    local path = src\
    if src:match(\"^https?://\") then\
      if not http then msg = \"HTTP is off on this server\" return end\
      local r, err = http.get(src)\
      if not r then msg = \"Download failed: \" .. tostring(err) return end\
      local body = r.readAll() or \"\"\
      r.close()\
      if body:find(\"[^0-9a-f \\r\\n]\") then msg = notPaint return end\
      local n, base = 1, pogos.home .. \"/Documents/\" .. ((src:match(\"([%w%-_%.]+)$\") or \"wallpaper\"):gsub(\"%.nfp$\", \"\")) .. \".nfp\"\
      path = base\
      while fs.exists(path) do n = n + 1 path = base:gsub(\"%.nfp$\", \".\" .. n .. \".nfp\") end\
      local f = fs.open(path, \"w\")\
      if not f then msg = \"Can't save \" .. path return end\
      f.write(body) f.close()\
    end\
    if not fs.exists(path) or fs.isDir(path) then msg = \"No such file: \" .. path return end\
    local f = fs.open(path, \"rb\")\
    local bad = f and (f.readAll() or \"\"):find(\"[^0-9a-f \\r\\n]\")\
    if f then f.close() end\
    if bad then msg = notPaint return end\
    settings.set(\"pogos.wallpaper\", path)\
    settings.save()\
    pogos.settingsChanged()\
    msg = \"Wallpaper: \" .. fs.getName(path)\
  end },\
  { \"Change my password\", function()\
    local pw = ask(\"New password:\", { mask = \"*\" })\
    if not pw then return end\
    if pw == \"\" then\
      if (ask(\"Remove password? y/n:\") or \"\"):lower() ~= \"y\" then msg = \"Password not changed.\" return end\
    elseif ask(\"Type it again:\", { mask = \"*\" }) ~= pw then msg = \"They don't match. Password not changed.\" return end\
    local users = settings.get(\"pogos.users\", {})\
    users[pogos.user].hash = pw ~= \"\" and pogos.hash(pogos.user, pw) or nil\
    saveUsers(users)\
    msg = pw ~= \"\" and \"Password changed.\" or \"Password removed.\"\
  end },\
  { \"Change my picture\", function()\
    local users = settings.get(\"pogos.users\", {})\
    local u = users[pogos.user]\
    local i = 0\
    for k, c in ipairs(COLORS) do if c == u.color then i = k end end\
    u.color = COLORS[i % #COLORS + 1]\
    saveUsers(users)\
    msg = \"Picture changed. Shows at next logon.\"\
  end },\
  { \"Add a user\", function()\
    local name = ask(\"User name:\")\
    if not name or name == \"\" then return end\
    if not name:match(\"^[%w_%-]+$\") then msg = \"Letters, digits, _ or - only.\" return end\
    local users = settings.get(\"pogos.users\", {})\
    if users[name] then msg = name .. \" already exists.\" return end\
    local pw = ask(\"Password (blank = none):\", { mask = \"*\" })\
    if not pw then return end\
    if pw ~= \"\" and ask(\"Type it again:\", { mask = \"*\" }) ~= pw then msg = \"They don't match. \" .. name .. \" not added.\" return end\
    users[name] = { hash = pw ~= \"\" and pogos.hash(name, pw) or nil, color = COLORS[math.random(#COLORS)] }\
    saveUsers(users)\
    fs.makeDir(\"/home/\" .. name .. \"/Documents\")\
    msg = \"Added \" .. name .. \".\"\
  end },\
  { \"Remove a user\", function()\
    local name = ask(\"Remove user:\")\
    local users = settings.get(\"pogos.users\", {})\
    if not name or not users[name] then msg = name and name ~= \"\" and \"No such user.\" or nil return end\
    if name == pogos.user then msg = \"You can't remove yourself.\" return end\
    users[name] = nil\
    saveUsers(users)\
    msg = \"Removed \" .. name .. \" (files kept in /home/\" .. name .. \").\"\
  end },\
  { \"Edition\", function()\
    local e = settings.get(\"pogos.edition\", \"home\") == \"home\" and \"server\" or \"home\"\
    settings.set(\"pogos.edition\", e)\
    settings.save()\
    msg = \"Edition: \" .. e .. \". Takes effect after restart.\"\
  end, function() return settings.get(\"pogos.edition\", \"home\") end },\
  { \"Computer name\", function()\
    local l = ask(\"Name:\", { default = os.getComputerLabel() or \"\" })\
    if l then os.setComputerLabel(l ~= \"\" and l or nil) msg = \"Computer name saved.\" end\
  end, function() return os.getComputerLabel() or \"(none)\" end },\
  { \"PogOS Update\", function() pogos.run(\"update\") end },\
}\
\
local function cycle(key, order, default)\
  local cur, i = settings.get(key, default), 0\
  for k, v in ipairs(order) do if v == cur then i = k end end\
  settings.set(key, order[i % #order + 1])\
  settings.save()\
  return order[i % #order + 1]\
end\
\
local function onOff(key, default) return settings.get(key, default) and \"on\" or \"off\" end\
\
actions[#actions + 1] = { \"Screen saver\", function() msg = \"Screen saver: \" .. cycle(\"pogos.saver\", { \"none\", \"blank\", \"starfield\", \"logo\" }, \"none\") end,\
  function() return settings.get(\"pogos.saver\", \"none\") end }\
actions[#actions + 1] = { \"Screen saver wait\", function() msg = \"Wait \" .. cycle(\"pogos.saverDelay\", { 1, 3, 5, 10, 15 }, 5) .. \" minutes\" end,\
  function() return settings.get(\"pogos.saverDelay\", 5) .. \" min\" end }\
actions[#actions + 1] = { \"Password on resume\", function()\
  settings.set(\"pogos.saverLock\", not settings.get(\"pogos.saverLock\", false)) settings.save()\
  msg = \"Password on resume: \" .. onOff(\"pogos.saverLock\", false)\
end, function() return onOff(\"pogos.saverLock\", false) end }\
actions[#actions + 1] = { \"Sounds\", function()\
  settings.set(\"pogos.sounds\", not settings.get(\"pogos.sounds\", true)) settings.save()\
  msg = \"Sounds: \" .. onOff(\"pogos.sounds\", true) .. (peripheral.find(\"speaker\") and \"\" or \" (attach a speaker)\")\
end, function() return onOff(\"pogos.sounds\", true) end }\
actions[#actions + 1] = { \"AutoPlay\", function()\
  settings.set(\"pogos.autoplay\", not settings.get(\"pogos.autoplay\", true)) settings.save()\
  msg = \"AutoPlay: \" .. onOff(\"pogos.autoplay\", true) .. \" (ask what to do with a new music disc)\"\
end, function() return onOff(\"pogos.autoplay\", true) end }\
actions[#actions + 1] = { \"Chat room alerts\", function()\
  msg = \"Room alerts: \" .. cycle(\"pogos.roomAlerts\", { \"mentions\", \"all\", \"off\" }, \"mentions\")\
end, function() return settings.get(\"pogos.roomAlerts\", \"mentions\") end }\
local function monitors() -- \"computer\" plus each advanced (clickable) monitor\
  local out = { \"computer\" }\
  for _, n in ipairs(peripheral.getNames()) do\
    if peripheral.getType(n) == \"monitor\" and peripheral.call(n, \"isColour\") then out[#out + 1] = n end\
  end\
  return out\
end\
local function tooSmall(d) -- same limit as wm.lua's attach\
  if d == \"computer\" or peripheral.getType(d) ~= \"monitor\" then return nil end\
  peripheral.call(d, \"setTextScale\", settings.get(\"pogos.displayScale\", 0.5))\
  local w, h = peripheral.call(d, \"getSize\")\
  if w < 39 or h < 19 then return (\"Monitor %s is %dx%d; PogOS needs 39x19. Use more blocks or a smaller text size.\"):format(d, w, h) end\
end\
actions[#actions + 1] = { \"Display\", function()\
  local d = cycle(\"pogos.display\", monitors(), \"computer\")\
  pogos.settingsChanged()\
  msg = d == \"computer\" and \"Display: this computer\" or (\"Display: monitor %s. Keyboard stays here.\"):format(d)\
  msg = tooSmall(d) or msg\
  if #monitors() == 1 then msg = \"No advanced monitor attached.\" end\
end, function() return settings.get(\"pogos.display\", \"computer\") end }\
actions[#actions + 1] = { \"Monitor text size\", function()\
  msg = \"Monitor text size \" .. cycle(\"pogos.displayScale\", { 0.5, 1, 1.5, 2 }, 0.5) .. \" (smaller fits more)\"\
  msg = tooSmall(settings.get(\"pogos.display\", \"computer\")) or msg\
  pogos.settingsChanged()\
end, function() return tostring(settings.get(\"pogos.displayScale\", 0.5)) end }\
\
local byName = {}\
for _, a in ipairs(actions) do byName[a[1]] = a end\
local CATS = {\
  { \"Appearance and Themes\", { \"Wallpaper\", \"Wallpaper picture\", \"Screen saver\", \"Screen saver wait\", \"Password on resume\" } },\
  { \"User Accounts\", { \"Change my password\", \"Change my picture\", \"Add a user\", \"Remove a user\" } },\
  { \"Display and Sound\", { \"Display\", \"Monitor text size\", \"Sounds\", \"AutoPlay\", \"Chat room alerts\" } },\
  { \"System\", { \"Edition\", \"Computer name\", \"PogOS Update\" } },\
}\
\
local cat -- open category, or nil for the list of categories\
while true do\
  local w, h = root.getSize()\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  local rows = {}\
  if cat then\
    ui.text(root, 1, 1, \" \\17 Back \", colors.white, colors.cyan)\
    ui.text(root, 11, 1, ui.trunc(cat[1], w - 11), colors.white, colors.blue)\
    for i, name in ipairs(cat[2]) do\
      local a = byName[name]\
      rows[i] = a\
      ui.text(root, 2, 2 + i, \"\\16 \" .. name, colors.blue, colors.white)\
      local v = ui.trunc(a[3] and a[3]() or \"\", w - #name - 5)\
      ui.text(root, w - #v, 2 + i, v, colors.gray, colors.white)\
    end\
  else\
    ui.text(root, 2, 1, \"Pick a category\", colors.white, colors.blue)\
    for i, c in ipairs(CATS) do\
      rows[i] = c\
      ui.text(root, 2, 2 * i + 1, \"\\16 \" .. c[1], colors.blue, colors.white)\
    end\
  end\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, ui.trunc(msg or \"Logged on as \" .. pogos.user, w - 2), colors.black, colors.lightGray)\
  local ev, _, x, y = os.pullEvent()\
  if ev == \"mouse_click\" then\
    if cat and y == 1 and x <= 9 then cat, msg = nil, nil\
    elseif cat and rows[y - 2] and x < w then msg = nil rows[y - 2][2]()\
    elseif not cat and y % 2 == 1 and rows[(y - 1) / 2] then cat, msg = rows[(y - 1) / 2], nil end\
  end\
end\
",
["pogos/apps/explorer.lua"] = "-- PogNet Explorer: the pogweb browser in a window. explorer.lua [address]\
package.path = \"/?.lua;\" .. package.path\
local page = require(\"pog.page\")\
local ui = pogos.ui\
local root = term.current()\
\
local HELP = [[# Welcome to PogNet Explorer\
Type an address in the bar above, e.g. www.robf.pognet, a short name like search, market or chat, or words to search PogSearch.\
\
# Your computer\
You are ]] .. (pogos.net.name() or \"offline (open Network Connections)\") .. [[\
\
Host a site: switch to the Server edition (Control Panel), then put pages in /srv/www and press Start in Server Manager.\
\
# Page markup\
## Lines\
* # and ## start headings, --- draws a line, * or - starts a list item, > shades a box.\
* | a | b | rows make a table; a |---| line under the first row makes it the header.\
## Links\
Square brackets then round brackets make a link: [this one](about:home) goes home, and a link to /about stays on the same site. A label starting with ? asks for text first, ! makes a button: [!Home](about:home). A pay: link offers a payment. ~Tildes~ make text dim.]]\
\
local addr, back, fwd = nil, {}, {}\
local lines, links, scroll, status, text = {}, {}, 0, \"Done\", \"\"\
local goHistory = {}\
-- Favorites and history, per user: { fav = { address, ... }, hist = { newest first } }\
local DB = pogos.home .. \"/.explorer\"\
local saved = require(\"pog.db\").load(DB)\
saved.fav, saved.hist = saved.fav or {}, saved.hist or {}\
local drop, homeHits -- the open Favorites menu; clickable parts of the start page\
local TILES = { { \"Search\", \"search\", \"explorer\" }, { \"Sites\", \"sites\", \"network\" }, { \"Market\", \"market\", \"store\" },\
  { \"PogApps\", \"apps\", \"store\" }, { \"Chat\", \"chat\", \"messenger\" }, { \"Help\", \"about:help\", \"about\" } }\
\
local function isFav(a) for i, f in ipairs(saved.fav) do if f == a then return i end end end\
local function addHistory(a)\
  if a:match(\"^about:\") then return end\
  for i = #saved.hist, 1, -1 do if saved.hist[i] == a then table.remove(saved.hist, i) end end\
  table.insert(saved.hist, 1, a)\
  saved.hist[31] = nil\
  require(\"pog.db\").save(DB, saved)\
end\
\
-- Returns the page text, and true when the site served it.\
local function fetch(address)\
  if address == \"about:help\" then return HELP end\
  if address == \"about:home\" then return \"\" end\
  local host, path = page.split(address)\
  if not host then return \"# Bad address\\n\" .. address end\
  local ok, e = pogos.net.send(host, { pogweb = \"get\", path = path })\
  if not ok then return \"# You are offline\\n\" .. tostring(e) end\
  local timer = os.startTimer(5)\
  while true do\
    local ev, src, data, kind = os.pullEvent()\
    if ev == \"timer\" and src == timer then return \"# No answer\\n\" .. host .. \" did not reply. Is it hosting a site?\" end\
    if ev == \"pog_message\" then\
      if kind == \"err\" and type(data) == \"table\" and data.dst == host then\
        os.cancelTimer(timer)\
        return \"# Can't reach \" .. host .. \"\\n\" .. tostring(data.reason)\
      end\
      if src == host and type(data) == \"table\" and data.pogweb == \"page\" and data.path == path then\
        os.cancelTimer(timer)\
        if data.status == 200 then return tostring(data.body), true end\
        return \"# \" .. tostring(data.status) .. \"\\n\" .. tostring(data.body or address)\
      end\
    end\
  end\
end\
\
local function bars(loading)\
  local w = root.getSize()\
  ui.fill(root, 1, 1, w, 1, colors.lightGray)\
  local b = {\
    back = ui.button(root, 1, 1, \"\\17\", #back > 0 and colors.black or colors.gray, colors.lightGray),\
    fwd = ui.button(root, 4, 1, \"\\16\", #fwd > 0 and colors.black or colors.gray, colors.lightGray),\
    reload = ui.button(root, 7, 1, \"Refresh\", colors.black, colors.lightGray),\
    home = ui.button(root, 16, 1, \"Home\", colors.black, colors.lightGray),\
    fav = ui.button(root, 22, 1, \"\\3\", addr and isFav(addr) and colors.red or colors.black, drop and colors.white or colors.lightGray),\
  }\
  ui.fill(root, 1, 2, w, 1, colors.lightGray)\
  ui.text(root, 1, 2, \"Address\", colors.gray, colors.lightGray)\
  ui.fill(root, 9, 2, w - 12, 1, colors.white)\
  ui.text(root, 10, 2, ui.trunc(addr or \"\", w - 14), colors.black, colors.white)\
  b.go = ui.button(root, w - 3, 2, \"Go\", colors.white, colors.green)\
  if loading then\
    local _, h = root.getSize()\
    ui.fill(root, 1, h, w, 1, colors.lightGray)\
    ui.text(root, 2, h, ui.trunc(\"Opening \" .. addr .. \"...\", w - 2), colors.black, colors.lightGray)\
  end\
  return b\
end\
\
local function open(address, remember)\
  if remember and addr then back[#back + 1] = addr fwd = {} end\
  drop = nil\
  if not address:match(\"^about:\") then -- same rules as pogweb: \"search\" is a registry alias, plain words search PogSearch\
    local host, session = page.split(address), pogos.net.session()\
    if not (host and (host:find(\".\", 1, true) or (session and page.alias(session, address)))) then\
      address = require(\"pog.net\").service(\"search\") .. \"/find?q=\" .. page.encode(address)\
    end\
  end\
  addr = address\
  bars(true)\
  local host = page.split(address)\
  local session = host and not host:find(\".\", 1, true) and pogos.net.session()\
  local fine\
  text, fine = fetch(session and page.alias(session, address) or address)\
  lines, links = page.layout(text, (root.getSize()) - 1)\
  scroll = 0\
  status = text:match(\"^# %d%d%d\\n\") and \"Error\" or \"Done\"\
  if fine then addHistory(address) end\
  pogos.setTitle(address .. \" - PogNet Explorer\")\
end\
\
-- The start page: a search box, tiles for favorites and DC services, and recent pages.\
local function drawHome(w, h)\
  homeHits = {}\
  ui.fill(root, 1, 3, w, h - 3, colors.white)\
  ui.fill(root, 1, 3, w, 1, colors.blue)\
  ui.text(root, 2, 3, ui.trunc(\"PogNet Explorer  \" .. (pogos.net.name() or \"offline\"), w - 2), colors.white, colors.blue)\
  ui.fill(root, 2, 5, w - 2, 1, colors.lightGray)\
  ui.text(root, 3, 5, ui.trunc(\"Search PogNet or type an address\", w - 4), colors.gray, colors.lightGray)\
  homeHits[#homeHits + 1] = { x = 2, y = 5, w = w - 2, h = 1, search = true }\
  local tiles = {}\
  for _, f in ipairs(saved.fav) do tiles[#tiles + 1] = { (f:match(\"^[^/]+\"):gsub(\"%.pognet$\", \"\")), f, \"explorer\", true } end\
  for _, t in ipairs(TILES) do tiles[#tiles + 1] = t end\
  local per, x, y = math.max(1, math.floor((w - 1) / 9)), 2, 7\
  for i, t in ipairs(tiles) do\
    if y + 2 > h - 1 then break end\
    local bg = t[4] and colors.yellow or colors.lightBlue\
    ui.fill(root, x, y, 8, 3, bg)\
    ui.icon(root, x + 2, y, t[3], bg)\
    ui.center(root, y + 2, t[1], colors.black, bg, x, 8)\
    homeHits[#homeHits + 1] = { x = x, y = y, w = 8, h = 3, go = t[2] }\
    if i % per == 0 then x, y = 2, y + 4 else x = x + 9 end\
  end\
  if x ~= 2 then y = y + 4 end\
  if y < h - 1 and #saved.hist > 0 then\
    ui.text(root, 2, y, \"Recent\", colors.gray, colors.white)\
    for i = 1, math.min(#saved.hist, h - 1 - y - 1) do\
      ui.text(root, 3, y + i, ui.trunc(saved.hist[i], w - 4), colors.blue, colors.white)\
      homeHits[#homeHits + 1] = { x = 3, y = y + i, w = math.min(#saved.hist[i], w - 4), h = 1, go = saved.hist[i] }\
    end\
  end\
end\
\
-- Favorites menu under the heart button: add/remove this page, favorites, then history.\
local function drawDrop(w, h)\
  local items = {}\
  if addr and not addr:match(\"^about:\") then items[1] = { isFav(addr) and \"Remove from Favorites\" or \"Add to Favorites\", toggle = true } end\
  if #saved.fav + #saved.hist == 0 and not items[1] then items[1] = { \"No favorites or history yet\", head = true } end\
  for _, f in ipairs(saved.fav) do items[#items + 1] = { \"\\3 \" .. f, go = f } end\
  if #saved.hist > 0 then items[#items + 1] = { \"History\", head = true } end\
  for _, a in ipairs(saved.hist) do items[#items + 1] = { \"  \" .. a, go = a } end\
  local dw = math.min(w - 1, 30)\
  local dx = math.max(1, math.min(22, w - dw))\
  drop = {}\
  for i, it in ipairs(items) do\
    if i > h - 2 then break end\
    local bg = it.head and colors.lightGray or colors.white\
    ui.fill(root, dx, i + 1, dw, 1, bg)\
    ui.text(root, dx + 1, i + 1, ui.trunc(it[1], dw - 2), it.head and colors.gray or colors.black, bg)\
    if not it.head then drop[#drop + 1] = { x = dx, y = i + 1, w = dw, h = 1, it = it } end\
  end\
end\
\
-- page.layout line kinds, as blit colours (same theme as pogweb)\
local BG = { h1 = \"b\", quote = \"8\", head = \"7\" }\
local FG = { h1 = \"0\", h2 = \"b\", rule = \"8\", head = \"0\" }\
\
local function draw()\
  local w, h = root.getSize()\
  local b = bars()\
  if addr == \"about:home\" then drawHome(w, h)\
  else homeHits = nil\
  for row = 1, h - 3 do\
    local line = lines[scroll + row]\
    local text, fg, bg = {}, {}, {}\
    local kind = line and (line.kind or line.heading and \"h2\")\
    local lb = BG[kind] or line and line.alt and \"8\" or \"0\"\
    for _, cell in ipairs(line and line.cells or {}) do\
      local l = cell[2] and links[cell[2]]\
      text[#text + 1] = cell[1]\
      fg[#fg + 1] = l and l.button and \"0\" or l and \"b\" or cell[3] == \"dim\" and \"7\" or FG[kind] or \"f\"\
      bg[#bg + 1] = l and l.button and \"d\" or lb\
    end\
    local pad = w - #text\
    root.setCursorPos(1, row + 2)\
    root.blit(table.concat(text) .. (\" \"):rep(pad), table.concat(fg) .. (\"f\"):rep(pad), table.concat(bg) .. lb:rep(pad))\
  end\
  local rows = h - 3\
  if #lines > rows then -- scroll bar in the last column, which page.layout leaves free\
    local th = math.max(1, math.floor(rows * rows / #lines))\
    local ty = math.floor((rows - th) * scroll / (#lines - rows) + 0.5)\
    ui.fill(root, w, 3, 1, rows, colors.lightGray)\
    ui.fill(root, w, 3 + ty, 1, th, colors.gray)\
  end\
  end\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, ui.trunc(status, w - 12), colors.black, colors.lightGray)\
  if drop then drawDrop(w, h) end\
  ui.text(root, w - 8, h, pogos.net.online() and \"\\7 PogNet\" or \"\\7 Offline\", pogos.net.online() and colors.green or colors.red, colors.lightGray)\
  return b\
end\
\
-- Bottom-bar question. kind \"text\": returns typed text; \"yesno\": returns true for the first button.\
local function ask(label, yes)\
  local w, h = root.getSize()\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, ui.trunc(label, w - 2), colors.black, colors.lightGray)\
  if not yes then return ui.input(root, #label + 3, h, w - #label - 3) end\
  local ok = ui.button(root, w - #yes - 12, h, yes, colors.white, colors.green)\
  local no = ui.button(root, w - 9, h, \"Cancel\", colors.black, colors.white)\
  while true do\
    local ev, a, x, y = os.pullEvent()\
    if ev == \"mouse_click\" and ui.hit(ok, x, y) or ev == \"key\" and a == keys.enter then return true end\
    if ev == \"mouse_click\" and ui.hit(no, x, y) or ev == \"key\" and a == keys.escape then return false end\
  end\
end\
\
local function pay(target)\
  local to, amount, memo = page.pay(target)\
  if not to then status = \"Bad payment link\" return end\
  if not ask((\"Pay %d pog to %s?\"):format(amount, to), \"Pay\") then return end\
  local s, e = pogos.net.session()\
  local r, err = nil, e\
  if s then r, err = require(\"pog.rpc\").call(s, require(\"pog.net\").service(\"bank\"), { op = \"pay\", to = to, amount = amount, memo = memo }, 10) end\
  status = r and (\"Paid %d pog, receipt #%d, balance %d\"):format(amount, r.id, r.balance) or \"Payment failed: \" .. tostring(err)\
  if r then pogos.notify(\"Payment sent\", (\"%d pog to %s\"):format(amount, to), \"bank\") end\
end\
\
local function follow(l)\
  local target = l.target\
  if l.input then\
    local typed = ask(\"Type, then Enter:\")\
    if not typed then return end\
    target = target .. page.encode(typed)\
  end\
  if target:match(\"^pay:\") then return pay(target) end\
  open(page.resolve(page.split(addr) or \"\", target), true)\
end\
\
local function clamp(v) local _, h = root.getSize() return math.max(0, math.min(v, #lines - (h - 3))) end\
\
open((...) or settings.get(\"pogos.homepage\", \"about:home\"))\
while true do\
  local b = draw()\
  local w, h = root.getSize()\
  local ev, a, x, y = os.pullEvent()\
  local rows = h - 3\
  if ev == \"mouse_click\" and drop then\
    local hit\
    for _, r in ipairs(drop) do if ui.hit(r, x, y) then hit = r.it end end\
    drop = nil\
    if hit and hit.toggle and addr then\
      local i = isFav(addr)\
      if i then table.remove(saved.fav, i) status = \"Removed from Favorites\" else saved.fav[#saved.fav + 1] = addr status = \"Added to Favorites\" end\
      require(\"pog.db\").save(DB, saved)\
    elseif hit and hit.go then open(hit.go, true) end\
  elseif (ev == \"mouse_click\" or ev == \"mouse_drag\") and x == w and y > 2 and y < h and #lines > rows and not homeHits then\
    scroll = clamp(math.floor((y - 3) / math.max(1, rows - 1) * (#lines - rows) + 0.5))\
  elseif ev == \"mouse_click\" and homeHits and y > 2 and y < h then\
    for _, r in ipairs(homeHits) do\
      if ui.hit(r, x, y) then\
        if r.go then open(r.go, true) break end\
        local to = ui.input(root, 3, 5, w - 4, { bg = colors.lightGray, history = goHistory })\
        if to and to ~= \"\" then goHistory[#goHistory + 1] = to open(to, true) end\
        break\
      end\
    end\
  elseif ev == \"mouse_click\" then\
    if ui.hit(b.fav, x, y) then drop = true\
    elseif ui.hit(b.back, x, y) and #back > 0 then fwd[#fwd + 1] = addr open(table.remove(back))\
    elseif ui.hit(b.fwd, x, y) and #fwd > 0 then back[#back + 1] = addr open(table.remove(fwd))\
    elseif ui.hit(b.reload, x, y) then open(addr)\
    elseif ui.hit(b.home, x, y) then open(settings.get(\"pogos.homepage\", \"about:home\"), true)\
    elseif y == 2 and x >= 9 then\
      local to = ui.input(root, 10, 2, w - 14, { default = addr ~= \"about:home\" and addr or \"\", history = goHistory })\
      if to and to ~= \"\" then goHistory[#goHistory + 1] = to open(to, true) end\
    elseif y > 2 and y < h then\
      local line = lines[scroll + y - 2]\
      local cell = line and line.cells[x]\
      if cell and cell[2] then follow(links[cell[2]]) end\
    end\
  elseif ev == \"mouse_scroll\" then scroll = clamp(scroll + a)\
  elseif ev == \"key\" then\
    if a == keys.up then scroll = clamp(scroll - 1)\
    elseif a == keys.down then scroll = clamp(scroll + 1)\
    elseif a == keys.pageUp then scroll = clamp(scroll - (h - 3))\
    elseif a == keys.pageDown then scroll = clamp(scroll + (h - 3))\
    elseif a == keys.f5 then open(addr) end\
  elseif ev == \"term_resize\" then lines, links = page.layout(text, w - 1) scroll = clamp(scroll)\
  end\
end\
",
["pogos/apps/files.lua"] = "-- Files: browse the computer. files.lua [folder]. Deleting moves to the Recycle Bin (/.trash).\
-- Right-click a file or empty space for a menu. F2 renames, Ctrl+C / Ctrl+V copy and paste, Delete deletes.\
local ui = pogos.ui\
local root = term.current()\
local TRASH = \".trash\"\
local ORIGINS = \".trash/.origins\" -- name in the bin -> where it was deleted from\
local dir = fs.combine((...) or \"/\")\
local entries, sel, scroll, msg = {}, nil, 0, nil\
local lastClick = { t = -1 }\
local menu, clip, held = nil, nil, {} -- menu: the open right-click menu { x, y, items = { { label, action } } }; clip: a copied path\
\
local function load()\
  entries, sel, scroll = {}, nil, 0\
  if dir == TRASH then fs.makeDir(TRASH) end\
  local ok, list = pcall(fs.list, dir)\
  if not ok then msg = list return end\
  for _, n in ipairs(list) do\
    if n:sub(1, 1) ~= \".\" then\
      local p = fs.combine(dir, n)\
      entries[#entries + 1] = { name = n, path = p, dir = fs.isDir(p), size = not fs.isDir(p) and fs.getSize(p) or nil }\
    end\
  end\
  table.sort(entries, function(a, b) if a.dir ~= b.dir then return a.dir end return a.name < b.name end)\
  pogos.setTitle(dir == TRASH and \"Recycle Bin\" or dir == \"\" and \"My Computer\" or fs.getName(dir))\
end\
\
local buttons = {}\
local function draw()\
  local w, h = root.getSize()\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.lightGray)\
  buttons = {}\
  local x = 1\
  local function btn(label, action)\
    buttons[#buttons + 1] = ui.button(root, x, 1, label, colors.black, colors.lightGray)\
    buttons[#buttons].action = action\
    x = x + #label + 2\
  end\
  local narrow = w < 39\
  btn(\"\\24 Up\", \"up\")\
  if dir == TRASH then btn(\"Restore\", \"restore\") btn(\"Empty bin\", \"empty\")\
  else btn(narrow and \"Folder\" or \"New folder\", \"mkdir\") btn(narrow and \"File\" or \"New file\", \"touch\") btn(narrow and \"Del\" or \"Delete\", \"delete\") end\
  ui.fill(root, 1, 2, w, 1, colors.lightGray)\
  ui.text(root, 1, 2, \"Address\", colors.gray, colors.lightGray)\
  ui.fill(root, 9, 2, w - 9, 1, colors.white)\
  ui.text(root, 10, 2, ui.trunc(\"/\" .. dir, w - 11), colors.black, colors.white)\
  local rows = h - 3\
  for i = 1, rows do\
    local e = entries[i + scroll]\
    if e then\
      local on = sel == i + scroll\
      local bg = on and colors.blue or colors.white\
      ui.fill(root, 1, 2 + i, w, 1, bg)\
      root.setCursorPos(2, 2 + i)\
      root.blit(e.dir and \"\\143\" or \"\\138\", e.dir and \"1\" or \"8\", on and \"b\" or \"0\")\
      ui.text(root, 4, 2 + i, ui.trunc(e.name, w - 12), on and colors.white or colors.black, bg)\
      if e.size then ui.text(root, w - 7, 2 + i, (\"%6s\"):format(e.size < 1024 and e.size .. \"B\" or math.floor(e.size / 1024) .. \"K\"), on and colors.white or colors.gray, bg) end\
    end\
  end\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, ui.trunc(msg or (#entries .. \" object(s)\" .. (fs.isReadOnly(dir) and \", read-only\" or \"\")), w - 2), colors.black, colors.lightGray)\
  if menu then\
    local labels = {}\
    for i, it in ipairs(menu.items) do labels[i] = it[1] end\
    menu.rects = ui.menu(root, menu.x, menu.y, labels)\
  end\
end\
\
local function origins()\
  local f = fs.open(ORIGINS, \"r\")\
  local t = f and textutils.unserialize(f.readAll())\
  if f then f.close() end\
  return type(t) == \"table\" and t or {}\
end\
\
local function saveOrigins(t)\
  local f = fs.open(ORIGINS, \"w\")\
  f.write(textutils.serialize(t))\
  f.close()\
end\
\
local function open(e)\
  if e.dir then dir = e.path return load() end\
  local ext = e.name:match(\"%.(%w+)$\")\
  if ext == \"lua\" then pogos.exec(\"/\" .. e.path)\
  elseif ext == \"nfp\" then pogos.run(\"paint\", \"/\" .. e.path)\
  elseif ext == \"dfpwm\" then pogos.run(\"media\", \"/\" .. e.path)\
  else pogos.run(\"notepad\", \"/\" .. e.path) end\
end\
\
local function ask(prompt, default)\
  held = {} -- the prompt swallows the key_up\
  local w, h = root.getSize()\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, prompt, colors.black, colors.lightGray)\
  return ui.input(root, #prompt + 3, h, w - #prompt - 3, { default = default })\
end\
\
local function pick(name) for i, x in ipairs(entries) do if x.name == name then sel = i end end end\
\
-- A name a new file or a pasted copy can take here: name, else \"Copy of name\", \"Copy (2) of name\", ...\
local function freeName(name, copy)\
  local n, try = 1, name\
  while fs.exists(fs.combine(dir, try)) do\
    if not copy then return nil end\
    try = (n == 1 and \"Copy of \" or (\"Copy (%d) of \"):format(n)) .. name\
    n = n + 1\
  end\
  return try\
end\
\
-- PogOS, pognet, everyone's files and the startup file: without them the computer doesn't start.\
local function isSystem(path)\
  local top = path:match(\"^[^/]+\")\
  return top == \"pogos\" or top == \"pog\" or path == \"home\" or path == \"startup.lua\"\
end\
\
local function run(action)\
  local e = sel and entries[sel]\
  if e and (action == \"delete\" or action == \"rename\") and isSystem(e.path) then msg = e.name .. \" is part of PogOS: it can't be changed here\" return end\
  if action == \"up\" then\
    if dir ~= \"\" then dir = fs.getDir(dir) == \"..\" and \"\" or fs.getDir(dir) load() end\
  elseif action == \"mkdir\" then\
    local name = ask(\"Folder name:\")\
    if name and name ~= \"\" then\
      local ok, err = pcall(fs.makeDir, fs.combine(dir, name))\
      load()\
      if not ok then msg = err end\
    end\
  elseif action == \"touch\" then\
    local name = ask(\"File name:\", \"New Text Document.txt\")\
    if not name or name == \"\" then return end\
    if not freeName(name) then msg = name .. \" already exists\" return end\
    local ok, err = pcall(function() local f = assert(fs.open(fs.combine(dir, name), \"w\")) f.close() end)\
    load()\
    if ok then pick(name) msg = \"Created \" .. name else msg = err end\
  elseif action == \"rename\" and e then\
    local name = ask(\"Rename to:\", e.name)\
    if not name or name == \"\" or name == e.name then return end\
    if name:find(\"[/\\\\]\") then msg = \"Names can't have / or \\\\ in them\" return end\
    if fs.exists(fs.combine(dir, name)) then msg = name .. \" already exists\" return end\
    local ok, err = pcall(fs.move, e.path, fs.combine(dir, name))\
    load()\
    if ok then pick(name) msg = \"Renamed to \" .. name else msg = err end\
  elseif action == \"copy\" and e then\
    clip, msg = e.path, \"Copied \" .. e.name .. \": right-click a folder's empty space to paste\"\
  elseif action == \"paste\" and clip then\
    if not fs.exists(clip) then clip, msg = nil, \"The copied file is gone\" return end\
    local name = freeName(fs.getName(clip), true)\
    if (fs.combine(dir, name) .. \"/\"):sub(1, #clip + 1) == clip .. \"/\" then msg = \"Can't paste a folder into itself\" return end\
    local ok, err = pcall(fs.copy, clip, fs.combine(dir, name))\
    load()\
    if ok then pick(name) msg = \"Pasted \" .. name else msg = err end\
  elseif action == \"desktop\" and e then\
    local ok, err = pogos.addShortcut(\"/\" .. e.path)\
    msg = ok and (\"Added \" .. e.name .. \" to the desktop\") or err\
  elseif action == \"open\" and e then open(e)\
  elseif action == \"delete\" and e then\
    local ok, err = pcall(function()\
      fs.makeDir(TRASH)\
      local name, n = e.name, 1\
      while fs.exists(fs.combine(TRASH, name)) do n = n + 1 name = (\"(%d) %s\"):format(n, e.name) end -- keep both\
      fs.move(e.path, fs.combine(TRASH, name))\
      local o = origins()\
      o[name] = e.path\
      saveOrigins(o)\
    end)\
    load()\
    msg = ok and (\"Moved \" .. e.name .. \" to the Recycle Bin\") or err\
  elseif action == \"restore\" and e then\
    local o = origins()\
    local to = o[e.name] or e.name\
    if fs.exists(to) then msg = \"/\" .. to .. \" already exists\" return end\
    local ok, err = pcall(fs.move, e.path, to)\
    if ok then o[e.name] = nil saveOrigins(o) end\
    load()\
    msg = ok and (\"Restored /\" .. to) or err\
  elseif action == \"purge\" and e then\
    fs.delete(e.path)\
    load()\
    msg = \"Deleted \" .. e.name\
  elseif action == \"empty\" then\
    for _, x in ipairs(entries) do fs.delete(x.path) end\
    saveOrigins({})\
    load()\
  end\
end\
\
load()\
while true do\
  draw()\
  local ev, a, x, y = os.pullEvent()\
  local _, h = root.getSize()\
  if ev == \"mouse_click\" or ev == \"key\" then msg = nil end -- a message stays until the next action\
  if ev == \"key\" then held[a] = true elseif ev == \"key_up\" then held[a] = nil end\
  local ctrl = held[keys.leftCtrl] or held[keys.rightCtrl]\
  if ev == \"mouse_click\" and menu then -- a click anywhere closes the menu; on an item, runs it\
    local m = menu\
    menu = nil\
    for i, r in ipairs(m.rects or {}) do if ui.hit(r, x, y) then run(m.items[i][2]) end end\
  elseif ev == \"mouse_click\" and a == 2 and y >= 3 and y < h then -- right-click: a menu for the file, or for the folder\
    local i = y - 2 + scroll\
    sel = entries[i] and i or nil\
    local items\
    if dir == TRASH then items = sel and { { \"Restore\", \"restore\" }, { \"Delete forever\", \"purge\" } } or { { \"Empty bin\", \"empty\" } }\
    elseif sel then items = { { \"Open\", \"open\" }, { \"Rename\", \"rename\" }, { \"Copy\", \"copy\" }, { \"Delete\", \"delete\" }, { \"Add to desktop\", \"desktop\" } }\
    else\
      items = { { \"New file\", \"touch\" }, { \"New folder\", \"mkdir\" } }\
      if clip then items[3] = { \"Paste \" .. ui.trunc(fs.getName(clip), 14), \"paste\" } end\
    end\
    menu = { x = x, y = y, items = items }\
  elseif ev == \"mouse_click\" then\
    local hitButton\
    for _, b in ipairs(buttons) do if ui.hit(b, x, y) then hitButton = b end end\
    if hitButton then run(hitButton.action)\
    elseif y >= 3 and y < h then\
      local i = y - 2 + scroll\
      local now = os.clock()\
      local dbl = lastClick.i == i and now - lastClick.t < 0.5\
      lastClick = { i = i, t = dbl and -1 or now }\
      if entries[i] then\
        sel = i\
        if dbl then open(entries[i]) end\
      else sel = nil end\
    end\
  elseif ev == \"mouse_scroll\" then\
    scroll = math.max(0, math.min(#entries - (h - 3), scroll + a))\
  elseif ev == \"paste\" and dir ~= TRASH then run(\"paste\") -- Ctrl+V with text on the real clipboard sends this, not a key\
  elseif ev == \"key\" then\
    if a == keys.up and entries[1] then sel = math.max(1, (sel or 2) - 1)\
    elseif a == keys.down and entries[1] then sel = math.min(#entries, (sel or 0) + 1)\
    elseif a == keys.enter and sel then open(entries[sel])\
    elseif a == keys.backspace then run(\"up\")\
    elseif a == keys.delete then run(dir == TRASH and \"purge\" or \"delete\")\
    elseif a == keys.f2 and dir ~= TRASH then run(\"rename\")\
    elseif ctrl and a == keys.c and dir ~= TRASH then run(\"copy\")\
    elseif ctrl and a == keys.v and dir ~= TRASH then run(\"paste\") end\
    if sel then scroll = math.max(sel - (h - 3), math.min(scroll, sel - 1)) end\
  end\
end\
",
["pogos/apps/mail.lua"] = "-- Pog Mail: mail at mail.dc.pognet, plus the servers of your registered name@domain addresses (pog.mail.addrs,\
-- shared with the pogmail tool). End-to-end encrypted when both sides are registered (done here on first use).\
package.path = \"/?.lua;\" .. package.path\
local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local e2e = require(\"pog.e2e\")\
local page = require(\"pog.page\")\
local ui = pogos.ui\
local root = term.current()\
local HOME = net.service(\"mail\")\
local DOCS = pogos.home .. \"/Documents\"\
local ATTACH_MAX = 12 * 1024 -- the sealed mail must stay small for the mail server\
\
local mail, sel, view, msg = {}, nil, \"list\", nil -- view: \"list\" or a read mail\
local seen = settings.get(\"pogos.mailSeenAt\", 0) -- newest mail already announced (ids are per server: by time)\
local scroll = 0\
\
local function domain(a) return tostring(a):match(\"^[^@]+@(.+)$\") end\
local function me() local s = pogos.net.session() return s and net.account(s.name) end\
local function server(a) -- an address's mail server: home for alice.pognet, the domain's alias for rob@oakmail\
  if not domain(a) then return HOME end\
  local s = pogos.net.session()\
  return s and page.alias(s, domain(a))\
end\
\
local function call(dst, req)\
  local s, e = pogos.net.session()\
  if not s then return nil, e end\
  if not dst then return nil, \"no such mail domain\" end\
  return rpc.call(s, dst, req, 10)\
end\
\
local function servers() -- home first, then one per server you have addresses on\
  local out, have = { HOME }, { [HOME] = true }\
  for _, a in ipairs(settings.get(\"pog.mail.addrs\", {})) do\
    local h = server(a)\
    if h and not have[h] then have[h] = true out[#out + 1] = h end\
  end\
  return out\
end\
\
local function status(text) msg = text end\
\
local function refresh(announce, quiet)\
  local all, bad = {}, nil\
  for _, h in ipairs(servers()) do\
    local r, err = call(h, { op = \"list\" })\
    if r then for _, m in ipairs(r.mail) do m.srv = h all[#all + 1] = m end\
    elseif h == HOME then return status(\"Can't get mail: \" .. tostring(err))\
    else bad = \"; \" .. h .. \" didn't answer\" end\
  end\
  mail = all\
  table.sort(mail, function(a, b) return (a.at or a.id) > (b.at or b.id) end) -- mail from before servers stamped it: by id, below\
  local top = mail[1] and mail[1].at or 0\
  if announce and top > seen then\
    pogos.notify(\"New mail\", mail[1].from .. \": \" .. (mail[1].sealed and \"(encrypted)\" or tostring(mail[1].subject)), \"mail\")\
  end\
  if top > seen then seen = top settings.set(\"pogos.mailSeenAt\", seen) settings.save() end\
  if not quiet or bad then status(#mail .. \" message(s)\" .. (bad or \"\")) end\
end\
\
local buttons\
local function toolbar(list)\
  local w = root.getSize()\
  ui.fill(root, 1, 1, w, 1, colors.lightGray)\
  buttons = {}\
  local x = 1\
  for _, b in ipairs(list) do\
    buttons[#buttons + 1] = ui.button(root, x, 1, b[1], colors.black, colors.lightGray)\
    buttons[#buttons].action = b[2]\
    x = x + #b[1] + 2\
  end\
end\
\
local function bottom()\
  local w, h = root.getSize()\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, ui.trunc(msg or \"\", w - 2), colors.black, colors.lightGray)\
end\
\
local function drawList()\
  local w, h = root.getSize()\
  ui.fill(root, 1, 2, w, h - 2, colors.white)\
  local narrow = w < 39 -- phone: shorter labels and a narrower From column\
  local sx = narrow and 12 or 19\
  toolbar({ { \"New\", \"new\" }, { \"Reply\", \"reply\" }, { narrow and \"Del\" or \"Delete\", \"delete\" }, { narrow and \"Sync\" or \"Refresh\", \"refresh\" } })\
  ui.fill(root, 1, 2, w, 1, colors.blue)\
  ui.text(root, 2, 2, \"From\", colors.white, colors.blue)\
  ui.text(root, sx, 2, \"Subject\", colors.white, colors.blue)\
  for i = 1, h - 3 do\
    local m = mail[i + scroll]\
    if m then\
      local on = sel == i + scroll\
      local bg = on and colors.cyan or colors.white\
      ui.fill(root, 1, 2 + i, w, 1, bg)\
      ui.text(root, 2, 2 + i, ui.trunc(m.from, sx - 3), on and colors.white or colors.black, bg)\
      ui.text(root, sx, 2 + i, ui.trunc(m.sealed and \"\\4 (encrypted)\" or tostring(m.subject), w - sx), on and colors.white or colors.gray, bg)\
    end\
  end\
  if #mail == 0 then ui.text(root, 2, 4, \"No mail.\", colors.gray, colors.white) end\
  bottom()\
end\
\
local saveBtn\
local function drawRead(m)\
  local w, h = root.getSize()\
  toolbar({ { \"\\17 Inbox\", \"inbox\" }, { \"Reply\", \"reply\" }, { \"Delete\", \"delete\" } })\
  local f, top = m.file, m.file and 5 or 4\
  ui.fill(root, 1, 2, w, top - 2, colors.lightBlue)\
  ui.text(root, 2, 2, ui.trunc(\"From: \" .. m.from .. (m.acct and \" (\" .. m.acct .. \")\" or \"\") .. (m.secure and \"  \\4 encrypted\" or \"\"), w - 2), colors.black, colors.lightBlue)\
  ui.text(root, 2, 3, ui.trunc(\"Subject: \" .. m.subject, w - 2), colors.black, colors.lightBlue)\
  saveBtn = nil\
  if f then\
    saveBtn = ui.button(root, w - 5, 4, \"Save\", colors.white, colors.green)\
    ui.text(root, 2, 4, ui.trunc((\"\\15 %s (%d B)\"):format(f.name, #f.data), w - 9), colors.black, colors.lightBlue)\
  end\
  ui.fill(root, 1, top, w, h - top, colors.white)\
  local lines = {}\
  for para in (m.body .. \"\\n\"):gmatch(\"(.-)\\n\") do\
    for _, l in ipairs(ui.wrap(para, w - 2)) do lines[#lines + 1] = l end\
    if para == \"\" then lines[#lines + 1] = \"\" end\
  end\
  for i = 1, h - top do if lines[i + scroll] then ui.text(root, 2, top - 1 + i, lines[i + scroll], colors.black, colors.white) end end\
  bottom()\
end\
\
-- Fetch and decrypt mail; returns { from, subject, body, secure, id } or nil.\
local function open(m)\
  local r, err = call(m.srv, { op = \"read\", mid = m.id })\
  if not r then status(\"Can't read: \" .. tostring(err)) return end\
  local x = r.mail\
  local acct = x.acct ~= x.from and x.acct or nil -- the account behind rob@oakmail, as its server vouches\
  if x.env then\
    local from, data = e2e.open(x.env)\
    if not from then status(\"Can't decrypt: this computer has a different pog.e2e key\") return end\
    if from ~= (x.acct or x.from) then status(\"WARNING: sealed by \" .. from .. \" but sent by \" .. (x.acct or x.from)) end\
    -- shortcut: one attachment per mail, enough for a note or a program; a list if people ask for more\
    local f = type(data.files) == \"table\" and data.files[1]\
    f = type(f) == \"table\" and type(f.name) == \"string\" and type(f.data) == \"string\" and f.name:match(\"^[^/\\\\:*?\\\"<>|]+$\") and not f.name:find(\"..\", 1, true) and f or nil\
    return { id = x.id, srv = m.srv, from = x.from, acct = acct, to = x.to, subject = tostring(data.subject), body = tostring(data.body), secure = true, file = f }\
  end\
  return { id = x.id, srv = m.srv, from = x.from, acct = acct, to = x.to, subject = tostring(x.subject), body = tostring(x.body) }\
end\
\
-- from: the address to send as (a reply defaults to the one the mail came to); asked only if you have registered ones.\
local function compose(to, subject, from)\
  if not pogos.net.online() then return status(\"Offline: open Network Connections, then write your mail\") end\
  local function again(why) status(why) bottom() end -- say what's wrong and ask for that line again\
  local w, h = root.getSize()\
  local addrs = settings.get(\"pog.mail.addrs\", {})\
  local y = #addrs > 0 and 4 or 3 -- the To row; From above it\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  ui.text(root, 2, 1, \"New message\", colors.white, colors.blue)\
  if y == 4 then ui.text(root, 2, 3, \"From:\", colors.gray, colors.white) end\
  ui.text(root, 2, y, \"To:\", colors.gray, colors.white)\
  ui.text(root, 2, y + 1, \"Subject:\", colors.gray, colors.white)\
  ui.text(root, 2, y + 2, \"Attach:\", colors.gray, colors.white)\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 2, h, ui.trunc(y == 4 and \"From: \" .. table.concat(addrs, \", \") .. \" or \" .. tostring(me()) or \"Empty line sends. Empty To cancels.\", w - 2), colors.black, colors.lightGray)\
  if y == 4 then\
    local mine\
    repeat\
      from = ui.input(root, 11, 3, w - 12, { default = from or settings.get(\"pog.mail.from\") or me() or \"\", bg = colors.lightGray })\
      if not from then return end\
      mine = from == \"\" or from == me()\
      for _, a in ipairs(addrs) do mine = mine or a == from end\
      if not mine then again(\"Not your address: \" .. from) end\
    until mine\
    if from == \"\" or from == me() then from = nil end\
  else from = nil end\
  repeat\
    to = ui.input(root, 11, y, w - 12, { default = to or \"\", bg = colors.lightGray })\
    if not to or to == \"\" then return status(\"Cancelled\") end\
    local good = domain(to) or net.account(to)\
    if not good then again(\"Bad address: \" .. to) end\
  until good\
  to = domain(to) and to or net.account(to)\
  subject = ui.input(root, 11, y + 1, w - 12, { default = subject or \"\", bg = colors.lightGray })\
  if not subject then return end\
  local attach, file\
  repeat\
    local why\
    attach, file = ui.input(root, 11, y + 2, w - 12, { default = attach, bg = colors.lightGray }), nil\
    if not attach then return end\
    if attach ~= \"\" then\
      local p = attach:find(\"/\", 1, true) and attach or DOCS .. \"/\" .. attach\
      local f = not fs.isDir(p) and fs.open(p, \"rb\")\
      if f then\
        file = { name = fs.getName(p), data = f.readAll() or \"\" }\
        f.close()\
        if #file.data > ATTACH_MAX then why = \"Attachments can be up to \" .. ATTACH_MAX / 1024 .. \" KB\" end\
      else why = \"No such file: \" .. attach end\
      if why then again(why) end\
    end\
  until not why\
  local lines = {}\
  for ly = y + 3, h - 1 do\
    local l = ui.input(root, 2, ly, w - 2, { bg = colors.white })\
    if not l or l == \"\" then break end\
    lines[#lines + 1] = l\
  end\
  status(\"Sending...\")\
  bottom()\
  local function failed(why) -- keep what was written\
    local path, n = DOCS .. \"/Unsent mail.txt\", 1\
    while fs.exists(path) do n = n + 1 path = DOCS .. \"/Unsent mail \" .. n .. \".txt\" end\
    local f = fs.open(path, \"w\")\
    if f then\
      f.write(\"To: \" .. to .. \"\\nSubject: \" .. subject .. \"\\n\\n\" .. table.concat(lines, \"\\n\") .. \"\\n\")\
      f.close()\
      pogos.notify(\"Mail not sent\", \"Your text is in Documents/\" .. fs.getName(path), \"documents\")\
    end\
    status(\"Not sent: \" .. tostring(why))\
  end\
  local data = { subject = subject, body = table.concat(lines, \"\\n\"), files = file and { file } or nil }\
  local s = pogos.net.session()\
  local env, why, who = nil, \"offline\", to\
  if s and domain(to) then -- seal to the account behind rob@oakmail: its server says which\
    local r, err = call(server(to), { op = \"owner\", addr = to })\
    if not r then return failed(err) end\
    who = r.account\
  end\
  if s then env, why = e2e.seal(s, who, data) end\
  if file and not env then return failed(\"attachments go encrypted only (\" .. tostring(why) .. \")\") end\
  local req = { op = \"send\", to = to, from = from, env = env }\
  if not env then req.subject, req.body = data.subject, data.body end\
  local r, err = call(server(from), req) -- nil: home. The from address's server sends it, relaying if need be\
  if not r then return failed(err) end\
  status((r.queued and \"On its way\" or \"Sent\") .. (env and \", end-to-end encrypted.\" or \" (not encrypted: \" .. tostring(why) .. \")\"))\
end\
\
local function act(a)\
  local m = view ~= \"list\" and view or (sel and mail[sel])\
  if a == \"refresh\" then refresh()\
  elseif a == \"inbox\" then view, scroll = \"list\", 0\
  elseif a == \"new\" then compose() if pogos.net.online() then refresh(false, true) end\
  elseif a == \"reply\" and m then\
    local full = view ~= \"list\" and view or open(m)\
    if full then compose(full.from, (full.subject:match(\"^Re: \") and \"\" or \"Re: \") .. full.subject, full.to) end\
    view, scroll = \"list\", 0\
    refresh(false, true)\
  elseif a == \"delete\" and m then\
    local r, err = call(m.srv, { op = \"del\", mid = m.id })\
    view, sel, scroll = \"list\", nil, 0\
    refresh()\
    if not r then status(\"Not deleted: \" .. tostring(err)) else status(\"Deleted\") end\
  end\
end\
\
pogos.setTitle(\"Inbox - Pog Mail\")\
if not pogos.net.online() then status(\"Offline: open Network Connections\")\
else\
  if not settings.get(\"pogos.e2eOk\") then -- register this account's key so others can send it encrypted mail\
    local s = pogos.net.session()\
    if s and e2e.register(s) then settings.set(\"pogos.e2eOk\", true) settings.save() end\
  end\
  refresh()\
end\
\
local poll = os.startTimer(30)\
local lastClick = { t = -1 }\
while true do\
  if view == \"list\" then drawList() else drawRead(view) end\
  local ev, a, x, y = os.pullEvent()\
  local _, h = root.getSize()\
  if ev == \"timer\" and a == poll then\
    poll = os.startTimer(30)\
    if pogos.net.online() and view == \"list\" then refresh(true, true) end\
  elseif ev == \"mouse_click\" then\
    local hit\
    for _, b in ipairs(buttons) do if ui.hit(b, x, y) then hit = b.action end end\
    if hit then act(hit)\
    elseif view ~= \"list\" and saveBtn and ui.hit(saveBtn, x, y) then\
      local path, n = DOCS .. \"/\" .. view.file.name, 1\
      while fs.exists(path) do n = n + 1 path = DOCS .. \"/\" .. view.file.name .. \".\" .. n end -- never overwrite a local file\
      local f = fs.open(path, \"wb\")\
      if f then f.write(view.file.data) f.close() status(\"Saved to ~/Documents/\" .. fs.getName(path)) else status(\"Can't write \" .. path) end\
    elseif view == \"list\" and y >= 3 and y < h then\
      local i = y - 2 + scroll\
      local dbl = lastClick.i == i and os.clock() - lastClick.t < 0.5\
      lastClick = { i = i, t = dbl and -1 or os.clock() }\
      if mail[i] then\
        sel = i\
        if dbl then view = open(mail[i]) or \"list\" scroll = 0 end\
      end\
    end\
  elseif ev == \"key\" then\
    if view == \"list\" then\
      if a == keys.up then sel = math.max(1, (sel or 2) - 1)\
      elseif a == keys.down then sel = math.min(#mail, (sel or 0) + 1)\
      elseif a == keys.enter and sel and mail[sel] then view = open(mail[sel]) or \"list\" scroll = 0\
      elseif a == keys.delete then act(\"delete\") end\
      if sel then scroll = math.max(sel - (h - 3), math.min(scroll, sel - 1)) end\
    elseif a == keys.backspace then act(\"inbox\")\
    elseif a == keys.down then scroll = scroll + 1\
    elseif a == keys.up then scroll = math.max(0, scroll - 1) end\
  elseif ev == \"mouse_scroll\" then scroll = math.max(0, scroll + a)\
  end\
end\
",
["pogos/apps/media.lua"] = "-- Media Player: music discs, .dfpwm sound files (from Documents) and YouTube (search or paste a link).\
--   media.lua [drive side | file path]\
-- YouTube audio comes from terreng's ipod backend (third party; the same one Minux's musicstream uses).\
-- Songs are kept whole in memory, so pause, seek and resync restart the speakers mid-song.\
-- Another app can duck the music for an alert: os.queueEvent(\"pogos_duck\", seconds) plays it at a quarter volume\
-- for that long (restarting at the same spot, as a speaker can't change the volume of audio it has queued).\
local dfpwm = require(\"cc.audio.dfpwm\")\
local ui = pogos.ui\
local root = term.current()\
local DOCS = pogos.home .. \"/Documents\"\
local API = \"https://ipod-2to6magyna-uc.a.run.app/?v=2.1&\"\
local CHUNK, RATE = 16 * 1024, 6000 -- DFPWM bytes per playAudio (2.7 s); bytes per second (48 kHz, 1 bit)\
local LOOPS = { off = \"all\", all = \"one\", one = \"off\" }\
local arg = ...\
\
local views = { { items = {} } } -- library, then search results / an opened playlist on top\
local sel, top, msg, query = nil, 0, nil, nil\
local vol, loop = settings.get(\"pogos.mediaVolume\", 4), \"off\" -- vol in quarters: 4 = speaker volume 1.0\
local duck, duckTimer -- os.clock() the duck ends; its timer\
local np -- now playing: { q, i, it } + side (disc) or data, at, t0, held (paused at), wait (timer), sent, dec, dbuf\
local spk, reqs, songs, b = {}, {}, {}, {}\
\
local function key(it) return it and (it.side or it.path or it.id or it.name) end\
local function now() return os.epoch(\"utc\") / 1000 end\
local function fmt(s) s = math.floor(s) return (\"%d:%02d\"):format(math.floor(s / 60), s % 60) end\
local function clean(s) return tostring(s or \"\"):gsub(\"\\194\\183\", \"-\"):gsub(\"[\\192-\\255][\\128-\\191]*\", \"?\") end\
\
local function scan()\
  local items = {}\
  for _, side in ipairs(peripheral.getNames()) do\
    if peripheral.getType(side) == \"drive\" and disk.hasAudio(side) then\
      items[#items + 1] = { side = side, name = tostring(disk.getAudioTitle(side) or \"Music disc\") .. \" (\" .. side .. \")\" }\
    end\
  end\
  for _, n in ipairs(fs.isDir(DOCS) and fs.list(DOCS) or {}) do\
    if n:match(\"%.dfpwm$\") then items[#items + 1] = { path = DOCS .. \"/\" .. n, name = n } end\
  end\
  if arg and fs.exists(arg) and not fs.isDir(arg) then\
    local dup = false\
    for _, it in ipairs(items) do if it.path == arg then dup = true end end\
    if not dup then items[#items + 1] = { path = arg, name = fs.getName(arg) } end\
  end\
  views[1].items = items\
end\
\
local function speakers()\
  spk = {}\
  for _, n in ipairs(peripheral.getNames()) do\
    if peripheral.getType(n) == \"speaker\" then spk[n] = peripheral.wrap(n) end\
  end\
end\
\
-- Async GET; cb(body) or cb(nil, error). Answers arrive as http_success / http_failure in handle().\
local function fetch(url, cb)\
  if not http then return cb(nil, \"HTTP is turned off on this server\") end\
  reqs[url] = cb\
  local ok, e = http.request({ url = url, binary = true })\
  if not ok then reqs[url] = nil cb(nil, e or \"bad address\") end\
end\
\
-- A song's DFPWM bytes: cb(data) or cb(nil, error). YouTube songs are kept for the current and next track only.\
local function audio(it, cb)\
  if it.path then\
    local f = fs.open(it.path, \"rb\")\
    if not f then return cb(nil, \"can't open it\") end\
    local d = f.readAll() f.close()\
    return cb(d)\
  end\
  local s = songs[it.id]\
  if s and s.data then return cb(s.data) end\
  if s then s.wait[#s.wait + 1] = cb return end\
  s = { wait = { cb } }\
  songs[it.id] = s\
  fetch(API .. \"id=\" .. textutils.urlEncode(it.id), function(d, e)\
    if d and #d > 0 then s.data = d else d, e, songs[it.id] = nil, e or \"no audio\", nil end\
    for _, f in ipairs(s.wait) do f(d, e) end\
  end)\
end\
\
-- Byte offset being heard right now (an estimate: the speaker keeps no position).\
local function pos()\
  if np.held then return np.held end\
  if np.wait then return np.at end\
  return math.min(np.at + math.max(0, now() - np.t0) * RATE, #np.data)\
end\
\
-- (Re)start every speaker at byte off, in step. stop() only takes effect on the next server tick and\
-- throws away anything queued before it, so the first chunk waits for the \"wait\" timer.\
local function start(off)\
  for _, s in pairs(spk) do s.stop() end\
  np.at, np.t0, np.held, np.wait = off, now() + 0.1, nil, os.startTimer(0.1)\
end\
\
local function stop()\
  if np and np.side then disk.stopAudio(np.side) end\
  if np and np.data then for _, s in pairs(spk) do s.stop() end end\
  np = nil\
end\
\
-- Next playable index in queue q after i (discs have no end event, playlists open instead).\
local function nextIndex(q, i, skip)\
  if loop == \"one\" and not skip then return i end\
  for _ = 1, #q do\
    i = i + 1\
    if i > #q then\
      if loop == \"off\" then return nil end\
      i = 1\
    end\
    if q[i].id or q[i].path then return i end\
  end\
end\
\
local play\
\
-- Last chunk is queued: line up the next song right behind it, or let the tail play out.\
local function finished()\
  if np.done then return end\
  np.done = true\
  local ni = nextIndex(np.q, np.i)\
  if ni then play(np.q, ni, np.t0 + (#np.data - np.at) / RATE) end\
end\
\
-- Keep every speaker's buffer full. A speaker that refuses a chunk keeps its place and gets it again on\
-- its next speaker_audio_empty, so with several speakers none of them skips audio.\
local function pump()\
  if not np or not np.data or np.wait or np.held then return end\
  local data, low = np.data, math.huge\
  for n, s in pairs(spk) do\
    local o = np.sent[n] or np.at\
    while o <= #data do\
      local buf = np.dbuf[o]\
      if not buf then buf = np.dec(data:sub(o, o + CHUNK - 1)) np.dbuf[o] = buf end -- always the next chunk in order\
      if not s.playAudio(buf, duck and vol / 16 or vol / 4) then break end\
      o = o + CHUNK\
    end\
    np.sent[n] = o\
    low = math.min(low, o)\
  end\
  for o in pairs(np.dbuf) do if o < low then np.dbuf[o] = nil end end\
  if low > #data then finished() end\
end\
\
local function begin(off)\
  np.dec, np.dbuf, np.sent, np.done = dfpwm.make_decoder(), {}, {}, nil\
  start(off)\
end\
\
-- Play q[i]. after: the time the previous song ends, to follow it with no gap and no stop().\
function play(q, i, after)\
  local it = q[i]\
  if it.list then\
    views[#views + 1] = { title = it.name, items = it.list }\
    sel, top = nil, 0\
    if #it.list == 0 then msg = \"This playlist is empty\" return end\
    return play(it.list, nextIndex(it.list, 0, true) or 1)\
  end\
  if not after then stop() end\
  local me = { q = q, i = i, it = it }\
  np, sel, msg = me, key(it), nil\
  if it.side then disk.playAudio(it.side) me.side = it.side return end\
  if not next(spk) then np, msg = nil, \"Attach a speaker to play this\" return end\
  if it.id and not (songs[it.id] and songs[it.id].data) then msg = \"Loading \" .. it.name .. \"...\" end\
  local nx = nextIndex(q, i, true)\
  nx = nx and q[nx]\
  for id in pairs(songs) do if id ~= it.id and id ~= (nx and nx.id) then songs[id] = nil end end\
  audio(it, function(d, e)\
    if np ~= me then return end\
    if not d then np, msg = nil, \"Couldn't play \" .. it.name .. \": \" .. tostring(e) return end\
    msg, me.data = nil, d\
    if after then\
      me.dec, me.dbuf, me.sent, me.at, me.t0 = dfpwm.make_decoder(), {}, {}, 1, math.max(after, now())\
      pump()\
    else begin(1) end\
    if nx and nx.id then audio(nx, function() end) end -- fetch the next song while this one plays\
  end)\
end\
\
local function pause()\
  if np.held then begin(np.held)\
  else\
    np.held = math.floor(pos())\
    for _, s in pairs(spk) do s.stop() end\
  end\
end\
\
local function seek(off)\
  off = math.max(1, math.min(#np.data, math.floor(off)))\
  if np.held then np.held = off else begin(off) end\
end\
\
local function search(q)\
  query, msg = q, \"Searching...\"\
  fetch(API .. \"search=\" .. textutils.urlEncode(q), function(body, e)\
    local r = body and textutils.unserialiseJSON(body)\
    if type(r) ~= \"table\" then msg = \"Search failed: \" .. tostring(e or \"bad reply\") return end\
    local items = {}\
    for _, v in ipairs(r) do\
      local it = { id = v.id, name = clean(v.name), artist = clean(v.artist) }\
      if v.type == \"playlist\" then\
        it.id, it.list = nil, {}\
        for _, s in ipairs(v.playlist_items or {}) do it.list[#it.list + 1] = { id = s.id, name = clean(s.name), artist = clean(s.artist) } end\
      end\
      items[#items + 1] = it\
    end\
    while #views > 1 do views[#views] = nil end\
    views[2] = { title = q, items = items }\
    sel, top, msg = nil, 0, #items == 0 and \"Nothing found\" or nil\
  end)\
end\
\
-- Events that keep playing whatever the window is doing (also while typing in the search box).\
local tick = os.startTimer(1)\
local function handle(ev, a, c, d)\
  if ev == \"speaker_audio_empty\" then pump()\
  elseif ev == \"timer\" and np and a == np.wait then\
    np.wait = nil\
    pump()\
  elseif ev == \"pogos_duck\" then\
    local untilT = os.clock() + math.max(0.5, math.min(10, tonumber(a) or 1.5))\
    local was = duck\
    duck = math.max(duck or 0, untilT)\
    duckTimer = os.startTimer(duck - os.clock())\
    if not was and np and np.data and not np.held then begin(math.floor(pos())) end\
  elseif ev == \"timer\" and a == duckTimer then\
    duck, duckTimer = nil, nil\
    if np and np.data and not np.held then begin(math.floor(pos())) end\
  elseif ev == \"timer\" and a == tick then\
    tick = os.startTimer(1)\
    if np and np.done and pos() >= #np.data then np, msg = nil, \"Finished\" end\
  elseif ev == \"http_success\" or ev == \"http_failure\" then\
    local cb = reqs[a]\
    if not cb then return end -- another program's request\
    reqs[a] = nil\
    local h = ev == \"http_success\" and c or d\
    local body = ev == \"http_success\" and h.readAll()\
    if h then h.close() end\
    cb(body or nil, ev == \"http_failure\" and c)\
  elseif ev == \"peripheral\" or ev == \"peripheral_detach\" then\
    local had = spk[a]\
    speakers()\
    if np and np.sent then np.sent[a] = nil end\
    if np and np.data and not np.held and not had and spk[a] then begin(math.floor(pos())) end -- a new speaker joins in step\
    scan()\
  elseif ev == \"disk\" or ev == \"disk_eject\" then\
    if ev == \"disk_eject\" and np and np.side == a then np = nil end\
    scan()\
  end\
end\
\
local function draw(typing)\
  local w, h = root.getSize()\
  local compact, cur, rows = w < 40, views[#views], h - 6\
  b = {}\
  ui.fill(root, 1, 3, w, h - 2, colors.black)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  ui.text(root, 2, 1, ui.trunc(\"Media Player\", w - 12), colors.white, colors.blue)\
  b.loop = ui.button(root, w - 9, 1, \"Loop \" .. loop, colors.white, colors.blue)\
  if not typing then\
    ui.fill(root, 1, 2, w, 1, colors.lightGray)\
    local x = 2\
    if #views > 1 then b.back = ui.button(root, 1, 2, \"\\17\", colors.white, colors.gray) x = 5 end\
    b.search = { x = x, y = 2, w = w - x, h = 1 }\
    ui.fill(root, x, 2, w - x, 1, colors.white)\
    local label = cur.title or query\
    ui.text(root, x, 2, ui.trunc(label or \"Search YouTube or paste a link\", w - x), label and colors.black or colors.gray, colors.white)\
  end\
  for i = 1, rows do\
    local it, y = cur.items[top + i], i + 2\
    if not it then break end\
    local on = key(it) == sel\
    local bg = on and colors.cyan or colors.black\
    local right = it.list and #it.list .. \" songs\" or it.artist and it.artist:match(\"^%S+\") or \"\"\
    local icon = it.side and \"\\14 \" or it.list and \"\\21 \" or it.id and \"\\16 \" or \"\\15 \"\
    ui.fill(root, 1, y, w, 1, bg)\
    ui.text(root, 2, y, ui.trunc(icon .. it.name, w - 3 - #right), np and key(np.it) == key(it) and colors.lime or colors.white, bg)\
    ui.text(root, w - #right, y, right, on and colors.white or colors.gray, bg)\
  end\
  -- now playing + volume\
  ui.fill(root, 1, h - 3, w, 3, colors.gray)\
  local state = not np and \"Stopped\" or np.side and \"\\14 \" .. np.it.name or not np.data and \"Loading \" .. np.it.name\
    or (np.held and \"Paused: \" or \"\\16 \") .. np.it.name\
  ui.text(root, 2, h - 3, ui.trunc(state, w - 10), np and not np.held and colors.lime or colors.lightGray, colors.gray)\
  b.vdn = ui.button(root, w - 7, h - 3, \"-\", colors.white, colors.gray)\
  ui.text(root, w - 4, h - 3, (\"%2d\"):format(vol), colors.white, colors.gray)\
  b.vup = ui.button(root, w - 2, h - 3, \"+\", colors.white, colors.gray)\
  -- progress bar (click to seek)\
  if np and np.data then\
    local p, len = pos(), #np.data\
    local t1, t2 = fmt(p / RATE), fmt(len / RATE)\
    local bx, bw = 3 + #t1, w - 4 - #t1 - #t2\
    ui.text(root, 2, h - 2, t1, colors.white, colors.gray)\
    ui.text(root, w - #t2, h - 2, t2, colors.white, colors.gray)\
    local done = math.floor(bw * p / len + 0.5)\
    ui.fill(root, bx, h - 2, done, 1, colors.lime)\
    ui.fill(root, bx + done, h - 2, bw - done, 1, colors.black)\
    b.bar = { x = bx, y = h - 2, w = bw, h = 1 }\
  end\
  -- buttons\
  local x = 2\
  local function btn(id, label, fg, bg)\
    if x + #label + 1 > w then return end\
    b[id] = ui.button(root, x, h - 1, label, fg, bg)\
    x = x + #label + 3\
  end\
  local going = np and np.data and not np.held\
  btn(\"play\", going and (compact and \"||\" or \"Pause\") or (compact and \"\\16\" or \"Play\"), colors.white, colors.green)\
  btn(\"stop\", \"Stop\", colors.white, colors.red)\
  btn(\"next\", \"Next\", colors.black, colors.lightGray)\
  btn(\"sync\", \"Sync\", colors.black, colors.lightGray)\
  local it\
  for _, i in ipairs(cur.items) do if key(i) == sel then it = i end end\
  if it and it.side then btn(\"eject\", \"Eject\", colors.black, colors.lightGray) end\
  -- status\
  local hint = #views[1].items == 0 and #views == 1 and \"Search above, insert a disc, or put .dfpwm files in My Documents\"\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 1, h, ui.trunc(msg or it and (it.artist and it.name .. \" - \" .. it.artist or it.name) or hint or \"Pick something to play\", w), colors.black, colors.lightGray)\
  return it, rows\
end\
\
-- Type in the search box while the music keeps going; a click elsewhere cancels and is handled as usual.\
local function ask()\
  local text, o, click = nil, { default = query }\
  local r = b.search\
  parallel.waitForAny(function() text = ui.input(root, r.x, r.y, r.w, o) end, function()\
    while true do\
      local e = { os.pullEvent() }\
      if e[1] == \"mouse_click\" and not ui.hit(r, e[3], e[4]) then click = e return end\
      handle(table.unpack(e))\
      if o.box then draw(true) o.box.restoreCursor() end\
    end\
  end)\
  if click then os.queueEvent(table.unpack(click))\
  elseif text and text:match(\"%S\") then search(text) end\
end\
\
speakers()\
scan()\
for i, it in ipairs(views[1].items) do\
  if arg and (it.side == arg or it.path == arg) and not np then play(views[1].items, i) end\
end\
\
while true do\
  local it, rows = draw()\
  local e = { os.pullEvent() }\
  local ev, a, x, y = e[1], e[2], e[3], e[4]\
  local cur = views[#views]\
  handle(table.unpack(e))\
  if ev == \"mouse_click\" then\
    if ui.hit(b.loop, x, y) then loop = LOOPS[loop]\
    elseif ui.hit(b.back, x, y) then views[#views] = nil sel, top = nil, 0\
    elseif ui.hit(b.search, x, y) then ask()\
    elseif ui.hit(b.play, x, y) then\
      if np and np.data and (not it or key(np.it) == key(it)) then pause()\
      elseif it then for i, v in ipairs(cur.items) do if v == it then play(cur.items, i) end end\
      else msg = \"Pick something to play\" end\
    elseif ui.hit(b.stop, x, y) then stop()\
    elseif ui.hit(b.next, x, y) then\
      local ni = np and nextIndex(np.q, np.i, true)\
      if ni then play(np.q, ni) else stop() end\
    elseif ui.hit(b.sync, x, y) then\
      -- Speakers can drift into cutting out every few seconds; restarting them from here fixes it.\
      if np and np.data and not np.held then begin(math.floor(pos())) msg = \"Resynced the speakers\" end\
    elseif ui.hit(b.eject, x, y) then\
      if np and np.side == it.side then stop() end\
      disk.eject(it.side) sel = nil\
    elseif ui.hit(b.bar, x, y) then seek((x - b.bar.x + 0.5) / b.bar.w * #np.data)\
    elseif ui.hit(b.vdn, x, y) or ui.hit(b.vup, x, y) then\
      vol = math.max(0, math.min(12, vol + (ui.hit(b.vup, x, y) and 1 or -1)))\
      settings.set(\"pogos.mediaVolume\", vol) settings.save()\
    elseif y >= 3 and y <= rows + 2 and cur.items[top + y - 2] then\
      local i = top + y - 2\
      if key(cur.items[i]) == sel then play(cur.items, i) -- second click plays (or opens a playlist)\
      else sel, msg = key(cur.items[i]), nil end\
    end\
  elseif ev == \"mouse_scroll\" then top = math.max(0, math.min(top + a, #cur.items - rows)) end\
end\
",
["pogos/apps/messenger.lua"] = "-- Pog Messenger: chat with any pognet address. Contacts are saved in pogos.contacts;\
-- anyone you have chatted with shows up too. netd logs every message, so chats survive closing.\
-- \"#name\" entries are PogChat rooms on chat.dc.pognet (saved in pogos.rooms; #lobby by default).\
package.path = \"/?.lua;\" .. package.path\
local net = require(\"pog.net\")\
local CHAT = net.service(\"chat\")\
local ui = pogos.ui\
local root = term.current()\
local peer, scroll, lscroll = nil, 0, 0 -- scroll: the chat, lscroll: the contact list\
local drafts = {} -- contact -> text typed but not sent\
local LIST = 14 -- contact list width; on a phone the list or the chat takes the whole screen (0 = chat only)\
\
local rooms = {} -- room -> { { from, text } }, filled by the room's history when you open it\
\
local function room() return peer and peer:match(\"^#(.+)$\") end\
local function switch(p) -- open a contact or a room; rooms are joined while open\
  if room() then pogos.net.send(CHAT, { chat = \"leave\", room = room() }) end\
  peer, scroll = p, 0\
  if room() then pogos.net.send(CHAT, { chat = \"join\", room = room() }) end\
end\
\
local function contacts()\
  local seen, out = {}, {}\
  local function add(n) if not seen[n] then seen[n] = true out[#out + 1] = n end end\
  for _, n in ipairs(settings.get(\"pogos.rooms\", { \"lobby\" })) do add(\"#\" .. n) end\
  for _, n in ipairs(settings.get(\"pogos.contacts\", {})) do add(n) end\
  local hidden = settings.get(\"pogos.contactsHidden\", {}) -- name -> when it was removed; a newer message brings it back\
  for _, e in ipairs(pogos.net.history()) do if (e.t or 0) > (hidden[e.peer] or -1) then add(e.peer) end end\
  return out\
end\
\
local addBtn\
local function drawList(list)\
  local _, h = root.getSize()\
  ui.fill(root, 1, 1, LIST, h, colors.lightBlue)\
  ui.fill(root, 1, 1, LIST, 1, colors.blue)\
  ui.text(root, 1, 1, ui.trunc(\" \" .. (pogos.net.name() or \"offline\"), LIST), colors.white, colors.blue)\
  local rows = h - 2\
  lscroll = math.max(0, math.min(lscroll, #list - rows))\
  for i = 1, math.min(rows, #list) do\
    local n = list[i + lscroll]\
    local on = n == peer\
    ui.fill(root, 1, 1 + i, LIST, 1, on and colors.cyan or colors.lightBlue)\
    ui.text(root, 2, 1 + i, ui.trunc(n, LIST - 2), on and colors.white or colors.black, on and colors.cyan or colors.lightBlue)\
  end\
  addBtn = ui.button(root, 1, h, \"+ Add\", colors.black, colors.lightGray)\
  if #list > rows then ui.text(root, LIST - 2, h, (lscroll > 0 and \"\\24\" or \" \") .. (lscroll < #list - rows and \"\\25\" or \" \"), colors.blue, colors.lightBlue) end\
end\
local function contactAt(list, y) local _, h = root.getSize() return y >= 2 and y < h and list[y - 1 + lscroll] or nil end\
\
local function drawChat(t)\
  local w, h = t.getSize()\
  local cx, cw = LIST + 1, w - LIST\
  ui.fill(t, cx, 1, cw, h - 1, colors.white)\
  if not peer then\
    ui.text(t, cx + 1, 2, \"Pick a contact, or\", colors.gray, colors.white)\
    ui.text(t, cx + 1, 3, \"click + Add.\", colors.gray, colors.white)\
    return\
  end\
  ui.fill(t, cx, 1, cw, 1, colors.lightGray)\
  ui.text(t, cx, 1, ui.trunc((LIST == 0 and \" \\17 \" or \" \") .. peer, cw), colors.black, colors.lightGray)\
  local lines = {}\
  if room() then\
    for _, e in ipairs(rooms[room()] or { { from = \"\", text = \"Joining...\" } }) do\
      local out = e.from == pogos.net.name()\
      for _, l in ipairs(ui.wrap((e.from ~= \"\" and e.from .. \": \" or \"\") .. e.text, cw - 1)) do lines[#lines + 1] = { l, out } end\
    end\
  else\
    for _, e in ipairs(pogos.net.history(peer)) do\
      for i, l in ipairs(ui.wrap(e.text, cw - 2)) do\
        lines[#lines + 1] = { (i == 1 and (e.out and \"> \" or \"< \") or \"  \") .. l, e.out }\
      end\
    end\
  end\
  local rows = h - 3\
  scroll = math.max(0, math.min(scroll, #lines - rows))\
  local first = math.max(1, #lines - rows + 1 - scroll)\
  for i = 0, rows - 1 do\
    local l = lines[first + i]\
    if l then ui.text(t, cx, 2 + i, l[1], l[2] and colors.blue or colors.black, colors.white) end\
  end\
end\
\
local function prompt(label, o)\
  local w, h = root.getSize()\
  local x = LIST < w and LIST + 1 or 1 -- phone contact list: prompt over the whole bottom row\
  ui.fill(root, x, h, w - x + 1, 1, colors.lightGray)\
  ui.text(root, x, h, label, colors.black, colors.lightGray)\
  return ui.input(root, x + #label, h, w - x + 1 - #label, o)\
end\
\
while true do\
  local list, click = contacts(), nil\
  local w, h = root.getSize()\
  if w < 39 then LIST = peer and 0 or w else LIST = 14 end\
  if LIST > 0 then drawList(list) end\
  drawChat(root)\
  if peer then\
    -- Type while new messages keep arriving: the listener redraws the chat, then puts the cursor back.\
    local who = peer\
    local text, o = nil, { default = drafts[peer], complete = function(s) drafts[who] = s end } -- complete: called as the text changes\
    parallel.waitForAny(function() text = prompt(\"> \", o) end, function()\
      local rejoin = os.startTimer(60)\
      while true do\
        local ev, a, x, y = os.pullEvent()\
        local r = room()\
        if ev == \"term_resize\" then return -- lay everything out again; the draft stays\
        elseif ev == \"pog_message\" and a == peer then drawChat(root) o.box.restoreCursor()\
        elseif ev == \"pog_message\" and r and a == CHAT and type(x) == \"table\" and (x.room == r or x.chat == \"err\") then\
          local log = rooms[r] or {}\
          if x.chat == \"history\" then log = {} for _, m in ipairs(x.log or {}) do log[#log + 1] = { from = tostring(m.from), text = tostring(m.text) } end\
          elseif x.chat == \"msg\" then log[#log + 1] = { from = tostring(x.from), text = tostring(x.text) }\
          elseif x.chat == \"err\" then log[#log + 1] = { from = \"!\", text = tostring(x.text) } end\
          while #log > 100 do table.remove(log, 1) end\
          rooms[r] = log\
          drawChat(root) o.box.restoreCursor()\
        elseif ev == \"timer\" and a == rejoin then -- the room drops members that go quiet for 5 minutes\
          pogos.net.send(CHAT, { chat = \"join\", room = r, quiet = true })\
          rejoin = os.startTimer(60)\
        elseif ev == \"mouse_click\" and (x <= LIST or (LIST == 0 and y == 1)) then\
          if LIST == 0 or ui.hit(addBtn, x, y) or contactAt(list, y) then click = { x, y, a } return end\
        elseif ev == \"mouse_scroll\" and x <= LIST then lscroll = lscroll + a drawList(list) o.box.restoreCursor()\
        elseif ev == \"mouse_scroll\" then scroll = scroll - a drawChat(root) o.box.restoreCursor() end\
      end\
    end)\
    if text and text ~= \"\" then\
      local ok, e\
      if room() then ok, e = pogos.net.send(CHAT, { chat = \"say\", room = room(), text = text })\
      else ok, e = pogos.net.chat(peer, text) end\
      if not ok then\
        ui.fill(root, LIST + 1, h, w - LIST, 1, colors.lightGray)\
        ui.text(root, LIST + 1, h, ui.trunc(\"Not sent: \" .. e, w - LIST), colors.red, colors.lightGray)\
        sleep(1.5)\
      else drafts[who] = nil end -- not sent: the text is still there to try again\
      scroll = 0\
    elseif text then drafts[who] = nil end\
  end\
  local ev, btn, x, y\
  if click then ev, btn, x, y = \"mouse_click\", click[3], click[1], click[2] -- handed over by the listener\
  elseif not peer then ev, btn, x, y = os.pullEvent() end\
  local over = LIST > 0 and (ev == \"mouse_click\" or ev == \"mouse_scroll\") and x <= LIST and contactAt(list, y)\
  if ev == \"mouse_click\" and LIST == 0 and y == 1 then switch(nil) -- phone: back to the contacts\
  elseif ev == \"mouse_scroll\" and x <= LIST then lscroll = lscroll + btn\
  elseif ev == \"mouse_click\" and btn == 2 and over then -- right-click: remove; the chat log stays\
    if (prompt(\"Remove \" .. ui.trunc(over, 12) .. \"? y/n \") or \"\"):lower() == \"y\" then\
      for key, default in pairs({ [\"pogos.contacts\"] = {}, [\"pogos.rooms\"] = { \"lobby\" } }) do\
        local kept = {}\
        for _, n in ipairs(settings.get(key, default)) do if (key == \"pogos.rooms\" and \"#\" or \"\") .. n ~= over then kept[#kept + 1] = n end end\
        settings.set(key, kept)\
      end\
      local hidden = settings.get(\"pogos.contactsHidden\", {})\
      hidden[over] = os.epoch(\"utc\")\
      settings.set(\"pogos.contactsHidden\", hidden)\
      settings.save()\
      if peer == over then switch(nil) end\
    end\
  elseif ev == \"mouse_click\" and x <= LIST then\
    if ui.hit(addBtn, x, y) then\
      local name = prompt(\"Address/#room: \")\
      if name and name ~= \"\" then\
        local key, value = \"pogos.contacts\", name\
        name = name:lower():match(\"^%s*(.-)%s*$\")\
        value = name\
        if name:sub(1, 1) == \"#\" then key, value = \"pogos.rooms\", name:sub(2) end\
        if not (key == \"pogos.rooms\" and value:match(\"^[%w_%-]+$\") or net.split(value)) then\
          prompt(\"Not an address. Enter: \")\
        else\
          local saved, have = settings.get(key, key == \"pogos.rooms\" and { \"lobby\" } or {}), false\
          for _, n in ipairs(saved) do have = have or n == value end\
          if not have then saved[#saved + 1] = value end\
          settings.set(key, saved)\
          settings.save()\
          switch(name)\
        end\
      end\
    elseif over then switch(over) end\
  end\
end\
",
["pogos/apps/network.lua"] = "-- Network Connections: pognet status, login set-up (same settings as pogsetup), reconnect, ping.\
package.path = \"/?.lua;\" .. package.path\
local net = require(\"pog.net\")\
local ui = pogos.ui\
local root = term.current()\
local msg\
\
local function setup()\
  local w = root.getSize()\
  ui.fill(root, 1, 1, w, 9, colors.lightGray)\
  ui.text(root, 2, 1, \"pognet login\", colors.blue, colors.lightGray)\
  local labels = { \"ISP\", \"Customer\", \"Password\", \"Host name\" }\
  for i, l in ipairs(labels) do ui.text(root, 2, 2 + i, l, colors.black, colors.lightGray) end\
  ui.text(root, 2, 8, \"lowercase, digits, -; host may be blank\", colors.gray, colors.lightGray)\
  local saved = settings.get(\"pog.key\") and settings.get(\"pog.user\")\
  if saved then ui.text(root, 2, 9, ui.trunc(\"Empty password keeps the saved one\", w - 2), colors.gray, colors.lightGray) end\
  local cancel = ui.button(root, w - 8, 1, \"Cancel\", colors.white, colors.red)\
  local isp, user, pw, host\
  parallel.waitForAny(function()\
    isp = ui.input(root, 13, 3, w - 14, { default = settings.get(\"pog.isp\", \"pognet\") })\
    user = isp and ui.input(root, 13, 4, w - 14, { default = settings.get(\"pog.user\") })\
    pw = user and ui.input(root, 13, 5, w - 14, { mask = \"*\" })\
    host = pw and ui.input(root, 13, 6, w - 14, { default = settings.get(\"pog.host\", \"\") })\
  end, function()\
    repeat local _, _, x, y = os.pullEvent(\"mouse_click\") until ui.hit(cancel, x, y)\
  end)\
  term.redirect(root) -- a cancelled input leaves its box as the terminal\
  if not host then return end\
  if not (net.label(isp) and net.label(user) and (host == \"\" or net.label(host))) then\
    msg = \"Bad name: lowercase letters, digits or -, max 16\"\
    return\
  end\
  if pw == \"\" and user ~= saved then msg = \"Type the password for \" .. user return end\
  settings.set(\"pog.isp\", isp)\
  settings.set(\"pog.user\", user)\
  settings.set(\"pog.host\", host)\
  if pw ~= \"\" then settings.set(\"pog.key\", net.userKey(user, pw)) end\
  settings.save()\
  pogos.net.reconnect()\
  msg = \"Saved. Connecting as \" .. net.name(host, user, isp)\
end\
\
local function ping()\
  local isp = settings.get(\"pog.isp\", \"pognet\")\
  local t0 = os.epoch(\"utc\")\
  local ok, e = pogos.net.send(isp, \"pogos-ping\", \"ping\")\
  if not ok then msg = \"Ping failed: \" .. e return end\
  local timer = os.startTimer(5)\
  while true do\
    local ev, a, b, c = os.pullEvent()\
    if ev == \"timer\" and a == timer then msg = \"Ping \" .. isp .. \": timed out\" return end\
    if ev == \"pog_message\" and a == isp and c == \"pong\" and b == \"pogos-ping\" then\
      msg = \"Reply from \" .. isp .. \": \" .. (os.epoch(\"utc\") - t0) .. \" ms\"\
      return\
    end\
  end\
end\
\
local tick = os.startTimer(1)\
while true do\
  local w, h = root.getSize()\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.lightGray)\
  local b = {\
    setup = ui.button(root, 1, 1, \"Set up\", colors.black, colors.lightGray),\
    reconnect = ui.button(root, 10, 1, \"Reconnect\", colors.black, colors.lightGray),\
    ping = ui.button(root, 22, 1, \"Ping ISP\", colors.black, colors.lightGray),\
  }\
  ui.icon(root, 2, 3, \"network\", colors.white)\
  local online = pogos.net.online()\
  ui.text(root, 13, 3, \"pognet\", colors.black, colors.white)\
  ui.text(root, 13, 4, ui.trunc(online and \"Connected\" or pogos.net.status, w - 14), online and colors.green or colors.red, colors.white)\
  local modems = {}\
  for _, m in ipairs({ peripheral.find(\"modem\") }) do modems[#modems + 1] = peripheral.getName(m) .. (m.isWireless() and \" (wireless)\" or \"\") end\
  local rows = {\
    { \"Address\", pogos.net.name() or \"-\" },\
    { \"ISP\", settings.get(\"pog.isp\", \"pognet\") },\
    { \"Customer\", settings.get(\"pog.user\", \"(not set up)\") },\
    { \"Modems\", #modems > 0 and table.concat(modems, \", \") or \"none attached\" },\
  }\
  for i, r in ipairs(rows) do\
    ui.text(root, 2, 6 + i, r[1], colors.gray, colors.white)\
    ui.text(root, 12, 6 + i, ui.trunc(r[2], w - 12), colors.black, colors.white)\
  end\
  if msg then ui.text(root, 2, h, ui.trunc(msg, w - 2), colors.blue, colors.white) end\
  local ev, a, x, y = os.pullEvent()\
  if ev == \"timer\" and a == tick then tick = os.startTimer(1)\
  elseif ev == \"mouse_click\" then\
    if ui.hit(b.setup, x, y) then msg = nil setup()\
    elseif ui.hit(b.reconnect, x, y) then pogos.net.reconnect() msg = \"Reconnecting...\"\
    elseif ui.hit(b.ping, x, y) then msg = \"Pinging...\" ping() end\
  end\
end\
",
["pogos/apps/notepad.lua"] = "-- Notepad: a plain text editor. notepad.lua [file]. File menu, Ctrl+S save, Ctrl+O open, Ctrl+P print.\
local ui = pogos.ui\
local root = term.current()\
\
local path = ... -- nil: Untitled\
local lines, cx, cy, sx, sy = { \"\" }, 1, 1, 0, 0 -- cursor (1-based, in the text) and scroll\
local changed, msg, menu, held = false, nil, nil, {}\
local MENU = { { \"New\", \"new\" }, { \"Open...\", \"open\" }, { \"Save\", \"save\" }, { \"Save As...\", \"saveas\" }, { \"Print\", \"print\" } }\
\
local function name() return path and fs.getName(path) or \"Untitled\" end\
local function title()\
  pogos.setTitle((changed and \"*\" or \"\") .. name() .. \" - Notepad\")\
  pogos.setUnsaved(changed) -- closing the window then asks first (pogos_save: its Save button)\
end\
\
local function load(p)\
  lines, cx, cy, sx, sy, changed = {}, 1, 1, 0, 0, false\
  local f = p and fs.exists(p) and not fs.isDir(p) and fs.open(p, \"r\")\
  if f then\
    local text = f.readAll() or \"\"\
    f.close()\
    for l in (text .. \"\\n\"):gmatch(\"(.-)\\r?\\n\") do lines[#lines + 1] = (l:gsub(\"\\t\", \"  \")) end\
    if #lines > 1 and lines[#lines] == \"\" and text:sub(-1) == \"\\n\" then lines[#lines] = nil end\
  end\
  if #lines == 0 then lines[1] = \"\" end\
  path = p\
  title()\
end\
\
-- Ask on the status bar; nil if left empty.\
local function ask(prompt, default)\
  held = {} -- the prompt swallows the key_up\
  local w, h = root.getSize()\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 1, h, prompt, colors.black, colors.lightGray)\
  local r = ui.input(root, #prompt + 2, h, w - #prompt - 1, { default = default })\
  return r ~= \"\" and r or nil\
end\
\
local function save(as)\
  local p = path\
  if as or not p then p = ask(\"Save as:\", p or pogos.home .. \"/Documents/\") end\
  if not p then return false end\
  if fs.isDir(p) then msg = p .. \" is a folder\" return false end\
  if fs.exists(p) and (not path or fs.combine(p) ~= fs.combine(path)) and (ask(\"Replace \" .. ui.trunc(fs.getName(p), 12) .. \"? y/n\") or \"\"):lower() ~= \"y\" then msg = \"Not saved\" return false end\
  if fs.isReadOnly(p) then msg = \"Can't save: \" .. p .. \" is read-only\" return false end\
  local f = fs.open(p, \"w\")\
  if not f then msg = \"Can't save \" .. p return false end\
  f.write(table.concat(lines, \"\\n\") .. \"\\n\")\
  f.close()\
  path, changed, msg = p, false, \"Saved \" .. p\
  title()\
  return true\
end\
\
-- Wrap to the printer's 25x21 page and print each page. Paper and ink are checked per page.\
local function print_()\
  local pr = peripheral.find(\"printer\")\
  if not pr then msg = \"No printer: attach one next to this computer\" return end\
  local pw, ph = pr.getPageSize()\
  local out = {}\
  for _, l in ipairs(lines) do for _, part in ipairs(ui.wrap(l, pw)) do out[#out + 1] = part end end\
  local pages = math.ceil(#out / ph)\
  for pg = 1, pages do\
    if not pr.newPage() then msg = (\"Printed %d of %d page(s): the printer needs paper and ink\"):format(pg - 1, pages) return end\
    pr.setPageTitle(pages > 1 and (\"%s (%d/%d)\"):format(name(), pg, pages) or name())\
    for i = 1, ph do\
      local l = out[(pg - 1) * ph + i]\
      if not l then break end\
      pr.setCursorPos(1, i)\
      pr.write(l)\
    end\
    if not pr.endPage() then msg = \"The printer's out tray is full: take the pages out\" return end\
  end\
  msg = (\"Printed %d page(s)\"):format(pages)\
end\
\
-- True once the text may go: nothing changed, saved now, or the user said no.\
local function mayLose()\
  if not changed then return true end\
  local r = (ask(\"Save changes? y/n\") or \"\"):lower()\
  return r == \"y\" and save(false) or r == \"n\"\
end\
\
local function doMenu(a)\
  menu = nil\
  if (a == \"new\" or a == \"open\") and not mayLose() then return end\
  if a == \"new\" then load(nil)\
  elseif a == \"open\" then local p = ask(\"Open:\", path or pogos.home .. \"/Documents/\") if p then if fs.exists(p) and not fs.isDir(p) then load(p) else msg = \"No such file: \" .. p end end\
  elseif a == \"save\" then save(false)\
  elseif a == \"saveas\" then save(true)\
  elseif a == \"print\" then print_() end\
end\
\
local function edited() changed = true title() end\
\
load(path)\
while true do\
  local w, h = root.getSize()\
  local tw, th = w, h - 2 -- text area: rows 2..h-1\
  -- keep the cursor on screen\
  if cy - sy < 1 then sy = cy - 1 elseif cy - sy > th then sy = cy - th end\
  if cx - sx < 1 then sx = cx - 1 elseif cx - sx > tw then sx = cx - tw end\
  ui.fill(root, 1, 1, w, 1, colors.lightGray)\
  ui.text(root, 1, 1, \" File \", colors.black, menu and colors.white or colors.lightGray)\
  for i = 1, th do\
    local l = lines[sy + i]\
    ui.fill(root, 1, i + 1, w, 1, colors.white)\
    if l then ui.text(root, 1, i + 1, l:sub(sx + 1, sx + tw), colors.black, colors.white) end\
  end\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  local pos = (\"Ln %d, Col %d\"):format(cy, cx)\
  ui.text(root, 1, h, ui.trunc(msg or name(), w - #pos - 2), colors.black, colors.lightGray)\
  ui.text(root, w - #pos, h, pos, colors.gray, colors.lightGray)\
  local mrects = {}\
  if menu then\
    for i, m in ipairs(MENU) do\
      ui.text(root, 1, i + 1, (\" \" .. m[1] .. (\" \"):rep(12 - #m[1])), colors.black, colors.lightGray)\
      mrects[i] = { x = 1, y = i + 1, w = 13, h = 1 }\
    end\
    root.setCursorBlink(false)\
  else\
    root.setCursorPos(cx - sx, cy - sy + 1)\
    root.setTextColour(colors.black)\
    root.setCursorBlink(true)\
  end\
\
  local ev, a, x, y = os.pullEvent()\
  local line = lines[cy]\
  local ctrl = held[keys.leftCtrl] or held[keys.rightCtrl]\
  if ev == \"key\" then held[a] = true\
  elseif ev == \"key_up\" then held[a] = nil end\
  if ev == \"pogos_save\" then if save(false) then return end\
  elseif ev == \"mouse_click\" then\
    msg = nil\
    if menu then\
      local hit\
      for i, r in ipairs(mrects) do if ui.hit(r, x, y) then hit = MENU[i][2] end end\
      if hit then doMenu(hit) else menu = nil end\
    elseif y == 1 and x <= 6 then menu = true\
    elseif y >= 2 and y <= th + 1 then\
      cy = math.min(#lines, sy + y - 1)\
      cx = math.min(#lines[cy] + 1, sx + x)\
    end\
  elseif ev == \"mouse_scroll\" then sy = math.max(0, math.min(sy + a, #lines - th)) cy = math.max(sy + 1, math.min(cy, sy + th)) cx = math.min(cx, #lines[cy] + 1)\
  elseif ev == \"char\" and not ctrl and not menu then\
    lines[cy] = line:sub(1, cx - 1) .. a .. line:sub(cx) cx = cx + 1 edited()\
  elseif ev == \"paste\" and not menu then\
    lines[cy] = line:sub(1, cx - 1) .. a .. line:sub(cx) cx = cx + #a edited()\
  elseif ev == \"key\" then\
    msg = nil\
    if menu then if a == keys.escape then menu = nil end\
    elseif ctrl and a == keys.s then save(false)\
    elseif ctrl and a == keys.o then doMenu(\"open\")\
    elseif ctrl and a == keys.p then print_()\
    elseif ctrl and a == keys.n then doMenu(\"new\")\
    elseif a == keys.enter or a == keys.numPadEnter then\
      local indent = line:match(\"^ *\")\
      table.insert(lines, cy + 1, indent .. line:sub(cx))\
      lines[cy] = line:sub(1, cx - 1)\
      cy, cx = cy + 1, #indent + 1\
      edited()\
    elseif a == keys.backspace then\
      if cx > 1 then lines[cy] = line:sub(1, cx - 2) .. line:sub(cx) cx = cx - 1 edited()\
      elseif cy > 1 then cx = #lines[cy - 1] + 1 lines[cy - 1] = lines[cy - 1] .. line table.remove(lines, cy) cy = cy - 1 edited() end\
    elseif a == keys.delete then\
      if cx <= #line then lines[cy] = line:sub(1, cx - 1) .. line:sub(cx + 1) edited()\
      elseif cy < #lines then lines[cy] = line .. lines[cy + 1] table.remove(lines, cy + 1) edited() end\
    elseif a == keys.tab then lines[cy] = line:sub(1, cx - 1) .. \"  \" .. line:sub(cx) cx = cx + 2 edited()\
    elseif a == keys.left then if cx > 1 then cx = cx - 1 elseif cy > 1 then cy = cy - 1 cx = #lines[cy] + 1 end\
    elseif a == keys.right then if cx <= #line then cx = cx + 1 elseif cy < #lines then cy, cx = cy + 1, 1 end\
    elseif a == keys.up then if cy > 1 then cy = cy - 1 cx = math.min(cx, #lines[cy] + 1) end\
    elseif a == keys.down then if cy < #lines then cy = cy + 1 cx = math.min(cx, #lines[cy] + 1) end\
    elseif a == keys.home then cx = 1\
    elseif a == keys[\"end\"] then cx = #line + 1\
    elseif a == keys.pageUp then cy = math.max(1, cy - th) cx = math.min(cx, #lines[cy] + 1)\
    elseif a == keys.pageDown then cy = math.min(#lines, cy + th) cx = math.min(cx, #lines[cy] + 1)\
    end\
  end\
end\
",
["pogos/apps/server.lua"] = "-- Server Manager: host a pognet website from /srv/www. netd does the serving, or\
-- Publish copies it to the datacenter (sites.dc.pognet, via pogsite) so it stays up when this computer is off.\
package.path = \"/?.lua;\" .. package.path\
local net = require(\"pog.net\")\
local ui = pogos.ui\
local root = term.current()\
local INDEX = \"/srv/www/index.txt\"\
\
if not fs.exists(INDEX) then\
  local f = fs.open(INDEX, \"w\")\
  f.write(\"# Welcome to \" .. (pogos.net.name() or \"my site\") .. \"\\nThis site runs on PogOS Server.\\n\\n[About this site](/about.txt)\\n\")\
  f.close()\
end\
\
-- Runs `pogsite push /srv/www` out of sight; its last line (live at ... or the error) becomes the status.\
local function publish()\
  local _, line = ui.capture(shell.run, \"pogsite\", \"push\", \"/srv/www\")\
  return line ~= \"\" and line or \"Publish failed\"\
end\
\
local tick, msg = os.startTimer(1), nil\
while true do\
  local w, h = root.getSize()\
  local on = settings.get(\"pogos.web\", false)\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  ui.text(root, 2, 1, \"Manage Your Server\", colors.white, colors.blue)\
  ui.icon(root, 2, 3, \"server\", colors.white)\
  ui.text(root, 13, 3, \"Web server (pogweb)\", colors.black, colors.white)\
  ui.text(root, 13, 4, on and \"\\7 Running\" or \"\\7 Stopped\", on and colors.green or colors.red, colors.white)\
  ui.text(root, 13, 5, \"Requests served: \" .. pogos.net.hits, colors.gray, colors.white)\
  local addr = pogos.net.name() or \"(offline)\"\
  ui.text(root, 2, 8, \"Site:\", colors.gray, colors.white)\
  ui.text(root, 9, 8, ui.trunc(addr, w - 9), colors.blue, colors.white)\
  ui.text(root, 2, 9, \"Files:\", colors.gray, colors.white)\
  ui.text(root, 9, 9, \"/srv/www\", colors.black, colors.white)\
  local offer = settings.get(\"pogos.updateHost\", false)\
  ui.text(root, 2, 11, \"Updates:\", colors.gray, colors.white)\
  ui.text(root, 11, 11, offer and \"\\7 Offered to PogOS computers\" or \"\\7 Not offered\", offer and colors.green or colors.gray, colors.white)\
  local hosted = pogos.net.name() and net.service(\"sites\") .. \"/\" .. net.account(pogos.net.name())\
  ui.text(root, 2, 14, \"Hosted:\", colors.gray, colors.white)\
  ui.text(root, 11, 14, ui.trunc(msg or hosted or \"(offline)\", w - 11), msg and msg:find(\"^live\") and colors.green or colors.black, colors.white)\
  local b = {\
    publish = ui.button(root, 2, 15, \"Publish to datacenter\", colors.black, colors.lightGray),\
    offer = ui.button(root, 2, 12, offer and \"Stop offering updates\" or \"Offer PogOS updates\", colors.black, colors.lightGray),\
    toggle = ui.button(root, 2, h - 1, on and \"Stop\" or \"Start\", colors.white, on and colors.red or colors.green),\
    edit = ui.button(root, 10, h - 1, \"Edit home page\", colors.black, colors.lightGray),\
    files = ui.button(root, 27, h - 1, \"Files\", colors.black, colors.lightGray),\
    view = ui.button(root, 35, h - 1, \"View\", colors.black, colors.lightGray),\
  }\
  local ev, a, x, y = os.pullEvent()\
  if ev == \"timer\" and a == tick then tick = os.startTimer(1)\
  elseif ev == \"mouse_click\" then\
    if ui.hit(b.toggle, x, y) then\
      settings.set(\"pogos.web\", not on)\
      settings.save()\
    elseif ui.hit(b.offer, x, y) then\
      settings.set(\"pogos.updateHost\", not offer)\
      settings.save()\
    elseif ui.hit(b.edit, x, y) then pogos.run(\"notepad\", INDEX)\
    elseif ui.hit(b.publish, x, y) then\
      if not pogos.net.online() then msg = \"Offline: open Network Connections\"\
      else\
        ui.text(root, 11, 14, ui.trunc(\"Publishing...\", w - 11) .. (\" \"):rep(w), colors.gray, colors.white)\
        msg = publish()\
      end\
    elseif ui.hit(b.files, x, y) then pogos.run(\"files\", \"/srv/www\")\
    elseif ui.hit(b.view, x, y) and pogos.net.name() then pogos.run(\"explorer\", pogos.net.name())\
    end\
  end\
end\
",
["pogos/apps/store.lua"] = "-- PogApps: browse the datacenter app store (apps.dc.pognet) and install, update or remove apps.\
-- The work is done by pogget, so this and the shell tool agree; installed apps join the Start menu.\
package.path = \"/?.lua;\" .. package.path\
local net, rpc, db = require(\"pog.net\"), require(\"pog.rpc\"), require(\"pog.db\")\
local ui = pogos.ui\
local root = term.current()\
local STORE, INST = net.service(\"apps\"), \"/pog/installed.db\"\
\
local store, installed, names = {}, {}, {}\
local sel, top, msg = nil, 0, \"Loading...\"\
\
-- Names become paths and pogget arguments: only plain ones. pognet's own packages come from its installer.\
local function shown(n) return type(n) == \"string\" and n:match(\"^[%w_%-]+$\") and n ~= \"pognet\" and n:sub(1, 7) ~= \"pognet-\" end\
\
local function refresh()\
  installed, names = db.load(INST), {}\
  local s = pogos.net.session()\
  if not s then msg = \"Offline: open Network Connections\"\
  else\
    local r, err = rpc.call(s, STORE, { op = \"list\" })\
    if r and type(r.apps) == \"table\" then store, msg = r.apps, nil else msg = \"PogApps: \" .. tostring(err or \"bad reply\") end\
  end\
  local seen = {}\
  for n in pairs(store) do if shown(n) then seen[n] = true end end\
  for n in pairs(installed) do if shown(n) then seen[n] = true end end -- still removable when unpublished\
  for n in pairs(seen) do names[#names + 1] = n end\
  table.sort(names)\
  if not seen[sel] then sel = nil end\
  msg = msg or (#names == 0 and \"No apps yet. Publish one: pogget publish\" or #names .. \" apps. Only install from people you trust.\")\
end\
\
local function version(n)\
  local a = store[n]\
  return a and tonumber(a.version) or nil\
end\
\
local function act(cmd, n)\
  msg = (cmd == \"remove\" and \"Removing \" or \"Installing \") .. n .. \"...\"\
  return function()\
    local before = installed[n] and installed[n].version\
    local _, line = ui.capture(shell.run, \"pogget\", cmd, n)\
    refresh()\
    local now = installed[n] and installed[n].version\
    if cmd == \"remove\" and not now then msg = \"Removed \" .. n\
    elseif cmd == \"install\" and now and now ~= before then msg = (\"Installed %s v%s. Open it from Start; close and reopen it if it was running.\"):format(n, tostring(now))\
    else msg = line end -- pogget's own error\
    pogos.settingsChanged() -- the Start menu picks the change up\
  end\
end\
\
refresh()\
while true do\
  local w, h = root.getSize()\
  local rows = h - 4\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  ui.text(root, 2, 1, \"PogApps\", colors.white, colors.blue)\
  local b = { refresh = ui.button(root, w - 8, 1, \"Refresh\", colors.white, colors.blue) }\
  for i = 1, rows do\
    local n = names[top + i]\
    if not n then break end\
    local inst, v = installed[n], version(n)\
    local on = n == sel\
    local bg, fg = on and colors.cyan or colors.white, on and colors.white or colors.black\
    ui.fill(root, 1, i + 1, w, 1, bg)\
    local newer = inst and v and v > (tonumber(inst.version) or 0)\
    ui.text(root, 1, i + 1, newer and \"\\24\" or inst and \"\\7\" or \" \", newer and colors.orange or colors.green, bg)\
    local head = n .. \" v\" .. tostring(v or inst and inst.version or \"?\")\
    ui.text(root, 3, i + 1, ui.trunc(head, w - 3), fg, bg)\
    local desc = store[n] and tostring(store[n].desc or \"\") or \"(no longer in the store)\"\
    if #head + 5 < w then ui.text(root, #head + 5, i + 1, ui.trunc(desc, w - #head - 5), on and colors.white or colors.gray, bg) end\
  end\
  ui.fill(root, 1, h - 2, w, 1, colors.lightGray)\
  if sel then\
    local inst, v = installed[sel], version(sel)\
    local x = 2\
    local function add(key, label)\
      b[key] = ui.button(root, x, h - 2, label, colors.black, colors.white)\
      x = x + #label + 3\
    end\
    if inst and fs.exists(\"/apps/\" .. sel .. \"/\" .. sel .. \".lua\") then add(\"open\", \"Open\") end\
    if not inst and v then add(\"install\", \"Install\")\
    elseif inst and v and v > (tonumber(inst.version) or 0) then add(\"install\", \"Update\") end\
    if inst then add(\"remove\", \"Remove\") end\
  else\
    ui.text(root, 2, h - 2, ui.trunc(\"Pick an app\", w - 2), colors.gray, colors.lightGray)\
  end\
  local lines = ui.wrap(msg, w)\
  ui.text(root, 1, h - 1, ui.trunc(lines[1] or \"\", w), colors.gray, colors.white)\
  if lines[2] then ui.text(root, 1, h, ui.trunc(lines[2], w), colors.gray, colors.white) end\
\
  local ev, a, x, y = os.pullEvent()\
  local job\
  if ev == \"mouse_click\" then\
    if ui.hit(b.refresh, x, y) then msg = \"Loading...\" job = refresh\
    elseif ui.hit(b.open, x, y) then\
      if not pogos.run(\"app:\" .. sel) then pogos.exec(\"/apps/\" .. sel .. \"/\" .. sel .. \".lua\") end\
    elseif ui.hit(b.install, x, y) then job = act(\"install\", sel)\
    elseif ui.hit(b.remove, x, y) then job = act(\"remove\", sel)\
    elseif y >= 2 and y <= rows + 1 and names[top + y - 1] then sel = names[top + y - 1]\
    end\
  elseif ev == \"mouse_scroll\" then top = math.max(0, math.min(top + a, #names - rows))\
  end\
  if job then\
    ui.text(root, 1, h - 1, ui.trunc(msg, w) .. (\" \"):rep(w), colors.gray, colors.white)\
    job()\
  end\
end\
",
["pogos/apps/taskmgr.lua"] = "-- Task Manager (Ctrl+Alt+Del): the windows and background tasks PogOS is running. End a stuck app, or switch to one.\
local ui = pogos.ui\
local root = term.current()\
if not pogos.tasks then return print(\"Task Manager needs the PogOS desktop.\") end\
\
local sel, msg, top = nil, nil, 0\
local tick = os.startTimer(1)\
\
while true do\
  local w, h = root.getSize()\
  local list = pogos.tasks()\
  local rows = h - 5\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.lightGray)\
  ui.text(root, 2, 1, \"Task\", colors.black, colors.lightGray)\
  ui.text(root, w - 11, 1, \"Status\", colors.black, colors.lightGray)\
  local apps = 0\
  for _, t in ipairs(list) do if not t.bg then apps = apps + 1 end end\
  for i = 1, rows do\
    local t = list[top + i]\
    if not t then break end\
    local on = t.id == sel\
    local bg = on and colors.cyan or colors.white\
    local status = t.bg and \"Background\" or t.min and \"Minimized\" or \"Running\"\
    ui.fill(root, 1, i + 1, w, 1, bg)\
    ui.text(root, 2, i + 1, ui.trunc(t.title or \"?\", w - 14), on and colors.white or t.bg and colors.gray or colors.black, bg)\
    ui.text(root, w - 11, i + 1, status, on and colors.white or colors.gray, bg)\
  end\
  local b = {}\
  ui.fill(root, 1, h - 2, w, 1, colors.lightGray)\
  b.endt = ui.button(root, 2, h - 2, \"End Task\", colors.black, colors.white)\
  b.switch = ui.button(root, 13, h - 2, \"Switch To\", colors.black, colors.white)\
  local free = fs.getFreeSpace(\"/\")\
  ui.text(root, 2, h - 1, ui.trunc((\"Apps: %d  Tasks: %d  Free disk: %d KB\"):format(apps, #list, math.floor(free / 1024)), w - 2), colors.gray, colors.white)\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
  ui.text(root, 1, h, ui.trunc(msg or \"Pick a task\", w), colors.black, colors.lightGray)\
\
  local ev, a, x, y = os.pullEvent()\
  if ev == \"timer\" and a == tick then tick = os.startTimer(1)\
  elseif ev == \"mouse_click\" then\
    local t\
    for _, q in ipairs(list) do if q.id == sel then t = q end end\
    if ui.hit(b.endt, x, y) then\
      if not t then msg = \"Pick a task first\"\
      elseif t.bg then msg = \"PogOS needs background tasks to run\"\
      else pogos.endTask(t.id) msg, sel = \"Ended \" .. t.title, nil end\
    elseif ui.hit(b.switch, x, y) then\
      if t and pogos.switchTo(t.id) then msg = nil else msg = \"Pick an app first\" end\
    elseif y >= 2 and y <= rows + 1 and list[top + y - 1] then sel, msg = list[top + y - 1].id, nil\
    end\
  elseif ev == \"mouse_scroll\" then top = math.max(0, math.min(top + a, #list - rows))\
  end\
end\
",
["pogos/apps/update.lua"] = "-- PogOS Update: check an update server on pognet, download updates, restart to install. Automatic update settings.\
-- With a source argument (pogos-setup.lua run inside PogOS), it installs that setup's build the same way instead.\
package.path = \"/?.lua;\" .. package.path\
local update = require(\"pogos.update\")\
local bundle = ...\
local ui = pogos.ui\
local root = term.current()\
\
local MODES = { auto = \"Automatic\", notify = \"Notify only\", off = \"Off\" }\
local ORDER = { auto = \"notify\", notify = \"off\", off = \"auto\" }\
local todo, theirs, got, msg, src, repair\
\
local function server() return settings.get(\"pogos.updateServer\", \"update.dc.pognet\") end\
\
local function check(fix)\
  todo, theirs, got, repair = nil, nil, nil, fix\
  local a, b, c\
  if bundle then src = bundle\
  else\
    local s, e = pogos.net.session()\
    if not s then msg = \"Offline: \" .. tostring(e) return end\
    msg = \"Checking \" .. server() .. \"...\"\
    src, b = update.server(s, server())\
  end\
  if src then a, b, c = update.check(src, fix) end\
  if not a then msg = \"Can't check: \" .. tostring(b) return end\
  todo, theirs, got, msg = a, b, c, nil\
end\
\
local buttons\
local function draw()\
  local w, h = root.getSize()\
  local n = w < 39 -- phone: one button per row where they would overlap\
  ui.fill(root, 1, 1, w, h, colors.white)\
  ui.fill(root, 1, 1, w, 1, colors.blue)\
  ui.text(root, 2, 1, \"PogOS Update\", colors.white, colors.blue)\
  ui.icon(root, 2, 3, \"update\", colors.white)\
  ui.text(root, 8, 3, ui.trunc(\"Installed: build \" .. update.installed().build, w - 8), colors.black, colors.white)\
  ui.text(root, 8, 4, ui.trunc(bundle and \"From: this Setup file\" or \"Server: \" .. server(), w - 8), colors.gray, colors.white)\
  ui.text(root, 8, 5, ui.trunc(fs.exists(update.KEY) and \"Signed updates only\" or \"Unsigned (no update key)\", w - 8), colors.gray, colors.white)\
  buttons = { { ui.button(root, 2, h - 1, bundle and \"Check\" or \"Check now\", colors.black, colors.lightGray), \"check\" } }\
  local line, col = msg, colors.black\
  if update.staged() then\
    line, col = \"Updates are ready. Restart to install them.\", colors.green\
    buttons[#buttons + 1] = { ui.button(root, 14, h - 1, \"Restart now\", colors.white, colors.green), \"restart\" }\
  elseif not line and todo then\
    if #todo == 0 then line, col = repair and \"Every PogOS file is intact and up to date.\" or \"PogOS is up to date.\", colors.green\
    else\
      line = (repair and \"%d file(s) to repair or update (build %s)\" or \"%d update(s) available (build %s)\"):format(#todo, theirs.build)\
      buttons[#buttons + 1] = { ui.button(root, 14, h - 1, bundle and \"Install\" or \"Download\", colors.white, colors.green), \"download\" }\
    end\
  end\
  for i, l in ipairs(ui.wrap(line or \"Not checked yet.\", w - 3)) do\
    if i <= 3 then ui.text(root, 2, 6 + i, l, col, colors.white) end\
  end\
  local ux = 2\
  if update.canUndo() and not update.staged() then\
    local b = ui.button(root, 2, n and h - 3 or h - 2, n and \"Undo\" or \"Undo last update\", colors.black, colors.lightGray)\
    buttons[#buttons + 1], ux = { b, \"undo\" }, b.x + b.w + 1\
  end\
  if not update.staged() then buttons[#buttons + 1] = { ui.button(root, ux, n and h - 3 or h - 2, \"Repair\", colors.black, colors.lightGray), \"repair\" } end\
  ui.text(root, 2, n and h - 4 or h - 3, n and \"Updates:\" or \"Automatic updates:\", colors.gray, colors.white)\
  local mode = settings.get(\"pogos.autoUpdate\", \"auto\")\
  buttons[#buttons + 1] = { ui.button(root, n and 11 or 21, n and h - 4 or h - 3, MODES[mode] or mode, colors.black, colors.lightGray), \"mode\" }\
  if not bundle then buttons[#buttons + 1] = { ui.button(root, n and 2 or w - 7, n and h - 2 or h - 1, \"Server\", colors.black, colors.lightGray), \"server\" } end\
  ui.fill(root, 1, h, w, 1, colors.lightGray)\
end\
\
local function download()\
  local w = root.getSize()\
  local ok, err = update.download(src, todo, theirs, got, function(i, n, p)\
    ui.fill(root, 1, 7, w, 3, colors.white)\
    ui.text(root, 2, 7, ui.trunc((bundle and \"Copying %d of %d: %s\" or \"Downloading %d of %d: %s\"):format(i, n, p), w - 2), colors.black, colors.white)\
    ui.fill(root, 2, 9, w - 3, 1, colors.lightGray)\
    ui.fill(root, 2, 9, math.max(1, math.floor((w - 3) * i / n)), 1, colors.lime)\
  end)\
  if not ok then msg = \"Download failed: \" .. tostring(err) end\
end\
\
pogos.setTitle(bundle and \"PogOS Setup\" or \"PogOS Update\")\
if bundle then check() end\
while true do\
  draw()\
  local ev, _, x, y = os.pullEvent()\
  if ev == \"mouse_click\" then\
    for _, b in ipairs(buttons) do\
      if ui.hit(b[1], x, y) then\
        local a = b[2]\
        if a == \"check\" then msg = \"Checking...\" draw() check()\
        elseif a == \"repair\" then msg = \"Checking every PogOS file...\" draw() check(true)\
        elseif a == \"download\" then download()\
        elseif a == \"restart\" then os.reboot()\
        elseif a == \"undo\" then\
          local _, build = update.undo()\
          msg, todo = \"Went back to build \" .. tostring(build) .. \". Restart to use it.\", nil\
        elseif a == \"mode\" then\
          settings.set(\"pogos.autoUpdate\", ORDER[settings.get(\"pogos.autoUpdate\", \"auto\")] or \"auto\") settings.save()\
        elseif a == \"server\" then\
          local w, h = root.getSize()\
          ui.text(root, 2, h, \"Server:\", colors.black, colors.lightGray)\
          local name = ui.input(root, 10, h, math.min(28, w - 10), { default = server(), bg = colors.white })\
          if name and name ~= \"\" then settings.set(\"pogos.updateServer\", name) settings.save() todo, msg = nil, nil end\
        end\
        break\
      end\
    end\
  end\
end\
",
["pogos/backup.lua"] = "-- Back up My Documents to PogFiles (files.dc.pognet), encrypted on this computer first.\
-- Only files changed since the last backup are sent. Files deleted here stay in PogFiles.\
-- shortcut: top-level files only (PogFiles has no folders); names PogFiles refuses are skipped.\
local rpc, box, sha = require(\"pog.rpc\"), require(\"pog.box\"), require(\"pog.sha256\")\
local net = require(\"pog.net\")\
\
local M = { MAX = 8 * 1024 }\
\
-- The key files are sealed with: from this computer's pog.e2e key (made on first use).\
function M.key() return sha.hmac(require(\"pog.e2e\").key(true), \"files\") end\
\
function M.okName(n) return #n <= 64 and n:match(\"^[%w%-_%.]+$\") ~= nil end\
\
local function stateFile(home) return home .. \"/.pogfiles-backup\" end\
\
-- Returns sent, skipped (names), or nil, reason. progress(name) before each upload.\
function M.run(s, home, progress)\
  local docs, path = home .. \"/Documents\", stateFile(home)\
  local state = require(\"pog.db\").load(path)\
  local key, sent, skipped = nil, 0, {}\
  for _, n in ipairs(fs.isDir(docs) and fs.list(docs) or {}) do\
    local p = docs .. \"/\" .. n\
    if not fs.isDir(p) then\
      if not M.okName(n) or fs.getSize(p) > M.MAX then skipped[#skipped + 1] = n\
      else\
        os.queueEvent(\"pogos_yield\") os.pullEvent(\"pogos_yield\") -- hashing and sealing many files takes a while\
        local f = fs.open(p, \"rb\")\
        local data = f.readAll() or \"\"\
        f.close()\
        local h = sha.digest(data)\
        if state[n] ~= h then\
          if progress then progress(n) end\
          key = key or M.key()\
          local r, err = rpc.call(s, net.service(\"files\"), { op = \"put\", name = n, data = box.seal(key, data) }, 10)\
          if not r then require(\"pog.db\").save(path, state) return nil, n .. \": \" .. tostring(err) end\
          state[n], sent = h, sent + 1\
        end\
      end\
    end\
  end\
  require(\"pog.db\").save(path, state)\
  settings.set(\"pogos.backupLast\", os.epoch(\"utc\")) settings.save()\
  return sent, skipped\
end\
\
-- Under PogOS, when pogos.backup is on: soon after logon, then every 15 minutes.\
function M.background(notify)\
  sleep(90)\
  local warned\
  while true do\
    local s = settings.get(\"pogos.backup\", false) and pogos.net.session()\
    if s then\
      local ok, err = M.run(s, pogos.home)\
      if not ok and err ~= warned then notify(\"Backup didn't finish\", tostring(err), \"cloud\") end\
      warned = not ok and err or nil\
    end\
    sleep(15 * 60)\
  end\
end\
\
return M\
",
["pogos/boot.lua"] = "-- PogOS boot: systemd-style log, boot logo, welcome/logon screen, then the desktop.\
package.path = \"/?.lua;/?/init.lua;\" .. package.path\
local ui = require(\"pogos.ui\")\
local sha = require(\"pog.sha256\")\
local wm = require(\"pogos.wm\")\
local update = require(\"pogos.update\")\
\
local t = term.current()\
if not t.isColour() then return printError(\"PogOS needs an Advanced Computer.\") end\
local W, H = t.getSize()\
if W < 26 or H < 19 then return printError(\"PogOS needs a 26x19 screen or bigger. Use the pognet tools in /pogos/bin.\") end\
local phone = W < 39 -- pocket computer: PogOS Mobile\
local edition = phone and \"mobile\" or settings.get(\"pogos.edition\", \"home\")\
os.version = function() return \"PogOS 1.0\" end\
-- Hosting a site or updates, or a boot service (pogos.services, e.g. a GPS host): runs from boot, before anyone logs on,\
-- so the server is back after a restart.\
local function hosting() return not phone and (settings.get(\"pogos.web\", false) or settings.get(\"pogos.updateHost\", false) or #settings.get(\"pogos.services\", {}) > 0) end\
\
local function hash(user, pw) return sha.digest(\"pogos:\" .. user .. \":\" .. pw) end\
\
local function chime(notes)\
  local sp = peripheral.find(\"speaker\")\
  if not sp then return end\
  for _, n in ipairs(notes) do sp.playNote(\"chime\", 1, n) sleep(0.15) end\
end\
\
-- F8 pressed while the boot log runs opens the startup menu.\
local f8 = false\
local function pause(secs)\
  local timer = os.startTimer(secs)\
  while true do\
    local ev, a = os.pullEvent()\
    if ev == \"key\" and a == keys.f8 then f8 = true end\
    if ev == \"timer\" and a == timer then return end\
  end\
end\
\
local function bootLog()\
  t.setBackgroundColour(colors.black)\
  t.clear()\
  t.setCursorPos(1, 1)\
  local steps = { \"Mounted / (\" .. math.floor(fs.getFreeSpace(\"/\") / 1024) .. \" KB free)\", \"Started settings service\" }\
  for _, side in ipairs(peripheral.getNames()) do steps[#steps + 1] = \"Found \" .. peripheral.getType(side) .. \" on \" .. side end\
  steps[#steps + 1] = \"Reached target pognet link\"\
  steps[#steps + 1] = \"Started PogOS Session Manager\"\
  for _, s in ipairs(steps) do\
    t.setTextColour(colors.white) write(\"[  \")\
    t.setTextColour(colors.lime) write(\"OK\")\
    t.setTextColour(colors.white) print(\"  ] \" .. s)\
    pause(0.05)\
  end\
  t.setTextColour(colors.gray)\
  t.setCursorPos(1, H)\
  t.write(\"Press F8 for startup options\")\
  pause(0.6)\
end\
\
-- 9x-style startup menu. Returns \"normal\", \"safe\", \"safenet\", \"prompt\" or \"undo\".\
local function startupMenu()\
  local opts = { { \"normal\", \"Normal\" }, { \"safe\", \"Safe Mode\" }, { \"safenet\", \"Safe Mode with Networking\" }, { \"prompt\", \"Command Prompt Only\" } }\
  if update.canUndo() then opts[#opts + 1] = { \"undo\", \"Undo last PogOS update\" } end\
  local sel = 1\
  while true do\
    t.setBackgroundColour(colors.black)\
    t.clear()\
    t.setTextColour(colors.white)\
    local mx = phone and 1 or 6\
    t.setCursorPos(math.floor((W - 18) / 2) + 1, 2) t.write(\"PogOS Startup Menu\")\
    t.setCursorPos(math.floor((W - 18) / 2) + 1, 3) t.write((\"\\140\"):rep(18))\
    for i, o in ipairs(opts) do\
      t.setCursorPos(mx, 4 + i)\
      t.setBackgroundColour(i == sel and colors.white or colors.black)\
      t.setTextColour(i == sel and colors.black or colors.white)\
      t.write((\" %d. %s \"):format(i, o[2]))\
    end\
    t.setBackgroundColour(colors.black)\
    t.setTextColour(colors.white)\
    t.setCursorPos(mx, 11) t.write(\"Enter a choice: \" .. sel)\
    t.setTextColour(colors.lightGray)\
    t.setCursorPos(1, H) t.write(\"Up/Down to choose, Enter to start\")\
    local ev, a = os.pullEvent()\
    if ev == \"key\" and a == keys.up then sel = (sel - 2) % #opts + 1\
    elseif ev == \"key\" and a == keys.down then sel = sel % #opts + 1\
    elseif ev == \"key\" and a == keys.enter then return opts[sel][1]\
    elseif ev == \"char\" and opts[tonumber(a) or 0] then return opts[tonumber(a)][1] end\
  end\
end\
\
-- Runs on the boot after a stop error: checks PogOS's own files and settings, like ScanDisk after a bad shutdown.\
local function scandisk()\
  ui.fill(t, 1, 1, W, H, colors.blue)\
  ui.text(t, 2, 1, \"PogOS ScanDisk\", colors.white, colors.blue)\
  ui.fill(t, 1, 2, W, 1, colors.blue, \"\\140\", colors.white)\
  ui.text(t, 2, 4, \"PogOS was not shut down properly. ScanDisk\", colors.lightGray, colors.blue)\
  ui.text(t, 2, 5, \"is checking the drive for errors.\", colors.lightGray, colors.blue)\
  local problems = {}\
  local function step(y, name, check)\
    ui.text(t, 4, y, \"\\16 \" .. name, colors.white, colors.blue)\
    local n = #problems\
    check()\
    pause(0.2)\
    ui.text(t, math.min(36, W - 9), y, #problems == n and \"done\" or (#problems - n) .. \" error(s)\", #problems == n and colors.lime or colors.yellow, colors.blue)\
  end\
  step(7, \"Program files\", function()\
    local function walk(dir)\
      for _, n in ipairs(fs.list(dir)) do\
        local p = fs.combine(dir, n)\
        if fs.isDir(p) then walk(p)\
        elseif n:match(\"%.lua$\") then\
          local ok, err = loadfile(p)\
          if not ok then problems[#problems + 1] = \"/\" .. p .. \": \" .. tostring(err) end\
        end\
      end\
    end\
    walk(\"pogos\")\
  end)\
  step(8, \"User accounts\", function()\
    local users = settings.get(\"pogos.users\")\
    if type(users) ~= \"table\" or not next(users) then problems[#problems + 1] = \"No user accounts in settings.\" end\
  end)\
  step(9, \"Recycle Bin\", function()\
    local f = fs.open(\".trash/.origins\", \"r\")\
    if f then\
      local ok = type(textutils.unserialize(f.readAll() or \"\")) == \"table\"\
      f.close()\
      if not ok then fs.delete(\".trash/.origins\") problems[#problems + 1] = \"Recycle Bin index was damaged; reset it.\" end\
    end\
  end)\
  local y = 11\
  if #problems == 0 then ui.text(t, 2, y, \"ScanDisk did not find any problems.\", colors.white, colors.blue) y = y + 1 end\
  for _, p in ipairs(problems) do\
    for _, l in ipairs(ui.wrap(p, W - 2)) do if y < H - 1 then ui.text(t, 2, y, l, colors.yellow, colors.blue) y = y + 1 end end\
  end\
  ui.fill(t, 1, H, W, 1, colors.lightGray)\
  ui.text(t, 2, H, \"Press Enter to continue\", colors.black, colors.lightGray)\
  repeat local _, k = os.pullEvent(\"key\") until k == keys.enter\
  settings.unset(\"pogos.crashed\")\
  settings.save()\
end\
\
local function bootLogo()\
  ui.fill(t, 1, 1, W, H, colors.black)\
  local lw = math.ceil((5 * 4 - 1) * 2 / 2)\
  local x = math.floor((W - lw) / 2) + 1\
  ui.bigText(t, x, 4, \"PogOS\", colors.white, colors.black, 2)\
  ui.text(t, phone and x + lw - #edition or x + lw, phone and 8 or 4, edition, colors.orange, colors.black)\
  ui.text(t, 1, H, \"Copyright \\169 Pog Software\", colors.gray, colors.black)\
  local bx, by, bw = math.floor((W - 20) / 2) + 1, 12, 20\
  ui.fill(t, bx, by - 1, bw, 1, colors.black, \"\\131\", colors.gray)\
  ui.fill(t, bx, by + 1, bw, 1, colors.black, \"\\140\", colors.gray)\
  for i = 0, 30 do\
    ui.fill(t, bx, by, bw, 1, colors.black)\
    for k = 0, 2 do\
      local p = (i + k * 2) % (bw + 6) - 3\
      if p >= 0 and p < bw then ui.text(t, bx + p, by, \" \", nil, colors.blue) end\
    end\
    sleep(0.07)\
  end\
end\
\
local function bsod(err)\
  ui.fill(t, 1, 1, W, H, colors.blue)\
  local lines = ui.wrap(\"A problem has been detected and PogOS has been shut down to prevent damage to your computer.\\n\\n\"\
    .. tostring(err) .. \"\\n\\nIf this is the first time you've seen this Stop error screen, restart your computer.\\n\\nPress any key to restart.\"\
    .. (hosting() and \" Restarting by itself in 30 seconds.\" or \"\"), W - 2)\
  for i, l in ipairs(lines) do ui.text(t, 2, i + 1, l, colors.white, colors.blue) end\
  settings.set(\"pogos.crashed\", true) -- ScanDisk runs on the next boot\
  settings.save()\
  local timer = hosting() and os.startTimer(30) -- nobody may be there to press a key\
  repeat local ev, a = os.pullEvent() until ev == \"key\" or (ev == \"timer\" and a == timer)\
  os.reboot()\
end\
\
local function status(msg)\
  ui.fill(t, 1, 1, W, H, colors.cyan)\
  ui.fill(t, 1, 1, W, 2, colors.blue)\
  ui.fill(t, 1, H - 1, W, 2, colors.blue)\
  local lw = ui.bigText(t, 4, 6, \"PogOS\", colors.white, colors.cyan, 2)\
  ui.text(t, phone and 4 + lw - #edition or 4 + lw, phone and 10 or 6, edition, colors.orange, colors.cyan)\
  ui.text(t, 6, 12, msg, colors.white, colors.cyan)\
end\
\
-- XP-style welcome screen: click your name, type your password. Returns user name, or nil to shut down.\
local function welcome(users, names, logged)\
  local selected, err\
  local per, first = math.max(1, math.floor((H - 7) / 4)), 0 -- users per page, and how many come before it\
  local function pointer() -- a click { x, y }, or { page = -1 | 1 } from the wheel\
    while true do\
      local ev, a, x, y = os.pullEvent()\
      if ev == \"mouse_click\" then return { x, y } elseif ev == \"mouse_scroll\" and #names > per then return { page = a } end\
    end\
  end\
  while true do\
    ui.fill(t, 1, 1, W, H, colors.cyan)\
    ui.fill(t, 1, 1, W, 2, colors.blue)\
    ui.fill(t, 1, H - 2, W, 3, colors.blue)\
    local mid = 27\
    local lw = ui.bigText(t, 3, 5, \"PogOS\", colors.white, colors.cyan, 2)\
    ui.text(t, 3 + lw, 5, edition, colors.orange, colors.cyan)\
    ui.text(t, 3, 10, \"To begin, click your\", colors.white, colors.cyan)\
    ui.text(t, 3, 11, \"user name\", colors.white, colors.cyan)\
    ui.fill(t, mid, 4, 1, H - 7, colors.cyan, \"\\149\", colors.lightBlue)\
    local tiles = {}\
    for i = 1, math.min(per, #names - first) do\
      local name, y = names[first + i], 2 + i * 4\
      if selected == name then ui.fill(t, mid + 2, y - 1, W - mid - 3, 4, colors.blue) end\
      local bg = selected == name and colors.blue or colors.cyan\
      ui.fill(t, mid + 3, y, 4, 2, users[name].color or colors.orange)\
      ui.text(t, mid + 9, y, name, colors.white, bg)\
      if logged and logged[name] then ui.text(t, mid + 9, y + 1, \"Logged on\", colors.lightBlue, bg) end\
      tiles[#tiles + 1] = { x = mid + 2, y = y - 1, w = W - mid - 3, h = 4, name = name }\
    end\
    ui.text(t, 2, H - 1, \" \\7 \", colors.white, colors.red)\
    ui.text(t, 6, H - 1, \"Turn off computer\", colors.white, colors.blue)\
    if #names > per then\
      ui.text(t, W - 20, H - 1, \" \\30 \", colors.white, colors.green)\
      ui.text(t, W - 16, H - 1, (\"%d-%d of %d\"):format(first + 1, math.min(first + per, #names), #names), colors.white, colors.blue)\
      ui.text(t, W - 4, H - 1, \" \\31 \", colors.white, colors.green)\
    end\
    if err then ui.text(t, 3, 14, err, colors.yellow, colors.cyan) end\
\
    local pw, click\
    if selected then\
      local y = 2\
      for i, n in ipairs(names) do if n == selected then y = 2 + (i - first) * 4 end end\
      ui.text(t, mid + 9, y + 1, \"Password:\", colors.white, colors.blue)\
      ui.text(t, mid + 9 + 16, y + 2, \"\\16\", colors.white, colors.green)\
      local prev = term.current()\
      parallel.waitForAny(function() pw = ui.input(t, mid + 9, y + 2, 15, { mask = \"*\" }) end,\
        function()\
          repeat\
            click = pointer()\
            local arrow = click[1] == mid + 9 + 16 and click[2] == y + 2\
            if arrow then click = nil os.queueEvent(\"key\", keys.enter, false) end -- read() finishes the box\
          until not arrow\
        end)\
      term.redirect(prev) -- a cut-off input leaves its box as the terminal\
      if pw then\
        if users[selected].hash == nil or users[selected].hash == hash(selected, pw) then return selected end\
        err = \"Did you forget your password?\"\
      end\
    else\
      click = pointer()\
    end\
    if click and not click.page and #names > per and click[2] == H - 1 then\
      if click[1] >= W - 20 and click[1] < W - 17 then click = { page = -1 } elseif click[1] >= W - 4 and click[1] < W - 1 then click = { page = 1 } end\
    end\
    if click and click.page then\
      local to = math.max(0, math.min(first + click.page * per, math.floor((#names - 1) / per) * per))\
      if to ~= first then first, selected, err = to, nil, nil end\
    elseif click then\
      local x, y = click[1], click[2]\
      if y == H - 1 and x <= 23 then return nil end\
      for _, r in ipairs(tiles) do\
        if ui.hit(r, x, y) then\
          err = nil\
          if users[r.name].hash == nil then return r.name end\
          selected = r.name\
        end\
      end\
    end\
  end\
end\
\
-- Server-style logon: Ctrl+Alt+Delete, then a user name and password box.\
local function serverLogon(users)\
  local held = {}\
  ui.fill(t, 1, 1, W, H, colors.blue)\
  local bx, by, bw = math.floor((W - 34) / 2) + 1, 6, 34\
  ui.fill(t, bx, by, bw, 1, colors.cyan)\
  ui.text(t, bx + 1, by, \"Welcome to PogOS\", colors.white, colors.cyan)\
  ui.fill(t, bx, by + 1, bw, 5, colors.lightGray)\
  ui.text(t, bx + 2, by + 2, \"Press Ctrl-Alt-Delete to begin.\", colors.black, colors.lightGray)\
  ui.text(t, bx + 2, by + 4, \"(or press Enter)\", colors.gray, colors.lightGray)\
  while true do\
    local ev, k = os.pullEvent()\
    if ev == \"key\" then held[k] = true end\
    if ev == \"key_up\" then held[k] = nil end\
    if ev == \"key\" and (k == keys.enter or (k == keys.delete and (held[keys.leftCtrl] or held[keys.rightCtrl]) and (held[keys.leftAlt] or held[keys.rightAlt]))) then break end\
  end\
  local name, err = settings.get(\"pogos.lastUser\", \"\"), nil\
  local inPw = name ~= \"\" -- which box has the cursor: a known name goes straight to the password\
  while true do\
    ui.fill(t, 1, 1, W, H, colors.blue)\
    ui.fill(t, bx, by - 2, bw, 1, colors.cyan)\
    ui.text(t, bx + 1, by - 2, \"Log On to PogOS\", colors.white, colors.cyan)\
    ui.fill(t, bx, by - 1, bw, 9, colors.lightGray)\
    ui.bigText(t, bx + 2, by - 1, \"PogOS\", colors.blue, colors.lightGray, 1)\
    ui.text(t, bx + 13, by, \"Server\", colors.orange, colors.lightGray)\
    ui.text(t, bx + 2, by + 2, \"User name:\", colors.black, colors.lightGray)\
    ui.text(t, bx + 2, by + 3, \"Password:\", colors.black, colors.lightGray)\
    local okb = ui.button(t, bx + 14, by + 5, \"OK\", colors.black, colors.white)\
    local off = ui.button(t, bx + 20, by + 5, \"Shut Down\", colors.white, colors.red)\
    if err then ui.text(t, bx + 2, by + 7, err, colors.red, colors.lightGray) end\
    ui.fill(t, bx + 13, by + 3, 18, 1, colors.white)\
    ui.text(t, bx + 13, by + 2, (ui.trunc(name, 18) .. (\" \"):rep(18)):sub(1, 18), colors.black, colors.white)\
    local val, quit, back\
    local prev = term.current()\
    parallel.waitForAny(function()\
      val = ui.input(t, bx + 13, by + (inPw and 3 or 2), 18, inPw and { mask = \"*\" } or { default = name })\
    end, function()\
      repeat\
        local _, _, x, y = os.pullEvent(\"mouse_click\")\
        local inBox = x >= bx + 13 and x < bx + 31\
        quit = ui.hit(off, x, y)\
        back = inPw and inBox and y == by + 2\
        if ui.hit(okb, x, y) or (not inPw and inBox and y == by + 3) then os.queueEvent(\"key\", keys.enter, false) end -- read() finishes the box\
      until quit or back\
    end)\
    term.redirect(prev)\
    if quit then return nil end\
    if back then inPw = false\
    elseif not inPw then name, inPw = val or name, true\
    else\
      local u = users[name]\
      if u and val and (u.hash == nil or u.hash == hash(name, val)) then return name end\
      err = \"Unknown user name or bad password.\"\
    end\
  end\
end\
\
-- Staged PogOS updates go in before anything else runs, then a restart loads them.\
local function installUpdates()\
  ui.fill(t, 1, 1, W, H, colors.blue)\
  ui.text(t, 2, 1, \"PogOS Update\", colors.white, colors.blue)\
  ui.fill(t, 1, 2, W, 1, colors.blue, \"\\140\", colors.white)\
  for i, l in ipairs(ui.wrap(\"Installing updates. Do not turn off or unplug your computer.\", phone and W - 2 or 38)) do\
    ui.text(t, 2, 3 + i, l, colors.lightGray, colors.blue)\
  end\
  local bw = W - 6\
  local _, build = update.apply(function(i, n, p)\
    ui.text(t, 4, 8, ui.trunc((\"Installing update %d of %d: %s\"):format(i, n, p), W - 6) .. \"   \", colors.white, colors.blue)\
    ui.fill(t, 4, 10, bw, 1, colors.gray)\
    ui.fill(t, 4, 10, math.max(1, math.floor(bw * i / n)), 1, colors.lime)\
    pause(0.05)\
  end)\
  ui.text(t, 4, 12, \"Build \" .. tostring(build) .. \" installed. Restarting...\", colors.white, colors.blue)\
  pause(1.5)\
  os.reboot()\
end\
\
-- Who logs on next: the welcome screen (or the Server logon box). nil: turn off.\
local function pickUser(logged)\
  local users = settings.get(\"pogos.users\", {})\
  local names = {}\
  for n in pairs(users) do names[#names + 1] = n end\
  table.sort(names)\
  if #names == 0 then return nil, \"No PogOS users. Run /pogos/setup.lua again.\" end\
  if phone then return users[settings.get(\"pogos.lastUser\", \"\")] and settings.get(\"pogos.lastUser\") or names[1] end -- the lock screen asks for the password\
  if edition == \"server\" then return serverLogon(users) end\
  return welcome(users, names, logged)\
end\
\
-- Fast User Switching: every logged-on user's desktop runs at once, each drawing into its own hidden window.\
-- The one on screen (or the welcome screen) gets keyboard and mouse; all get the rest (timers, network).\
-- They share one pognet login: a second login would replace the first at the POP.\
-- Returns \"logoff\" when the last user logs off, or \"shutdown\" / \"restart\".\
-- first nil: start at the logon screen and go back to it when the last user logs off (hosting keeps running).\
local INPUT = { mouse_click = true, mouse_up = true, mouse_drag = true, mouse_scroll = true, key = true, key_up = true, char = true, paste = true, file_transfer = true, terminate = true }\
local function desktops(first)\
  local list, active, logon, switching = {}, nil, nil, false\
  local held = {} -- balloons from before anyone logged on (or while at the logon screen), shown on the next desktop\
  local net = require(\"pogos.netd\")(function(...)\
    if active and active.api then active.api.notify(...) else held[#held + 1] = table.pack(...) end\
  end)\
  local function step(c, ev) -- resume one task with one event; false once it has finished\
    if ev and c.filter and c.filter ~= ev[1] and ev[1] ~= \"terminate\" then return true end\
    local prev = term.redirect(c.term or c.win or t) -- c.term: where the task had redirected itself (e.g. the password box)\
    _G.pogos = c.api\
    local ok, res = coroutine.resume(c.co, table.unpack(ev or {}, 1, ev and ev.n or 0))\
    c.api = c.api or _G.pogos -- the desktop publishes its pogos API on first run\
    c.term = term.redirect(prev)\
    if not ok then error(res, 0) end\
    if coroutine.status(c.co) == \"dead\" then c.result = res return false end\
    c.filter = res\
    return true\
  end\
  local function unhold(s)\
    for _, b in ipairs(held) do s.api.notify(table.unpack(b, 1, b.n)) end\
    held = {}\
  end\
  local function show(s)\
    for _, x in ipairs(list) do x.win.setVisible(x == s) end\
    active = s\
  end\
  local function start(user)\
    fs.makeDir(\"/home/\" .. user .. \"/Documents\")\
    local s = { user = user, win = window.create(t, 1, 1, W, H, false) }\
    s.co = coroutine.create(function()\
      return wm.run({ user = user, shell = shell, hash = hash, net = net, switch = function() switching = true end })\
    end)\
    list[#list + 1] = s\
    show(s)\
    step(s)\
    unhold(s)\
  end\
  local function toLogon()\
    show(nil)\
    local logged = {}\
    for _, s in ipairs(list) do logged[s.user] = true end\
    logon = { co = coroutine.create(function() return pickUser(logged) end) }\
    step(logon)\
  end\
  local nt = { co = coroutine.create(net.run) }\
  step(nt)\
  -- Boot services: programs listed in pogos.services (paths), no screen, every non-input event, from before logon.\
  -- An app adds itself and queues pogos_services to start now; a service ends itself when it is taken off the list.\
  -- Services see `pogos` as { net, ui } (no desktop: no notify, no user).\
  local svc = {}\
  _G.pogosServiceErrors = _G.pogosServiceErrors or {}\
  local function run(s, ev)\
    local ok, alive = pcall(step, s, ev)\
    if not ok then pogosServiceErrors[s.path] = alive end\
    if not (ok and alive) then svc[s.path] = nil end\
  end\
  local function services()\
    for _, path in ipairs(settings.get(\"pogos.services\", {})) do\
      if not svc[path] and fs.exists(path) then\
        local s = { path = path, win = window.create(t, 1, 1, W, H, false), api = { net = net, ui = ui } }\
        s.co = coroutine.create(function() assert(loadfile(path, nil, setmetatable({}, { __index = _G })))() end)\
        svc[path], pogosServiceErrors[path] = s, nil\
        run(s)\
      end\
    end\
  end\
  services()\
  if first then start(first) else toLogon() end\
  while true do\
    if switching then switching = false toLogon() end\
    local ev = table.pack(os.pullEventRaw())\
    if not INPUT[ev[1]] then\
      if ev[1] == \"pogos_services\" then services() end\
      for _, s in pairs(svc) do run(s, ev) end\
    end\
    local targets = INPUT[ev[1]] and { logon or active } or { nt, logon, table.unpack(list) }\
    for _, c in pairs(targets) do\
      if not step(c, ev) then\
        if c == nt then error(\"pognet stopped\", 0) end\
        if c == logon then\
          logon = nil\
          if not c.result then return \"shutdown\" end\
          settings.set(\"pogos.lastUser\", c.result)\
          settings.save()\
          local back\
          for _, s in ipairs(list) do if s.user == c.result then back = s end end\
          if back then show(back) back.win.redraw() unhold(back) else start(c.result) end\
        else -- a desktop finished\
          if c.result == \"shutdown\" or c.result == \"restart\" then return c.result end -- shortcut: other users' unsaved work goes too; XP warned first\
          for i, s in ipairs(list) do if s == c then table.remove(list, i) end end\
          if #list == 0 and first then return \"logoff\" end\
          if active == c then toLogon() end\
        end\
      end\
    end\
  end\
end\
\
local function main()\
  ui.palette(t)\
  if update.staged() then installUpdates() end\
  if settings.get(\"pogos.crashed\") then scandisk() end\
  bootLog()\
  local mode = f8 and startupMenu() or \"normal\"\
  if mode == \"undo\" then\
    status(\"Undoing the last update...\")\
    local _, build = update.undo()\
    ui.text(t, 6, 13, \"Back to build \" .. tostring(build) .. \". Restarting...\", colors.white, colors.cyan)\
    pause(1.5)\
    os.reboot()\
  end\
  if mode == \"prompt\" then\
    ui.resetPalette(t)\
    t.setBackgroundColour(colors.black)\
    t.setTextColour(colors.white)\
    t.clear()\
    t.setCursorPos(1, 1)\
    print(\"PogOS Command Prompt. Type /pogos/boot.lua to start PogOS.\")\
    return \"prompt\"\
  end\
  ui.palette(t)\
  if mode == \"normal\" then bootLogo() end\
  while true do\
    if mode == \"normal\" and hosting() then\
      local r = desktops()\
      if r == \"restart\" then status(\"PogOS is restarting...\") sleep(0.5) os.reboot() end\
      break\
    end\
    local user, err = pickUser()\
    if err then return printError(err) end\
    if not user then break end\
    settings.set(\"pogos.lastUser\", user)\
    settings.save()\
    status(\"Welcome\")\
    chime({ 12, 16, 19, 24 })\
    fs.makeDir(\"/home/\" .. user .. \"/Documents\")\
    local r\
    if phone or mode ~= \"normal\" then r = (phone and require(\"pogos.phone\") or wm).run({ user = user, shell = shell, hash = hash, safe = mode ~= \"normal\", network = mode == \"safenet\" })\
    else r = desktops(user) end\
    if r == \"restart\" then status(\"PogOS is restarting...\") sleep(0.5) os.reboot() end\
    if r == \"shutdown\" then break end\
    status(\"Logging off...\")\
    chime({ 24, 19, 16, 12 })\
    sleep(0.5)\
  end\
  status(\"PogOS is shutting down...\")\
  sleep(1)\
  os.shutdown()\
end\
\
local ok, err = pcall(main)\
if not ok and err ~= \"Terminated\" then bsod(err) end\
if not ok then -- Ctrl+T: hand back a plain CraftOS shell\
  ui.resetPalette(t)\
  t.setBackgroundColour(colors.black)\
  t.setTextColour(colors.white)\
  t.clear()\
  t.setCursorPos(1, 1)\
  print(\"PogOS stopped. Type /pogos/boot.lua to start it again.\")\
end\
",
["pogos/lang.lua"] = "-- Translations. local T = require(\"pogos.lang\")   T(\"Open\") -> the text in the chosen language, or the English as given.\
-- Dictionaries: pogos/lang/<code>.lua returns { [\"English text\"] = \"translation\" }. Setting: pogos.lang (\"en\" default).\
-- CC's font has Latin-1 only: write its bytes as escapes (\\230 = ae ligature), Polish without its other accents,\
-- Russian in Latin letters.\
local code, dict\
return function(s)\
  local want = settings.get(\"pogos.lang\", \"en\")\
  if want ~= code then\
    code, dict = want, {}\
    if want ~= \"en\" then\
      local ok, d = pcall(dofile, \"/pogos/lang/\" .. want .. \".lua\")\
      if ok and type(d) == \"table\" then dict = d end\
    end\
  end\
  return dict[s] or s\
end\
",
["pogos/netd.lua"] = "-- PogOS network service. Holds the computer's one pognet login, serves the website in /srv/www,\
-- logs messenger chats, and hands every message to apps as a \"pog_message\" event.\
local client = require(\"pog.client\")\
local update = require(\"pogos.update\")\
\
local LOG, WWW = \"/pogos/data/messages.log\", \"srv/www\"\
local CHAT = require(\"pog.net\").service(\"chat\")\
\
return function(notify)\
  local net = { status = \"offline\", hits = 0 }\
  local session\
\
  function net.online() return session ~= nil end\
  function net.name() return session and session.name end\
\
  function net.send(dst, data, kind)\
    if not session then return false, net.status end\
    session:send(dst, data, kind)\
    return true\
  end\
\
  function net.reconnect()\
    session = nil\
    net.status = \"reconnecting\"\
    os.queueEvent(\"pogos_net\")\
  end\
\
  -- What require(\"pog.client\").connect() gives programs under PogOS: shares this login\
  -- (a second login would replace it at the POP and cut PogOS off).\
  function net.session()\
    if not session then return nil, net.status end\
    return {\
      name = session.name, isp = session.isp,\
      send = function(_, dst, data, kind) return net.send(dst, data, kind) end,\
      receive = function(_, timeout)\
        local timer = timeout and os.startTimer(timeout)\
        while true do\
          local ev, a, b, c = os.pullEvent()\
          if ev == \"timer\" and a == timer then return nil end\
          if ev == \"pog_message\" then\
            if timer then os.cancelTimer(timer) end\
            return a, b, c\
          end\
        end\
      end,\
    }\
  end\
\
  local function log(entry)\
    local f = fs.open(LOG, \"a\")\
    f.writeLine(textutils.serialize(entry, { compact = true }))\
    f.close()\
  end\
\
  function net.chat(dst, text)\
    text = text:gsub(\"%c\", \" \"):sub(1, 200)\
    local ok, e = net.send(dst, { pogmsg = text })\
    if ok then log({ t = os.epoch(\"utc\"), peer = dst, out = true, text = text }) end\
    return ok, e\
  end\
\
  -- Chat log entries { t, peer, out, text }, oldest first; peer = nil for all.\
  function net.history(peer)\
    local out, f = {}, fs.open(LOG, \"r\")\
    if not f then return out end\
    for line in function() return f.readLine() end do\
      local e = textutils.unserialize(line)\
      if type(e) == \"table\" and (not peer or e.peer == peer) then out[#out + 1] = e end\
    end\
    f.close()\
    return out\
  end\
\
  -- A .lua page runs and returns the page text; same env as pogserve: query, src, page.\
  local function dynamic(file, src, qs)\
    local page = require(\"pog.page\")\
    local env = setmetatable({ query = page.query(qs), src = src, page = page }, { __index = _ENV })\
    local f, err = loadfile(file, \"t\", env)\
    local ok, body = false, err\
    if f then ok, body = pcall(f) end\
    if ok and type(body) == \"string\" then return 200, body end\
    notify(\"Page error\", \"/\" .. file .. \": \" .. tostring(body), \"server\")\
    return 500, \"Page error.\"\
  end\
\
  -- Web hosting off: stay quiet, so pogserve or pogshop can answer instead.\
  local function serve(src, req)\
    if not settings.get(\"pogos.web\", false) then return false end\
    local p, qs = tostring(req.path or \"\"):match(\"^([^?]*)%??(.*)$\")\
    local reply = { pogweb = \"page\", path = req.path, status = 200 }\
    local path = fs.combine(WWW, p)\
    if path ~= WWW and path:sub(1, #WWW + 1) ~= WWW .. \"/\" then\
      reply.status, reply.body = 403, \"Forbidden.\"\
    else\
      if fs.isDir(path) then path = fs.combine(path, fs.exists(fs.combine(path, \"index.txt\")) and \"index.txt\" or \"index.lua\") end\
      if not fs.exists(path) or fs.isDir(path) then\
        reply.status, reply.body = 404, \"Page not found: /\" .. path:sub(#WWW + 2)\
      elseif path:match(\"%.lua$\") then\
        reply.status, reply.body = dynamic(path, src, qs)\
      else\
        local f = fs.open(path, \"r\")\
        reply.body = f.readAll() or \"\"\
        f.close()\
      end\
      if #reply.body > 16384 then reply.status, reply.body = 413, \"Page too large (16 KB max).\" end -- every hop encrypts it\
      net.hits = net.hits + 1\
    end\
    session:send(src, reply)\
    return true\
  end\
\
  local function handle(src, data, kind)\
    if kind == \"data\" and type(data) == \"table\" and data.id ~= nil and (data.op == \"pogos_manifest\" or data.op == \"pogos_file\") then\
      local ok, r = false, \"this computer does not offer PogOS updates\"\
      if settings.get(\"pogos.updateHost\", false) then ok, r = pcall(update.serve, data) end\
      r = ok and r or { err = (tostring(r):gsub(\"^[^:]+:%d+: \", \"\")) }\
      r.re = data.id\
      session:send(src, r)\
      return\
    end\
    if kind == \"data\" and type(data) == \"table\" and data.pogweb == \"get\" and serve(src, data) then return end\
    if kind == \"pong\" and data == \"pogos-keepalive\" then return end\
    -- Room messages that mention you (or all of them, pogos.roomAlerts = \"all\"): PogChat rooms you have saved.\
    if src == CHAT and kind == \"data\" and type(data) == \"table\" and data.chat == \"msg\" and session and data.from ~= session.name then\
      local text, mode = tostring(data.text):gsub(\"%c\", \" \"):sub(1, 200), settings.get(\"pogos.roomAlerts\", \"mentions\")\
      local me = (require(\"pog.net\").account(session.name) or \"\"):match(\"^[^.]*\"):lower() -- pc.rob.pognet -> rob\
      if mode == \"all\" or mode == \"mentions\" and me ~= \"\" and text:lower():find(me, 1, true) then\
        notify(\"#\" .. tostring(data.room), tostring(data.from) .. \": \" .. text, \"messenger\")\
      end\
    end\
    if kind == \"data\" and type(data) == \"table\" and type(data.pogmsg) == \"string\" then\
      local text = data.pogmsg:gsub(\"%c\", \" \"):sub(1, 200)\
      log({ t = os.epoch(\"utc\"), peer = src, text = text })\
      notify(src, text, \"messenger\")\
    end\
    os.queueEvent(\"pog_message\", src, data, kind)\
  end\
\
  function net.run()\
    while true do\
      local s, e\
      if not settings.get(\"pog.user\") then\
        net.status = \"not set up\"\
      else\
        net.status = \"connecting\"\
        s, e = client.connect({})\
        if not s then net.status = \"offline: \" .. e end\
      end\
      if s then\
        session, net.status = s, \"online\"\
        notify(\"Network connected\", \"You are online as \" .. s.name, \"network\")\
        local quiet, joined = 0, -60\
        while session == s do\
          if settings.get(\"pogos.roomAlerts\", \"mentions\") ~= \"off\" and os.clock() - joined >= 60 then -- rooms drop quiet members after 5 minutes\
            joined = os.clock()\
            for _, r in ipairs(settings.get(\"pogos.rooms\", { \"lobby\" })) do s:send(CHAT, { chat = \"join\", room = r, quiet = true }) end\
          end\
          local src, data, kind = s:receive(5)\
          if src then\
            quiet, net.status = 0, \"online\"\
            handle(src, data, kind)\
          elseif data then -- the POP lost us and logging back in failed\
            session, net.status = nil, \"offline: \" .. data\
          else\
            quiet = quiet + 1\
            if quiet % 6 == 0 then s:send(s.isp, \"pogos-keepalive\", \"ping\") end\
            if quiet >= 18 then net.status = \"no reply from \" .. s.isp end\
          end\
        end\
      end\
      local timer = os.startTimer(30)\
      repeat local ev, a = os.pullEvent() until ev == \"pogos_net\" or ev == \"peripheral\" or (ev == \"timer\" and a == timer)\
    end\
  end\
\
  return net\
end\
",
["pogos/phone.lua"] = "-- PogOS Mobile: a Windows Phone-style shell for pocket computers (26x20).\
--   require(\"pogos.phone\").run{ user = \"rob\", shell = shell, hash = fn } -> \"shutdown\" | \"restart\"\
-- Lock screen, a Start screen of live tiles, an A-Z app list, one full-screen app at a time,\
-- and Back / Start / Search keys on the bottom row. Apps are the same programs as on the desktop.\
local ui = require(\"pogos.ui\")\
local makeNet = require(\"pogos.netd\")\
\
local SHELL = \"/rom/programs/shell.lua\"\
-- Apps that work on a 26-wide screen (the desktop-sized games and server tools are left out).\
local FITS = { explorer = true, messenger = true, mail = true, bank = true, terminal = true, notepad = true, paint = true,\
  documents = true, files = true, network = true, control = true, update = true, about = true, worm = true, adventure = true,\
  store = true, cloud = true, media = true }\
local TILES = { \"messenger\", \"mail\", \"bank\", \"explorer\", \"terminal\", \"documents\", \"control\", \"update\" }\
local SYS = { { \"Lock\", \"lock\" }, { \"Restart\", \"restart\" }, { \"Turn off\", \"shutdown\" } }\
\
local function run(o)\
  local real = term.current()\
  local W, H = real.getSize()\
  local native = window.create(real, 1, 1, W, H, false) -- drawn here, then shown in one go\
  local user, home = o.user, \"/home/\" .. o.user\
  local all, APP = require(\"pogos.wm\").apps(home, \"home\")\
  local list\
  local function relist() -- again when PogApps installs or removes something\
    list = {}\
    for _, a in ipairs(all) do if FITS[a.id] or a.user then list[#list + 1] = a end end\
    table.sort(list, function(a, b) return a.name:lower() < b.name:lower() end)\
  end\
  relist()\
\
  local procs, fg, current, nextId = {}, nil, nil, 1 -- procs: back stack, last on top; fg = app on screen (nil: Start)\
  local view, scroll, search, press = \"start\", 0, nil, nil\
  local toast, dialog, result, hits = nil, nil, nil, {}\
  local locked = { text = \"\" } -- the lock screen is the logon\
  local badges = {} -- app id -> notifications since it was last opened\
  local dirty, redrawQueued, lastInput, clock, shown = true, false, os.clock(), nil, nil\
  local accent = colors.cyan\
  local pogos, ms\
\
  local function tiles()\
    local out = {}\
    for _, id in ipairs(settings.get(\"pogos.tiles\", TILES)) do if APP[id] and FITS[id] then out[#out + 1] = id end end\
    return out\
  end\
\
  ---------------------------------------------------------------- processes\
  local function remove(p)\
    dirty = true\
    for i, q in ipairs(procs) do if q == p then table.remove(procs, i) break end end\
    if fg == p then -- back to the app under it, if any\
      fg = nil\
      for i = #procs, 1, -1 do if not procs[i].bg then fg = procs[i] break end end\
    end\
  end\
\
  local function resume(p, ev)\
    if ev and p.filter and p.filter ~= ev[1] and ev[1] ~= \"terminate\" then return end\
    local prevTerm, prevCur = term.redirect(p.term), current\
    current = p\
    local ok, res = coroutine.resume(p.co, table.unpack(ev or {}, 1, ev and ev.n or 0))\
    current = prevCur\
    p.term = term.current()\
    term.redirect(prevTerm)\
    if ok then p.filter = res end\
    if coroutine.status(p.co) == \"dead\" then\
      remove(p)\
      if not ok then dialog = { title = p.title, text = p.title .. \" has encountered a problem and needs to close.\\n\\n\" .. tostring(res) } end\
    end\
  end\
\
  local function spawn(spec, fn, ...)\
    local p = { id = nextId, title = spec.title, app = spec.app, bg = spec.bg }\
    nextId = nextId + 1\
    p.win = window.create(native, 1, 2, W, H - 2, false)\
    p.term = {}\
    for k, f in pairs(p.win) do p.term[k] = f end\
    for _, k in ipairs({ \"write\", \"blit\", \"clear\", \"clearLine\", \"scroll\", \"setCursorPos\", \"setCursorBlink\", \"setPaletteColour\", \"setPaletteColor\" }) do\
      local f = p.win[k]\
      p.term[k] = function(...) dirty = true return f(...) end\
    end\
    local args = table.pack(...)\
    p.co = coroutine.create(function() return fn(table.unpack(args, 1, args.n)) end)\
    table.insert(procs, spec.bg and 1 or #procs + 1, p)\
    if not spec.bg then fg = p end\
    resume(p)\
    return p\
  end\
\
  local function env() return { shell = o.shell, multishell = ms } end\
\
  local function launch(id, ...)\
    local app = APP[id]\
    if not app then return nil end\
    badges[id], view, search = nil, \"start\", nil\
    if select(\"#\", ...) == 0 then -- already running: bring it back\
      for i, p in ipairs(procs) do\
        if p.app == id then table.remove(procs, i) procs[#procs + 1] = p fg = p dirty = true return p end\
      end\
    end\
    local args = select(\"#\", ...) > 0 and table.pack(...) or app.args or {}\
    local cmd = app.path == SHELL and {} or { app.path, table.unpack(args, 1, args.n or #args) }\
    return spawn({ title = app.name, app = id }, function()\
      local e, err = env(), nil\
      if #cmd > 0 then -- the shell reports a program's error with printError: keep it for the crash screen\
        e.printError = function(...)\
          local parts = table.pack(...)\
          for i = 1, parts.n do parts[i] = tostring(parts[i]) end\
          err = err or table.concat(parts, \" \", 1, parts.n)\
        end\
      end\
      os.run(e, SHELL, table.unpack(cmd))\
      if err then error(err, 0) end\
    end)\
  end\
\
  local function byId(id) for _, p in ipairs(procs) do if p.id == id then return p end end end\
  ms = {\
    getCurrent = function() return current and current.id end,\
    getFocus = function() return fg and fg.id end,\
    setFocus = function(id) local p = byId(id) if p and not p.bg then fg = p end return p ~= nil end,\
    getTitle = function(id) local p = byId(id) return p and p.title end,\
    setTitle = function(id, t) local p = byId(id) if p and not p.app then p.title = t end end, -- apps keep their name\
    getCount = function() local n = 0 for _, p in ipairs(procs) do if not p.bg then n = n + 1 end end return n end,\
    launch = function(e, path, ...) return spawn({ title = fs.getName(path) }, os.run, e, path, ...).id end,\
  }\
\
  local function notify(title, text, app)\
    toast = { title = title, text = text, app = app, untilT = os.clock() + 6 }\
    if app and not (fg and fg.app == app) then badges[app] = (badges[app] or 0) + 1 end\
    dirty = true\
    local sp = settings.get(\"pogos.sounds\", true) and peripheral.find(\"speaker\")\
    if sp then pcall(sp.playNote, \"bell\", 1, 18) end\
  end\
\
  ---------------------------------------------------------------- drawing\
  local function hit(x, y, w, h, action) hits[#hits + 1] = { x = x, y = y, w = w, h = h, action = action } end\
\
  local function drawLock()\
    ui.fill(native, 1, 1, W, H, colors.blue)\
    ui.bigText(native, 2, 2, \"PogOS\", colors.white, colors.blue, 1)\
    ui.text(native, 2, H - 8, os.date(\"%H:%M\"), colors.white, colors.blue)\
    ui.text(native, 2, H - 7, ui.trunc(os.date(\"%A, %d %B\"), W - 2), colors.lightGray, colors.blue)\
    local y = H - 5\
    for id, n in pairs(badges) do\
      if y < H - 2 then ui.text(native, 2, y, ui.trunc(\"\\7 \" .. n .. \" \" .. APP[id].name, W - 2), colors.white, colors.blue) y = y + 1 end\
    end\
    if not locked.ask then\
      ui.center(native, H, \"tap to unlock\", colors.lightGray, colors.blue)\
      return\
    end\
    ui.text(native, 2, H - 2, \"Password for \" .. user, colors.white, colors.blue)\
    ui.fill(native, 2, H - 1, W - 5, 1, colors.white)\
    local shown = (\"*\"):rep(#locked.text):sub(-(W - 7))\
    ui.text(native, 3, H - 1, shown, colors.black, colors.white)\
    ui.text(native, W - 2, H - 1, \"\\16\", colors.white, colors.green)\
    if locked.err then ui.text(native, 2, H, locked.err, colors.yellow, colors.blue) end\
    return { 3 + #shown, H - 1, colors.black }\
  end\
\
  local function drawStart()\
    local ids = tiles()\
    local top = 3 - scroll\
    for i, id in ipairs(ids) do\
      local x, y = i % 2 == 1 and 2 or 14, top + math.floor((i - 1) / 2) * 5\
      ui.fill(native, x, y, 11, 4, accent)\
      ui.icon(native, x + 4, y, APP[id].icon, accent)\
      ui.text(native, x + 1, y + 3, ui.trunc((APP[id].name:gsub(\"^Pog%a* \", \"\")), 10), colors.white, accent) -- \"Pog Mail\" -> \"Mail\"\
      if badges[id] then ui.text(native, x + 10 - #tostring(badges[id]), y, tostring(badges[id]), colors.white, accent) end\
      hit(x, y, 11, 4, { app = id, tile = true })\
    end\
    local y = top + math.ceil(#ids / 2) * 5\
    ui.text(native, W - 10, y, \"All apps \\26\", colors.white, colors.black)\
    hit(W - 10, y, 10, 1, { view = \"apps\" })\
    return y + 1 + scroll\
  end\
\
  local function matches()\
    local out = {}\
    for _, a in ipairs(list) do\
      if not search or a.name:lower():find(search:lower(), 1, true) then out[#out + 1] = { name = a.name, app = a.id } end\
    end\
    if not search then for _, s in ipairs(SYS) do out[#out + 1] = { name = s[1], sys = s[2] } end end\
    return out\
  end\
\
  local function drawApps()\
    local cursor\
    if search then\
      ui.fill(native, 2, 2, W - 2, 1, colors.white)\
      ui.text(native, 3, 2, ui.trunc(search == \"\" and \"Search apps\" or search, W - 5), search == \"\" and colors.gray or colors.black, colors.white)\
      cursor = { 3 + math.min(#search, W - 5), 2, colors.black }\
    else\
      ui.text(native, 2, 2, \"apps\", accent, colors.black)\
    end\
    local running = {}\
    for _, p in ipairs(procs) do if p.app then running[p.app] = true end end\
    local rows = matches()\
    for i, r in ipairs(rows) do\
      local y = 3 + i - scroll\
      if y > 2 and y < H then\
        ui.text(native, 2, y, \"  \", nil, r.sys and colors.gray or accent)\
        ui.text(native, 5, y, ui.trunc(r.name, W - 7), colors.white, colors.black)\
        if running[r.app] then ui.text(native, W - 1, y, \"\\7\", accent, colors.black) end\
        hit(1, y, W, 1, r)\
      end\
    end\
    if #rows == 0 then ui.text(native, 2, 4, \"No apps match.\", colors.gray, colors.black) end\
    return cursor, #rows + 4\
  end\
\
  local function draw()\
    native.setCursorBlink(false)\
    hits = {}\
    local cursor, height\
    if locked then cursor = drawLock()\
    else\
      ui.fill(native, 1, 1, W, H, colors.black)\
      if fg then\
        fg.win.setVisible(true) fg.win.setVisible(false)\
        if fg.win.getCursorBlink() then\
          local cx, cy = fg.win.getCursorPos()\
          if cx >= 1 and cy >= 1 and cx <= W and cy <= H - 2 then cursor = { cx, cy + 1, fg.win.getTextColour() } end\
        end\
      elseif view == \"apps\" then cursor, height = drawApps()\
      else height = drawStart() end\
      if height then scroll = math.max(0, math.min(scroll, height - (H - 2))) end\
      if dialog then\
        ui.fill(native, 1, 2, W, H - 2, colors.black)\
        ui.text(native, 2, 3, ui.trunc(dialog.title, W - 2), accent, colors.black)\
        for i, l in ipairs(ui.wrap(dialog.text, W - 2)) do if i < H - 6 then ui.text(native, 2, 4 + i, l, colors.white, colors.black) end end\
        ui.button(native, 2, H - 2, \"close\", colors.white, colors.gray)\
        cursor = nil\
      end\
      -- status bar, or a toast over it\
      ui.fill(native, 1, 1, W, 1, colors.black)\
      if toast then\
        ui.fill(native, 1, 1, W, 1, accent)\
        ui.text(native, 2, 1, ui.trunc(toast.title .. \": \" .. toast.text, W - 2), colors.white, accent)\
      else\
        local st = pogos.net.status\
        ui.text(native, 1, 1, ui.trunc(fg and fg.title or \"\\7 \" .. st, W - 7), st == \"online\" and colors.white or colors.lightGray, colors.black)\
        ui.text(native, W - 4, 1, os.date(\"%H:%M\"), colors.white, colors.black)\
      end\
      -- navigation keys\
      ui.fill(native, 1, H, W, 1, colors.black)\
      ui.text(native, 4, H, \"\\27\", colors.white, colors.black)\
      ui.text(native, math.floor(W / 2), H, \"\\127\", colors.white, colors.black)\
      ui.text(native, W - 4, H, \"\\15\", colors.white, colors.black)\
    end\
    if cursor then\
      native.setCursorPos(cursor[1], cursor[2])\
      native.setTextColour(cursor[3])\
      native.setCursorBlink(true)\
    end\
  end\
\
  local function present() draw() native.setVisible(true) native.setVisible(false) end\
\
  ---------------------------------------------------------------- input\
  local function goStart() fg, view, search, scroll = nil, \"start\", nil, 0 end\
\
  local function back()\
    if dialog then dialog = nil\
    elseif fg and fg.unsaved then\
      fg.unsaved = false\
      dialog = { title = fg.title, text = \"Your changes are not saved.\\n\\nFile > Save keeps them. Press Back again to close without saving.\" }\
    elseif fg then remove(fg) -- Back closes the app, like on a phone\
    elseif view == \"apps\" then goStart() end\
  end\
\
  local function pin(id) -- right click: pin to Start, or unpin\
    local t, found = tiles(), false\
    for i, v in ipairs(t) do if v == id then table.remove(t, i) found = true break end end\
    if not found then t[#t + 1] = id end\
    settings.set(\"pogos.tiles\", t) settings.save()\
  end\
\
  local function tap(btn, x, y)\
    for _, h in ipairs(hits) do\
      if ui.hit(h, x, y) then\
        local a = h.action\
        if btn == 2 and a.app then return pin(a.app) end\
        if a.view then view, scroll = a.view, 0\
        elseif a.sys == \"lock\" then locked = { text = \"\" }\
        elseif a.sys then result = a.sys\
        elseif a.app then launch(a.app) end\
        return\
      end\
    end\
  end\
\
  local function unlock(e, a)\
    local u = settings.get(\"pogos.users\", {})[user]\
    local need = u and u.hash\
    if e == \"char\" or e == \"paste\" then locked.ask, locked.text = true, locked.text .. a\
    elseif e == \"key\" and a == keys.backspace then locked.text = locked.text:sub(1, -2)\
    elseif (e == \"key\" and a == keys.enter) or (e == \"mouse_click\" and (not need or locked.ask)) then\
      if not need or o.hash(user, locked.text) == need then locked = nil\
      elseif e == \"key\" or locked.text ~= \"\" then locked = { text = \"\", ask = true, err = \"Wrong password.\" } end\
    elseif e == \"mouse_click\" then locked.ask = true end\
  end\
\
  local INPUT = { mouse_click = true, mouse_drag = true, mouse_up = true, mouse_scroll = true, key = true, key_up = true, char = true, paste = true }\
  local function handle(ev)\
    local e = ev[1]\
    if e == \"pogos_settings\" then require(\"pogos.wm\").userApps(all, APP) relist() end\
    if e ~= \"timer\" and e ~= \"pog_message\" and e ~= \"modem_message\" then dirty = true end\
    if INPUT[e] then\
      lastInput = os.clock()\
      if locked then if e == \"mouse_click\" or e == \"char\" or e == \"paste\" or e == \"key\" then unlock(e, ev[2]) end return end\
    end\
    if e == \"mouse_click\" then\
      local x, y = ev[3], ev[4]\
      if y == H then\
        if x <= W / 3 then back() elseif x <= 2 * W / 3 then goStart() else fg, view, search, scroll = nil, \"apps\", \"\", 0 end\
      elseif y == 1 then\
        if toast and toast.app then launch(toast.app) end\
        toast = nil\
      elseif dialog then dialog = nil\
      elseif fg then press = nil resume(fg, table.pack(e, ev[2], x, y - 1))\
      else press = { btn = ev[2], x = x, y = y, scroll = scroll } end\
    elseif e == \"mouse_drag\" or e == \"mouse_up\" or e == \"mouse_scroll\" then\
      if fg and not dialog then\
        if ev[4] > 1 and ev[4] < H then resume(fg, table.pack(e, ev[2], ev[3], ev[4] - 1)) end\
      elseif e == \"mouse_scroll\" then scroll = math.max(0, scroll + ev[2] * 2)\
      elseif e == \"mouse_drag\" and press then press.moved, scroll = true, math.max(0, press.scroll - (ev[4] - press.y))\
      elseif e == \"mouse_up\" and press then\
        if not press.moved then tap(press.btn, press.x, press.y) end\
        press = nil\
      end\
    elseif e == \"key\" or e == \"key_up\" or e == \"char\" or e == \"paste\" or e == \"terminate\" then\
      if dialog then if e == \"key\" then dialog = nil end return end\
      if fg then return resume(fg, ev) end\
      if e == \"char\" or e == \"paste\" then view, search, scroll = \"apps\", (search or \"\") .. ev[2], 0\
      elseif e == \"key\" and ev[2] == keys.backspace then\
        if search and search ~= \"\" then search = search:sub(1, -2) else back() end\
      elseif e == \"key\" and ev[2] == keys.enter and view == \"apps\" then\
        local r = matches()[1]\
        if r and r.app then launch(r.app) end\
      end\
    else\
      if e == \"timer\" and ev[2] == clock then\
        clock = os.startTimer(1)\
        if os.date(\"%H:%M\") ~= shown then shown, dirty = os.date(\"%H:%M\"), true end\
        if toast and os.clock() > toast.untilT then toast, dirty = nil, true end\
        if not locked and settings.get(\"pogos.saverLock\", false) and os.clock() - lastInput >= settings.get(\"pogos.saverDelay\", 5) * 60 then\
          locked, dirty = { text = \"\" }, true -- screen timeout\
        end\
      end\
      local copy = {}\
      for i, p in ipairs(procs) do copy[i] = p end\
      for _, p in ipairs(copy) do resume(p, ev) end\
    end\
  end\
\
  ---------------------------------------------------------------- pogos API for apps\
  pogos = {\
    version = \"1.0\", edition = \"mobile\", mobile = true, user = user, home = home, ui = ui, apps = all,\
    hash = o.hash,\
    run = function(id, ...) local p = launch(id, ...) return p and p.id end,\
    exec = function(line)\
      if line:match(\"^%s*$\") then return end\
      spawn({ title = line }, function() os.run(env(), SHELL, line) os.run(env(), SHELL) end)\
    end,\
    notify = notify,\
    setTitle = function(t) if current then current.title = t end end,\
    setUnsaved = function(on) if current then current.unsaved = on end end,\
    settingsChanged = function() os.queueEvent(\"pogos_settings\") end,\
    lock = function() locked, dirty = { text = \"\" }, true end,\
    safe = o.safe,\
  }\
  pogos.net = makeNet(notify)\
  _G.pogos = pogos\
  if not o.shell.path():find(\"/pogos/bin\", 1, true) then o.shell.setPath(o.shell.path() .. \":/pogos/bin\") end\
  if o.safe and not o.network then pogos.net.status = \"off in Safe Mode\"\
  else spawn({ title = \"pognet\", bg = true }, pogos.net.run) end\
  if not o.safe then spawn({ title = \"update\", bg = true }, require(\"pogos.update\").background, notify) end\
  if not o.safe then spawn({ title = \"backup\", bg = true }, require(\"pogos.backup\").background, notify) end\
  clock = os.startTimer(1)\
\
  while not result do\
    if dirty and not redrawQueued then os.queueEvent(\"pogos_redraw\") redrawQueued = true end\
    local ev = table.pack(os.pullEventRaw())\
    if ev[1] == \"pogos_redraw\" then\
      redrawQueued = false\
      if dirty then dirty = false present() end\
    else handle(ev) end\
  end\
  _G.pogos = nil\
  real.setCursorBlink(false)\
  return result\
end\
\
return { run = run }\
",
["pogos/setup.lua"] = "-- PogOS Setup. The build script (tools/build.lua) puts `local FILES = { [path] = content }` above\
-- this file to make dist/pogos-setup.lua. Run on its own (files already on disk), it skips copying.\
local t = term.current()\
if not t.isColour() then return printError(\"PogOS needs an Advanced Computer.\") end\
local W, H = t.getSize()\
local files = FILES -- nil when run from an installed copy\
-- Inside PogOS (e.g. the Terminal): install this build as an update, like one from the update server:\
-- staged, applied at restart, undoable, settings and users kept. It uses this bundle's own Update code.\
if pogos then\
  if not files then return printError(\"This is the installed copy. Run a downloaded pogos-setup.lua to update.\") end\
  package.path = \"/?.lua;\" .. package.path\
  local function chunk(p) return assert(load(files[p], \"@/\" .. p, \"t\", _ENV)) end\
  package.loaded[\"pogos.update\"] = chunk(\"pogos/update.lua\")()\
  return chunk(\"pogos/apps/update.lua\")(package.loaded[\"pogos.update\"].bundle(files))\
end\
if W < 26 or H < 19 then return printError(\"PogOS needs a 26x19 screen or bigger: use an Advanced Computer or Advanced Pocket Computer.\") end\
local phone = W < 39 -- pocket computer: PogOS Mobile\
\
-- Text-mode part (looks like the blue setup screens), drawn with the normal palette.\
local function screen(title, body, keyhelp)\
  t.setBackgroundColour(colors.blue)\
  t.clear()\
  t.setTextColour(colors.white)\
  t.setCursorPos(2, 1)\
  t.write(title)\
  t.setCursorPos(1, 2)\
  t.write((\"\\140\"):rep(#title + 2))\
  t.setTextColour(colors.lightGray)\
  local y = 4\
  for para in (body .. \"\\n\"):gmatch(\"(.-)\\n\") do\
    local line = \"\"\
    for word in para:gmatch(\"%S+\") do\
      if #line + #word + 1 > W - 4 then t.setCursorPos(3, y) t.write(line) y, line = y + 1, \"\" end\
      line = line == \"\" and word or line .. \" \" .. word\
    end\
    t.setCursorPos(3, y) t.write(line)\
    y = y + 1\
  end\
  t.setBackgroundColour(colors.lightGray)\
  t.setTextColour(colors.black)\
  t.setCursorPos(1, H)\
  t.clearLine()\
  t.write(\" \" .. keyhelp)\
  t.setBackgroundColour(colors.blue)\
  return y\
end\
\
local function waitKey(...)\
  local want = { ... }\
  while true do\
    local _, k = os.pullEvent(\"key\")\
    for _, w in ipairs(want) do if k == w then return k end end\
  end\
end\
\
local function quit()\
  t.setBackgroundColour(colors.black)\
  t.setTextColour(colors.white)\
  t.clear()\
  t.setCursorPos(1, 1)\
  print(\"PogOS Setup was cancelled. Nothing was changed.\")\
end\
\
local need = 0\
for _, c in pairs(files or {}) do need = need + #c end\
local free = fs.getFreeSpace(\"/\")\
\
if files then\
  screen(\"PogOS Setup\", \"Welcome to Setup.\\n\\nThis portion of the Setup program prepares PogOS to run on your computer.\\n\\n\"\
    .. \"\\7 To set up PogOS now, press ENTER.\\n\\n\\7 To quit Setup without installing PogOS, press F3.\",\
    \"ENTER=Continue  F3=Quit\")\
  if waitKey(keys.enter, keys.f3) == keys.f3 then return quit() end\
\
  screen(\"PogOS Licensing Agreement\", \"PogOS is free software from Pog Software, made for pognet.\\n\\n\"\
    .. \"1. You may copy, share and change PogOS.\\n2. PogOS comes with no warranty. If it eats your files, the Recycle Bin is in /.trash.\\n\"\
    .. \"3. Setup replaces /startup.lua. Your old one is kept as /startup.lua.bak.\\n4. Be nice on pognet.\",\
    \"F8=I agree  F3=I do not agree\")\
  if waitKey(keys.f8, keys.f3) == keys.f3 then return quit() end\
\
  local y = screen(\"PogOS Setup\", \"The following shows the disk on this computer.\\n\\nSetup needs \" .. math.ceil(need / 1024) .. \" KB.\",\
    \"ENTER=Install  F3=Quit\")\
  t.setBackgroundColour(colors.lightGray)\
  t.setTextColour(colors.black)\
  t.setCursorPos(3, y + 1)\
  local label = (\"Computer #%d  Local disk  %d KB free\"):format(os.getComputerID(), math.floor(free / 1024))\
  t.write((label .. (\" \"):rep(W - 4)):sub(1, W - 4))\
  t.setBackgroundColour(colors.blue)\
  if free < need then\
    t.setTextColour(colors.yellow)\
    t.setCursorPos(3, y + 3)\
    t.write(\"Not enough free space. Free some up and run Setup again.\")\
    waitKey(keys.f3, keys.enter)\
    return quit()\
  end\
  if waitKey(keys.enter, keys.f3) == keys.f3 then return quit() end\
\
  -- A reinstall replaces any update in progress, and the signing files come only from this bundle.\
  for _, p in ipairs({ \"pogos/.update\", \"pogos/.backup\", \"pogos/files.sig\", \"pogos/update.key\" }) do\
    if not files[p] then fs.delete(p) end\
  end\
  local names = {}\
  for p in pairs(files) do names[#names + 1] = p end\
  table.sort(names)\
  screen(\"PogOS Setup\", \"Please wait while Setup copies files to the PogOS installation folders.\", \"Copying:\")\
  local bx, by, bw = phone and 2 or 6, 10, phone and W - 2 or W - 10\
  for i, p in ipairs(names) do\
    local f = assert(fs.open(p, \"w\"))\
    f.write(files[p])\
    f.close()\
    t.setCursorPos(bx, by - 1)\
    t.setTextColour(colors.white)\
    t.write((\"Setup is copying files... %3d%%\"):format(math.floor(i / #names * 100)))\
    t.setCursorPos(bx, by)\
    local fill = math.floor(i / #names * bw)\
    t.blit((\" \"):rep(bw), (\"0\"):rep(bw), (\"4\"):rep(fill) .. (\"0\"):rep(bw - fill))\
    t.setBackgroundColour(colors.lightGray)\
    t.setTextColour(colors.black)\
    t.setCursorPos(11, H)\
    t.write((p .. (\" \"):rep(W)):sub(1, W - 11))\
    t.setBackgroundColour(colors.blue)\
    sleep(0.05)\
  end\
  screen(\"PogOS Setup\", \"This portion of Setup has completed successfully.\\n\\nSetup will now continue in graphical mode.\", \"Continuing...\")\
  sleep(1)\
end\
\
-- Graphical part: needs the files that were just copied.\
package.path = \"/?.lua;\" .. package.path\
local ui = require(\"pogos.ui\")\
local net = require(\"pog.net\")\
local sha = require(\"pog.sha256\")\
ui.palette(t)\
\
local STEPS = { \"Collecting information\", \"Preparing installation\", \"Installing PogOS\", \"Finalizing installation\" }\
local PX = phone and 1 or 19 -- right panel x; phones get the panel alone\
\
local function frame(step, heading)\
  ui.fill(t, 1, 1, W, H, colors.blue)\
  ui.fill(t, 1, 1, W, 2, colors.cyan)\
  ui.bigText(t, 2, 1, \"PogOS\", colors.white, colors.cyan, 1)\
  ui.text(t, 13, 2, \"Setup\", colors.orange, colors.cyan)\
  for i, s in ipairs(phone and {} or STEPS) do\
    local y = 3 + i * 2\
    ui.text(t, 1, y, i < step and \"\\7\" or i == step and \"\\16\" or \" \", i < step and colors.lime or colors.yellow, colors.blue)\
    for k, line in ipairs(ui.wrap(s, PX - 4)) do ui.text(t, 3, y + k - 1, line, i == step and colors.white or colors.lightBlue, colors.blue) end\
  end\
  if not phone then\
    ui.text(t, 1, H - 2, \"Setup will finish\", colors.lightBlue, colors.blue)\
    ui.text(t, 1, H - 1, \"in about 1 minute\", colors.lightBlue, colors.blue)\
  end\
  ui.fill(t, PX, 4, W - PX, H - 4, colors.lightGray)\
  ui.fill(t, PX, 4, W - PX, 1, colors.white)\
  ui.text(t, PX + 1, 4, heading, colors.black, colors.white)\
end\
\
local function para(y, s, fg)\
  local lines = ui.wrap(s, W - PX - 2)\
  for i, l in ipairs(lines) do ui.text(t, PX + 1, y + i - 1, l, fg or colors.black, colors.lightGray) end\
  return y + #lines\
end\
\
-- Buttons in a row at the bottom of the panel; returns the label clicked (or picked with its number key).\
local function choose(options)\
  local x, rects = PX + 1, {}\
  for i, o in ipairs(options) do\
    rects[i] = ui.button(t, x, H - 1, o, i == 1 and colors.white or colors.black, i == 1 and colors.green or colors.white)\
    x = x + #o + 3\
  end\
  while true do\
    local ev, a, mx, my = os.pullEvent()\
    if ev == \"mouse_click\" then for i, r in ipairs(rects) do if ui.hit(r, mx, my) then return options[i] end end end\
    if ev == \"key\" and a == keys.enter then return options[1] end\
    if ev == \"char\" and tonumber(a) and options[tonumber(a)] then return options[tonumber(a)] end\
  end\
end\
\
local function field(y, label, o)\
  ui.text(t, PX + 1, y, label, colors.black, colors.lightGray)\
  return ui.input(t, PX + 12, y, W - PX - 13, o)\
end\
\
-- 1. Edition (phones always run PogOS Mobile)\
local edition, y = \"home\", nil\
if not phone then\
  frame(3, \"Choose your edition\")\
  y = para(6, \"Home Edition is for everyday use: browse PogNet, chat and play.\")\
  para(y + 1, \"Server adds Server Manager, so this computer can host a website on pognet.\")\
  edition = choose({ \"1 Home Edition\", \"2 Server\" }) == \"2 Server\" and \"server\" or \"home\"\
end\
\
-- 2. Account (kept on upgrade)\
local users = settings.get(\"pogos.users\", {})\
local first = next(users)\
if first then\
  frame(3, \"Your account\")\
  para(6, \"PogOS is already set up here. Existing users are kept.\")\
  choose({ \"Next\" })\
else\
  local err\
  while true do\
    frame(3, \"Who will use this computer?\")\
    para(6, \"Type your name. A password is optional.\")\
    if err then para(13, err, colors.red) end\
    local name = field(8, \"Your name\", { default = \"\" })\
    local pw = name and field(9, \"Password\", { mask = \"*\" })\
    local pw2 = pw and field(10, \"Confirm\", { mask = \"*\" })\
    if not name then return end\
    if not name:match(\"^[%w_%-]+$\") then err = \"Name: letters, digits, _ or -.\"\
    elseif pw ~= pw2 then err = \"The passwords do not match.\"\
    else\
      users[name] = { hash = pw ~= \"\" and sha.digest(\"pogos:\" .. name .. \":\" .. pw) or nil, color = colors.orange }\
      first = name\
      break\
    end\
  end\
end\
\
-- 3. pognet\
if settings.get(\"pog.user\") then\
  frame(3, \"Networking\")\
  para(6, \"This computer already has a pognet login (customer \" .. settings.get(\"pog.user\") .. \"). PogOS will use it.\")\
  choose({ \"Next\" })\
else\
  frame(3, \"Networking\")\
  para(6, \"Connect to pognet now? You need a customer name and password from your ISP. You can do this later in Network Connections.\")\
  if choose({ \"1 Set up now\", \"2 Skip\" }) == \"1 Set up now\" then\
    local err\
    while true do\
      frame(3, \"Networking\")\
      if err then para(12, err, colors.red) end\
      local isp = field(6, \"ISP\", { default = \"pognet\" })\
      local user = isp and field(7, \"Customer\", {})\
      local pw = user and field(8, \"Password\", { mask = \"*\" })\
      local host = pw and field(9, \"Host name\", {})\
      if not host then break end\
      if net.label(isp) and net.label(user) and (host == \"\" or net.label(host)) then\
        settings.set(\"pog.isp\", isp)\
        settings.set(\"pog.user\", user)\
        settings.set(\"pog.host\", host)\
        settings.set(\"pog.key\", net.userKey(user, pw))\
        break\
      end\
      err = \"Names: lowercase letters, digits or -, max 16. Host may be blank.\"\
    end\
  end\
end\
\
-- 4. Finish\
frame(4, \"Finalizing installation\")\
settings.set(\"bios.use_multishell\", false) -- PogOS has its own windows\
settings.set(\"pogos.edition\", edition)\
settings.set(\"pogos.users\", users)\
settings.set(\"pogos.lastUser\", first)\
settings.save()\
fs.makeDir(\"/home/\" .. first .. \"/Documents\")\
y = para(6, \"PogOS is installed. Press Ctrl+T while it starts to get a plain shell.\")\
local STARTUP = 'shell.run(\"/pogos/boot.lua\")\\n'\
local old = fs.open(\"/startup.lua\", \"r\")\
local oldText = old and old.readAll()\
if old then old.close() end\
if oldText and oldText ~= STARTUP then\
  local bak, n = \"/startup.lua.bak\", 1\
  while fs.exists(bak) do n = n + 1 bak = \"/startup.lua.bak\" .. n end\
  fs.move(\"/startup.lua\", bak)\
  para(y + 1, \"Your old startup.lua was saved as \" .. bak .. \".\")\
end\
local f = fs.open(\"/startup.lua\", \"w\")\
f.write(STARTUP)\
f.close()\
for i = 5, 1, -1 do\
  ui.text(t, PX + 1, H - 1, \"Restarting in \" .. i .. \"... \", colors.black, colors.lightGray)\
  sleep(1)\
end\
os.reboot()\
",
["pogos/ui.lua"] = "-- PogOS drawing helpers: XP-ish palette, boxes, buttons, text input, sextant pictures.\
local ui = {}\
\
-- Each colour keeps its meaning (blue stays blue) so CraftOS programs still read fine.\
ui.PALETTE = {\
  [colors.white] = 0xFFFFFF, [colors.orange] = 0xF39A2B, [colors.yellow] = 0xFFF1A0, [colors.lightBlue] = 0xA6CAF4,\
  [colors.lime] = 0x6CBE45, [colors.gray] = 0x6B6B6B, [colors.lightGray] = 0xECE9D8, [colors.cyan] = 0x3A86EE,\
  [colors.blue] = 0x0A48D0, [colors.green] = 0x2F8F2A, [colors.red] = 0xD9442B, [colors.black] = 0x111111,\
}\
\
function ui.palette(t)\
  t = t or term\
  for c, v in pairs(ui.PALETTE) do t.setPaletteColour(c, v) end\
end\
\
function ui.resetPalette(t)\
  t = t or term\
  for i = 0, 15 do t.setPaletteColour(2 ^ i, term.nativePaletteColour(2 ^ i)) end\
end\
\
local blit = colors.toBlit\
\
function ui.fill(t, x, y, w, h, bg, ch, fg)\
  if w <= 0 then return end\
  local s, f, b = (ch or \" \"):rep(w), blit(fg or colors.white):rep(w), blit(bg):rep(w)\
  for yy = y, y + h - 1 do t.setCursorPos(x, yy) t.blit(s, f, b) end\
end\
\
function ui.text(t, x, y, s, fg, bg)\
  t.setCursorPos(x, y)\
  if fg then t.setTextColour(fg) end\
  if bg then t.setBackgroundColour(bg) end\
  t.write(s)\
end\
\
function ui.trunc(s, n)\
  s = tostring(s)\
  if n <= 0 then return \"\" end\
  if #s <= n then return s end\
  return s:sub(1, math.max(0, n - 2)) .. \"..\"\
end\
\
-- Text centred in [x0, x0 + w).\
function ui.center(t, y, s, fg, bg, x0, w)\
  if not w then w = t.getSize() end\
  s = ui.trunc(s, w)\
  ui.text(t, (x0 or 1) + math.floor((w - #s) / 2), y, s, fg, bg)\
end\
\
function ui.wrap(s, w)\
  local out = {}\
  for line in (tostring(s) .. \"\\n\"):gmatch(\"(.-)\\n\") do\
    if line == \"\" then out[#out + 1] = \"\" end\
    while #line > 0 do\
      local cut = #line <= w and #line or (line:sub(1, w + 1):match(\"^.*() \") or w + 1) - 1\
      if cut < 1 then cut = w end\
      out[#out + 1] = line:sub(1, cut)\
      line = line:sub(cut + 1):gsub(\"^ \", \"\")\
    end\
  end\
  return out\
end\
\
-- A clickable label. Returns its rectangle for ui.hit.\
function ui.button(t, x, y, label, fg, bg)\
  ui.text(t, x, y, \" \" .. label .. \" \", fg or colors.black, bg or colors.lightGray)\
  return { x = x, y = y, w = #label + 2, h = 1 }\
end\
\
function ui.hit(r, x, y) return r ~= nil and x >= r.x and x < r.x + r.w and y >= r.y and y < r.y + (r.h or 1) end\
\
-- A right-click menu of labels at (x, y), moved to stay on screen. Returns one rect per label, in order.\
function ui.menu(t, x, y, labels)\
  local tw, th = t.getSize()\
  local w = 0\
  for _, s in ipairs(labels) do w = math.max(w, #s + 2) end\
  x, y = math.max(1, math.min(x, tw - w + 1)), math.max(1, math.min(y, th - #labels + 1))\
  local rects = {}\
  for i, s in ipairs(labels) do\
    ui.text(t, x, y + i - 1, \" \" .. s .. (\" \"):rep(w - #s - 1), colors.black, colors.lightGray)\
    rects[i] = { x = x, y = y + i - 1, w = w, h = 1 }\
  end\
  return rects\
end\
\
-- One-line text box at (x, y), w wide, using CraftOS read(). Returns the text (nil if terminated).\
-- o: default, mask (\"*\" for passwords), fg, bg. While reading, o.box is the box (o.box.restoreCursor()\
-- puts the cursor back after drawing elsewhere).\
function ui.input(t, x, y, w, o)\
  o = o or {}\
  local box = window.create(t, x, y, w, 1)\
  o.box = box\
  box.setBackgroundColour(o.bg or colors.white)\
  box.setTextColour(o.fg or colors.black)\
  box.clear()\
  box.setCursorPos(1, 1)\
  local old = term.redirect(box)\
  local ok, r = pcall(read, o.mask, o.history, o.complete, o.default)\
  term.redirect(old)\
  if not ok then\
    if r == \"Terminated\" then return nil end\
    error(r, 0)\
  end\
  return r\
end\
\
-- Render a picture at 2x3 pixels per character (CC's sextant glyphs).\
-- pix(px, py) returns a blit colour char for every pixel; returns rows of { text, fg, bg }.\
-- shortcut: a cell shows at most two colours (the two most common); finer art needs per-pixel tuning.\
function ui.sextants(w, h, pix)\
  local rows = {}\
  for cy = 1, h do\
    local ts, fs, bs = {}, {}, {}\
    for cx = 1, w do\
      local px, py = cx * 2 - 1, cy * 3 - 2\
      local c = { pix(px, py), pix(px + 1, py), pix(px, py + 1), pix(px + 1, py + 1), pix(px, py + 2), pix(px + 1, py + 2) }\
      local bg, fg, best, count = c[6], c[6], 0, {}\
      for i = 1, 5 do\
        local v = c[i]\
        if v ~= bg then\
          count[v] = (count[v] or 0) + 1\
          if count[v] > best then fg, best = v, count[v] end\
        end\
      end\
      local bits = 0\
      for i = 1, 5 do if c[i] == fg and fg ~= bg then bits = bits + 2 ^ (i - 1) end end\
      ts[cx], fs[cx], bs[cx] = string.char(128 + bits), fg, bg\
    end\
    rows[cy] = { table.concat(ts), table.concat(fs), table.concat(bs) }\
  end\
  return rows\
end\
\
function ui.drawRows(t, x, y, rows)\
  for i, r in ipairs(rows) do t.setCursorPos(x, y + i - 1) t.blit(r[1], r[2], r[3]) end\
end\
\
-- Runs fn(...) (e.g. shell.run, \"pogget\", ...) with its output in a hidden window.\
-- Returns ok, and the last non-blank line it printed (the error, if it threw).\
function ui.capture(fn, ...)\
  local w, h = term.current().getSize()\
  local out = window.create(term.current(), 1, 1, w, h, false)\
  local old = term.redirect(out)\
  local ok, res = pcall(fn, ...)\
  term.redirect(old)\
  if not ok then return false, tostring(res) end\
  local _, cy = out.getCursorPos()\
  for y = math.min(cy, h), 1, -1 do\
    local line = out.getLine(y):gsub(\"%s+$\", \"\")\
    if line ~= \"\" then return res ~= false, line end\
  end\
  return res ~= false, \"\"\
end\
\
-- Small icons, 8x6 pixels (4x2 characters). Colours are blit chars, \".\" is see-through.\
ui.ICONS = {\
  computer = { \".888888.\", \".8bbbb8.\", \".8b99b8.\", \".888888.\", \"...77...\", \".777777.\" },\
  documents = { \".111....\", \".1111111\", \".1000001\", \".1000001\", \".1111111\", \"........\" },\
  network = { \"..bbbb..\", \".b55bbb.\", \"bb55b55b\", \"bbbbb55b\", \".bb5bbb.\", \"..bbbb..\" },\
  explorer = { \"..9999..\", \".990009.\", \"1111111.\", \".90999..\", \".990009.\", \"..9999..\" },\
  messenger = { \".55..99.\", \".55..99.\", \"5555....\", \"5555.99.\", \"....9999\", \"....9999\" },\
  recycle = { \".777777.\", \"..8787..\", \"..8787..\", \"..8787..\", \"..8888..\", \"........\" },\
  terminal = { \"88888888\", \"8ffffff8\", \"8f5ffff8\", \"8ff5fff8\", \"88888888\", \"........\" },\
  notepad = { \".000000.\", \".0ffff0.\", \".000000.\", \".0ffff0.\", \".000000.\", \"........\" },\
  control = { \"..7777..\", \".77..77.\", \".7.99.7.\", \".7.99.7.\", \".77..77.\", \"..7777..\" },\
  update = { \"..bbbb..\", \".bb55bb.\", \"bb5555bb\", \"bbb55bbb\", \".bb55bb.\", \"..bbbb..\" },\
  server = { \".777777.\", \".7f5f57.\", \".777777.\", \".7f5f57.\", \".777777.\", \"........\" },\
  folder = { \"11......\", \"1111111.\", \"1111111.\", \"1111111.\", \"........\", \"........\" },\
  file = { \".0000...\", \".0ff00..\", \".00000..\", \".0ff00..\", \".00000..\", \"........\" },\
  paint = { \"..0000..\", \".0e0b00.\", \".0050400\", \"..00000.\", \"........\", \"........\" },\
  game = { \"........\", \".888888.\", \"8e8885b8\", \".888888.\", \"........\", \"........\" },\
  mail = { \"........\", \"00000000\", \"0b0000b0\", \"00b00b00\", \"000bb000\", \"00000000\" },\
  bank = { \"..4444..\", \".441144.\", \".414444.\", \".441144.\", \"..4444..\", \"........\" },\
  about = { \"..bbbb..\", \".bb00bb.\", \".bbbbbb.\", \".bb00bb.\", \".bb00bb.\", \"..bbbb..\" },\
  store = { \"..1..1..\", \".1....1.\", \"11111111\", \"1e1111e1\", \"11111111\", \"........\" },\
  cloud = { \"........\", \"..3333..\", \".333333.\", \"33333333\", \"bbbbbbbb\", \"........\" },\
  taskmgr = { \"88888888\", \"8ffff5f8\", \"8f5f5ff8\", \"85fffff8\", \"88888888\", \"........\" },\
  media = { \"..9999..\", \".900009.\", \"900ff009\", \"900ff009\", \".900009.\", \"..9999..\" },\
}\
\
-- Pixel lookup for an icon drawn with its top-left character at (x, y). Returns nil outside or on \".\".\
function ui.iconPixel(icon, x, y, px, py)\
  local ix, iy = px - (x - 1) * 2, py - (y - 1) * 3\
  local row = icon[iy]\
  local c = row and ix >= 1 and ix <= 8 and row:sub(ix, ix)\
  if c and c ~= \".\" and c ~= \"\" then return c end\
end\
\
-- Draw an icon on a solid background colour.\
function ui.icon(t, x, y, name, bg)\
  local icon, b = ui.ICONS[name] or ui.ICONS.file, blit(bg)\
  ui.drawRows(t, x, y, ui.sextants(4, 2, function(px, py) return ui.iconPixel(icon, 1, 1, px, py) or b end))\
end\
\
-- Big pixel text (3x6 glyphs) for logos. Only the letters PogOS need.\
local FONT = {\
  P = { \"111\", \"101\", \"111\", \"100\", \"100\", \"000\" }, o = { \"000\", \"111\", \"101\", \"101\", \"111\", \"000\" },\
  g = { \"000\", \"111\", \"101\", \"111\", \"001\", \"111\" }, O = { \"111\", \"101\", \"101\", \"101\", \"111\", \"000\" },\
  S = { \"111\", \"100\", \"111\", \"001\", \"111\", \"000\" },\
}\
-- Draws s at (x, y) with each font pixel scale x scale screen pixels. Returns the width in characters.\
function ui.bigText(t, x, y, s, fg, bg, scale)\
  scale = scale or 1\
  local f, b = blit(fg), blit(bg)\
  local w = math.ceil((#s * 4 - 1) * scale / 2)\
  ui.drawRows(t, x, y, ui.sextants(w, 2 * scale, function(px, py)\
    local gx, gy = math.floor((px - 1) / scale), math.floor((py - 1) / scale)\
    local g, cx = FONT[s:sub(math.floor(gx / 4) + 1, math.floor(gx / 4) + 1)], gx % 4\
    if g and cx < 3 and g[gy + 1] and g[gy + 1]:sub(cx + 1, cx + 1) == \"1\" then return f end\
    return b\
  end))\
  return w\
end\
\
return ui\
",
["pogos/update.lua"] = "-- PogOS Update. An update server is any PogOS Server with \"Offer updates\" on: it hands out its own\
-- installed files, listed with their sha256 in /pogos/files.txt (written by tools/build.lua).\
-- Clients compare lists, fetch what differs in parts, check each hash, stage in /pogos/.update,\
-- and boot.lua installs the staged files before the desktop starts, keeping the old ones in /pogos/.backup.\
-- Signed builds: files.txt comes with files.sig (tools/sign.lua: Merkle tree of Lamport keys). A computer\
-- with /pogos/update.key only takes lists signed by that key, and never an older signed build than its own.\
-- shortcut: a computer without update.key (installed from an unsigned build) trusts the server's pognet name.\
local sha = require(\"pog.sha256\")\
local rpc = require(\"pog.rpc\")\
\
local M = { STAGE = \"pogos/.update\", BACKUP = \"pogos/.backup\", LIST = \"pogos/files.txt\", SIG = \"pogos/files.sig\", KEY = \"pogos/update.key\", CHUNK = 8192 }\
\
local function read(p) local f = fs.open(p, \"rb\") if not f then return nil end local s = f.readAll() f.close() return s end\
local function write(p, s)\
  fs.makeDir(fs.getDir(p))\
  local f = fs.open(p, \"wb\") f.write(s) f.close()\
end\
\
-- Only PogOS program files may come from a server: never settings, homes, the website, the chat log or the key.\
function M.allowed(p)\
  return type(p) == \"string\" and not p:find(\"..\", 1, true) and not p:find(\"//\", 1, true)\
    and (p:match(\"^pogos/[%w_%-%./]+%.lua$\") or p:match(\"^pog/[%w_%-]+%.lua$\")) ~= nil\
    and not p:match(\"^pogos/%.update/\") and not p:match(\"^pogos/%.backup/\") and not p:match(\"^pogos/data/\")\
end\
\
-- files.txt: \"build <stamp>\" then \"<path> <sha256>\" lines.\
function M.parse(text)\
  local m = { build = \"unknown\", files = {} }\
  for line in (text or \"\"):gmatch(\"[^\\n]+\") do\
    local b = line:match(\"^build (.+)$\")\
    if b then m.build = b\
    else\
      local p, h = line:match(\"^(%S+) (%x+)$\")\
      if p then m.files[p] = h end\
    end\
  end\
  return m\
end\
\
function M.leaf(sig) return tonumber((sig or \"\"):match(\"^leaf (%d+)\")) end\
\
-- Does sig sign text under key (\"<root> <height>\")? See tools/sign.lua for the other half.\
function M.verify(text, sig, key)\
  local root, height = (key or \"\"):match(\"^(%x+) (%d+)\")\
  local lines = {}\
  for l in (sig or \"\"):gmatch(\"[^\\n]+\") do lines[#lines + 1] = l end\
  local leaf = M.leaf(sig)\
  height = tonumber(height)\
  if not root or not leaf or leaf >= 2 ^ height or #lines ~= 1 + 256 + height then return false end\
  local h, pub = sha.digest(text), {}\
  for i = 0, 255 do\
    local s, other = lines[i + 2]:match(\"^(%x+) (%x+)$\")\
    if not s then return false end\
    local nib = tonumber(h:sub(math.floor(i / 4) + 1, math.floor(i / 4) + 1), 16)\
    local mine = sha.digest(s)\
    pub[#pub + 1] = math.floor(nib / 2 ^ (3 - i % 4)) % 2 == 0 and mine .. other or other .. mine\
  end\
  local node, idx = sha.digest(table.concat(pub)), leaf\
  for j = 1, height do\
    local sib = lines[257 + j]\
    node = idx % 2 == 0 and sha.digest(node .. sib) or sha.digest(sib .. node)\
    idx = math.floor(idx / 2)\
  end\
  return node == root\
end\
\
function M.installed() return M.parse(read(M.LIST)) end\
function M.staged() return fs.exists(fs.combine(M.STAGE, \"ready\")) end\
function M.canUndo() return fs.exists(fs.combine(M.BACKUP, M.LIST)) end\
\
-- Server side (netd): reply to { op = \"pogos_manifest\" | \"pogos_file\", path, part }, or nil if not ours.\
function M.serve(req)\
  if req.op == \"pogos_manifest\" then return { list = read(M.LIST) or error(\"no files.txt on this server\"), signed = fs.exists(M.SIG) } end\
  if req.op ~= \"pogos_file\" then return nil end\
  if req.path ~= M.SIG and (not M.allowed(req.path) or not M.installed().files[req.path]) then error(\"not a PogOS file\") end\
  local d = read(req.path) or error(\"missing \" .. req.path)\
  local part = math.max(1, math.floor(tonumber(req.part) or 1))\
  return { data = d:sub((part - 1) * M.CHUNK + 1, part * M.CHUNK), parts = math.max(1, math.ceil(#d / M.CHUNK)) }\
end\
\
local function fetch(s, server, p)\
  local parts, n = {}, 1\
  repeat\
    local r, err = rpc.call(s, server, { op = \"pogos_file\", path = p, part = #parts + 1 }, 10)\
    if not r then return nil, p .. \": \" .. tostring(err) end\
    parts[#parts + 1], n = tostring(r.data), tonumber(r.parts) or 1\
  until #parts >= n\
  return table.concat(parts)\
end\
\
-- Where a build comes from: { list = files.txt text, signed, get(path) -> data | nil, reason }.\
-- An update server on pognet: returns a source, or nil, reason.\
function M.server(s, server)\
  local r, err = rpc.call(s, server, { op = \"pogos_manifest\" }, 10)\
  if not r then return nil, err end\
  return { list = r.list, signed = r.signed, get = function(p) return fetch(s, server, p) end }\
end\
\
-- A setup bundle's FILES table (pogos-setup.lua run inside PogOS installs itself as an update).\
function M.bundle(files)\
  return { list = files[M.LIST], signed = files[M.SIG] ~= nil, get = function(p) return files[p], \"missing \" .. p end }\
end\
\
-- Does the file on disk still match hash h? Yields first: hashing every file takes longer than CC allows unbroken.\
local function intact(p, h)\
  os.queueEvent(\"pogos_yield\") os.pullEvent(\"pogos_yield\")\
  local d = read(p)\
  return d ~= nil and sha.digest(d) == h\
end\
\
-- Which files differ from the source's build. Returns paths, its manifest, { list, sig }; or nil, reason.\
-- repair: also hash the real files, so ones edited or damaged since install are fetched again.\
function M.check(src, repair)\
  if type(src.list) ~= \"string\" then return nil, \"no files.txt in that build\" end\
  local key, sig, err = read(M.KEY), nil, nil\
  if key then\
    if not src.signed then return nil, \"that build isn't signed\" end\
    sig, err = src.get(M.SIG)\
    if not sig then return nil, err end\
    if not M.verify(src.list, sig, key) then return nil, \"bad signature on that build\" end\
    local mine = M.leaf(read(M.SIG))\
    if mine and M.leaf(sig) < mine then return nil, \"that build is older than this computer's\" end\
  end\
  local theirs, mine, todo = M.parse(src.list), M.installed(), {}\
  for p, h in pairs(theirs.files) do\
    if not M.allowed(p) then return nil, \"that build has a file outside PogOS: \" .. tostring(p) end\
    if mine.files[p] ~= h or not fs.exists(p) or repair and not intact(p, h) then todo[#todo + 1] = p end\
  end\
  table.sort(todo)\
  return todo, theirs, { list = src.list, sig = sig }\
end\
\
-- Fetch and stage the files; progress(i, n, path). Returns true, or nil, reason (nothing half-staged is used).\
function M.download(src, todo, theirs, got, progress)\
  fs.delete(M.STAGE)\
  for i, p in ipairs(todo) do\
    if progress then progress(i, #todo, p) end\
    local data, err = src.get(p)\
    if not data then fs.delete(M.STAGE) return nil, err end\
    if sha.digest(data) ~= theirs.files[p] then fs.delete(M.STAGE) return nil, p .. \" is damaged (hash mismatch)\" end\
    write(fs.combine(M.STAGE, p), data)\
  end\
  write(fs.combine(M.STAGE, M.LIST), got.list)\
  if got.sig then write(fs.combine(M.STAGE, M.SIG), got.sig) end\
  write(fs.combine(M.STAGE, \"ready\"), theirs.build)\
  return true\
end\
\
-- Old copy of p into the backup, once per install (a rerun after a power cut keeps the first copy).\
local function backup(p)\
  local b = fs.combine(M.BACKUP, p)\
  if fs.exists(p) and not fs.exists(b) then fs.makeDir(fs.getDir(b)) fs.copy(p, b) end\
end\
\
-- At boot: move staged files into place, delete files the new build dropped. Safe to rerun if the power goes.\
function M.apply(progress)\
  if not M.staged() then return false end\
  if not fs.exists(fs.combine(M.STAGE, \"applying\")) then\
    fs.delete(M.BACKUP) -- only the last update can be undone\
    write(fs.combine(M.STAGE, \"applying\"), \"\")\
  end\
  local old, list = M.installed(), M.parse(read(fs.combine(M.STAGE, M.LIST)))\
  local todo = {}\
  for p in pairs(list.files) do if M.allowed(p) and fs.exists(fs.combine(M.STAGE, p)) then todo[#todo + 1] = p end end\
  table.sort(todo)\
  for i, p in ipairs(todo) do\
    if progress then progress(i, #todo, p) end\
    backup(p)\
    fs.delete(p)\
    fs.makeDir(fs.getDir(p))\
    fs.move(fs.combine(M.STAGE, p), p)\
  end\
  for p in pairs(old.files) do\
    if not list.files[p] and M.allowed(p) and fs.exists(p) then backup(p) fs.delete(p) end\
  end\
  for _, p in ipairs({ M.LIST, M.SIG }) do\
    if fs.exists(fs.combine(M.STAGE, p)) then backup(p) fs.delete(p) fs.move(fs.combine(M.STAGE, p), p) end\
  end\
  fs.delete(M.STAGE)\
  return true, list.build\
end\
\
-- Put the build from before the last update back (F8 menu, or the Update app). Returns true, build.\
function M.undo()\
  if not M.canUndo() then return false end\
  local prev = M.parse(read(fs.combine(M.BACKUP, M.LIST)))\
  for p in pairs(M.installed().files) do\
    if not prev.files[p] and M.allowed(p) then fs.delete(p) end -- added by the update\
  end\
  local function restore(p)\
    local b = fs.combine(M.BACKUP, p)\
    if fs.exists(b) then fs.delete(p) fs.makeDir(fs.getDir(p)) fs.move(b, p) end\
  end\
  for p in pairs(prev.files) do restore(p) end\
  if fs.exists(fs.combine(M.BACKUP, M.SIG)) then restore(M.SIG) else fs.delete(M.SIG) end -- the old build may be unsigned\
  restore(M.LIST)\
  fs.delete(M.BACKUP)\
  return true, prev.build\
end\
\
-- Background check under PogOS: soon after logon, then every 6 hours. pogos.autoUpdate: auto | notify | off.\
function M.background(notify)\
  sleep(60)\
  while true do\
    local mode = settings.get(\"pogos.autoUpdate\", \"auto\")\
    local s = pogos.net.session()\
    if mode ~= \"off\" and s and not M.staged() then\
      local server = settings.get(\"pogos.updateServer\", \"update.dc.pognet\")\
      local src = M.server(s, server)\
      local todo, theirs, got\
      if src then todo, theirs, got = M.check(src) end\
      if todo and #todo > 0 then\
        if mode == \"auto\" and M.download(src, todo, theirs, got) then\
          notify(\"Updates are ready\", \"Restart to finish installing \" .. #todo .. \" update(s).\", \"update\")\
        else\
          notify(\"Updates are available\", #todo .. \" update(s) for PogOS. Click here to install.\", \"update\")\
        end\
      end\
    end\
    sleep(6 * 3600)\
  end\
end\
\
return M\
",
["pogos/wm.lua"] = "-- PogOS window manager: desktop, taskbar, start menu, windows, dialogs.\
--   require(\"pogos.wm\").run{ user = \"rob\", shell = shell } -> \"logoff\" | \"shutdown\" | \"restart\"\
local ui = require(\"pogos.ui\")\
local makeNet = require(\"pogos.netd\")\
\
local SHELL = \"/rom/programs/shell.lua\"\
\
local function readLines(p)\
  local f = fs.exists(p) and fs.open(p, \"r\")\
  if not f then return {} end\
  local out = {}\
  for l in (f.readAll() or \"\"):gmatch(\"[^\\r\\n]+\") do out[#out + 1] = l end\
  f.close()\
  return out\
end\
\
-- Apps installed from PogApps (pogget install): /apps/<name>/<name>.lua. Re-run in place when they change.\
-- Optional in the package: name.txt (display name, first line) and icon.txt (6 lines of 8 blit colours, \".\" clear).\
local function userApps(list, byId)\
  for i = #list, 1, -1 do if list[i].user then byId[list[i].id] = nil table.remove(list, i) end end\
  for _, n in ipairs(fs.isDir(\"/apps\") and fs.list(\"/apps\") or {}) do\
    local dir = \"/apps/\" .. n .. \"/\"\
    local path = dir .. n .. \".lua\"\
    if fs.exists(path) then\
      local a = { id = \"app:\" .. n, name = n, icon = \"file\", path = path, w = 42, h = 14, loose = true, user = true }\
      local name = (readLines(dir .. \"name.txt\")[1] or \"\"):gsub(\"%c\", \"\"):match(\"^%s*(.-)%s*$\")\
      if name ~= \"\" then a.name = name:sub(1, 24) end\
      local icon = readLines(dir .. \"icon.txt\")\
      local good = #icon == 6\
      for _, l in ipairs(icon) do good = good and #l == 8 and l:match(\"^[0-9a-f%.]+$\") ~= nil end\
      if good then ui.ICONS[a.id] = icon a.icon = a.id end\
      list[#list + 1], byId[a.id] = a, a\
    end\
  end\
end\
\
local function apps(home, edition)\
  local list = {\
    { id = \"explorer\", name = \"PogNet Explorer\", icon = \"explorer\", path = \"/pogos/apps/explorer.lua\", w = 46, h = 15, pin = true },\
    { id = \"messenger\", name = \"Pog Messenger\", icon = \"messenger\", path = \"/pogos/apps/messenger.lua\", w = 42, h = 14, pin = true },\
    { id = \"mail\", name = \"Pog Mail\", icon = \"mail\", path = \"/pogos/apps/mail.lua\", w = 46, h = 15, pin = true },\
    { id = \"bank\", name = \"Pog Wallet\", icon = \"bank\", path = \"/pogos/apps/bank.lua\", w = 40, h = 13, pin = true },\
    { id = \"terminal\", name = \"Terminal\", icon = \"terminal\", path = SHELL, w = 42, h = 13, loose = true, pin = true },\
    { id = \"notepad\", name = \"Notepad\", icon = \"notepad\", path = \"/pogos/apps/notepad.lua\", args = { home .. \"/Documents/notes.txt\" }, w = 42, h = 13, pin = true },\
    { id = \"paint\", name = \"Paint\", icon = \"paint\", path = \"/rom/programs/fun/advanced/paint.lua\", args = { home .. \"/Documents/picture\" }, w = 44, h = 15, loose = true },\
    { id = \"files\", name = \"My Computer\", icon = \"computer\", path = \"/pogos/apps/files.lua\", args = { \"/\" }, w = 40, h = 13, place = true },\
    { id = \"documents\", name = \"My Documents\", icon = \"documents\", path = \"/pogos/apps/files.lua\", args = { home .. \"/Documents\" }, w = 40, h = 13, place = true },\
    { id = \"recycle\", name = \"Recycle Bin\", icon = \"recycle\", path = \"/pogos/apps/files.lua\", args = { \"/.trash\" }, w = 40, h = 13 },\
    { id = \"network\", name = \"Network Connections\", icon = \"network\", path = \"/pogos/apps/network.lua\", w = 40, h = 13, place = true },\
    { id = \"control\", name = \"Control Panel\", icon = \"control\", path = \"/pogos/apps/control.lua\", w = 42, h = 16, place = true },\
    { id = \"cloud\", name = \"PogFiles\", icon = \"cloud\", path = \"/pogos/apps/cloud.lua\", w = 40, h = 13, place = true },\
    { id = \"store\", name = \"PogApps\", icon = \"store\", path = \"/pogos/apps/store.lua\", w = 42, h = 14 },\
    { id = \"media\", name = \"Media Player\", icon = \"media\", path = \"/pogos/apps/media.lua\", w = 46, h = 14 },\
    { id = \"taskmgr\", name = \"Task Manager\", icon = \"taskmgr\", path = \"/pogos/apps/taskmgr.lua\", w = 40, h = 13, single = true },\
    { id = \"update\", name = \"PogOS Update\", icon = \"update\", path = \"/pogos/apps/update.lua\", w = 40, h = 14 },\
    { id = \"about\", name = \"About PogOS\", icon = \"about\", path = \"/pogos/apps/about.lua\", w = 34, h = 11, place = true },\
    { id = \"worm\", name = \"Worm\", icon = \"game\", path = \"/rom/programs/fun/worm.lua\", w = 40, h = 14, loose = true },\
    { id = \"redirection\", name = \"Redirection\", icon = \"game\", path = \"/rom/programs/fun/advanced/redirection.lua\", w = 51, h = 18, loose = true },\
    { id = \"adventure\", name = \"Adventure\", icon = \"game\", path = \"/rom/programs/fun/adventure.lua\", w = 44, h = 14, loose = true },\
  }\
  if edition == \"server\" then\
    for i, a in ipairs(list) do\
      if a.id == \"control\" then\
        table.insert(list, i, { id = \"server\", name = \"Server Manager\", icon = \"server\", path = \"/pogos/apps/server.lua\", w = 42, h = 18, place = true, pin = true })\
        break\
      end\
    end\
  end\
  local byId = {}\
  for _, a in ipairs(list) do byId[a.id] = a end\
  userApps(list, byId)\
  return list, byId\
end\
\
-- Wallpapers: pixel colour (blit char) at (px, py) of a PW x PH picture.\
local WALLPAPERS = {\
  bliss = function(px, py, PW, PH)\
    local function cloud(cx, cy, rx, ry) return ((px - cx) / rx) ^ 2 + ((py - cy) / ry) ^ 2 <= 1 end\
    local hill = PH * 0.60 + PH * 0.10 * math.cos(px / PW * math.pi * 1.4 + 0.4)\
    local back = PH * 0.80 - PH * 0.12 * math.sin(px / PW * math.pi * 1.1)\
    if py >= back then return \"d\" end\
    if py >= hill then return \"5\" end\
    if cloud(PW * 0.72, PH * 0.22, PW * 0.16, 2.6) or cloud(PW * 0.62, PH * 0.27, PW * 0.08, 2) or cloud(PW * 0.28, PH * 0.12, PW * 0.1, 1.6) then return \"0\" end\
    if py <= PH * 0.08 or (py <= PH * 0.16 and (px + py) % 2 == 0) then return \"9\" end\
    return \"3\"\
  end,\
  plasma = function(px, py, PW, PH)\
    local a = PH * 0.55 + PH * 0.22 * math.sin(px / PW * math.pi * 2 + 0.6)\
    local b = PH * 0.62 + PH * 0.18 * math.sin(px / PW * math.pi * 2.6 + 2)\
    if math.abs(py - a) < 2.2 then return \"9\" end\
    if math.abs(py - b) < 1.2 then return \"3\" end\
    if py > a then return \"b\" end\
    return \"f\"\
  end,\
  server = function(px, py, PW, PH)\
    if py > PH * 0.86 then return \"f\" end\
    return \"b\"\
  end,\
  safe = function() return \"f\" end,\
}\
\
-- A picture file as wallpaper: Paint's format (one hex colour char per pixel, space = none), stretched to fit.\
local function pictureWall(path)\
  local rows = {}\
  local f = fs.exists(path) and not fs.isDir(path) and fs.open(path, \"r\")\
  if not f then return nil end\
  local text = f.readAll() or \"\"\
  f.close()\
  if text:find(\"[^0-9a-f \\r\\n]\") then return nil end -- not Paint text (a JPEG, say): use the default\
  for l in (text .. \"\\n\"):gmatch(\"(.-)\\r?\\n\") do rows[#rows + 1] = l end\
  while #rows > 0 and rows[#rows] == \"\" do rows[#rows] = nil end\
  local iw = 0\
  for _, l in ipairs(rows) do iw = math.max(iw, #l) end\
  if iw == 0 then return nil end\
  return function(px, py, PW, PH)\
    local l = rows[math.floor((py - 1) * #rows / PH) + 1]\
    local c = l and l:sub(math.floor((px - 1) * iw / PW) + 1, math.floor((px - 1) * iw / PW) + 1)\
    return c and c:match(\"^[0-9a-f]$\") or \"f\"\
  end\
end\
\
-- Screen savers: draw(t, W, H, state) once per frame; state starts as {}.\
local SAVERS = {\
  blank = function(t, W, H) ui.fill(t, 1, 1, W, H, colors.black) end,\
  starfield = function(t, W, H, st)\
    ui.fill(t, 1, 1, W, H, colors.black)\
    st.stars = st.stars or {}\
    for i = 1, 40 do\
      local s = st.stars[i]\
      if not s or s.z <= 0.05 then s = { x = math.random() * 2 - 1, y = math.random() * 2 - 1, z = 1 } st.stars[i] = s end\
      s.z = s.z - 0.03\
      local x, y = math.floor(W / 2 + s.x / s.z * W / 2), math.floor(H / 2 + s.y / s.z * H / 2)\
      if x >= 1 and x <= W and y >= 1 and y <= H then\
        ui.text(t, x, y, s.z < 0.3 and \"\7\" or s.z < 0.6 and \"+\" or \".\", s.z < 0.5 and colors.white or colors.lightGray, colors.black)\
      else s.z = 0 end\
    end\
  end,\
  logo = function(t, W, H, st)\
    ui.fill(t, 1, 1, W, H, colors.black)\
    if not st.x then st.x, st.y, st.dx, st.dy, st.c = 3, 3, 1, 1, 1 end\
    st.x, st.y = st.x + st.dx, st.y + st.dy\
    if st.x <= 1 or st.x >= W - 10 then st.dx, st.c = -st.dx, st.c % 6 + 1 end\
    if st.y <= 1 or st.y >= H - 2 then st.dy, st.c = -st.dy, st.c % 6 + 1 end\
    local c = ({ colors.orange, colors.lime, colors.cyan, colors.yellow, colors.lightBlue, colors.red })[st.c]\
    ui.bigText(t, st.x, st.y, \"PogOS\", c, colors.black, 1)\
  end,\
}\
\
local function run(o)\
  local screen = term.current()\
  local real, monSide = screen, nil\
  -- Desktop on the computer, or on the advanced monitor named by pogos.display. The keyboard stays on the computer.\
  local function attach()\
    local side = settings.get(\"pogos.display\", \"computer\")\
    local mon = side ~= \"computer\" and peripheral.getType(side) == \"monitor\" and peripheral.wrap(side)\
    if mon and not mon.isColour() then mon = nil end -- plain monitors can't be clicked\
    if mon then\
      mon.setTextScale(settings.get(\"pogos.displayScale\", 0.5))\
      local mw, mh = mon.getSize()\
      if mw < 39 or mh < 19 then mon = nil end -- smaller than the computer cuts off the Start menu: stay on the computer\
    end\
    if monSide and monSide ~= (mon and side) then pcall(function() ui.resetPalette(real) real.setBackgroundColour(colors.black) real.clear() end) end\
    if mon then\
      ui.palette(mon)\
      screen.setCursorBlink(false)\
      screen.setBackgroundColour(colors.black) screen.setTextColour(colors.white) screen.clear()\
      screen.setCursorPos(1, 1) screen.write(\"PogOS is on monitor \" .. side .. \".\")\
      screen.setCursorPos(1, 2) screen.write(\"Type here, or tap Kb on the monitor.\")\
    end\
    real, monSide = mon or screen, mon and side or nil\
  end\
  attach()\
  local W, H = real.getSize()\
  -- Everything is drawn into this hidden buffer, then shown in one go: few real terminal updates.\
  local native = window.create(real, 1, 1, W, H, false)\
  local dirty, redrawQueued = true, false\
  local user, edition = o.user, settings.get(\"pogos.edition\", \"home\")\
  local home = \"/home/\" .. user\
  local APPS, APP = apps(home, edition)\
  local procs, nextId = {}, 1 -- z-order: last is on top\
  local focus, current, capture, drag\
  local menu, search, sel, allProgs = false, \"\", 1, false -- allProgs: false, or the page shown (1, 2, ...)\
  local newApps = {} -- app ids installed this session and not opened yet: highlighted in All Programs\
  local dialog, balloon\
  local held = {}\
  local result\
  local lastClick = { t = -1 }\
  local deskSel\
  local pogos, ms\
  local lastInput, saver, locked = os.clock(), nil, nil -- saver = { kind, st, timer }; locked = { text, err }\
\
  ---------------------------------------------------------------- processes\
  local function byId(id) for _, p in ipairs(procs) do if p.id == id then return p end end end\
\
  local function topWindow()\
    for i = #procs, 1, -1 do local p = procs[i] if not p.bg and not p.min then return p end end\
  end\
\
  local function setFocus(p)\
    if p then\
      for i, q in ipairs(procs) do if q == p then table.remove(procs, i) break end end\
      procs[#procs + 1] = p\
      p.min = false\
    end\
    focus = p\
  end\
\
  local function remove(p)\
    dirty = true\
    for i, q in ipairs(procs) do if q == p then table.remove(procs, i) break end end\
    if focus == p then focus = topWindow() end\
    if capture == p then capture = nil end\
  end\
\
  local function showError(title, err)\
    dialog = { title = title, text = title .. \" has encountered a problem and needs to close. We are sorry for the inconvenience.\\n\\n\" .. tostring(err),\
      buttons = { { \"Close\", colors.lightGray } } }\
  end\
\
  local function resume(p, ev)\
    if ev and p.filter and p.filter ~= ev[1] and ev[1] ~= \"terminate\" then return end\
    local prevTerm, prevCur = term.redirect(p.term), current\
    current = p\
    local ok, res = coroutine.resume(p.co, table.unpack(ev or {}, 1, ev and ev.n or 0))\
    current = prevCur\
    p.term = term.current()\
    term.redirect(prevTerm)\
    if ok then p.filter = res end\
    if coroutine.status(p.co) == \"dead\" then\
      remove(p)\
      if not ok then showError(p.title, res) end\
    end\
  end\
\
  -- Start fn(...) in a new window. spec: title, w, h, loose (title follows the running program), bg (no window).\
  local function spawn(spec, fn, ...)\
    local w, h = math.min(spec.w or 40, W), math.min(spec.h or 12, H - 2)\
    local n = 0 for _, q in ipairs(procs) do if not q.bg then n = n + 1 end end -- background procs take no cascade slot\
    n = n % 6\
    local p = { id = nextId, title = spec.title, loose = spec.loose, bg = spec.bg, icon = spec.icon, app = spec.app,\
      x = math.max(1, math.min(W - w + 1, 3 + n * 3)), y = math.max(1, math.min(H - 1 - h, 1 + n)), w = w, h = h }\
    nextId = nextId + 1\
    p.win = window.create(native, p.x, p.y + 1, w, h, false)\
    -- the process draws through this copy, so we know when its window changed\
    p.term = {}\
    for k, f in pairs(p.win) do p.term[k] = f end\
    for _, k in ipairs({ \"write\", \"blit\", \"clear\", \"clearLine\", \"scroll\", \"setCursorPos\", \"setCursorBlink\", \"setPaletteColour\", \"setPaletteColor\" }) do\
      local f = p.win[k]\
      p.term[k] = function(...) dirty = true return f(...) end\
    end\
    local args = table.pack(...)\
    p.co = coroutine.create(function() return fn(table.unpack(args, 1, args.n)) end)\
    table.insert(procs, spec.bg and 1 or #procs + 1, p)\
    if not spec.bg then focus = p end\
    resume(p)\
    return p\
  end\
\
  local function env() return { shell = o.shell, multishell = ms } end\
\
  local function launch(id, ...)\
    local app = APP[id]\
    if not app then return nil end\
    newApps[id] = nil\
    if app.single then -- one Task Manager: bring it forward\
      for _, p in ipairs(procs) do if p.app == id then setFocus(p) dirty = true return p end end\
    end\
    local args = select(\"#\", ...) > 0 and table.pack(...) or app.args or {}\
    local cmd = app.path == SHELL and {} or { app.path, table.unpack(args, 1, args.n or #args) }\
    return spawn({ title = app.name, w = app.w, h = app.h, icon = app.icon, app = id }, function()\
      -- The shell reports a program's error with printError from this env: catch it for the crash dialog.\
      local e, err = env(), nil\
      if #cmd > 0 then -- not the Terminal: its shell stays open and shows errors itself\
        e.printError = function(...)\
          local parts = table.pack(...)\
          for i = 1, parts.n do parts[i] = tostring(parts[i]) end\
          err = err or table.concat(parts, \" \", 1, parts.n)\
        end\
      end\
      os.run(e, SHELL, table.unpack(cmd))\
      if err then error(err, 0) end\
    end)\
  end\
\
  -- Run a command line in a terminal that stays open afterwards (like the Run box).\
  local function runCommand(line)\
    if line:match(\"^%s*$\") then return end\
    spawn({ title = line, w = 42, h = 13, loose = true, icon = \"terminal\" }, function()\
      os.run(env(), SHELL, line)\
      os.run(env(), SHELL)\
    end)\
  end\
\
  local function close(p)\
    if not p or p.bg then return end\
    if not p.unsaved then return remove(p) end\
    setFocus(p)\
    dialog = { title = p.title, text = \"Do you want to save the changes?\", default = 1, buttons = {\
      { \"Save\", colors.green, nil, function() resume(p, table.pack(\"pogos_save\")) end }, -- the app saves, then ends itself\
      { \"Don't Save\", colors.orange, nil, function() remove(p) end }, { \"Cancel\", colors.lightGray } } }\
  end\
  local function unsavedNote() -- for the dialogs that end the session\
    local out = {}\
    for _, p in ipairs(procs) do if p.unsaved then out[#out + 1] = p.title end end\
    return #out > 0 and \"\\n\\nNot saved, will be lost: \" .. table.concat(out, \", \") or \"\"\
  end\
\
  local function resized(p) p.win.reposition(p.x, p.y + 1, p.w, p.h) resume(p, table.pack(\"term_resize\")) end\
\
  -- Snap to \"left\" / \"right\" half or \"max\" (whole screen). p.max keeps the size to restore, p.snap the side.\
  local function snap(p, side)\
    p.max = p.max or { p.x, p.y, p.w, p.h }\
    local half = math.ceil(W / 2)\
    p.x, p.w = side == \"right\" and half + 1 or 1, side == \"max\" and W or side == \"left\" and half or W - half\
    p.y, p.h, p.snap = 1, H - 2, side\
    resized(p)\
  end\
  local function unsnap(p)\
    p.x, p.y, p.w, p.h, p.max, p.snap = p.max[1], p.max[2], p.max[3], p.max[4], nil, nil\
    resized(p)\
  end\
  local function toggleMax(p) if p.max then unsnap(p) else snap(p, \"max\") end end\
\
  local function minimize(p) p.min = true if focus == p then focus = topWindow() end end\
\
  ms = { -- multishell for programs: tabs become windows\
    getCurrent = function() return current and current.id end,\
    getFocus = function() return focus and focus.id end,\
    setFocus = function(id) local p = byId(id) if p then setFocus(p) end return p ~= nil end,\
    getTitle = function(id) local p = byId(id) return p and p.title end,\
    setTitle = function(id, t) local p = byId(id) if p and p.loose then p.title = t == \"shell\" and \"Terminal\" or t end end,\
    getCount = function() local n = 0 for _, p in ipairs(procs) do if not p.bg then n = n + 1 end end return n end,\
    launch = function(e, path, ...) return spawn({ title = fs.getName(path), loose = true }, os.run, e, path, ...).id end,\
  }\
\
  local waiting = {} -- balloons behind the one on screen\
  local function nextBalloon()\
    balloon = table.remove(waiting, 1)\
    if balloon then balloon.shown = os.clock() end\
    dirty = true\
  end\
  local function notify(title, text, app)\
    waiting[#waiting + 1] = { title = title, text = text, app = app }\
    if #waiting > 5 then table.remove(waiting, 1) end -- a busy chat room: keep the newest\
    if not balloon then nextBalloon() end\
    dirty = true\
    local sp = settings.get(\"pogos.sounds\", true) and peripheral.find(\"speaker\")\
    if sp then pcall(sp.playNote, \"bell\", 1, 18) end\
  end\
\
  ---------------------------------------------------------------- drawing\
  local desk\
  -- ~/.desktop, per user: { [key] = { x, y } for icons dragged somewhere, _hidden = { [key] = true } for removed ones,\
  -- _added = { { key, app or path } } for shortcuts, _names = { [key] = label } }. key: the app id, or a shortcut's path.\
  local DESKFILE = home .. \"/.desktop\"\
  local moved = require(\"pog.db\").load(DESKFILE)\
  moved._hidden, moved._added, moved._names = moved._hidden or {}, moved._added or {}, moved._names or {}\
  local function saveDesk() require(\"pog.db\").save(DESKFILE, moved) end\
  local function fileIcon(path)\
    local ext = path:match(\"%.(%w+)$\")\
    return fs.isDir(path) and \"folder\" or ext == \"lua\" and \"terminal\" or ext == \"nfp\" and \"paint\" or ext == \"dfpwm\" and \"media\" or \"file\"\
  end\
  local DESK\
  local function loadDesk()\
    local std = {\
      { app = \"files\", label = \"My Computer\", icon = \"computer\" },\
      { app = \"documents\", label = \"My Documents\", icon = \"documents\" },\
      { app = \"network\", label = \"Network\", icon = \"network\" },\
      edition == \"server\" and { app = \"server\", label = \"Server Mgr\", icon = \"server\" } or { app = \"explorer\", label = \"PogNet\", icon = \"explorer\" },\
      { app = \"mail\", label = \"Pog Mail\", icon = \"mail\" }, { app = \"messenger\", label = \"Messenger\", icon = \"messenger\" },\
      { app = \"bank\", label = \"Pog Wallet\", icon = \"bank\" }, { app = \"notepad\", label = \"Notepad\", icon = \"notepad\" },\
    }\
    DESK = {}\
    for i, d in ipairs(std) do\
      d.key, d.x, d.y = d.app, i <= 4 and 5 or 17, 1 + (i - 1) % 4 * 4\
      if not moved._hidden[d.key] then DESK[#DESK + 1] = d end\
    end\
    for _, s in ipairs(moved._added) do\
      local a = s.app and APP[s.app]\
      if a or s.path then\
        DESK[#DESK + 1] = { key = s.key, app = s.app, path = s.path, label = a and a.name or fs.getName(s.path), icon = a and a.icon or fileIcon(s.path), x = 5, y = 1 }\
      end\
    end\
    DESK[#DESK + 1] = { key = \"recycle\", app = \"recycle\", label = \"Recycle Bin\", icon = \"recycle\", x = W - 7, y = H - 5, corner = true }\
    for _, d in ipairs(DESK) do\
      local m = moved[d.key]\
      if type(m) == \"table\" and tonumber(m[1]) and tonumber(m[2]) then d.x, d.y, d.corner = m[1], m[2], nil end\
      d.lw, d.label = 12, moved._names[d.key] or d.label\
    end\
  end\
  loadDesk()\
  local deskDrag -- { i, ox, oy, mx, my } while an icon is dragged\
  local ctx -- an open right-click menu: { x, y, items = { { label, fn } }, rects }\
\
  local function stamp(x, y, s, fg) -- text onto the wallpaper\
    local r = desk[y]\
    desk[y] = { r[1]:sub(1, x - 1) .. s .. r[1]:sub(x + #s), r[2]:sub(1, x - 1) .. fg:rep(#s) .. r[2]:sub(x + #s), r[3] }\
  end\
\
  local function buildDesk()\
    local bin = DESK[#DESK] -- the Recycle Bin follows the bottom-right corner when the screen changes, until moved\
    if bin.corner then bin.x, bin.y = W - 7, H - 5 end\
    for _, d in ipairs(DESK) do -- labels centre under the icon; icons stay on screen\
      d.x, d.y = math.max(1, math.min(d.x, W - 3)), math.max(1, math.min(d.y, H - 4))\
      d.lx = d.x - 4\
    end\
    local pick = settings.get(\"pogos.wallpaper\", edition == \"server\" and \"server\" or \"bliss\")\
    local wall = o.safe and WALLPAPERS.safe or WALLPAPERS[pick] or pictureWall(pick) or WALLPAPERS[edition == \"server\" and \"server\" or \"bliss\"]\
    local PW, PH = W * 2, (H - 1) * 3\
    local function icon(px, py)\
      for _, d in ipairs(DESK) do\
        local c = ui.iconPixel(ui.ICONS[d.icon], d.x, d.y, px, py)\
        if c then return c end\
      end\
    end\
    desk = ui.sextants(W, H - 1, function(px, py)\
      local c = icon(px, py)\
      if c then return c end\
      c = wall(px, py, PW, PH)\
      if c:find(\"[048]\") and (icon(px - 1, py) or icon(px + 1, py) or icon(px, py - 1) or icon(px, py + 1)) then return \"7\" end -- outline: white icons vanish on light wallpaper\
      return c\
    end)\
    if o.safe then\
      stamp(W - 9, 1, \"Safe Mode\", \"0\") stamp(1, H - 1, \"Safe Mode\", \"0\") stamp(W - 9, H - 1, \"Safe Mode\", \"0\")\
    elseif edition == \"server\" then stamp(W - 13, H - 2, \"PogOS Server\", \"3\") end\
  end\
\
  local function drawDesktop()\
    ui.drawRows(native, 1, 1, desk)\
    for i, d in ipairs(DESK) do\
      local s = ui.trunc(d.label, d.lw)\
      local x, y = math.max(1, math.min(d.lx + math.floor((d.lw - #s) / 2), W - #s + 1)), d.y + 2 -- whole label on screen: blit needs equal lengths\
      if desk[y] then -- else the icon is below a short screen\
        local bg = deskSel == i and (\"b\"):rep(#s) or desk[y][3]:sub(x, x + #s - 1)\
        native.setCursorPos(x, y)\
        native.blit(s, (bg:gsub(\".\", function(c) return c:find(\"[048]\") and \"f\" or \"0\" end)), bg) -- black on light wallpaper\
      end\
    end\
    if deskDrag and deskDrag.mx then -- where the dragged icon will land\
      local d = DESK[deskDrag.i]\
      local x, y = math.max(1, math.min(deskDrag.mx - deskDrag.ox, W - 3)), math.max(1, math.min(deskDrag.my - deskDrag.oy, H - 4))\
      ui.fill(native, x, y, 4, 2, colors.lightBlue)\
      ui.center(native, y + 2, ui.trunc(d.label, d.lw), colors.white, colors.blue, x - 4, d.lw)\
    end\
  end\
\
  local function frameButtons(p) return p.x + p.w - 5, p.x + p.w - 3, p.x + p.w - 1 end\
\
  local function drawFrame(p)\
    local active = p == focus\
    local bg = active and colors.blue or colors.cyan\
    local bb = active and colors.cyan or colors.lightBlue\
    ui.fill(native, p.x, p.y, p.w, 1, bg)\
    ui.text(native, p.x + 1, p.y, ui.trunc(p.title, p.w - 8), colors.white, bg)\
    local mn, mx, cl = frameButtons(p)\
    ui.text(native, mn, p.y, \"_\", colors.white, bb)\
    ui.text(native, mx, p.y, p.max and \"\\140\" or \"\\143\", colors.white, bb)\
    ui.text(native, cl, p.y, \"\\215\", colors.white, colors.red)\
    p.win.setVisible(true)\
    p.win.setVisible(false)\
  end\
\
  local taskRects, trayX = {}, W - 9\
  local osk, oskShift = false, false -- on-screen keyboard (monitor only)\
  -- A tap queues the char/key events a real keyboard would.\
  local OSK = {\
    { \"1234567890\", \"!@#$%^&*()\", \" \\27  \", \"bksp\" },\
    { \"qwertyuiop\", \"QWERTYUIOP\", \" Ent\", \"enter\" },\
    { \"asdfghjkl.\", \"ASDFGHJKL:\", \" Shf\", \"shift\" },\
    { \"zxcvbnm,-/\", \"ZXCVBNM;_?\", \" Spc\", \"space\" },\
  }\
  local function drawTaskbar()\
    trayX = W - (monSide and 12 or 9)\
    ui.fill(native, 1, H, W, 1, colors.blue)\
    ui.text(native, 1, H, \" \\4 start \", colors.white, menu and colors.green or colors.lime)\
    native.setCursorPos(2, H) native.blit(\"\\4\", \"1\", menu and \"d\" or \"5\")\
    taskRects = {}\
    local list = {}\
    for _, p in ipairs(procs) do if not p.bg then list[#list + 1] = p end end\
    table.sort(list, function(a, b) return a.id < b.id end)\
    local x0, avail = 11, trayX - 11\
    local bw = #list > 0 and math.min(14, math.floor(avail / #list)) or 0\
    for i, p in ipairs(list) do\
      local x = x0 + (i - 1) * bw\
      local on = p == focus and not p.min\
      ui.text(native, x, H, (\" \" .. (bw < 8 and p.title:sub(1, bw - 2) or ui.trunc(p.title, bw - 2)) .. (\" \"):rep(bw)):sub(1, bw - 1), -- narrow: letters, not dots\
        on and colors.black or colors.white, on and colors.lightBlue or colors.cyan)\
      taskRects[#taskRects + 1] = { x = x, w = bw - 1, y = H, p = p }\
    end\
    ui.fill(native, trayX, H, W - trayX + 1, 1, colors.cyan)\
    local st = pogos.net.status\
    native.setCursorPos(trayX + 1, H)\
    native.blit(\"\\25\\24\", st == \"online\" and \"55\" or (st == \"not set up\" and \"88\" or \"ee\"), \"99\")\
    ui.text(native, W - 5, H, os.date(\"%H:%M\"), colors.white, colors.cyan)\
    if monSide then ui.text(native, W - 8, H, \"Kb\", osk and colors.yellow or colors.white, colors.cyan) end\
  end\
\
  -- Start menu: XP two-column layout with a KDE-style search line.\
  local SM = { x = 1, w = 33, h = 15 } -- column 1 is the 9x-style edition banner\
  SM.y = H - SM.h\
  local smItems = {}\
  local function smAdd(x, y, w, label, fg, bg, action, dot)\
    ui.text(native, x, y, (\" \" .. ui.trunc(label, w - 2)) .. (\" \"):rep(math.max(0, w - 1 - #ui.trunc(label, w - 2))), fg, bg)\
    if dot then native.setCursorPos(x, y) native.blit(\"\\7\", colors.toBlit(dot), colors.toBlit(bg)) end\
    smItems[#smItems + 1] = { x = x, y = y, w = w, h = 1, action = action }\
  end\
\
  local function searchResults()\
    local q, out = search:lower(), {}\
    for _, a in ipairs(APPS) do\
      if a.name:lower():find(q, 1, true) or a.id:find(q, 1, true) then out[#out + 1] = { label = a.name, action = { app = a.id }, dot = colors.blue } end\
    end\
    local word = q:match(\"^%S+\")\
    if word then\
      for _, prog in ipairs(o.shell.programs()) do\
        if #out >= SM.h - 5 then break end\
        if prog:find(word, 1, true) == 1 then out[#out + 1] = { label = prog .. \" (program)\", action = { cmd = prog .. search:sub(#word + 1) }, dot = colors.gray } end\
      end\
    end\
    out[#out + 1] = { label = \"Run \\\"\" .. search .. \"\\\"\", action = { cmd = search }, dot = colors.green }\
    return out\
  end\
\
  local function drawMenu()\
    SM.y = math.max(1, H - SM.h - (monSide and osk and #OSK + 1 or 0)) -- above the on-screen keyboard\
    smItems = {}\
    local x, y, w, h = SM.x + 1, SM.y, SM.w - 1, SM.h\
    ui.fill(native, SM.x, y, 1, h, colors.gray)\
    local banner = \"PogOS \" .. (edition == \"server\" and \"Server\" or \"Home\")\
    for i = 1, #banner do\
      ui.text(native, SM.x, y + h - #banner + i - 1, banner:sub(i, i), i <= 5 and colors.white or colors.orange, colors.gray)\
    end\
    ui.fill(native, x, y, w, 1, colors.blue)\
    ui.text(native, x + 1, y, \"  \", nil, settings.get(\"pogos.users\", {})[user] and settings.get(\"pogos.users\")[user].color or colors.orange)\
    ui.text(native, x + 4, y, user, colors.white, colors.blue)\
    ui.fill(native, x, y + 1, w, 1, colors.lightBlue)\
    local field = (\" \" .. (search == \"\" and \"Search programs...\" or search)):sub(1, w - 2)\
    ui.text(native, x + 1, y + 1, field .. (\" \"):rep(w - 2 - #field), search == \"\" and colors.gray or colors.black, colors.white)\
    local left, right = 17, w - 17\
    ui.fill(native, x, y + 2, left, h - 3, colors.white)\
    ui.fill(native, x + left, y + 2, right, h - 3, colors.lightBlue)\
    if search ~= \"\" then\
      ui.fill(native, x, y + 2, w, h - 3, colors.white)\
      for i, r in ipairs(searchResults()) do\
        if i > h - 3 then break end\
        local on = i == sel\
        smAdd(x, y + 1 + i, w, r.label, on and colors.white or colors.black, on and colors.cyan or colors.white, r.action, r.dot)\
      end\
    elseif allProgs then\
      ui.fill(native, x, y + 2, w, h - 3, colors.white)\
      local per = h - 4\
      local pages = math.ceil(#APPS / (per * 2))\
      allProgs = math.min(allProgs, pages)\
      for i = (allProgs - 1) * per * 2 + 1, math.min(#APPS, allProgs * per * 2) do\
        local a, k = APPS[i], i - 1 - (allProgs - 1) * per * 2\
        local bg = newApps[a.id] and colors.yellow or colors.white\
        smAdd(x + math.floor(k / per) * 16, y + 2 + k % per, 16, a.name, colors.black, bg, { app = a.id }, newApps[a.id] and colors.orange or colors.blue)\
      end\
      smAdd(x, y + h - 2, 10, \"\\17 Back\", colors.black, colors.white, { back = true })\
      if pages > 1 then\
        smAdd(x + w - 13, y + h - 2, 13, (\"Page %d/%d \\16\"):format(allProgs, pages), colors.black, colors.white, { page = allProgs % pages + 1 })\
      end\
    else\
      local row = y + 2\
      for _, a in ipairs(APPS) do\
        if a.pin then smAdd(x, row, left, a.name, colors.black, colors.white, { app = a.id }, colors.blue) row = row + 1 end\
        if a.id == \"messenger\" then ui.fill(native, x + 1, row, left - 2, 1, colors.white, \"\\140\", colors.lightGray) row = row + 1 end\
      end\
      smAdd(x, y + h - 2, left, \"All Programs \\16\", colors.black, next(newApps) and colors.yellow or colors.white, { all = true }, colors.green)\
      row = y + 2\
      for _, a in ipairs(APPS) do\
        if a.place then smAdd(x + left, row, right, a.name, colors.black, colors.lightBlue, { app = a.id }) row = row + 1 end\
      end\
      smAdd(x + left, row, right, \"Run...\", colors.black, colors.lightBlue, { run = true })\
    end\
    ui.fill(native, x, y + h - 1, w, 1, colors.blue)\
    smAdd(x + 1, y + h - 1, 8, \" Lock\", colors.white, colors.blue, { lock = true }, colors.yellow)\
    smAdd(x + w - 22, y + h - 1, 10, \" Log Off\", colors.white, colors.blue, { logoff = true }, colors.orange)\
    smAdd(x + w - 11, y + h - 1, 11, \" Turn Off\", colors.white, colors.blue, { turnoff = true }, colors.red)\
    if search ~= \"\" or menu == \"search\" then return { x + 2 + math.min(#search, w - 4), y + 1, colors.black } end\
  end\
\
  local function drawDialog()\
    local d = dialog\
    local need = 3\
    for _, b in ipairs(d.buttons) do need = need + #b[1] + 3 end\
    local w = math.min(W, math.max(d.w or 36, need)) -- four Turn Off buttons need 44\
    local lines = ui.wrap(d.text or \"\", w - 4)\
    local h = #lines + 5 + (d.input and 2 or 0)\
    local x, y = math.floor((W - w) / 2) + 1, math.floor((H - 1 - h) / 2) + 1\
    ui.fill(native, x, y, w, 1, colors.blue)\
    ui.text(native, x + 1, y, ui.trunc(d.title, w - 2), colors.white, colors.blue)\
    ui.fill(native, x, y + 1, w, h - 1, colors.lightGray)\
    for i, l in ipairs(lines) do ui.text(native, x + 2, y + 1 + i, l, colors.black, colors.lightGray) end\
    local cursor\
    if d.input then\
      local iy, iw = y + #lines + 3, w - 4\
      local shown = d.input:sub(-(iw - 2))\
      ui.fill(native, x + 2, iy, iw, 1, colors.white)\
      ui.text(native, x + 3, iy, shown, colors.black, colors.white)\
      cursor = { x + 3 + #shown, iy, colors.black }\
    end\
    d.rects = {}\
    local bx = x + w - 1\
    for i = #d.buttons, 1, -1 do\
      local b = d.buttons[i]\
      bx = bx - #b[1] - 3\
      d.rects[i] = ui.button(native, bx, y + h - 2, b[1], b[3] or (b[2] == colors.lightGray and colors.black or colors.white), b[2] == colors.lightGray and colors.white or b[2])\
    end\
    return cursor\
  end\
\
  local function drawBalloon()\
    local b = balloon\
    local w = 30\
    local lines = ui.wrap(b.text, w - 2)\
    while #lines > 3 do table.remove(lines) end\
    local x, y = W - w + 1, H - 2 - #lines\
    ui.fill(native, x, y, w, #lines + 2, colors.yellow)\
    ui.text(native, x + 1, y, ui.trunc(b.title, w - 4), colors.blue, colors.yellow)\
    ui.text(native, W - 1, y, \"\\215\", colors.gray, colors.yellow)\
    for i, l in ipairs(lines) do ui.text(native, x + 1, y + i, l, colors.black, colors.yellow) end\
    b.rect = { x = x, y = y, w = w, h = #lines + 2 }\
  end\
\
  local function drawLock()\
    ui.fill(native, 1, 1, W, H, colors.cyan)\
    ui.fill(native, 1, 1, W, 2, colors.blue)\
    ui.fill(native, 1, H - 1, W, 2, colors.blue)\
    local lw = ui.bigText(native, 4, 5, \"PogOS\", colors.white, colors.cyan, 2)\
    ui.text(native, 4 + lw, 5, edition, colors.orange, colors.cyan)\
    ui.text(native, 4, 10, \"This computer is locked.\", colors.white, colors.cyan)\
    ui.text(native, 4, 11, \"Only \" .. user .. \" can unlock it.\", colors.white, colors.cyan)\
    ui.text(native, 4, 13, \"Password:\", colors.white, colors.cyan)\
    ui.fill(native, 14, 13, 18, 1, colors.white)\
    local shown = (\"*\"):rep(#locked.text):sub(-17)\
    ui.text(native, 15, 13, shown, colors.black, colors.white)\
    ui.text(native, 33, 13, \"\\16\", colors.white, colors.green)\
    if locked.err then ui.text(native, 4, 15, locked.err, colors.yellow, colors.cyan) end\
    return { 15 + #shown, 13, colors.black }\
  end\
\
  local function oskKeys() -- { x, y, w, label, char | special }\
    local out, x0, y0 = {}, math.floor((W - 35) / 2) + 1, H - #OSK\
    for r, row in ipairs(OSK) do\
      local set = oskShift and row[2] or row[1]\
      for i = 1, #set do out[#out + 1] = { x0 + (i - 1) * 3, y0 + r - 1, 2, \" \" .. set:sub(i, i), set:sub(i, i) } end\
      out[#out + 1] = { x0 + 30, y0 + r - 1, 4, row[3], nil, row[4] }\
    end\
    return out\
  end\
  local function drawOsk()\
    ui.fill(native, 1, H - #OSK - 1, W, #OSK + 1, colors.gray)\
    for _, k in ipairs(oskKeys()) do\
      ui.text(native, k[1], k[2], k[4], colors.black, k[6] == \"shift\" and oskShift and colors.yellow or colors.white)\
    end\
  end\
  local function oskTap(x, y) -- true if the tap was on the keyboard panel\
    if y < H - #OSK - 1 or y > H - 1 then return false end\
    for _, k in ipairs(oskKeys()) do\
      if y == k[2] and x >= k[1] and x < k[1] + k[3] then\
        if k[5] then os.queueEvent(\"char\", k[5]) oskShift = false\
        elseif k[6] == \"shift\" then oskShift = not oskShift\
        elseif k[6] == \"space\" then os.queueEvent(\"char\", \" \")\
        else\
          local code = k[6] == \"bksp\" and keys.backspace or keys.enter\
          os.queueEvent(\"key\", code, false) os.queueEvent(\"key_up\", code)\
        end\
      end\
    end\
    return true\
  end\
\
  local function draw()\
    native.setCursorBlink(false)\
    if saver then return SAVERS[saver.kind](native, W, H, saver.st) end\
    local cursor -- { x, y, colour }, set after everything is drawn\
    if locked then cursor = drawLock()\
    else\
      drawDesktop()\
      for _, p in ipairs(procs) do if not p.bg and not p.min then drawFrame(p) end end\
      drawTaskbar()\
      if balloon then drawBalloon() end\
      if ctx then\
        local labels = {}\
        for i, it in ipairs(ctx.items) do labels[i] = it[1] end\
        ctx.rects = ui.menu(native, ctx.x, ctx.y, labels)\
      end\
      if dialog then cursor = drawDialog()\
      elseif menu then cursor = drawMenu()\
      else\
        local p = focus\
        if p and not p.min and p.win.getCursorBlink() then\
          local cx, cy = p.win.getCursorPos()\
          if cx >= 1 and cy >= 1 and cx <= p.w and cy <= p.h then cursor = { p.x + cx - 1, p.y + cy, p.win.getTextColour() } end\
        end\
      end\
    end\
    if monSide and (osk or locked) then drawOsk() end -- always there to unlock from the monitor\
    if cursor then\
      native.setCursorPos(cursor[1], cursor[2])\
      native.setTextColour(cursor[3])\
      native.setCursorBlink(true)\
    end\
  end\
\
  local function present()\
    draw()\
    native.setVisible(true)\
    native.setVisible(false)\
  end\
\
  ---------------------------------------------------------------- input\
  local function openMenu(mode) menu, search, sel, allProgs = mode or true, \"\", 1, false end\
\
  local function confirmTurnOff()\
    dialog = { title = \"Turn off computer\", text = \"What do you want the computer to do?\" .. unsavedNote(), w = 40,\
      buttons = { { \"Stand By\", colors.yellow, colors.black, \"logoff\" }, { \"Turn Off\", colors.red, nil, \"shutdown\" },\
        { \"Restart\", colors.green, nil, \"restart\" }, { \"Cancel\", colors.lightGray } } }\
  end\
\
  -- The Run box: a folder opens in My Computer, a pognet address in Explorer, anything else runs.\
  local function runLine(line)\
    line = line:match(\"^%s*(.-)%s*$\")\
    if line == \"\" then return end\
    local ext = line:match(\"%.(%w+)$\")\
    if fs.isDir(line) then launch(\"files\", line)\
    elseif line:find(\"%.pognet\") or line:match(\"^about:\") then launch(\"explorer\", line)\
    elseif fs.exists(line) and ext ~= \"lua\" then launch(ext == \"nfp\" and \"paint\" or ext == \"dfpwm\" and \"media\" or \"notepad\", line)\
    else runCommand(line) end\
  end\
\
  ---------------------------------------------------------------- desktop icons: add, remove, rename\
  local function placeIcon(key) -- the first free spot in the icon grid, saved as if dragged there\
    for x = 5, W - 7, 12 do\
      for y = 1, H - 5, 4 do\
        local used\
        for _, d in ipairs(DESK) do if d.key ~= key and math.abs(d.x - x) < 12 and math.abs(d.y - y) < 4 then used = true end end\
        if not used then moved[key] = { x, y } return end\
      end\
    end\
  end\
\
  -- what: an app id, an app's name, or a file or folder path. Returns true, or nil and why not.\
  local function addShortcut(what)\
    what = tostring(what or \"\"):match(\"^%s*(.-)%s*$\")\
    local app = APP[what] and what\
    for _, a in ipairs(APPS) do if not app and a.name:lower() == what:lower() then app = a.id end end\
    local path = not app and fs.exists(what) and \"/\" .. fs.combine(what) or nil\
    if not app and not path then return nil, \"No program, file or folder called \" .. what end\
    local key = app or path\
    for _, d in ipairs(DESK) do if d.key == key then return nil, d.label .. \" is already on the desktop\" end end\
    local std = moved._hidden[key] -- one of the standard icons: back to its place\
    if std then moved._hidden[key] = nil else moved._added[#moved._added + 1] = { key = key, app = app, path = path } end\
    loadDesk()\
    if not std then placeIcon(key) end\
    saveDesk() loadDesk() buildDesk()\
    return true\
  end\
\
  local function removeIcon(d)\
    local kept = {}\
    for _, s in ipairs(moved._added) do if s.key ~= d.key then kept[#kept + 1] = s end end\
    if #kept == #moved._added then moved._hidden[d.key] = true else moved._added, moved[d.key], moved._names[d.key] = kept, nil, nil end\
    saveDesk() loadDesk() buildDesk()\
  end\
\
  local function openIcon(d) if d.app then launch(d.app) else runLine(d.path) end end\
\
  local function iconMenu(d, x, y)\
    local items = { { \"Open\", function() openIcon(d) end },\
      { \"Rename\", function()\
        dialog = { title = \"Rename\", text = \"New name for \" .. d.label .. \":\", input = d.label,\
          buttons = { { \"OK\", colors.green, nil, function(dd)\
            moved._names[d.key] = dd.input ~= \"\" and dd.input:sub(1, 24) or nil\
            saveDesk() loadDesk() buildDesk()\
          end }, { \"Cancel\", colors.lightGray } } }\
      end } }\
    if d.key ~= \"recycle\" then items[3] = { \"Remove from desktop\", function() removeIcon(d) end } end\
    ctx = { x = x, y = y, items = items }\
  end\
\
  local function deskMenu(x, y)\
    ctx = { x = x, y = y, items = {\
      { \"Add shortcut...\", function()\
        dialog = { title = \"Add shortcut\", text = \"Type a program (Notepad, paint, ...) or a file or folder path.\", input = \"\",\
          buttons = { { \"OK\", colors.green, nil, function(dd)\
            local ok, err = addShortcut(dd.input)\
            if not ok then notify(\"Can't add shortcut\", err, \"files\") end\
          end }, { \"Cancel\", colors.lightGray } } }\
      end },\
      { \"Restore default icons\", function()\
        moved._hidden, moved._names = {}, {}\
        saveDesk() loadDesk() buildDesk()\
      end },\
      { \"Change wallpaper...\", function() launch(\"control\") end },\
    } }\
  end\
\
  local function runBox()\
    dialog = { title = \"Run\", text = \"Type the name of a program, folder or pognet address, and PogOS will open it for you.\", input = \"\",\
      buttons = { { \"OK\", colors.green, nil, function(d) runLine(d.input) end }, { \"Cancel\", colors.lightGray } } }\
  end\
\
  -- A button's [4]: a string ends the session with that result, a function runs with the dialog.\
  local function press(b)\
    local d = dialog\
    dialog = nil\
    if type(b[4]) == \"function\" then b[4](d) else result = b[4] end\
  end\
\
  -- A disc or floppy went into a drive: XP's \"What do you want PogOS to do?\"\
  local function autoplay(side)\
    if not settings.get(\"pogos.autoplay\", true) or locked or dialog then return end\
    if disk.hasAudio(side) then\
      dialog = { title = \"AutoPlay\", text = tostring(disk.getAudioTitle(side) or \"Music disc\") .. \"\\n\\nWhat do you want PogOS to do?\",\
        buttons = { { \"Play\", colors.green, nil, function() launch(\"media\", side) end }, { \"Take no action\", colors.lightGray } } }\
    elseif disk.hasData(side) then\
      local mount = disk.getMountPath(side)\
      dialog = { title = \"AutoPlay\", text = tostring(disk.getLabel(side) or \"Floppy disk\") .. \" (/\" .. mount .. \")\\n\\nWhat do you want PogOS to do?\",\
        buttons = { { \"Open folder\", colors.blue, nil, function() launch(\"files\", \"/\" .. mount) end }, { \"Take no action\", colors.lightGray } } }\
    end\
  end\
\
  local function act(a)\
    menu = false\
    if a.app then launch(a.app)\
    elseif a.cmd then runCommand(a.cmd)\
    elseif a.all then menu, allProgs = true, 1\
    elseif a.page then menu, allProgs = true, a.page\
    elseif a.back then menu, allProgs = true, false\
    elseif a.run then runBox()\
    elseif a.lock then locked = { text = \"\" }\
    elseif a.logoff then\
      dialog = { title = \"Log Off PogOS\", text = \"Are you sure you want to log off?\" .. unsavedNote(), default = 1, buttons = { { \"Log Off\", colors.orange, nil, \"logoff\" }, { \"Cancel\", colors.lightGray } } }\
      -- Fast User Switching: back to the welcome screen with this desktop still running (not on a monitor: one screen per desktop)\
      if o.switch and not monSide then dialog.default = 2 table.insert(dialog.buttons, 1, { \"Switch User\", colors.green, nil, function() menu = false o.switch() end }) end\
    elseif a.turnoff then confirmTurnOff() end\
  end\
\
  local function windowAt(x, y)\
    for i = #procs, 1, -1 do\
      local p = procs[i]\
      if not p.bg and not p.min and x >= p.x and x < p.x + p.w and y >= p.y and y <= p.y + p.h then return p end\
    end\
  end\
\
  local function forward(p, ev, btn, x, y) resume(p, table.pack(ev, btn, x - p.x + 1, y - p.y)) end\
\
  local function click(btn, x, y)\
    local now = os.clock()\
    local dbl = lastClick.x == x and lastClick.y == y and now - lastClick.t < 0.5\
    lastClick = { x = x, y = y, t = dbl and -1 or now }\
\
    if dialog then\
      for i, r in ipairs(dialog.rects or {}) do\
        if ui.hit(r, x, y) then return press(dialog.buttons[i]) end\
      end\
      return\
    end\
    if ctx then -- a click anywhere closes the menu; on an item, runs it\
      local c = ctx\
      ctx = nil\
      for i, r in ipairs(c.rects or {}) do if ui.hit(r, x, y) then return c.items[i][2]() end end\
      return\
    end\
    if monSide and y == H and (x == W - 8 or x == W - 7) then osk = not osk return end -- Kb works with the menu open\
    if menu then -- drawn over the balloon, so it gets the click first\
      if y == H and x <= 9 then menu = false return end\
      for _, it in ipairs(smItems) do\
        if ui.hit(it, x, y) then\
          if btn == 2 and it.action.app then -- right-click a program: put it on the desktop\
            menu = false\
            local ok, err = addShortcut(it.action.app)\
            return notify(ok and \"Added to the desktop\" or \"Can't add shortcut\", ok and APP[it.action.app].name or err, \"files\")\
          end\
          return act(it.action)\
        end\
      end\
      if not (x >= SM.x and x < SM.x + SM.w and y >= SM.y and y < SM.y + SM.h) then menu = false end\
      return\
    end\
    if balloon and balloon.rect and ui.hit(balloon.rect, x, y) then\
      local app = x < W - 1 and balloon.app\
      nextBalloon()\
      if app then launch(app) end\
      return\
    end\
    if y == H then\
      if x <= 9 then return openMenu() end\
      for _, r in ipairs(taskRects) do\
        if ui.hit(r, x, y) then\
          if r.p == focus and not r.p.min then minimize(r.p) else setFocus(r.p) end\
          return\
        end\
      end\
      if x >= trayX and x < trayX + 3 then launch(\"network\") end\
      return\
    end\
    local p = windowAt(x, y)\
    if p then\
      setFocus(p)\
      if y == p.y then\
        local mn, mx, cl = frameButtons(p)\
        if x == cl then close(p)\
        elseif x == mx or dbl then toggleMax(p)\
        elseif x == mn then minimize(p)\
        else drag = { p = p, mode = \"move\", ox = x - p.x, x0 = p.x, y0 = p.y } end\
      elseif x == p.x + p.w - 1 and y == p.y + p.h and not p.max then\
        drag = { p = p, mode = \"size\" }\
      else\
        capture = p\
        forward(p, \"mouse_click\", btn, x, y)\
      end\
      return\
    end\
    deskSel = nil\
    for i, d in ipairs(DESK) do\
      if (x >= d.x and x < d.x + 4 and y >= d.y and y <= d.y + 1) or (y == d.y + 2 and x >= d.lx and x < d.lx + d.lw) then\
        deskSel = i\
        if btn == 2 then return iconMenu(d, x, y) end\
        if dbl then openIcon(d) else deskDrag = { i = i, ox = x - d.x, oy = y - d.y } end\
      end\
    end\
    if btn == 2 and not deskSel then deskMenu(x, y) end\
  end\
\
  local function key(k)\
    if dialog then\
      if k == keys.escape then dialog = nil\
      elseif dialog.input and k == keys.backspace then dialog.input = dialog.input:sub(1, -2)\
      elseif k == keys.enter then -- a typed answer, the default button, or the only one\
        local i = dialog.input and 1 or dialog.default or #dialog.buttons == 1 and 1\
        if i then press(dialog.buttons[i]) end\
      end\
      return true\
    end\
    local ctrl = held[keys.leftCtrl] or held[keys.rightCtrl]\
    if ctrl and k == keys.delete and (held[keys.leftAlt] or held[keys.rightAlt] or held[keys.leftShift] or held[keys.rightShift]) then\
      menu = false launch(\"taskmgr\") return true -- Ctrl+Shift+Del: the OS often eats Ctrl+Alt+Del, and CC has no Esc (it closes the GUI)\
    end\
    if held[keys.leftAlt] or held[keys.rightAlt] then\
      if k == keys.f4 then if focus then close(focus) end return true end\
      if focus and (k == keys.left or k == keys.right or k == keys.up) then snap(focus, k == keys.left and \"left\" or k == keys.right and \"right\" or \"max\") return true end\
      if focus and k == keys.down then if focus.max then unsnap(focus) else minimize(focus) end return true end\
      if k == keys.space then if menu then menu = false else openMenu(\"search\") end return true end\
      if k == keys.tab then\
        for i = 1, #procs do\
          local p = procs[i]\
          if not p.bg and p ~= focus then setFocus(p) break end\
        end\
        return true\
      end\
    end\
    if not menu then return false end\
    if k == keys.escape then menu = false\
    elseif k == keys.backspace then search, sel = search:sub(1, -2), 1\
    elseif k == keys.up then sel = math.max(1, sel - 1)\
    elseif k == keys.down then sel = sel + 1\
    elseif k == keys.enter and search ~= \"\" then\
      local r = searchResults()\
      act(r[math.min(sel, #r)].action)\
    end\
    return true\
  end\
\
  local INPUT = { mouse_click = true, mouse_drag = true, mouse_up = true, mouse_scroll = true, key = true, key_up = true, char = true, paste = true }\
\
  -- Typing at the lock screen. Apps get no input until it opens.\
  local function unlockInput(e, a, x, y)\
    if e == \"mouse_click\" and x == 33 and y == 13 then e, a = \"key\", keys.enter end -- the green arrow\
    if e == \"char\" and (held[keys.leftAlt] or held[keys.rightAlt]) then return end -- the l of Alt+L\
    if e == \"char\" or e == \"paste\" then locked.text = locked.text .. a\
    elseif e == \"key\" and a == keys.backspace then locked.text = locked.text:sub(1, -2)\
    elseif e == \"key\" and a == keys.enter then\
      local u = settings.get(\"pogos.users\", {})[user]\
      if not u or u.hash == nil or u.hash == o.hash(user, locked.text) then locked = nil\
      else locked = { text = \"\", err = \"Wrong password. Try again.\" } end\
    end\
  end\
\
  local function relayout()\
    attach()\
    W, H = real.getSize()\
    native.reposition(1, 1, W, H, real)\
    for _, p in ipairs(procs) do if p.snap then snap(p, p.snap) end end\
    buildDesk()\
    dirty = true\
  end\
\
  local function handle(ev)\
    local e = ev[1]\
    if e == \"monitor_touch\" and ev[2] == monSide then -- a touch is one left click\
      handle(table.pack(\"mouse_click\", 1, ev[3], ev[4]))\
      return handle(table.pack(\"mouse_up\", 1, ev[3], ev[4]))\
    end\
    if e == \"monitor_resize\" and ev[2] == monSide or e == \"pogos_settings\" or e == \"peripheral\" or e == \"peripheral_detach\" then\
      local want = settings.get(\"pogos.display\", \"computer\")\
      if e == \"pogos_settings\" then -- PogApps installs/removes say so this way\
        local before = {}\
        for _, a in ipairs(APPS) do before[a.id] = true end\
        userApps(APPS, APP)\
        for _, a in ipairs(APPS) do\
          if not before[a.id] then newApps[a.id] = true notify(\"New program installed\", a.name .. \" is in All Programs. Click to open it.\", a.id) end\
        end\
      end\
      if e == \"pogos_settings\" or ev[2] == want or ev[2] == monSide then relayout() end\
    end\
    if e ~= \"timer\" and e ~= \"pog_message\" and e ~= \"modem_message\" then dirty = true end\
    if e == \"mouse_click\" and monSide and (osk or locked) and not saver and oskTap(ev[3], ev[4]) then lastInput = os.clock() return end\
    if INPUT[e] then\
      if e == \"key\" then held[ev[2]] = true end\
      if e == \"key_up\" then held[ev[2]] = nil end\
      lastInput = os.clock()\
      if saver then\
        saver = nil\
        if settings.get(\"pogos.saverLock\", false) then locked = { text = \"\" } end\
        return\
      end\
      if locked then return unlockInput(e, ev[2], ev[3], ev[4]) end\
      if e == \"key\" and ev[2] == keys.l and (held[keys.leftAlt] or held[keys.rightAlt]) then locked = { text = \"\" } return end\
    end\
    if e == \"mouse_click\" then\
      click(ev[2], ev[3], ev[4])\
    elseif e == \"mouse_drag\" then\
      if drag then\
        local p, x, y = drag.p, ev[3], ev[4]\
        if drag.mode == \"move\" then\
          if p.max then -- pulling a snapped window loose: back to its own size, still under the pointer\
            unsnap(p)\
            drag.ox, drag.x0, drag.y0 = math.min(drag.ox, p.w - 5), p.x, p.y\
          end\
          drag.mx = x\
          p.x, p.y = math.max(2 - p.w, math.min(W - 1, x - drag.ox)), math.max(1, math.min(H - 2, y))\
          p.win.reposition(p.x, p.y + 1)\
        else\
          p.w, p.h = math.max(14, math.min(W - p.x + 1, x - p.x + 1)), math.max(3, math.min(H - 1 - p.y, y - p.y))\
          resized(p)\
        end\
      elseif capture then forward(capture, \"mouse_drag\", ev[2], ev[3], ev[4])\
      elseif deskDrag then deskDrag.mx, deskDrag.my = ev[3], ev[4] end\
    elseif e == \"mouse_up\" then\
      if drag and drag.mode == \"move\" and (drag.mx == 1 or drag.mx == W) then\
        drag.p.x, drag.p.y = drag.x0, drag.y0 -- restoring later puts it back where the drag began\
        snap(drag.p, drag.mx == 1 and \"left\" or \"right\") end\
      drag = nil\
      if deskDrag and deskDrag.mx then\
        local d = DESK[deskDrag.i]\
        d.x, d.y, d.corner = deskDrag.mx - deskDrag.ox, deskDrag.my - deskDrag.oy, nil\
        buildDesk()\
        moved[d.key] = { d.x, d.y }\
        saveDesk()\
      end\
      deskDrag = nil\
      if capture then forward(capture, \"mouse_up\", ev[2], ev[3], ev[4]) capture = nil end\
    elseif e == \"mouse_scroll\" then\
      local p = not menu and not dialog and windowAt(ev[3], ev[4])\
      if p and ev[4] > p.y then forward(p, \"mouse_scroll\", ev[2], ev[3], ev[4]) end\
    elseif e == \"key\" or e == \"key_up\" or e == \"char\" or e == \"paste\" or e == \"terminate\" then\
      if e == \"key\" and key(ev[2]) then return end\
      if dialog and dialog.input and (e == \"char\" or e == \"paste\") then dialog.input = dialog.input .. ev[2] return end\
      if menu and (e == \"char\" or e == \"paste\") then\
        search, sel = search .. ev[2], 1\
        return\
      end\
      if dialog or menu then return end\
      if focus and not focus.min then resume(focus, ev) end\
    elseif e == \"term_resize\" then\
      if not monSide then relayout() end\
    else\
      if e == \"disk\" then autoplay(ev[2]) end\
      if e == \"file_transfer\" then\
        if focus and focus.app == \"terminal\" then resume(focus, ev) return end -- CraftOS's import program wants it\
        -- Files dropped on the window go to My Documents; a name already there gets a number.\
        local names = {}\
        for _, file in ipairs(ev[2].getFiles()) do\
          local name = fs.getName(file.getName())\
          local path, n = home .. \"/Documents/\" .. name, 1\
          while fs.exists(path) do n = n + 1 path = home .. \"/Documents/\" .. name .. \".\" .. n end\
          local h = fs.open(path, \"wb\")\
          if h then\
            local ok = pcall(function() while true do local c = file.read(8192) if not c then break end h.write(c) end end)\
            h.close()\
            if ok then names[#names + 1] = fs.getName(path) end\
          end\
          file.close()\
        end\
        notify(#names > 0 and \"Saved to My Documents\" or \"Upload failed\", #names > 0 and table.concat(names, \", \") or \"No space left on this computer\", \"documents\")\
        return\
      end\
      if e == \"timer\" and ev[2] == o.clock then\
        o.clock = os.startTimer(1)\
        if os.date(\"%H:%M\") ~= o.shown then o.shown, dirty = os.date(\"%H:%M\"), true end\
        if pogos.net.status ~= o.netShown then o.netShown, dirty = pogos.net.status, true end\
        local kind = settings.get(\"pogos.saver\", \"none\")\
        if not saver and not locked and SAVERS[kind] and os.clock() - lastInput >= settings.get(\"pogos.saverDelay\", 5) * 60 then\
          saver = { kind = kind, st = {}, timer = os.startTimer(0.2) }\
        end\
      end\
      if saver and e == \"timer\" and ev[2] == saver.timer then saver.timer, dirty = os.startTimer(0.2), true end\
      if balloon and os.clock() > balloon.shown + (waiting[1] and 3 or 8) then nextBalloon() end\
      local list = {}\
      for i, p in ipairs(procs) do list[i] = p end\
      for _, p in ipairs(list) do resume(p, ev) end\
    end\
  end\
\
  ---------------------------------------------------------------- pogos API for apps\
  pogos = {\
    version = \"1.0\", edition = edition, user = user, home = home, ui = ui, apps = APPS,\
    hash = o.hash,\
    run = function(id, ...) local p = launch(id, ...) return p and p.id end,\
    exec = runCommand,\
    notify = notify,\
    setTitle = function(t) if current then current.title = t end end,\
    setUnsaved = function(on) if current then current.unsaved = on end end,\
    settingsChanged = function() os.queueEvent(\"pogos_settings\") end,\
    lock = function() locked = { text = \"\" } dirty = true end,\
    -- Task Manager: { id, title, bg, min, app } for each process, oldest first; end or show one.\
    tasks = function()\
      local out = {}\
      for _, p in ipairs(procs) do out[#out + 1] = { id = p.id, title = p.title, bg = p.bg, min = p.min, app = p.app, focus = p == focus } end\
      table.sort(out, function(a, b) return a.id < b.id end)\
      return out\
    end,\
    addShortcut = addShortcut, -- (app id, name or path): true, or nil and why not\
    endTask = function(id) local p = byId(id) if p and not p.bg then remove(p) return true end return false end,\
    switchTo = function(id) local p = byId(id) if p and not p.bg then setFocus(p) dirty = true return true end return false end,\
    safe = o.safe,\
  }\
  pogos.net = o.net or makeNet(notify) -- o.net: boot's, shared by every logged-on desktop\
  _G.pogos = pogos\
  if not o.shell.path():find(\"/pogos/bin\", 1, true) then o.shell.setPath(o.shell.path() .. \":/pogos/bin\") end\
\
  buildDesk()\
  if o.safe and not o.network then pogos.net.status = \"off in Safe Mode\"\
  elseif not o.net then spawn({ title = \"pognet\", bg = true }, pogos.net.run) end\
  if not o.safe then spawn({ title = \"update\", bg = true }, require(\"pogos.update\").background, notify) end\
  if not o.safe then spawn({ title = \"backup\", bg = true }, require(\"pogos.backup\").background, notify) end\
  o.clock = os.startTimer(1)\
  if o.safe then notify(\"Safe Mode\", \"PogOS is running in Safe Mode. Autostart programs were skipped.\", \"control\")\
  else for _, id in ipairs(settings.get(\"pogos.autostart\", {})) do launch(id) end end\
  if edition == \"server\" and settings.get(\"pogos.web\") and not (o.safe and not o.network) then notify(\"Web server running\", \"Serving /srv/www to pognet.\", \"server\") end\
\
  while not result do\
    -- Redraw once the events already queued are handled (they come before this one).\
    if dirty and not redrawQueued then os.queueEvent(\"pogos_redraw\") redrawQueued = true end\
    local ev = table.pack(os.pullEventRaw())\
    if ev[1] == \"pogos_redraw\" then\
      redrawQueued = false\
      if dirty then dirty = false present() end\
    elseif not (monSide and ev[1]:match(\"^mouse_\")) then handle(ev) end -- on a monitor, the computer's screen only says where PogOS went\
  end\
  _G.pogos = nil\
  real.setCursorBlink(false)\
  return result\
end\
\
return { run = run, apps = apps, userApps = userApps }\
",
["pog/page.lua"] = "-- pognet pages: addresses and layout.\
-- Page markup, by line: # Heading   ## Subheading   --- (a divider)   * item (or - item)   > shaded box\
--   | a | table | row |  (a |---|---| line under the first row makes it the header)\
-- Inside a line: [label](address) a link, [!label](address) a button, ~text~ dim text.\
-- A link address is either full (\"www.robf.pognet/about\") or a path on the same host (\"/about\").\
-- [?label](/find.lua?q=) is an input link: the browser asks for text and appends it, encoded, to the address\
-- ([!?label] the same as a button).\
-- [label](pay:shop.robf.pognet/5/memo) is a payment link: the browser offers to pay 5 to that name.\
-- A one-word host (\"search\") is an alias the registry maps to a full address: see page.alias.\
local net = require(\"pog.net\")\
local page = {}\
\
-- \"www.robf.pognet/about\" -> \"www.robf.pognet\", \"/about\". nil if the host isn't a valid name.\
function page.split(address)\
  local host, path = tostring(address):match(\"^([^/]+)(.*)$\")\
  if not net.split(host) then return nil end\
  return host, path == \"\" and \"/\" or path\
end\
\
function page.resolve(host, target) return target:sub(1, 1) == \"/\" and host .. target or target end\
\
-- Wrap text to width w. Returns lines and links:\
--   lines: { kind, heading, alt, cells = { { char, linkId, \"dim\" or nil } } }. kind is h1 h2 rule item quote head row,\
--     or nil for plain text; heading is true for h1 and h2; alt marks every other table row.\
--   links: { [linkId] = { target, line = first line it shows on, input, button } }\
function page.layout(text, w)\
  local lines, links = {}, {}\
  local function add(cells, s, id, dim)\
    for c in s:gmatch(\".\") do cells[#cells + 1] = { c, id, dim } end\
  end\
  local function inline(src) -- links and ~dim~ -> cells\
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
  local function emit(kind, cells, indent, alt) -- wrapped lines go on indented by indent\
    local i = 1\
    repeat\
      local j = math.min(#cells, i + w - 1 - (i > 1 and indent or 0))\
      if j < #cells then for k = j, i + 1, -1 do if cells[k][1] == \" \" then j = k break end end end -- break at a space\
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
  local rows = {} -- the table being read: rows of cells, laid out when it ends\
  local function flush()\
    if #rows == 0 then return end\
    local widths, total = {}, -1\
    for _, r in ipairs(rows) do for c, cells in ipairs(r) do widths[c] = math.max(widths[c] or 0, #cells) end end\
    for _, n in ipairs(widths) do total = total + n + 1 end\
    while total > w do -- too wide: narrow the widest column (cut cells end early)\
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
    if row and row:find(\"-\", 1, true) and row:match(\"^[%s|:%-]+$\") then -- |---|---| under a row makes it the header\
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
  for _, l in ipairs(links) do l.line = l.line or #lines end -- cut off a narrow table: still somewhere to scroll to\
  return lines, links\
end\
\
-- \"pay:shop.robf.pognet/5/buy 1\" -> \"shop.robf.pognet\", 5, \"buy 1\". nil if not a payment link.\
function page.pay(target)\
  local to, amount, memo = tostring(target):match(\"^pay:([^/]+)/(%d+)/?(.*)$\")\
  if to and net.split(to) then return to, tonumber(amount), memo end\
end\
\
-- Query strings: page.encode(\"a b&c\") -> \"a+b%26c\"; page.query(\"t=3&say=a+b\") -> { t = \"3\", say = \"a b\" }.\
function page.encode(s)\
  return (tostring(s):gsub(\"[^%w%-_%.~ ]\", function(c) return (\"%%%02X\"):format(c:byte()) end):gsub(\" \", \"+\"))\
end\
\
function page.query(qs)\
  local q = {}\
  for k, v in tostring(qs or \"\"):gmatch(\"([^&=]+)=?([^&]*)\") do\
    local function dec(x) return (x:gsub(\"+\", \" \"):gsub(\"%%(%x%x)\", function(h) return string.char(tonumber(h, 16)) end)) end\
    q[dec(k)] = dec(v)\
  end\
  return q\
end\
\
-- \"search/find?q=x\" -> \"search.dc.pognet/find?q=x\" when the registry has the alias \"search\"; else nil.\
-- Answers are remembered for as long as the program runs.\
local aliases = {}\
function page.alias(s, address)\
  local host, path = page.split(address)\
  if not host or host:find(\".\", 1, true) then return nil end\
  if aliases[host] == nil then\
    local r = require(\"pog.rpc\").call(s, net.service(\"registry\"), { op = \"alias\", name = host }, 3)\
    if not r then return nil end -- registry down: ask again next time\
    aliases[host] = r.to or false\
  end\
  return aliases[host] and aliases[host] .. (path == \"/\" and \"\" or path) or nil\
end\
\
return page\
",
["pog/rpc.lua"] = "-- Request/reply over a pognet session.\
--   local r, err = rpc.call(s, \"bank.dc.pognet\", { op = \"balance\" })   -- r = reply table, or nil + reason\
--   rpc.serve(s, { balance = function(src, req) return { balance = 5 } end }, other)\
-- While call waits, other messages to this computer are dropped: use it in tools, not in servers' main loops.\
local rpc = {}\
local n = 0\
\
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
\
-- Answer { op, id } requests with handlers[op](src, req) -> reply table (errors become { err }).\
-- Anything else goes to other(src, data, kind) if given.\
function rpc.serve(s, handlers, other)\
  while true do\
    local src, data, kind = s:receive()\
    if src and kind == \"data\" and type(data) == \"table\" and type(data.op) == \"string\" and data.id ~= nil then\
      local h = handlers[data.op]\
      local ok, r = false, \"unknown op \" .. data.op\
      if h then ok, r = pcall(h, src, data) end\
      r = ok and (r or {}) or { err = (tostring(r):gsub(\"^[^:]+:%d+: \", \"\")) } -- handlers error(\"reason\") for the caller\
      r.re = data.id\
      s:send(src, r)\
    elseif src and other then\
      other(src, data, kind)\
    end\
  end\
end\
\
return rpc\
",
["pog/sha256.lua"] = "-- SHA-256 and HMAC-SHA256 in plain CC Lua (bit32). Outputs are lowercase hex.\
local band, bxor, bnot, rshift, rrotate = bit32.band, bit32.bxor, bit32.bnot, bit32.rshift, bit32.rrotate\
local M = 2 ^ 32\
\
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
\
local function raw(msg)\
  local H = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }\
  local bits, len = #msg * 8, {}\
  for i = 8, 1, -1 do len[i] = string.char(bits % 256) bits = math.floor(bits / 256) end\
  msg = msg .. \"\\128\" .. (\"\\0\"):rep((55 - #msg) % 64) .. table.concat(len)\
\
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
\
  local out = {}\
  for i = 1, 8 do\
    local v = H[i]\
    out[i] = string.char(rshift(v, 24), band(rshift(v, 16), 255), band(rshift(v, 8), 255), band(v, 255))\
  end\
  return table.concat(out)\
end\
\
local function hex(s) return (s:gsub(\".\", function(c) return (\"%02x\"):format(c:byte()) end)) end\
\
local function xorPad(key, byte) return (key:gsub(\".\", function(c) return string.char(bxor(c:byte(), byte)) end)) end\
\
local function hmac(key, msg)\
  if #key > 64 then key = raw(key) end\
  key = key .. (\"\\0\"):rep(64 - #key)\
  return hex(raw(xorPad(key, 0x5c) .. raw(xorPad(key, 0x36) .. msg)))\
end\
\
return { digest = function(msg) return hex(raw(msg)) end, hmac = hmac }\
",
["pogos/bin/pogbank.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogbank: your bank account at bank.dc.pognet.\
--   pogbank                        balance\
--   pogbank pay <to> <amount> [memo]\
--   pogbank history\
--   pogbank withdraw <amount>      get a code; type it at the bank kiosk to collect items\
--   pogbank bill                   what you owe your ISP (pay it with: pogbank pay <isp> <amount>)\
local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local s = assert(require(\"pog.client\").connect())\
local BANK = net.service(\"bank\")\
local cmd, a, b = ...\
\
local function call(req, dst)\
  local r, err = rpc.call(s, dst or BANK, req)\
  if not r then print(\"failed: \" .. err) end\
  return r\
end\
\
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
["pogos/bin/pogbench.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogbench [name] [bytes]: speed check. Times encryption on this computer, then 5 pings of `bytes`\
-- (default 1024) to name (default your ISP).\
local net = require(\"pog.net\")\
local s = assert(require(\"pog.client\").connect())\
local dst, size = ...\
dst, size = dst or s.isp, tonumber(size) or 1024\
local payload = (\"x\"):rep(size)\
\
local t0, key = os.epoch(\"utc\"), (\"0\"):rep(64)\
net.verify(key, net.packet(key, \"data\", \"a\", \"b\", payload), 0)\
print((\"encrypt+check %d bytes here: %d ms (every hop pays this)\"):format(size, os.epoch(\"utc\") - t0))\
\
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
  sleep(0.25) -- stay under the basic plan's 5 packets/s\
end\
if got > 0 then\
  local avg = total / got\
  print((\"%s: %d/5 replies, avg %d ms, about %.1f KB/s\"):format(dst, got, avg, avg > 0 and size * 2 / avg or 0))\
end\
",
["pogos/bin/pogchat.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogchat: talk in a PogChat room (chat.dc.pognet) with everyone on pognet.\
--   pogchat [room]    default room: lobby. Type and press enter to talk; /quit to leave.\
local net = require(\"pog.net\")\
local CHAT = net.service(\"chat\")\
local s = assert(require(\"pog.client\").connect())\
local room = (... or \"lobby\"):lower()\
local w, h = term.getSize()\
local lines, input = {}, \"\"\
\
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
\
local function receiver()\
  local joinAt, joined = 0, false\
  while true do\
    if os.clock() >= joinAt then s:send(CHAT, { chat = \"join\", room = room, quiet = joined }) joinAt = os.clock() + 60 end -- stay a member\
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
\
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
\
parallel.waitForAny(receiver, typing)\
s:send(CHAT, { chat = \"leave\", room = room })\
term.clear()\
term.setCursorPos(1, 1)\
",
["pogos/bin/pogfiles.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogfiles: cloud storage at files.dc.pognet. Files are encrypted here first with your pog.e2e key:\
-- the DC can't read them, and if you lose that key nobody can.\
--   pogfiles                    list\
--   pogfiles put <file> [name]\
--   pogfiles get <name> [file]\
--   pogfiles rm <name>\
--   pogfiles plans              storage plans; pogfiles buy <plan> pays for one from your bank\
local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local box = require(\"pog.box\")\
local sha = require(\"pog.sha256\")\
local s = assert(require(\"pog.client\").connect())\
local FILES, MAX = net.service(\"files\"), 8 * 1024\
local key = sha.hmac(require(\"pog.e2e\").key(true), \"files\")\
local cmd, a, b = ...\
\
local function call(req)\
  local r, err = rpc.call(s, FILES, req, 10)\
  if not r then print(\"failed: \" .. err) end\
  return r\
end\
\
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
["pogos/bin/pogget.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogget: apps from PogApps (apps.dc.pognet), and updates for everything installed, pognet included.\
--   pogget                         list the apps (pogget list <word> to filter)\
--   pogget info <app>\
--   pogget install <app>           goes in /apps/<app>; after a reboot, run it by name\
--   pogget remove <app>\
--   pogget update                  update every installed app and pognet itself (runs at boot too:\
--                                  `set pog.autoupdate off` to stop)\
--   pogget publish <app> <folder> [description]   upload a folder as an app; it needs <folder>/<app>.lua\
--   pogget unpublish <app>\
-- Apps are other players' programs: they can do anything your computer can. Install from people you trust.\
local net = require(\"pog.net\")\
local sha = require(\"pog.sha256\")\
local rpc = require(\"pog.rpc\")\
local db = require(\"pog.db\")\
local INST, APPS = \"/pog/installed.db\", net.service(\"apps\")\
local cmd, a, b = ...\
\
local function official(name) return name == \"pognet\" or name:sub(1, 7) == \"pognet-\" end\
-- pognet's own files go where the installer put them; nothing else may be touched\
local function systemPath(p)\
  return p:match(\"^pog/[%w_]+%.lua$\") or p:match(\"^pog[%w_]*%.lua$\") or p:match(\"^examples/[%w_]+%.lua$\")\
end\
local function where(name, p) return official(name) and p or fs.combine(\"apps/\" .. name, p) end\
local function read(p) local f = fs.open(p, \"r\") if not f then return nil end local d = f.readAll() f.close() return d end\
local function write(p, d) local f = assert(fs.open(p, \"w\")) f.write(d) f.close() end\
\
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
\
local s = assert(require(\"pog.client\").connect())\
local installed = db.load(INST)\
\
-- Bring app `name` up to the store's version. Returns files changed, version; or nil, reason.\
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
    for _, p in ipairs(need) do write(where(name, p) .. \".new\", r.files[p]) end -- every file arrived: swap them in\
    for _, p in ipairs(need) do fs.delete(where(name, p)) fs.move(where(name, p) .. \".new\", where(name, p)) end\
  end\
  local list = {}\
  for p in pairs(m.files) do list[#list + 1] = p end\
  for _, p in ipairs(installed[name] and installed[name].files or {}) do\
    if not m.files[p] then fs.delete(where(name, p)) end -- dropped from the app\
  end\
  installed[name] = { version = m.version, files = list }\
  db.save(INST, installed)\
  return #need, m.version\
end\
\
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
    if official(name) and fs.exists(\"/pogos\") then n, v = nil, \"PogOS Update looks after this one\" -- its signed updates own /pog\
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
["pogos/bin/pogmail.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogmail: your mail. End-to-end encrypted when you and the recipient have run pogreg.\
--   pogmail                       list mail at every server you have addresses on\
--   pogmail read <n>              n as listed: 3, or 3@oakmail for mail kept at oakmail's server\
--   pogmail send <to> [subject]   then type the message; a line with just \".\" ends it\
--   pogmail del <n>\
--   pogmail addrs                 your addresses\
--   pogmail add <name@domain>     get an address (pogweb <domain> shows the price) / pogmail drop <name@domain>\
--   pogmail from <address>        send from it; pogmail from me = your account's own address (alice.pognet)\
-- To: an account's own address (alice.pognet) or a registered one (rob@oakmail).\
local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local e2e = require(\"pog.e2e\")\
local page = require(\"pog.page\")\
local s = assert(require(\"pog.client\").connect())\
local HOME, ME = net.service(\"mail\"), net.account(s.name)\
local ADDRS = settings.get(\"pog.mail.addrs\", {}) -- registered addresses: their servers get listed too\
local cmd, a = ...\
\
local function domain(addr) return tostring(addr):match(\"^[^@]+@(.+)$\") end\
local function server(addr) local d = domain(addr) if d then return page.alias(s, d) end return HOME end\
local function call(dst, req)\
  if not dst then return print(\"failed: no such mail domain\") end\
  local r, err = rpc.call(s, dst, req)\
  if not r then print(\"failed: \" .. err) end\
  return r\
end\
-- home first, then one per other server: { server, id suffix }\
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
local function at(n) -- \"3@oakmail\" -> its server, 3\
  local mid, d = tostring(n):match(\"^(%d+)@?(.*)$\")\
  return d == \"\" and HOME or d and page.alias(s, d), tonumber(mid)\
end\
\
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
    local by = m.acct or m.from -- the account behind the address, as its server says\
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
["pogos/bin/pogping.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogping <name>: round-trip time to a pognet host (or the ISP itself, e.g. pogping pognet).\
local dst = ...\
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
["pogos/bin/pogreg.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogreg: register this account with the key registry, for end-to-end encrypted mail and files.\
--   pogreg               register (or re-register) this account's key\
--   pogreg check <name>  is that account registered?\
--   pogreg isps          list registered ISPs\
--   pogreg alias <name> <address>   a short name: `pogreg alias cakes www.robf.pognet`, then browse to \"cakes\"\
--   pogreg unalias <name> / pogreg aliases\
-- Your key is the setting pog.e2e. Other computers on your account need the same: `set pog.e2e <key>`.\
local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local s = assert(require(\"pog.client\").connect())\
local cmd, a, b = ...\
local REG = net.service(\"registry\")\
\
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
["pogos/bin/pogserve.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogserve [dir]: serve pages to pognet from dir (default /srv/www, same as PogOS).\
-- \"/\" and folders serve index.txt (or index.lua); \"/about.txt\" serves about.txt.\
-- .lua pages are dynamic: the file runs and returns the page text. It sees `query` (the ?a=1&b=2 part as a\
-- table), `src` (the visitor's pognet name, checked by the ISPs) and `page` (pog.page). See examples/forum.lua.\
-- Put `shell.run(\"pogserve\")` in startup.lua so the site comes back after a reboot.\
-- Wire format matches PogOS netd: { pogweb = \"get\", path } -> { pogweb = \"page\", path, status, body }.\
local page = require(\"pog.page\")\
local dir = fs.combine(... or \"srv/www\", \"\")\
local MAX = 16 * 1024 -- bytes; every hop encrypts and signs the whole page, so big pages are slow\
\
local s = assert(require(\"pog.client\").connect())\
if not fs.exists(fs.combine(dir, \"index.txt\")) and not fs.exists(fs.combine(dir, \"index.lua\")) then\
  print(\"warning: no /\" .. fs.combine(dir, \"index.txt\"))\
end\
print(\"serving /\" .. dir .. \" as \" .. s.name)\
\
local function run(file, src, qs)\
  local env = setmetatable({ query = page.query(qs), src = src, page = page }, { __index = _ENV })\
  local f, err = loadfile(file, \"t\", env)\
  local ok, body = false, err\
  if f then ok, body = pcall(f) end\
  if ok and type(body) == \"string\" then return 200, body end\
  print(\"page error in /\" .. file .. \": \" .. tostring(body))\
  return 500, \"Page error.\" -- details stay on the server's screen\
end\
\
while true do\
  local src, req = s:receive()\
  if src and type(req) == \"table\" and req.pogweb == \"get\" then\
    local path, qs = tostring(req.path or \"\"):match(\"^([^?]*)%??(.*)$\")\
    local file = fs.combine(dir, path)\
    local reply = { pogweb = \"page\", path = req.path, status = 200 }\
    if file ~= dir and file:sub(1, #dir + 1) ~= dir .. \"/\" then -- \"../\" tried to leave dir\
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
["pogos/bin/pogsetup.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogsetup: save this computer's ISP login. Only a hash of the password is stored.\
local net = require(\"pog.net\")\
\
local function ask(q, default)\
  write(q .. (default and \" [\" .. default .. \"]\" or \"\") .. \": \")\
  local a = read()\
  return a ~= \"\" and a or default\
end\
\
local isp = ask(\"ISP\", settings.get(\"pog.isp\", \"pognet\"))\
local user = ask(\"Customer name\", settings.get(\"pog.user\"))\
write(\"Password: \")\
local password = read(\"*\")\
local host = ask(\"Host name for this computer (blank = none)\", \"\")\
assert(net.label(isp) and net.label(user) and (host == \"\" or net.label(host)),\
  \"names: lowercase letters, digits or -, max 16\")\
\
settings.set(\"pog.isp\", isp)\
settings.set(\"pog.user\", user)\
settings.set(\"pog.host\", host)\
settings.set(\"pog.key\", net.userKey(user, password))\
settings.save()\
print(\"This computer is \" .. net.name(host, user, isp))\
",
["pogos/bin/pogshop.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogshop: sell items from a chest over pognet. Buyers pay through bank.dc.pognet with a link on the shop page,\
-- get a pickup code on the page, and type it at this computer to receive the items.\
--   pogshop                                   run: shop page at this computer's name + pickup kiosk on its screen\
--   pogshop price <item> <price> [label]      e.g. pogshop price minecraft:diamond 3 Diamond (price 0 = stop selling)\
-- Chests on the shop's cable, by peripheral name:\
--   set pog.shop.stock minecraft:chest_0    set pog.shop.pickup minecraft:chest_1\
local net = require(\"pog.net\")\
local db = require(\"pog.db\")\
local DB = \"/pog/shop.db\"\
\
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
\
local STOCK, PICKUP = settings.get(\"pog.shop.stock\"), settings.get(\"pog.shop.pickup\")\
assert(STOCK and PICKUP, \"set pog.shop.stock and pog.shop.pickup to the chests' peripheral names\")\
local s = assert(require(\"pog.client\").connect())\
local BANK = net.service(\"bank\")\
print(\"shop up at \" .. s.name)\
\
local function shop(f) return db.update(DB, function(t) t.items, t.orders, t.seen = t.items or {}, t.orders or {}, t.seen or {} return f(t) end) end\
local function label(t, name) return t.items[name] and t.items[name].label ~= \"\" and t.items[name].label or name end\
\
local function inStock()\
  local n = {}\
  for _, it in pairs(peripheral.wrap(STOCK).list()) do n[it.name] = (n[it.name] or 0) + it.count end\
  return n\
end\
\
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
\
-- The bank told us someone paid: turn it into an order, or send the money back.\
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
\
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
\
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
\
parallel.waitForAny(server, kiosk)\
",
["pogos/bin/pogsite.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogsite: host your site on the datacenter (sites.dc.pognet), so it's up even when your computer isn't.\
--   pogsite push [folder]   upload the folder (default /srv/www) and remove hosted pages that aren't in it\
--   pogsite                 list your hosted pages\
--   pogsite rm <page>\
-- Your site: sites.dc.pognet/<you>.pognet. Give it a short name: pogreg alias <name> sites.dc.pognet/<you>.pognet\
local net = require(\"pog.net\")\
local rpc = require(\"pog.rpc\")\
local SITES = net.service(\"sites\")\
local s = assert(require(\"pog.client\").connect())\
local cmd, a = ...\
local home = SITES .. \"/\" .. net.account(s.name)\
\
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
["pogos/bin/pogweb.lua"] = "package.path = \"/?.lua;\" .. package.path -- pogweb [address]: browse pognet pages.\
-- g go to address, alias (e.g. search) or words to search PogSearch, b back, r reload, q quit, arrows/wheel scroll, tab + enter or click to follow links.\
-- Input links ask for text first. Payment links ask before paying through bank.dc.pognet.\
local page = require(\"pog.page\")\
local s = assert(require(\"pog.client\").connect())\
local w, h = term.getSize()\
local addr, back, goHistory = nil, {}, {}\
local lines, links, scroll, sel = {}, {}, 0, nil\
\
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
\
local function bar(row, text)\
  term.setCursorPos(1, row)\
  term.setBackgroundColour(colours.grey)\
  term.setTextColour(colours.white)\
  term.clearLine()\
  term.write(text:sub(1, w))\
  term.setBackgroundColour(colours.black)\
end\
\
local function show(text)\
  lines, links = page.layout(text, w)\
  scroll, sel = 0, nil\
end\
\
local function open(address, remember)\
  if remember and addr then back[#back + 1] = addr end\
  bar(1, \" loading \" .. address .. \" ...\")\
  local host = page.split(address)\
  local real = host and (host:find(\".\", 1, true) and address or page.alias(s, address)) -- \"search\" -> search.dc.pognet\
  if not real then -- not an address or an alias: search for it\
    address = require(\"pog.net\").service(\"search\") .. \"/find?q=\" .. page.encode(address)\
    real = address\
  end\
  addr = address\
  show(fetch(real))\
end\
\
local function clamp(v) return math.max(0, math.min(v, #lines - (h - 2))) end\
\
-- Colours by line kind (blit hex): text and background. Light page, blue headings, grey boxes.\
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
      bg[#bg + 1] = id == sel and id and \"4\" or id and links[id].button and \"d\" or look[2] -- picked yellow, buttons green\
    end\
    local pad = w - #text\
    term.setCursorPos(1, row + 1)\
    term.blit(table.concat(text) .. (\" \"):rep(pad), table.concat(fg) .. look[1]:rep(pad), table.concat(bg) .. look[2]:rep(pad))\
  end\
  bar(h, \" g go  b back  r reload  tab/enter link  q quit\")\
end\
\
local function ask(prompt)\
  bar(h, prompt)\
  term.setCursorPos(#prompt + 1, h)\
  return read()\
end\
\
local function pay(target)\
  local to, amount, memo = page.pay(target)\
  if not to then return show(\"# Bad payment link\\n\" .. target) end\
  if ask((\" Pay %d pog to %s? y/n \"):format(amount, to)):lower() ~= \"y\" then return end\
  local r, err = require(\"pog.rpc\").call(s, require(\"pog.net\").service(\"bank\"), { op = \"pay\", to = to, amount = amount, memo = memo })\
  show(r and (\"# Paid\\n%d pog to %s, receipt #%d. Balance %d.\\n[Back to %s](%s)\"):format(amount, to, r.id, r.balance, addr, addr)\
    or \"# Payment failed\\n\" .. tostring(err) .. \"\\n[Back](\" .. tostring(addr) .. \")\")\
end\
\
local function follow(linkId)\
  local l = links[linkId]\
  local target = l.target\
  if l.input then target = target .. page.encode(ask(\" Type, then enter: \")) end\
  if target:match(\"^pay:\") then return pay(target) end\
  open(page.resolve(page.split(addr) or \"\", target), true)\
end\
\
if ... then open(...) else show(\"# pogweb\\nPress g and type an address, e.g. www.robf.pognet, or words to search\") end\
while true do\
  draw()\
  local ev, a, x, y = os.pullEvent()\
  if ev == \"char\" then -- letters as char events, so they don't leak into read()\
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
["pogos/files.txt"] = "build 2026-12-22 23:36\
pog/box.lua f6b24f55cbd42722c34e41a6b0f20004d14b9efadca3589fed5a68e7a183b22a\
pog/chacha20.lua a334b89415809e80d4bf56589c07dbb7804662516400a8f80c5b493d4a2e0ebd\
pog/client.lua e94c416e98f82d3c2e65f79ab030bc106cd4f502593aa9a230c0910a8ecdf670\
pog/db.lua 72ce2ed7857015fedd8583bf66588d71e901f8e11b08484631e0275a00376ed6\
pog/e2e.lua e1d999f673b696d5ffb07649ecf240c8d23f0317f3e063cf8b039757acad07a9\
pog/net.lua 366ae24d2f4e5a415f32f3cbfb627f6466b34cb24d9a6733dfd20faa86c8157f\
pogos/apps/about.lua 0a3d861f0401a22ad996bbb35faff55fd5a1cfcc228a8e682f3643cb37dba077\
pogos/apps/bank.lua 628e33d7820f562d114b924e72552e88ebc5efcaed77de366c3edb55e27e029f\
pogos/apps/cloud.lua 74bfdfd569f938a1a5aea4d06277374c36cc26bf24610dabbb7d8a37b6564da4\
pogos/apps/control.lua be3f41ac3a27bb7a56b324d396f38afd4ed66b6f6cf95bf413a235eda3210fe2\
pogos/apps/explorer.lua 396bdb94592b5842774c0ce7197f4bfc72cf777e078c140fcad017d896b3d1a3\
pogos/apps/files.lua 3068b47d8c9357ac474d03f1d1f7dac4ca8645899e32d6ac0b66ec1203490ef3\
pogos/apps/mail.lua 111829a181c004bad3e3905e3eea0de625113cdb3ce04124aa13ec1eadc55b43\
pogos/apps/media.lua d9092b16b69fe1790cb8fb3e7afad4895959693b2d9cda58b5ba5799976b532c\
pogos/apps/messenger.lua d36e2c10c14e57936aa0564b58ebb3f526f2bb0923c439434d3e643590a3751e\
pogos/apps/network.lua ebc362bacc30b672784cfaef71b0a6a42fa9457af08369b7fda4deb53047191e\
pogos/apps/notepad.lua d2136352e03115d80ee643537b4de6452609ec4daa911297201e02ca214bbfb8\
pogos/apps/server.lua a8aa4609a5098d4acbdb8d016a686d6463fb1cbb1b4ad13be354fd1de4268187\
pogos/apps/store.lua aaca4e24f58a364a925832007e123010ca00e689bbe250ebc00c83aa6735b45c\
pogos/apps/taskmgr.lua 90e7ca7e5e075c789672ee423be6b3eeeea3d20b401d7a74ed5fac04809a5767\
pogos/apps/update.lua 09dc732ba5b9d329a80e1496ee0d74c6676cf0052258cc31a27cf4c8cb9444be\
pogos/backup.lua eb07d9d53b32f18f6d556f175ed0b2497d81ba88d44d18b8baaebbe295d9fcfd\
pogos/boot.lua 14f2351948d73536686592cb8835cc7b6ec0e600dffc6b28fcab1af6ae569858\
pogos/lang.lua e6d0917012c166e3d4400ba3b06e6ef33b5ab718bb6d3e1d4a8395867900b521\
pogos/netd.lua 7914a66a48bc6cdf64d7a99b6cceef1d11514cc802c8e903fec626f04be080cc\
pogos/phone.lua 4e49bab8fcabcbb9f2a8b496fb3bee5404dc64729602dd0221babc7f407587d1\
pogos/setup.lua 2714470fa464cff094f3119b22f13e099b37087d4e446a1b522dfbac804aba1c\
pogos/ui.lua 8dd166dcc02224bdb01a7c9fcb6acac57cefbb6a82558e3d9a3c924f17f3102b\
pogos/update.lua 98eafd5f519e3ef4bde90e73afa8c475be334ad15fc58be4cc12eb8b15cd91fd\
pogos/wm.lua 61970d7f35805002de81d0222afaa7b7270b79aaf84ea4551a0cbdecf6552496\
pog/page.lua 3aa172afb895617d0c0fa71de6a88e14c0191bbe1805e0b79474301afc364f4b\
pog/rpc.lua fc1cb7352a5cb02b02c4a9b66cee86c209b8b0a2545c2aea73c7c268e501633c\
pog/sha256.lua 03e71702708462e97eca3d2b529d980b8773fd37d1c3644a7604a7ceea844f9f\
pogos/bin/pogbank.lua 5ac1c444c8abbeee8160c81ba3894658b0c00caff8a518dfa1253322be8b12c1\
pogos/bin/pogbench.lua 29777f7e4f3694eb905422a82341b71e2d9e861fd914ab356cdf44769f5b3bb1\
pogos/bin/pogchat.lua 7ec651177518bf5e14bfd4ea0974fe407cadba09d2a67c64a2bff8a9f2b61576\
pogos/bin/pogfiles.lua a689bd61b23b444cff9ea402b4accdf44bf7f894bcc4e9a6020bab2d1b77eff5\
pogos/bin/pogget.lua 4287342ff83d717526f81b956e60ad5f1180aa9b649308c791db7e3518f5d22b\
pogos/bin/pogmail.lua 2f1007dde0dc2ab59f1156dbfb31e8333cc604c3c28c1ab5a48254830c14e8c9\
pogos/bin/pogping.lua f8a8ac4ba311a1134d7bde102312fdb799b81edc9f5eaa41527b1dd7b10dd431\
pogos/bin/pogreg.lua 9f69ce9cec003f0928a443e89fb31a3d9bf3bdcaf637c15ce169ef93ce4435a1\
pogos/bin/pogserve.lua 1ee1b53fa5c2dabb53ec17fa1be6d4249ecc008969a71383aa3f3314126ba726\
pogos/bin/pogsetup.lua 7923ecd0d8db0cab64577a0d1beeb3ec7f40395bc5969595da0d341c55858e99\
pogos/bin/pogshop.lua 7921a4ab9bc4819e4aad249f081870436c14b7e1f581abfface1259444b194d8\
pogos/bin/pogsite.lua 3cde40f230101bdb128345b63f10dac568fe9a5878a1ad44d20f706069ba12fb\
pogos/bin/pogweb.lua 155d1d4730499cbed49a2c2383043219cc97fc450c293d6fce65a2401f8d3971\
",
}
-- PogOS Setup. The build script (tools/build.lua) puts `local FILES = { [path] = content }` above
-- this file to make dist/pogos-setup.lua. Run on its own (files already on disk), it skips copying.
local t = term.current()
if not t.isColour() then return printError("PogOS needs an Advanced Computer.") end
local W, H = t.getSize()
local files = FILES -- nil when run from an installed copy
-- Inside PogOS (e.g. the Terminal): install this build as an update, like one from the update server:
-- staged, applied at restart, undoable, settings and users kept. It uses this bundle's own Update code.
if pogos then
  if not files then return printError("This is the installed copy. Run a downloaded pogos-setup.lua to update.") end
  package.path = "/?.lua;" .. package.path
  local function chunk(p) return assert(load(files[p], "@/" .. p, "t", _ENV)) end
  package.loaded["pogos.update"] = chunk("pogos/update.lua")()
  return chunk("pogos/apps/update.lua")(package.loaded["pogos.update"].bundle(files))
end
if W < 26 or H < 19 then return printError("PogOS needs a 26x19 screen or bigger: use an Advanced Computer or Advanced Pocket Computer.") end
local phone = W < 39 -- pocket computer: PogOS Mobile

-- Text-mode part (looks like the blue setup screens), drawn with the normal palette.
local function screen(title, body, keyhelp)
  t.setBackgroundColour(colors.blue)
  t.clear()
  t.setTextColour(colors.white)
  t.setCursorPos(2, 1)
  t.write(title)
  t.setCursorPos(1, 2)
  t.write(("\140"):rep(#title + 2))
  t.setTextColour(colors.lightGray)
  local y = 4
  for para in (body .. "\n"):gmatch("(.-)\n") do
    local line = ""
    for word in para:gmatch("%S+") do
      if #line + #word + 1 > W - 4 then t.setCursorPos(3, y) t.write(line) y, line = y + 1, "" end
      line = line == "" and word or line .. " " .. word
    end
    t.setCursorPos(3, y) t.write(line)
    y = y + 1
  end
  t.setBackgroundColour(colors.lightGray)
  t.setTextColour(colors.black)
  t.setCursorPos(1, H)
  t.clearLine()
  t.write(" " .. keyhelp)
  t.setBackgroundColour(colors.blue)
  return y
end

local function waitKey(...)
  local want = { ... }
  while true do
    local _, k = os.pullEvent("key")
    for _, w in ipairs(want) do if k == w then return k end end
  end
end

local function quit()
  t.setBackgroundColour(colors.black)
  t.setTextColour(colors.white)
  t.clear()
  t.setCursorPos(1, 1)
  print("PogOS Setup was cancelled. Nothing was changed.")
end

local need = 0
for _, c in pairs(files or {}) do need = need + #c end
local free = fs.getFreeSpace("/")

if files then
  screen("PogOS Setup", "Welcome to Setup.\n\nThis portion of the Setup program prepares PogOS to run on your computer.\n\n"
    .. "\7 To set up PogOS now, press ENTER.\n\n\7 To quit Setup without installing PogOS, press F3.",
    "ENTER=Continue  F3=Quit")
  if waitKey(keys.enter, keys.f3) == keys.f3 then return quit() end

  screen("PogOS Licensing Agreement", "PogOS is free software from Pog Software, made for pognet.\n\n"
    .. "1. You may copy, share and change PogOS.\n2. PogOS comes with no warranty. If it eats your files, the Recycle Bin is in /.trash.\n"
    .. "3. Setup replaces /startup.lua. Your old one is kept as /startup.lua.bak.\n4. Be nice on pognet.",
    "F8=I agree  F3=I do not agree")
  if waitKey(keys.f8, keys.f3) == keys.f3 then return quit() end

  local y = screen("PogOS Setup", "The following shows the disk on this computer.\n\nSetup needs " .. math.ceil(need / 1024) .. " KB.",
    "ENTER=Install  F3=Quit")
  t.setBackgroundColour(colors.lightGray)
  t.setTextColour(colors.black)
  t.setCursorPos(3, y + 1)
  local label = ("Computer #%d  Local disk  %d KB free"):format(os.getComputerID(), math.floor(free / 1024))
  t.write((label .. (" "):rep(W - 4)):sub(1, W - 4))
  t.setBackgroundColour(colors.blue)
  if free < need then
    t.setTextColour(colors.yellow)
    t.setCursorPos(3, y + 3)
    t.write("Not enough free space. Free some up and run Setup again.")
    waitKey(keys.f3, keys.enter)
    return quit()
  end
  if waitKey(keys.enter, keys.f3) == keys.f3 then return quit() end

  -- A reinstall replaces any update in progress, and the signing files come only from this bundle.
  for _, p in ipairs({ "pogos/.update", "pogos/.backup", "pogos/files.sig", "pogos/update.key" }) do
    if not files[p] then fs.delete(p) end
  end
  local names = {}
  for p in pairs(files) do names[#names + 1] = p end
  table.sort(names)
  screen("PogOS Setup", "Please wait while Setup copies files to the PogOS installation folders.", "Copying:")
  local bx, by, bw = phone and 2 or 6, 10, phone and W - 2 or W - 10
  for i, p in ipairs(names) do
    local f = assert(fs.open(p, "w"))
    f.write(files[p])
    f.close()
    t.setCursorPos(bx, by - 1)
    t.setTextColour(colors.white)
    t.write(("Setup is copying files... %3d%%"):format(math.floor(i / #names * 100)))
    t.setCursorPos(bx, by)
    local fill = math.floor(i / #names * bw)
    t.blit((" "):rep(bw), ("0"):rep(bw), ("4"):rep(fill) .. ("0"):rep(bw - fill))
    t.setBackgroundColour(colors.lightGray)
    t.setTextColour(colors.black)
    t.setCursorPos(11, H)
    t.write((p .. (" "):rep(W)):sub(1, W - 11))
    t.setBackgroundColour(colors.blue)
    sleep(0.05)
  end
  screen("PogOS Setup", "This portion of Setup has completed successfully.\n\nSetup will now continue in graphical mode.", "Continuing...")
  sleep(1)
end

-- Graphical part: needs the files that were just copied.
package.path = "/?.lua;" .. package.path
local ui = require("pogos.ui")
local net = require("pog.net")
local sha = require("pog.sha256")
ui.palette(t)

local STEPS = { "Collecting information", "Preparing installation", "Installing PogOS", "Finalizing installation" }
local PX = phone and 1 or 19 -- right panel x; phones get the panel alone

local function frame(step, heading)
  ui.fill(t, 1, 1, W, H, colors.blue)
  ui.fill(t, 1, 1, W, 2, colors.cyan)
  ui.bigText(t, 2, 1, "PogOS", colors.white, colors.cyan, 1)
  ui.text(t, 13, 2, "Setup", colors.orange, colors.cyan)
  for i, s in ipairs(phone and {} or STEPS) do
    local y = 3 + i * 2
    ui.text(t, 1, y, i < step and "\7" or i == step and "\16" or " ", i < step and colors.lime or colors.yellow, colors.blue)
    for k, line in ipairs(ui.wrap(s, PX - 4)) do ui.text(t, 3, y + k - 1, line, i == step and colors.white or colors.lightBlue, colors.blue) end
  end
  if not phone then
    ui.text(t, 1, H - 2, "Setup will finish", colors.lightBlue, colors.blue)
    ui.text(t, 1, H - 1, "in about 1 minute", colors.lightBlue, colors.blue)
  end
  ui.fill(t, PX, 4, W - PX, H - 4, colors.lightGray)
  ui.fill(t, PX, 4, W - PX, 1, colors.white)
  ui.text(t, PX + 1, 4, heading, colors.black, colors.white)
end

local function para(y, s, fg)
  local lines = ui.wrap(s, W - PX - 2)
  for i, l in ipairs(lines) do ui.text(t, PX + 1, y + i - 1, l, fg or colors.black, colors.lightGray) end
  return y + #lines
end

-- Buttons in a row at the bottom of the panel; returns the label clicked (or picked with its number key).
local function choose(options)
  local x, rects = PX + 1, {}
  for i, o in ipairs(options) do
    rects[i] = ui.button(t, x, H - 1, o, i == 1 and colors.white or colors.black, i == 1 and colors.green or colors.white)
    x = x + #o + 3
  end
  while true do
    local ev, a, mx, my = os.pullEvent()
    if ev == "mouse_click" then for i, r in ipairs(rects) do if ui.hit(r, mx, my) then return options[i] end end end
    if ev == "key" and a == keys.enter then return options[1] end
    if ev == "char" and tonumber(a) and options[tonumber(a)] then return options[tonumber(a)] end
  end
end

local function field(y, label, o)
  ui.text(t, PX + 1, y, label, colors.black, colors.lightGray)
  return ui.input(t, PX + 12, y, W - PX - 13, o)
end

-- 1. Edition (phones always run PogOS Mobile)
local edition, y = "home", nil
if not phone then
  frame(3, "Choose your edition")
  y = para(6, "Home Edition is for everyday use: browse PogNet, chat and play.")
  para(y + 1, "Server adds Server Manager, so this computer can host a website on pognet.")
  edition = choose({ "1 Home Edition", "2 Server" }) == "2 Server" and "server" or "home"
end

-- 2. Account (kept on upgrade)
local users = settings.get("pogos.users", {})
local first = next(users)
if first then
  frame(3, "Your account")
  para(6, "PogOS is already set up here. Existing users are kept.")
  choose({ "Next" })
else
  local err
  while true do
    frame(3, "Who will use this computer?")
    para(6, "Type your name. A password is optional.")
    if err then para(13, err, colors.red) end
    local name = field(8, "Your name", { default = "" })
    local pw = name and field(9, "Password", { mask = "*" })
    local pw2 = pw and field(10, "Confirm", { mask = "*" })
    if not name then return end
    if not name:match("^[%w_%-]+$") then err = "Name: letters, digits, _ or -."
    elseif pw ~= pw2 then err = "The passwords do not match."
    else
      users[name] = { hash = pw ~= "" and sha.digest("pogos:" .. name .. ":" .. pw) or nil, color = colors.orange }
      first = name
      break
    end
  end
end

-- 3. pognet
if settings.get("pog.user") then
  frame(3, "Networking")
  para(6, "This computer already has a pognet login (customer " .. settings.get("pog.user") .. "). PogOS will use it.")
  choose({ "Next" })
else
  frame(3, "Networking")
  para(6, "Connect to pognet now? You need a customer name and password from your ISP. You can do this later in Network Connections.")
  if choose({ "1 Set up now", "2 Skip" }) == "1 Set up now" then
    local err
    while true do
      frame(3, "Networking")
      if err then para(12, err, colors.red) end
      local isp = field(6, "ISP", { default = "pognet" })
      local user = isp and field(7, "Customer", {})
      local pw = user and field(8, "Password", { mask = "*" })
      local host = pw and field(9, "Host name", {})
      if not host then break end
      if net.label(isp) and net.label(user) and (host == "" or net.label(host)) then
        settings.set("pog.isp", isp)
        settings.set("pog.user", user)
        settings.set("pog.host", host)
        settings.set("pog.key", net.userKey(user, pw))
        break
      end
      err = "Names: lowercase letters, digits or -, max 16. Host may be blank."
    end
  end
end

-- 4. Finish
frame(4, "Finalizing installation")
settings.set("bios.use_multishell", false) -- PogOS has its own windows
settings.set("pogos.edition", edition)
settings.set("pogos.users", users)
settings.set("pogos.lastUser", first)
settings.save()
fs.makeDir("/home/" .. first .. "/Documents")
y = para(6, "PogOS is installed. Press Ctrl+T while it starts to get a plain shell.")
local STARTUP = 'shell.run("/pogos/boot.lua")\n'
local old = fs.open("/startup.lua", "r")
local oldText = old and old.readAll()
if old then old.close() end
if oldText and oldText ~= STARTUP then
  local bak, n = "/startup.lua.bak", 1
  while fs.exists(bak) do n = n + 1 bak = "/startup.lua.bak" .. n end
  fs.move("/startup.lua", bak)
  para(y + 1, "Your old startup.lua was saved as " .. bak .. ".")
end
local f = fs.open("/startup.lua", "w")
f.write(STARTUP)
f.close()
for i = 5, 1, -1 do
  ui.text(t, PX + 1, H - 1, "Restarting in " .. i .. "... ", colors.black, colors.lightGray)
  sleep(1)
end
os.reboot()

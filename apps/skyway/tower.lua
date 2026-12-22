-- Skyway tower: this computer is the ATC server (atcd.lua: a PogOS boot service, so pilots get answers with
-- nobody logged on), and this app is its console, with the Access list of accounts whose consoles may connect.
-- Pilots point their Setup at this computer's pognet address (default atc.dc.pognet: log a datacenter computer
-- in as host "atc"). Other computers and pocket computers watch and command it in the "console" role.
local L = ...
local SVC = "/apps/skyway/atcd.lua"
local dir = fs.getDir(shell.getRunningProgram())
local console = assert(loadfile(fs.combine(dir, "console.lua"), nil, _ENV))

if pogosServiceErrors then -- PogOS with boot services: keep the server on from boot
  local list = settings.get("pogos.services", {})
  local on = false
  for _, p in ipairs(list) do on = on or p == SVC end
  if not on then
    list[#list + 1] = SVC
    settings.set("pogos.services", list)
    settings.save()
    os.queueEvent("pogos_services")
  end
  for _ = 1, 10 do
    if skyatc and skyatc.on then break end
    sleep(0.1)
  end
end
if skyatc and skyatc.on then return console(L, "local") end

-- No boot services (older PogOS) or the service crashed: run the server inside this app while it is open.
local err = pogosServiceErrors and pogosServiceErrors[SVC]
if err then printError("ATC service crashed: " .. err) sleep(2) end
local nxt
parallel.waitForAny(function() nxt = console(L, "local") end,
  function() assert(loadfile(fs.combine(dir, "atcd.lua"), nil, setmetatable({}, { __index = _ENV })))("inline") end)
if skyatc then skyatc.on = false end
return nxt

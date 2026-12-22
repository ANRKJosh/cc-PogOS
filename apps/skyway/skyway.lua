-- Skyway: fly Create Aeronautics balloons with WASD, GPS and radar, under air traffic control over pognet.
-- One app, three roles: Pilot (on the balloon), Tower (the ATC server computer) or Console (ATC from any other
-- computer or a pocket computer, talking to the tower at skyway.atc). `set skyway.role` to switch (pilot/tower/console).
local dir = fs.getDir(shell.getRunningProgram())
local function load(name, ...) return assert(loadfile(fs.combine(dir, name .. ".lua"), nil, _ENV))(...) end
local L = load("lib")
local ROLES = { pilot = true, tower = true, console = true }
local role = settings.get("skyway.role")
while true do
  if role == "choose" or not ROLES[role] then role = L.chooseRole(term.current()) end
  if not role then break end
  settings.set("skyway.role", role)
  settings.save()
  if role == "console" then role = load("console", L, settings.get("skyway.atc", "atc.dc.pognet")) else role = load(role, L) end
  if not role then break end
end

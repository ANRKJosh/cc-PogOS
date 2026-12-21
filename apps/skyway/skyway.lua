-- Skyway: fly Create Aeronautics balloons with WASD, GPS and radar, under air traffic control over pognet.
-- One app, two roles: Pilot (on the balloon) or Tower (ATC). `set skyway.role` to switch (pilot/tower).
local dir = fs.getDir(shell.getRunningProgram())
local function load(name, ...) return assert(loadfile(fs.combine(dir, name .. ".lua"), nil, _ENV))(...) end
local L = load("lib")
local role = settings.get("skyway.role")
if role ~= "pilot" and role ~= "tower" then role = L.chooseRole(term.current()) end
while role == "pilot" or role == "tower" do
  settings.set("skyway.role", role)
  settings.save()
  role = load(role, L)
end

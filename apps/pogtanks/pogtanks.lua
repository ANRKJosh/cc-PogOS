-- PogTanks: menus, input, HUD, net, sound (world: sim.lua, looks: gfx.lua). Terse: 10 KB budget.
local D=fs.getDir(shell.getRunningProgram())
local sim,gfx=dofile(fs.combine(D,"sim.lua")),dofile(fs.combine(D,"gfx.lua"))
local T=term.current() local G=gfx.new(T,sim) local B,WS=G.buf,sim.WEAPONS
local fl,mx,mn=math.floor,math.max,math.min
local HX,TC,DM="0123456789abcdef",{14,4,0,6},{}
for i=1,16 do DM[HX:sub(i,i)]=("8cab1d2f7affffcf"):sub(i,i) end -- darker slot per colour
local DIF={"Easy","Normal","Hard"}
local SND={boom="generic.explode",fire="firework_rocket.launch",splash="generic.splash",die="blaze.death"}
local spk=peripheral.find("speaker")
local function snd(n,v) if spk then pcall(spk.playSound,"minecraft:"..n,v) end end
local function cl(v,a,b) v=tonumber(v) or a return v~=v and a or mx(a,mn(b,v)) end
local function nm(s) return (tostring(s):gsub("%W",""):sub(1,10)) end
local ME=nm(pogos and pogos.user or settings.get("pog.user") or os.getComputerLabel() or "You")

local mode,sel,msg,inp,quit="title",1,nil,"",false
local st,sh,th,pq,ib,aim,ra,t0,last,sent,again,hits,items,lv
local opp,dif,nt,now,la,acc,lk=1,2,2,0,0,1,0
local S,N -- session; N={host,haddr,peers,lobby,addrs} while online
local function live() return mode=="game" or mode=="over" end
local function cli() return N and not N.host and live() end
local function ct() return st.tanks[st.cur] end
local function mine() return mode=="game" and not ct().cpu and (not N or N.addrs[st.cur]==S.name) end
local function tx(a,m) if a then pcall(S.send,S,a,m) end end
local function bc(m,x) for _,a in ipairs(N.peers) do if a~=x then tx(a,m) end end end
local function up(m) if N.host then bc(m) else tx(N.haddr,m) end end
local function M(k,n,a,p,w,d) return {pogtanks=k,turn=n,angle=a,power=p,weapon=w,d=d} end
local function okw(w) local a=WS[w] and ct().ammo[w] return WS[w] and (a or 1)>0 end
local function cyc(d) repeat aim[3]=(aim[3]-1+d)%#WS+1 until okw(aim[3]) end
local function spin(v,d,a,b) return (v-a+d)%(b-a+1)+a end

local function queue(n,a,p,w,d)
 if not pq[n] and n>last then pq[n]={cl(a,0,180),cl(p,0,100),w,cl(d,0,1)} return 1 end
end
local function relay(n,a,p,w,d) -- authority (host/offline) schedules a shot, tells clients
 if queue(n,a,p,w,d) and N and live() then bc(M("fire",n,a,p,w,d)) end
end
local function ts()
 t0,ra,th=now,nil local t=ct() aim={t.angle,t.power,t.weapon}
 if st.over and mode=="game" then mode,sel="over",1 snd("ui.toast.challenge_complete") end
 if mine() then snd("block.note_block.pling") end
end
local function new(seed,pl,ad)
 st,sh,pq,ib,last,sent=sim.new(seed,pl),nil,{},{},0
 if N then N.addrs=ad end
 local dbg=settings.get("pogtanks.test") -- test hook: exposes state; "fast" = one-hit kills
 if dbg then _G.PT=st if dbg=="fast" then for _,t in ipairs(st.tanks) do t.hp=1 end end end
 ts()
end
local function rnd() return math.random(2^30) end
local function attract() new(rnd(),{{name="Red",color=1,cpu=2},{name="Gold",color=2,cpu=3}},{}) end
local function solo()
 local pl={{name=ME,color=1}} for i=2,opp+1 do pl[i]={name="CPU"..i-1,color=i,cpu=dif} end
 mode,again="game",solo new(rnd(),pl,{})
end
local function hstart()
 local pl,ad,s={},{},rnd()
 for i=1,mx(nt,#N.lobby) do local l=N.lobby[i] or {} pl[i],ad[i]={name=l.name or "CPU"..i,color=i,cpu=not l.addr and dif or nil,addr=l.addr},l.addr end
 bc{pogtanks="start",seed=s,players=pl} mode,again="game",hstart new(s,pl,ad)
end
local function leave()
 local was=live() if N then up{pogtanks="leave"} end
 N,mode,sel=nil,"title",1 if was then attract() end
end
local function online(h)
 if not S then
  package.path="/?.lua;"..package.path
  local ok,c=pcall(require,"pog.client") local e="PogNet not installed"
  if ok then ok,S,e=pcall(c.connect) if not ok then S,e=nil,S end end -- no args: shares PogOS's login
  if not S then msg="Offline: "..tostring(e) return end
  os.queueEvent("pt_net")
 end
 N,mode,sel,msg={host=h,peers={},lobby=h and {{name=ME,addr=S.name}} or nil},h and "host" or "join",1
end

-- untrusted input: fields clamped, fires only from the tank's owner (host) or the host (clients)
local function onMsg(src,d)
 if not N or type(d)~="table" then return end
 local k,n,a,p,P=d.pogtanks,fl(cl(d.turn,0,1e9)),cl(d.angle,0,180),cl(d.power,0,100),type(d.players)=="table" and d.players or {}
 if N.host then
  local known for _,x in ipairs(N.peers) do known=known or x==src end
  if k=="join" and not (known and live()) then
   if mode~="host" or #N.lobby>3 then return tx(src,{pogtanks="nope"}) end
   if not known then N.lobby[#N.lobby+1]={name=nm(d.name),addr=src} N.peers[#N.peers+1]=src end
   return bc{pogtanks="lobby",players=N.lobby}
  end
  if not known then return end
  for i,x in pairs(N.addrs or {}) do if x==src and live() then st.tanks[i].cpu=k=="leave" and 2 or nil end end -- timed-out player reclaims by speaking
  if k=="leave" then for i=#N.lobby,2,-1 do if N.lobby[i].addr==src then table.remove(N.lobby,i) end end
  elseif live() and src==N.addrs[st.cur] and n>=st.turn then
   if k=="fire" then ib[n]={src,a,p,d.weapon} elseif k=="aim" then ra={a,p} bc(M("aim",n,a,p),src) end
  end
 elseif src==N.haddr then
  if k=="lobby" then N.lobby={} for i=1,mn(4,#P) do N.lobby[i]={name=nm(type(P[i])=="table" and P[i].name)} end
  elseif k=="start" and #P>1 and #P<5 and (mode=="join" or live()) then
   local pl,ad={},{}
   for i,q in ipairs(P) do
    if type(q)~="table" then return end
    pl[i]={name=nm(q.name),color=fl(cl(q.color,1,4)),cpu=q.cpu and fl(cl(q.cpu,1,3))} ad[i]=type(q.addr)=="string" and q.addr
   end
   mode,again="game" new(fl(cl(d.seed,1,2^31)),pl,ad)
  elseif live() and k=="fire" and n<=st.turn+4 then queue(n,a,p,d.weapon,d.d)
  elseif live() and k=="aim" and n==st.turn then ra={a,p}
  elseif k=="leave" or k=="nope" then leave() msg=k=="nope" and "Game full or started" or "Host left" end
 end
end

local function shoot()
 if mine() and not sh and not th and sent~=st.turn and last<st.turn then
  sent=st.turn
  if cli() then tx(N.haddr,M("fire",st.turn,aim[1],aim[2],aim[3])) else relay(st.turn,aim[1],aim[2],aim[3],0) end
 end
end

local function tick()
 now=os.clock() local t=ct()
 if not cli() and not st.over then
  local m=ib[st.turn] ib[st.turn]=nil
  if m and m[1]==N.addrs[st.cur] then relay(st.turn,m[2],m[3],m[4],0) end
  if last<st.turn and not pq[st.turn] and not sh and (t.cpu or N and live() and now-t0>45 and N.addrs[st.cur]~=S.name) then
   t.cpu=t.cpu or 2 local a,p,w=sim.ai(st,st.cur) relay(st.turn,a,p,w,1) -- 45 s timer: CPU takes over
  end
 end
 local v=aim[1]..":"..aim[2]
 if N and mine() and v~=lv and now-la>.5 then la,lv=now,v up(M("aim",st.turn,aim[1],aim[2])) end
 if not sh and not th and pq[st.turn] then th,last=pq[st.turn],st.turn th.t=now end
 if th and now-th.t>=th[4] then sh,th=sim.fire(st,th[1],th[2],fl(cl(th[3],1,#WS))) end
 if sh then
  for _,e in ipairs(pq[st.turn+1] and sim.finish(st,sh) or sh:step()) do -- behind the host: skip ahead
   G:event(e) if SND[e.t] then snd("entity."..SND[e.t],e.r and mn(3,e.r/5)) end
  end
  if sh.done then sh=nil sim.nextTurn(st) ts() end
 end
 if st.over and not live() and now-t0>4 then attract() end
end

local function txt(x,y,s,f) -- text over the scene, keeping its background
 local _,_,b=B.getLine(y)
 if x<1 then s,x=s:sub(2-x),1 end
 s=b and s:sub(1,mx(0,#b-x+1)) or ""
 if #s>0 then B.setCursorPos(x,y) B.blit(s,HX:sub(f+1,f+1):rep(#s),b:sub(x,x+#s-1)) end
end
local function dim(y,a,b,n) -- darken scene cells: n=2 for HUD strips
 local s,f,g=B.getLine(y)
 if s then a,b=mx(1,a),mn(#s,b) f,g=f:sub(a,b),g:sub(a,b)
  for _=1,n or 1 do f,g=f:gsub(".",DM),g:gsub(".",DM) end
  B.setCursorPos(a,y) B.blit(s:sub(a,b),f,g) end
end
local function at(x,y,s,f,b) B.setCursorPos(x,y) B.setTextColor(2^f) B.setBackgroundColor(2^b) B.write(s) end
local function hit(x,y,w,f) hits[#hits+1]={x,y,x+w-1,f} end
local function btn(x,y,s,f) txt(x,y,s,4) hit(x,y,#s,f) end
local function ctr(y,s,f) dim(y,1,999) txt(fl((B.getSize()-#s)/2)+1,y,s,f or 0) end
local function go(m) return function() mode,sel=m,1 end end

local FONT="7574475557745577222275755755555565574717" -- POGTANKS, 3x5, octal digit per row
local function title(w)
 local x0=fl((w-31)/2)
 for r=1,7 do dim(r,x0-1,x0+33) end
 for i=0,39 do for c=0,2 do if fl(FONT:sub(i+1,i+1)/2^(2-c))%2>0 then
  local r=i%5+2 at(x0+fl(i/5)*4+c+1,r," ",0,tonumber(("4411e"):sub(r-1,r-1),16))
 end end end
end
local function menu(y,list)
 items=list
 local w,mw=B.getSize(),0
 for _,it in ipairs(list) do mw=mx(mw,#it[1]+4) end
 local x=fl((w-mw)/2)+1
 for i,it in ipairs(list) do
  local s=(" "):rep(fl((mw-#it[1])/2))..it[1] s=s..(" "):rep(mw-#s)
  if i==sel then at(x,y,s,15,4) else dim(y,x,x+mw-1) txt(x,y,s,0) end
  hit(x,y,mw,function() sel=i if it[3] then it[3](1) else it[2]() end end) y=y+1
 end
end
local function adj(l,v,f) return {"\17 "..l..": "..v.." \16",nil,f} end

local function hud(w,h)
 local t,e,per,x=ct(),now-t0,fl((w-7)/#st.tanks),1
 dim(1,1,w,2)
 for i,k in ipairs(st.tanks) do
  local s,hp=k.name:sub(1,mx(1,per-6)),k.alive and mn(8,fl(k.hp/12.5+.99)) or 0
  txt(x,1,(i==st.cur and "\16" or " ")..s,k.alive and TC[k.color] or 7)
  txt(x+#s+2,1,("\140"):rep(4),7) txt(x+#s+2,1,("\140"):rep(fl(hp/2))..(hp%2>0 and "\132" or ""),hp>4 and 5 or hp>2 and 1 or 14) x=x+per -- 8-step hp bar
  local cx,cy=G:screen(k.x,k.y-12)
  if k.alive and cy>2 and cy<h then -- name tag over the tank, bouncing marker on the current one
   local s,x=k.name..(i==st.cur and th and th[4]>0 and ("."):rep(fl(now*4%4)) or ""),cx-fl(#k.name/2)
   dim(cy,x,x+#s-1) txt(x,cy,s,TC[k.color])
  end
 end
 local wn=fl(math.abs(st.wind)*10+.5) local ar=(st.wind<0 and "\17" or "\16"):rep(fl(wn/4)+1)
 local ws=wn<1 and "calm" or st.wind<0 and ar..wn or wn..ar
 txt(w-#ws-1,1,ws,8) btn(w,1,"\215",leave)
 if N and not t.cpu and not sh and not th then txt(w-11,1,mx(0,45-fl(e)).."s",1) end
 if mode=="game" and e<2 then -- turn banner slides in and out
  local s=mine() and " YOUR TURN " or " "..t.name:upper().."'S TURN "
  at(fl((w-#s)/2+(e<.3 and (1-e/.3)^2*w or e>1.7 and -((e-1.7)/.3)^2*w or 0))+1,fl(h/3),s,15,mine() and 4 or TC[t.color])
 end
 if mine() and not sh and not th then
  local am=t.ammo[aim[3]]
  local function a(i,d,m) return function() aim[i]=cl(aim[i]+d,0,m) end end
  dim(h,1,w,2)
  btn(1,h,"\17",function() cyc(-1) end) txt(3,h,WS[aim[3]].name:sub(1,7)..(am and " x"..am or ""),0) btn(13,h,"\16",function() cyc(1) end)
  btn(15,h,"\17",a(1,1,180)) txt(17,h,fl(aim[1]).."\176",0) btn(22,h,"\16",a(1,-1,180))
  btn(24,h,"-",a(2,-1,100)) txt(26,h,fl(aim[2]).."%",0) btn(31,h,"+",a(2,1,100))
  at(w-5,h," FIRE ",0,14) hit(w-5,h,6,shoot)
 end
 if mode=="over" then
  local k,y=st.tanks[st.winner or 0],fl(h/2)-1
  ctr(y,k and k.name:upper().." WINS!" or "DRAW!",k and TC[k.color])
  menu(y+1,again and {{"Rematch",again},{"Menu",leave}} or {{"Menu",leave}})
 end
end

local function draw()
 hits,items={}
 local w,h=B.getSize() local t=ct()
 local va,p=mine() and aim or ra,sh and sh.proj[1]
 if th then local f=mn(1,(now-th.t)/mx(th[4],.01)) f=f*f*(3-2*f) va={t.angle+(th[1]-t.angle)*f,t.power+(th[2]-t.power)*f} end -- CPU turret swing
 G:draw(st,{sh=sh,time=(now/240+.3)%1,aim=va and {angle=va[1],power=va[2]},
  preview=mine() and not sh and not th and sim.preview(st,aim[1],aim[2],24) or nil,focus=p and {x=p.x,y=p.y} or {x=t.x,y=t.y}})
 if live() then hud(w,h) else
  local y=h>12 and w>32 and 8 or 3
  if y>3 then title(w) else ctr(1,"P O G T A N K S",4) end
  if mode=="title" then
   menu(y,{{"Play vs CPU",go"solo"},{"Host online",function() online(1) end},{"Join online",function() online() end},{"How to play",go"howto"},{"Quit",function() quit=1 end}})
  elseif mode=="solo" then
   menu(y,{adj("Opponents",opp,function(d) opp=spin(opp,d,1,3) end),adj("CPU",DIF[dif],function(d) dif=spin(dif,d,1,3) end),{"Start",solo},{"Back",leave}})
  elseif mode=="howto" then
   for i,s in ipairs{"\27\26 aim  \24\25 power  Tab/1-5 weapon","Space fire  Q menu  or click the sky","Wind bends shots; water sinks tanks.","Last tank standing wins!"} do ctr(y+i-2,s) end
   menu(h-1,{{"Back",leave}})
  else
   local l,s=N.lobby or {},""
   for i=1,4 do s=s..(l[i] and l[i].name or mode=="host" and i<=nt and "CPU" or "-").."  " end
   ctr(y-1,mode=="host" and "Your address: "..S.name or "Host address: "..inp.."_",4) ctr(y,s)
   menu(y+2,mode=="host" and {adj("Tanks",nt,function(d) nt=spin(nt,d,2,4) end),adj("CPU",DIF[dif],function(d) dif=spin(dif,d,1,3) end),{"Start",hstart},{"Back",leave}}
    or {{N.lobby and "Waiting for host" or "Connect",function() if inp~="" then N.haddr=inp tx(inp,{pogtanks="join",name=ME}) end end},{"Back",leave}})
  end
  if msg then ctr(h,msg,1) end
 end
 G:present()
end

local function key(k)
 local K=keys
 if k==K.q and mode~="join" then if mode=="title" then quit=1 else leave() end -- CC never sends Esc
 elseif items then
  local it=items[sel] or {}
  if k==K.up or k==K.down then sel=spin(sel,k==K.up and -1 or 1,1,#items)
  elseif (k==K.left or k==K.right) and it[3] then it[3](k==K.left and -1 or 1)
  elseif k==K.enter then (it[2] or it[3])(1)
  elseif k==K.backspace then inp=inp:sub(1,-2) end
 elseif mine() then
  acc=now-lk<.2 and mn(acc+1,5) or 1 lk=now -- held key speeds up
  local m=({[K.left]={1,1,180},[K.right]={1,-1,180},[K.up]={2,1,100},[K.down]={2,-1,100}})[k]
  if m then aim[m[1]]=cl(aim[m[1]]+m[2]*acc,0,m[3])
  elseif k==K.tab then cyc(1)
  elseif k>=K.one and k<=K.nine then if okw(k-K.one+1) then aim[3]=k-K.one+1 end
  elseif k==K.space or k==K.enter then shoot() end
 end
end

local function click(x,y,drag)
 for _,b in ipairs(hits) do if y==b[2] and x>=b[1] and x<=b[3] then if not drag then b[4]() end return end end
 if mine() and not sh and y>1 and y<select(2,B.getSize()) then
  local t,wx,wy=ct(),G:world(x,y)
  local dx,dy=wx-t.x,t.y-3-wy
  aim[1],aim[2]=cl(math.deg(math.atan2(dy,dx)),0,180),cl((dx*dx+dy*dy)^.5*.8+15,5,100)
 end
end

local function main()
 attract()
 local tm=os.startTimer(.05)
 while not quit do
  local e={os.pullEventRaw()} local ev=e[1]
  if ev=="terminate" then quit=1
  elseif ev=="timer" and e[2]==tm then tick() draw() tm=os.startTimer(.05)
  elseif ev:find"resize" then G:resize()
  elseif ev=="key" then key(e[2])
  elseif ev=="char" and mode=="join" and #inp<40 then inp=inp..e[2]
  elseif ev:find"^mouse_[cd]" or ev=="monitor_touch" then click(e[3],e[4],ev=="mouse_drag")
  elseif ev=="pog_message" then pcall(onMsg,e[2],e[3]) end
 end
end
local function rx() -- plain CraftOS: receives -> pog_message events (PogOS queues them itself)
 while 1 do if S and not pogos then local a,b,c=S:receive() if a then os.queueEvent("pog_message",a,b,c) end else os.pullEvent("pt_net") end end
end
local ok,err=pcall(parallel.waitForAny,main,rx)
pcall(leave) G:restore()
T.setBackgroundColor(colors.black) T.setTextColor(1) T.clear() T.setCursorPos(1,1)
if not ok then printError(err) end

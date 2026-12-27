package.preload["luci.jsonc"]=function() return {stringify=function(a)return a end} end
local f=assert(io.open("lib/backend.lua"));local s=f:read("*a");f:close()
s=s:gsub('dofile%(P%.%."%/subscription%.lua"%)','dofile("lib/subscription.lua")'):gsub('dofile%(P%.%."%/memory%.lua"%)','dofile("lib/memory.lua")')
local i=assert(s:find('if os.getenv("REQUEST_METHOD") then',1,true))
local tick,boot=assert(load(s:sub(1,i-1):gsub("^#![^\n]*\n","").."\nreturn automation_tick,boot_reconnect"))()
local function hook(fn,name,value)
 for j=1,100 do local k=debug.getupvalue(fn,j);if not k then break end;if k==name then debug.setupvalue(fn,j,value);return end end
 error("missing "..name)
end
local conf,db,active,mode,guard,now,failed,attempts,store,route,last,pid
local function reset()
 conf={auto_start=true,auto_switch=true,backup={"backup"},chain="",global_exit={country="JP"}}
 db={selected="old",nodes={{id="old"},{id="backup",name="Backup"}}};active=true;mode="nft";guard=false;now=300;failed=false;attempts=0;store={};route={ok=false,dns=false,pid=77,at=now};last=0;pid=77
end
local function prefs()local t={};for k,v in pairs(conf)do t[k]=v end;return t end
local function read(p)if p:match("switch.guard$") then return guard and "nft" or nil end;if p:match("automation.json$")then return conf end;return store[p] end
local function write(p,v) if p:match("automation.json$")then conf=v else store[p]=v end end
local function running()return active,pid end
local function selected(d)for _,n in ipairs(d.nodes)do if n.id==d.selected then return n end end end
reset()
for _,fn in ipairs({tick,boot})do
 hook(fn,"prefs",prefs);hook(fn,"running",running);hook(fn,"read",read);hook(fn,"write",write);hook(fn,"selected",selected);hook(fn,"route_mode",function()return mode end)
end
hook(tick,"db",function()return db end);hook(tick,"memory_policy",function()return {allow_probe=true} end);hook(tick,"route_ready",function()return mode~=nil end)
hook(tick,"live_health",function()return {router=route,local_proxy={ok=true,at=now}} end);hook(tick,"route_profile",function()return "compat" end)
hook(tick,"parse",function(v)return v end);hook(tick,"bootup",function()return now end);hook(tick,"lock",function(fn)return fn()end)
hook(tick,"invalidate_candidates",function()end)
hook(tick,"save_exit",function(d,a,n) attempts=attempts+1;assert(a.global_exit.country=="JP");if failed then error("candidate failed")end;d.selected=n.id;pid=78 end)
local rm=os.remove;os.remove=function(p)store[p]=nil end
for _=1,3 do now=now+31;route.at=now;tick()end
assert(attempts==1 and db.selected=="backup")
reset();failed=true;for _=1,3 do now=now+31;route.at=now;tick()end;assert(attempts==1 and db.selected=="old")
reset();route=nil;tick();assert(attempts==0)
reset();active=false;mode=nil
hook(boot,"start_lan",function()assert(not conf.global_exit and conf.chain=="");active=true;mode="nft" end)
-- save_exit is a shared upvalue with tick. Mock boot restoration specifically.
hook(boot,"save_exit",function(_,a)assert(active and a.global_exit.country=="JP");conf=a end)
boot(db);assert(active and conf.global_exit.country=="JP")
reset();active=false;mode=nil;hook(boot,"save_exit",function()error("unavailable")end);boot(db);assert(active and not conf.global_exit)
reset();active=false;mode=nil;hook(boot,"start_lan",function()error("primary failed")end);assert(not pcall(boot,db));assert(conf.global_exit.country=="JP")
os.remove=rm;print("Router-mode 3-sample backup, failed candidate retention, missing health, primary-first boot, secondary recovery/fallback passed.")

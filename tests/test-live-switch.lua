package.preload["luci.jsonc"]=function() return {stringify=function(a) return a.chain end} end
local f=assert(io.open("lib/backend.lua"));local s=f:read("*a");f:close()
s=s:gsub('dofile%(P%.%."%/subscription%.lua"%)','dofile("lib/subscription.lua")')
s=s:gsub('dofile%(P%.%."%/memory%.lua"%)','dofile("lib/memory.lua")')
local i=assert(s:find('if os.getenv("REQUEST_METHOD") then',1,true))
local save=assert(load(s:sub(1,i-1):gsub("^#![^\n]*\n","").."\nreturn save_exit"))()
local function hook(name,fn)
 for i=1,80 do local k=debug.getupvalue(save,i);if not k then break end;if k==name then debug.setupvalue(save,i,fn);return end end
 error("missing "..name)
end
local mode,guard,active,fail,log,attempts,stored
local function event(s) log[#log+1]=s end
local function reset(f)
 mode=true;guard=false;active=true;fail=f;log={};attempts=0;stored="old"
end
hook("sing_stop",function() end)
hook("selected",function() return {id="primary"} end)
hook("prefs",function() return {chain="old",auto_start=false} end)
hook("read",function(p) if p:match("automation.json$") then return "old" elseif p:match("switch.guard$") and guard then return "nftables" end end)
hook("running",function() return active,42 end)
hook("route_mode",function() return mode and "nftables" or nil end)
hook("route_profile",function() return "compat" end)
hook("listening",function() return true end)
hook("route_ready",function() return mode end)
hook("exit_for",function() return {id="new"} end)
hook("probe_candidate",function() event("preflight");return {ok=fail~="candidate",ip="1.2.3.4",country="JP"} end)
hook("write",function(p,x) if p:match("automation.json$") then stored=x;event("prefs-"..x) end end)
hook("route_stop",function() event("route-stop");mode=false end)
hook("run",function(c)
 if c:match("switch%-guard enable$") then event("guard-on");guard=true;return true end
 if c:match("switch%-guard disable$") then event("guard-off");guard=false;return true end
 if c:match(" stop$") then event("core-stop");active=false;return true end
 if c:match("sleep") then return true end
 error("unexpected command "..c)
end)
hook("occupied",function() return false end)
hook("start_lan",function(_,_,profile)
 assert(profile=="compat");attempts=attempts+1;event("start-"..stored)
 if fail=="both" or (fail=="new" and attempts==1) then error("start failed",0) end
 active=true;mode=true
end)
local remove=os.remove;os.remove=function() end
reset(nil);assert(pcall(save,{},{chain="new"}));assert(mode and active and not guard and stored=="new")
assert(table.concat(log,",")=="preflight,guard-on,prefs-new,route-stop,core-stop,start-new,guard-off")
reset("candidate");assert(not pcall(save,{},{chain="new"}));assert(table.concat(log,",")=="preflight" and mode and active and stored=="old")
reset("new");assert(not pcall(save,{},{chain="new"}));assert(mode and active and not guard and stored=="old" and attempts==2)
reset("both");assert(not pcall(save,{},{chain="new"}));assert(not mode and not active and guard and stored=="old")
os.remove=remove
print("Live switch success, rejected candidate, old-exit recovery and protected double failure passed (mock services).")

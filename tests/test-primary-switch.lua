package.preload["luci.jsonc"]=function() return {stringify=function(a) return a.selected or a.chain or "" end} end
local f=assert(io.open("lib/backend.lua"));local s=f:read("*a");f:close()
s=s:gsub('dofile%(P%.%."%/subscription%.lua"%)','dofile("lib/subscription.lua")'):gsub('dofile%(P%.%."%/memory%.lua"%)','dofile("lib/memory.lua")')
local i=assert(s:find('if os.getenv("REQUEST_METHOD") then',1,true))
local save=assert(load(s:sub(1,i-1):gsub("^#![^\n]*\n","").."\nreturn save_exit"))()
local function hook(name,fn) for i=1,80 do local k=debug.getupvalue(save,i);if not k then break end;if k==name then debug.setupvalue(save,i,fn);return end end error("missing "..name) end
local active,guard,mode,db,fail,starts,stored
local function reset(reason) active=true;guard=false;mode=true;db={selected="old"};fail=reason;starts={};stored="old" end
hook("selected",function() return {id="old"} end)
hook("prefs",function()return {chain="oldexit",auto_start=false}end)
hook("read",function(p)if p:match("nodes.json$") then return "old" elseif p:match("automation.json$") then return "oldexit" elseif p:match("switch.guard$") and guard then return "nftables" end end)
hook("write",function(p,x)if p:match("nodes.json$") then stored=x end end)
hook("running",function()return active,42 end);hook("route_mode",function()return mode end);hook("route_profile",function()return "compat" end);hook("listening",function()return true end);hook("route_ready",function()return mode end)
hook("exit_for",function()return false end)
hook("probe_candidate",function(_,n,e)assert(n.id=="new" and e==false);return {ok=fail~="candidate"}end)
hook("route_stop",function()mode=false end);hook("sing_stop",function()end);hook("occupied",function()return false end)
hook("run",function(c)if c:match("switch%-guard enable$")then guard=true elseif c:match("switch%-guard disable$")then guard=false elseif c:match(" stop$")then active=false end;return true end)
hook("start_lan",function(d,n)assert(d.selected==n.id);starts[#starts+1]=n.id;if fail=="both" or fail=="new" and n.id=="new" then error("failed")end;active=true;mode=true end)
local rm=os.remove;os.remove=function()end
reset();assert(pcall(save,db,{chain=""},{id="new"}));assert(db.selected=="new" and stored=="new" and mode and active and not guard)
reset("candidate");assert(not pcall(save,db,{chain=""},{id="new"}));assert(db.selected=="old" and stored=="old" and active and not guard and #starts==0)
reset("new");assert(not pcall(save,db,{chain=""},{id="new"}));assert(db.selected=="old" and stored=="old" and active and not guard and #starts==2)
reset("both");assert(not pcall(save,db,{chain=""},{id="new"}));assert(db.selected=="old" and stored=="old" and not active and guard)
os.remove=rm
print("Primary preflight, guarded switch, rollback and protected failure passed")

-- Pure policy: no process termination, firewall changes or cache dropping.
local M={}
local modes={eco={poll=5,full=60,batch=3,cache=900,shard=1048576},balanced={poll=2,full=30,batch=5,cache=600,shard=2097152},performance={poll=1,full=20,batch=8,cache=600,shard=4194304}}
function M.mode(v) return modes[v] and v or "balanced" end
function M.available(mem)
 local k=tonumber((mem or ""):match("MemAvailable:%s+(%d+)"))
 return k and math.floor(k/1024) or nil
end
function M.policy(mode,available)
 mode=M.mode(mode)
 local p=modes[mode];local effective=mode;local state="normal"
 if not available or available<64 then state="critical";effective="eco"
 elseif available<128 then state="protection";effective="eco"
 elseif available<256 then state="eco";effective="eco" end
 p=modes[effective]
 return {mode=mode,effective=effective,state=state,available_mib=available,poll_seconds=state=="critical" and 15 or state=="protection" and 10 or p.poll,full_seconds=p.full,batch=p.batch,cache_seconds=p.cache,shard_limit=p.shard,allow_probe=available~=nil and available>=144,allow_chain_probe=available~=nil and available>=240,allow_catalog=available~=nil and available>=128,allow_sites=available~=nil and available>=128,visuals=effective~="eco"}
end
return M

#!/usr/bin/lua
-- Independent LanunVPN: trusted local CLI + LAN-only HTTP CGI.
local json=require("luci.jsonc")
local P="/usr/libexec/lanunvpn-independent";local ROUTE=P.."/route-rules";local ROUTE_SVC="/etc/init.d/lanunvpn-route-core";local D="/etc/lanunvpn"; local R="/tmp/lanunvpn"; local SERVICE="/etc/init.d/lanunvpn-core"
local function read(p) local f=io.open(p,"rb");if not f then return nil end;local s=f:read("*a");f:close();return s end
local function write(p,s) local f=assert(io.open(p..".new","wb"));assert(f:write(s));f:close();assert(os.rename(p..".new",p)) end
local function parse(s) if type(s)~="string" then return nil end;local ok,v=pcall(json.parse,s);return ok and v or nil end
local function run(c) local x=os.execute(c);return x==true or x==0 end
local function capture(c) local f=io.popen(c,"r");if not f then return "" end;local x=f:read("*a");f:close();return x end
local function fail(s) error(s,0) end
local function check(x,msg) if not x then fail(msg) end;return x end
local function trim(s) return (s or ""):gsub("^%s+",""):gsub("%s+$","") end
local LAN_IP=trim(read(D.."/lan-ip") or "192.168.1.1")
local la,lb,lc,ld=LAN_IP:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
la,lb,lc,ld=tonumber(la),tonumber(lb),tonumber(lc),tonumber(ld)
check(la and lb<=255 and lc<=255 and ld>=1 and ld<=254 and (la==10 or la==172 and lb>=16 and lb<=31 or la==192 and lb==168) and LAN_IP==string.format("%d.%d.%d.%d",la,lb,lc,ld),"Invalid LAN address")
local function str(s,n,required) check(type(s)=="string" and #s<=n and not s:find("%z") and (not required or #s>0),"Invalid field");return s end
local function choice(s,values) for _,v in ipairs(values) do if s==v then return s end end;fail("Unsupported option") end
local function invalidate_candidates()
 for _,name in ipairs({"subscription-candidates.json","subscription-results.json","subscription-best.json"}) do os.remove(R.."/"..name) end
end
local function db() local v=parse(read(D.."/nodes.json"));if type(v)~="table" or type(v.nodes)~="table" then return {nodes={},selected=""} end;return v end
local function byid(d,id) for _,n in ipairs(d.nodes) do if n.id==id then return n end end end
local function prefs()
 local a=parse(read(D.."/automation.json")); if type(a)~="table" then a={} end
 return {adblock=a.adblock==true,auto_start=a.auto_start==true,auto_switch=a.auto_switch==true,backup=type(a.backup)=="table" and a.backup or {},chain=tostring(a.chain or ""),global_exit=type(a.global_exit)=="table" and a.global_exit.source~="WARP" and a.global_exit or nil}
end
local function selected(d) for _,n in ipairs(d.nodes) do if n.id==d.selected then return n end end end
local function public(n) if not n then return nil end;return {id=n.id,name=n.name,protocol=n.protocol,transport=n.transport,core=n.core,security=n.security,host=n.host,port=n.port} end
local function list(d) local a={};for _,n in ipairs(d.nodes) do a[#a+1]=public(n) end;return a end
local function corepath(n) if n.core=="strxcore" then return P.."/cores/strxcore" end;return P.."/cores/xray" end
local function validate(b)
 check(type(b)=="table","Invalid node")
 local n={name=str(b.name,80,true),protocol=choice(b.protocol,{"vless","vmess","trojan","shadowsocks"}),core=choice(b.core,{"xray","strxcore"}),
 host=str(b.host,253,true),port=tonumber(b.port),credential=str(b.credential,1024,true),transport=choice(b.transport,{"tcp","ws","httpupgrade","xhttp","grpc"}),security=choice(b.security,{"tls","none","reality"}),
 path=str(b.path or "",8192,false),sni=str(b.sni or "",253,false),hostHeader=str(b.hostHeader or "",253,false),flow=str(b.flow or "",64,false),method=str(b.method or "",64,false),publicKey=str(b.publicKey or "",128,false),shortId=str(b.shortId or "",32,false),fingerprint=str(b.fingerprint or "chrome",32,false)}
 check(n.host:match("^[%w%.:%-]+$") and not n.host:match("^%-"),"Invalid server address")
 check(n.port and n.port>=1 and n.port<=65535 and n.port%1==0,"Invalid port")
 if n.protocol=="vless" or n.protocol=="vmess" then check(n.credential:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$"),"UUID required") end
 if n.security=="reality" then check(#n.publicKey>=32 and n.protocol=="vless","REALITY requires VLESS and a public key") end
 if n.protocol=="shadowsocks" then choice(n.method,{"aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305"}) end
 return n
end
local function makeconfig(n)
 local outbound={tag="primary",protocol=n.protocol,settings={}}
 if n.protocol=="vless" or n.protocol=="vmess" then
  local u={id=n.credential};if n.protocol=="vless" then u.encryption="none";if n.flow~="" then u.flow=n.flow end else u.security="auto";u.alterId=0 end
  outbound.settings.vnext={{address=n.host,port=n.port,users={u}}}
 elseif n.protocol=="trojan" then outbound.settings.servers={{address=n.host,port=n.port,password=n.credential}}
 else outbound.settings.servers={{address=n.host,port=n.port,password=n.credential,method=n.method}} end
 local st={network=n.transport,security=n.security}
 local sni=n.sni~="" and n.sni or n.host
 if n.security=="tls" then st.tlsSettings={serverName=sni,allowInsecure=false,fingerprint=n.fingerprint}
 elseif n.security=="reality" then st.realitySettings={serverName=sni,fingerprint=n.fingerprint,publicKey=n.publicKey,shortId=n.shortId} end
 if n.transport=="ws" then st.wsSettings={path=n.path~="" and n.path or "/"};if n.hostHeader~="" then st.wsSettings.host=n.hostHeader end
 elseif n.transport=="httpupgrade" then st.httpupgradeSettings={path=n.path~="" and n.path or "/",host=n.hostHeader}
 elseif n.transport=="xhttp" then st.xhttpSettings={path=n.path~="" and n.path or "/",host=n.hostHeader,mode="auto"}
 elseif n.transport=="grpc" then st.grpcSettings={serviceName=n.path} end
 outbound.streamSettings=st
 local inbounds={{tag="lanun-socks",listen="127.0.0.1",port=10881,protocol="socks",settings={auth="noauth",udp=false}},{tag="lanun-http",listen="127.0.0.1",port=10882,protocol="http",settings={allowTransparent=false}}}
 return {log={loglevel="warning"},inbounds=inbounds,outbounds={outbound}}
end
-- Directory endpoints are untrusted: only public IPv4 literals and valid ports.
local function public_ipv4(ip)
 if type(ip)~="string" then return false end
 local a,b,c,d=ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
 a,b,c,d=tonumber(a),tonumber(b),tonumber(c),tonumber(d)
 if not a or a>255 or b>255 or c>255 or d>255 or ip~=string.format("%d.%d.%d.%d",a,b,c,d) then return false end
 return not (a==0 or a==10 or a==127 or a>=224 or (a==100 and b>=64 and b<=127) or (a==169 and b==254) or (a==172 and b>=16 and b<=31) or (a==192 and (b==168 or b==0 or (b==88 and c==99))) or (a==198 and (b==18 or b==19 or (b==51 and c==100))) or (a==203 and b==0 and c==113))
end
local function directory_entry(ip,port)
 port=tonumber(port)
 if not public_ipv4(ip) or not port or port<1 or port>65535 or port%1~=0 then return nil end
 return {host=ip,port=port,protocol="socks",name="Public SOCKS5",id="global"}
end
local function directory_parse(body)
 local entries,seen={},{}
 for line in body:gmatch("[^\r\n]+") do
  local ip,port=line:match("^socks5://([%d%.]+):(%d+)%s*$")
  if not ip then ip,port=line:match("^([%d%.]+):(%d+)%s*$") end
  local e=directory_entry(ip,port)
  if e and not seen[e.host..":"..e.port] then
   seen[e.host..":"..e.port]=true;entries[#entries+1]=e
   if #entries>=20 then break end
  end
 end
 return entries
end
local SUB=dofile(P.."/subscription.lua")
local MEM=dofile(P.."/memory.lua")
local function memory_policy()
 return MEM.policy(MEM.mode(trim(read(D.."/performance.mode"))),MEM.available(read("/proc/meminfo")))
end
local function require_memory(key)
 check(memory_policy()[key],"Memory Guardian: operation paused, insufficient available RAM")
end
local function bounded_read(path,limit)
 local f=io.open(path,"rb");if not f then return nil end
 local body=f:read(limit+1) or "";f:close()
 if #body>limit then return nil end
 return body
end
local function caplog(path)
 local f=io.open(path,"rb");if not f then return end
 local n=f:seek("end") or 0
 if n>65536 then f:seek("set",n-65536);local tail=f:read(65536);f:close();write(path,tail);return end
 f:close()
end
local SING=P.."/cores/sing-box"
local function sub_exit(a,n)
 return {id="subscription",core=n.core,protocol="sing-box",outbound=a.outbound}
end
local function sing_stop(role)
 run("/etc/init.d/lanunvpn-sing-"..role.." stop >/dev/null 2>&1");os.remove(R.."/sing-"..role..".json")
end
local function sing_start(role,exit)
 local pp,ep,dp=10911,10912,10915;if role=="candidate" then pp,ep,dp=10913,10914,10916 end
 check(run("test -x "..SING),"Install sing-box core first")
 check(capture("netstat -lntu 2>/dev/null | grep -E ':("..pp.."|"..ep.."|"..dp..") '")=="","GhostChain bridge port occupied")
 local safe=check(SUB.sanitize(exit.outbound,public_ipv4),"Unsupported subscription node")
 local path=R.."/sing-"..role..".json"
 write(path,json.stringify(SUB.config(safe,pp,ep,dp,prefs().adblock)))
 local valid=run(P.."/timeout-local 12 "..P.."/core-env "..SING.." check -c "..path.." >"..R.."/sing-validation.log 2>&1");caplog(R.."/sing-validation.log");if not valid then os.remove(path);fail("sing-box rejected candidate") end
 local ok,err=pcall(function()
  check(run("/etc/init.d/lanunvpn-sing-"..role.." start"),"sing-box startup failed")
  for i=1,5 do if capture("netstat -lnt 2>/dev/null | grep '127.0.0.1:"..ep.." '")~="" then return end;run("sleep 1") end
  fail("sing-box listener not ready")
 end)
 if not ok then sing_stop(role);error(err,0) end
end
local function chainconfig(n,exit,role)
 local c=makeconfig(n)
 if exit then
  if exit.id=="subscription" then
   local pp,ep=10911,10912;if role=="candidate" then pp,ep=10913,10914 end
   local e={tag="ghost-exit",protocol="socks",settings={servers={{address="127.0.0.1",port=ep}}}}
   c.outbounds={e,c.outbounds[1]}
   c.routing={domainStrategy="AsIs",rules={{type="field",inboundTag={"chain-primary"},outboundTag="primary"},{type="field",network="tcp,udp",outboundTag="ghost-exit"}}}
   if role~="route" then c.inbounds[#c.inbounds+1]={tag="chain-primary",listen="127.0.0.1",port=pp,protocol="socks",settings={auth="noauth",udp=false}} end
   return c
  end
  check(n.id~=exit.id,"Choose a different exit node")
  check(n.core==exit.core,"Primary and exit must use the same core")
  local e
  if exit.protocol=="socks" and exit.id=="global" then
   check(directory_entry(exit.host,exit.port),"Invalid public exit")
   e={tag="ghost-exit",protocol="socks",settings={servers={{address=exit.host,port=exit.port}}},streamSettings={network="tcp",security="none"}}
  else e=makeconfig(exit).outbounds[1] end
  e.tag="ghost-exit";e.streamSettings.sockopt={dialerProxy="primary"}
  c.outbounds={e,c.outbounds[1]}
  c.routing={domainStrategy="AsIs",rules={{type="field",network="tcp,udp",outboundTag="ghost-exit"}}}
 end
 return c
end
local function getexit(d,n)
 local a=prefs();local id=a.chain;if a.global_exit then
  if a.global_exit.outbound then return sub_exit(a.global_exit,n) end;local e=check(directory_entry(a.global_exit.host,a.global_exit.port),"Invalid saved public exit");e.core=n.core;return e
 end;if id=="" then return nil end
 local e=check(byid(d,id),"GhostChain exit missing")
 check(e.id~=n.id and e.core==n.core,"GhostChain requires distinct nodes on the same core")
 return e
end
local function routeconfig(n,profile,exit)
 local c=chainconfig(n,exit,"route")
 local global=exit and (exit.id=="global" or exit.id=="subscription")
 check(not global or profile=="compat","Subscription exits require TCP/DNS compatibility mode")
 c.inbounds={
 {tag="lanun-route-probe",listen="127.0.0.1",port=10883,protocol="socks",settings={auth="noauth",udp=false}},
 {tag="lanun-route-tcp",listen=LAN_IP,port=12389,protocol="dokodemo-door",settings={network="tcp",followRedirect=true},streamSettings={sockopt={tproxy="redirect"}}},
 {tag="lanun-route-dns",listen=LAN_IP,port=12390,protocol="dokodemo-door",settings={address=prefs().adblock and "94.140.14.14" or "1.1.1.1",port=53,network="tcp,udp",followRedirect=false}}
 }
 if profile=="full" or profile=="udp4" then
  c.inbounds={
   {tag="lanun-route-probe",listen="127.0.0.1",port=10883,protocol="socks",settings={auth="noauth",udp=true}},
   {tag="lanun-full",listen="::",port=12391,protocol="dokodemo-door",settings={network="tcp,udp",followRedirect=true},streamSettings={sockopt={tproxy="tproxy"}}},
   {tag="lanun-full-dns",listen="::",port=12392,protocol="dokodemo-door",settings={address=prefs().adblock and "94.140.14.14" or "1.1.1.1",port=53,network="tcp,udp",followRedirect=false},streamSettings={sockopt={tproxy="tproxy"}}}
  }
 end
 if global then
  local dnsout="primary"
  if exit.id=="subscription" then
   -- Sole route for intercepted LAN DNS: local sing-box DoH service.
   -- Freedom can only reach the fixed loopback port, never a public resolver.
   c.outbounds[#c.outbounds+1]={tag="secondary-dns",protocol="freedom",settings={redirect="127.0.0.1:10915"}}
   dnsout="secondary-dns"
  end
  c.outbounds[#c.outbounds+1]={tag="blocked",protocol="blackhole",settings={response={type="none"}}}
  c.routing.rules={
   {type="field",inboundTag={"lanun-route-dns"},outboundTag=dnsout},
   {type="field",network="tcp",outboundTag="ghost-exit"},
   {type="field",network="udp",outboundTag="blocked"}
  }
 end
 return c
end
local function secondary_dns_configured()
 local c=parse(read(R.."/route-core.json"))
 local a=parse(read(R.."/sing-active.json"))
 if not c or not a or not c.routing or not a.dns then return false end
 local r=c.routing.rules and c.routing.rules[1]
 local d=a.dns.servers and a.dns.servers[1]
 return r and r.outboundTag=="secondary-dns" and d and d.detour=="exit" and a.dns.final=="exit-doh" or false
end
local function dns_probe(profile,log)
 local strict=secondary_dns_configured()
 local arg=profile..(strict and " both" or "")
 local ok=run(P.."/timeout-local 15 /usr/bin/lua "..P.."/dns-check.lua "..arg..(log and " >"..R.."/route-dns.log 2>&1" or " >/dev/null 2>&1"))
 return ok,strict and ok
end
local function route_profile() local v=trim(read(R.."/route.profile"));return (v=="full" or v=="udp4") and v or "compat" end
local function route_ready() return run(ROUTE.." ready >/dev/null 2>&1") end
local function route_mode() local m=trim(capture(ROUTE.." active 2>/dev/null"));if m=="nftables" or m=="iptables" then return m end end
local function route_stop()
 run(ROUTE.." disable");run(ROUTE_SVC.." stop");os.remove(R.."/route-proof.json");os.remove(R.."/route-core.json");os.remove(R.."/route-core.type");os.remove(R.."/route.profile");run(P.."/full-rules unprotect")
end
local function route_trace(port,v6)
 local x=capture("curl -g --silent --show-error --noproxy '' --socks5-hostname 127.0.0.1:"..port.." --connect-timeout 4 --max-time 8 --write-out '\nHTTP=%{http_code} TIME=%{time_total}' "..(v6 and "\"https://[2606:4700:4700::1111]/cdn-cgi/trace\"" or "https://1.1.1.1/cdn-cgi/trace").." 2>/dev/null")
 local code=tonumber(x:match("HTTP=(%d%d%d)")) or 0
 local ip=x:match("\nip=([%x%.:]+)\n");local loc=x:match("\nloc=(%u%u)\n")
 local sec=tonumber(x:match('TIME=([%d.]+)')); return {http=code,ok=code==200 and ip~=nil,ip=ip,country=loc,ms=sec and math.floor(sec*1000+.5)}
end
local function exit_matches(proof,e)
 return proof.country==e.country
end
local function verify_exit(proof)
 local e=prefs().global_exit
 if e and (not exit_matches(proof,e) or proof.ip==e.primary_ip) then proof.ok=false end
 return proof
end
local function running()
 local v=parse(capture("ubus call service list '{\"name\":\"lanunvpn-core\"}' 2>/dev/null"))
 if not v or not v["lanunvpn-core"] then return false end
 local instances=v["lanunvpn-core"].instances or {};for _,i in pairs(instances) do if i.running and tonumber(i.pid) then return true,tonumber(i.pid) end end
 return false
end
local function listening(pid)
 if not pid then return false end
 local lines=capture("netstat -lntp 2>/dev/null")
 local a,b=false,false
 for line in lines:gmatch("[^\n]+") do
  if line:find(tostring(pid).."/",1,true) then
   if line:find("127.0.0.1:10881 ",1,true) then a=true end
   if line:find("127.0.0.1:10882 ",1,true) then b=true end
  end
 end
 return a and b
end
local function sysstats()
 local up=tonumber((read("/proc/uptime") or ""):match("^([%d.]+)"))
 local mem=read("/proc/meminfo") or "";local t=tonumber(mem:match("MemTotal:%s+(%d+)"));local a=tonumber(mem:match("MemAvailable:%s+(%d+)"))
 local cpu=(read("/proc/stat") or ""):match("^cpu%s+([^\n]+)") or "";local v={};for i in cpu:gmatch("%d+") do v[#v+1]=tonumber(i) end
 local total,idle=0,nil;if #v>=5 then for i=1,math.min(8,#v) do total=total+v[i] end;idle=v[4]+v[5] end
 local net=(read("/proc/net/dev") or ""):match("[\n]%s*br%-lan:%s*([^\n]+)");local rx,tx
 if net then local x={};for i in net:gmatch("%d+") do x[#x+1]=tonumber(i) end;rx=x[1];tx=x[9] end
 return {uptime=up,used_mib=t and a and math.floor((t-a)/1024),total_mib=t and math.floor(t/1024),cpu_total=idle and total or nil,cpu_idle=idle,lan_rx=rx,lan_tx=tx}
end
local function bootup() return tonumber((read("/proc/uptime") or ""):match("^([%d.]+)")) or 0 end
local function subscription_fetch(url,file,limit)
 local dest=R.."/"..file;os.remove(dest)
 if not run("curl --fail --silent --show-error --noproxy '*' --connect-timeout 5 --max-time 20 --max-filesize "..limit.." -o "..dest.." "..url.." 2>/dev/null") then os.remove(dest);return nil end
 local body=bounded_read(dest,limit);os.remove(dest);return body
end
local function flaafix_fetch()
 return subscription_fetch("https://raw.githubusercontent.com/flaafix/AetrisVPN/main/AetrisVPN.txt","subscription-flaafix.txt",524288)
end
-- Curated subset of the mehdirzfx/v2ray-sub index, never arbitrary URLs from a remote README.
local function mehdi_fetch(only,limit)
 local urls={
  "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
  "https://raw.githubusercontent.com/wuqb2i4f/xray-config-toolkit/main/output/base64/mix-uri",
  "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub1.txt"
 }
 local entries,counts,seen={},{},{}
 for i,url in ipairs(urls) do
  if only and #entries>=limit then break end
  local body=subscription_fetch(url,"subscription-mehdi-"..i..".txt",524288)
  if body then
   local nodes,n=SUB.mehdi(body,public_ipv4,parse,only,only and (limit-#entries) or nil,seen)
   for _,o in ipairs(nodes) do entries[#entries+1]=o end
   for cc,count in pairs(n) do counts[cc]=(counts[cc] or 0)+count end
  end
  body=nil;collectgarbage("collect")
 end
 return entries,counts
end
local function proxifly_fetch(cc)
 local url=cc and ("https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/"..cc.."/data.csv") or "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.csv"
 return subscription_fetch(url,"subscription-proxifly.csv",1048576)
end
local function iplocate_fetch(cc)
 return subscription_fetch("https://raw.githubusercontent.com/iplocate/free-proxy-list/main/countries/"..cc.."/proxies.txt","subscription-iplocate.txt",524288)
end
local function source_name(s)
 return ({Au1rxx=true,Flaafix=true,Proxifly=true,IPLocate=true,Mehdirzfx=true})[s] and s or "Au1rxx"
end
local function refresh_catalog()
 require_memory("allow_catalog")
 local au,fl,prox,ipl,mh={},{},{},{},{}
 local body=subscription_fetch("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/README.md","subscription-readme.txt",524288)
 if body then au=SUB.catalog(body) end
 body=nil;collectgarbage("collect")
 body=flaafix_fetch()
 if body then local _,counts=SUB.flaafix(body,public_ipv4,parse);fl=counts end
 body=nil;collectgarbage("collect")
 body=proxifly_fetch()
 if body then local _,counts=SUB.proxy_list(body,public_ipv4,"Proxifly");prox=counts end
 body=nil;collectgarbage("collect")
 -- IPLocate provides per-country shards, not protocol-by-country metadata.
 -- Verify Russia specifically; query other selected countries lazily.
 body=iplocate_fetch("RU")
 if body then local _,counts=SUB.proxy_list(body,public_ipv4,"IPLocate","RU",4096);ipl=counts end
 body=nil;collectgarbage("collect")
 local _,mhcounts=mehdi_fetch();mh=mhcounts
 local entries=SUB.merge_catalog(au,fl,prox,ipl,mh);check(#entries>0,"No subscription source has compatible countries")
 write(R.."/subscription-catalog.json",json.stringify({schema=4,at=bootup(),countries=entries,sources={Au1rxx=#au>0,Flaafix=next(fl)~=nil,Proxifly=next(prox)~=nil,IPLocate=next(ipl)~=nil,Mehdirzfx=next(mh)~=nil}}))
end
local function routepid()
 local v=parse(capture("ubus call service list '{\"name\":\"lanunvpn-route-core\"}' 2>/dev/null"))
 local a=v and v["lanunvpn-route-core"] and v["lanunvpn-route-core"].instances
 local x=a and a.core; return x and x.running and tonumber(x.pid) or nil
end
local function sample_health()
 local r,p=running(); local rt=route_mode(); local rp=rt and routepid()
 if not r or not listening(p) then os.remove(R.."/health.json"); return end
 local trace=verify_exit(route_trace(10881))
 local rr,rp2=running(); if not rr or rp2~=p then return end
 trace.pid=p; trace.at=bootup()
 local h={local_proxy=trace}
 if rt and rp and route_ready() then
  local q=verify_exit(route_trace(10883))
  q.dns,q.dns_exit=dns_probe(route_profile());if route_profile()=="full" then q.ipv6=route_trace(10883,true).ok end
  if route_mode()==rt and routepid()==rp then q.pid=rp; q.at=bootup(); h.router=q end
 end
 write(R.."/health.json",json.stringify(h))
end
local function live_health(pid,mode)
 local h=parse(read(R.."/health.json")); if not h then return nil end
 local now=bootup()
 local function fresh(p,id) return type(p)=="table" and id and p.pid==id and type(p.at)=="number" and now>=p.at and now-p.at<=105 and p or nil end
 return {local_proxy=fresh(h.local_proxy,pid),router=mode and fresh(h.router,routepid()) or nil}
end
local function platform_stats()
 local a={}
 for i=0,15 do
  local base="/sys/class/thermal/thermal_zone"..i
  local t=tonumber((trim(read(base.."/temp")))); local name=trim(read(base.."/type"))
  if t and name~="" then if math.abs(t)>1000 then t=t/1000 end
   if t>=-40 and t<=200 then a[#a+1]={name=name,celsius=t} end
  end
 end
 local cores={}
 for l in (read("/proc/stat") or ""):gmatch("[^\n]+") do
  local id,vals=l:match("^cpu(%d+)%s+(.+)$")
  if id then local v={};for m in vals:gmatch("%d+") do v[#v+1]=tonumber(m) end
   if #v>=5 then local total=0;for j=1,math.min(#v,8) do total=total+v[j] end
    cores[#cores+1]={id=tonumber(id),total=total,idle=v[4]+v[5]}
   end
  end
 end
 return {thermal=a,cores=cores}
end
local function occupied() return capture("netstat -lnt 2>/dev/null | grep -E ':(10881|10882) '")~="" end
local function dhcp_clients()
 local out={};local seen={};local path=trim(capture("uci -q get dhcp.@dnsmasq[0].leasefile 2>/dev/null"))
 if not path:match("^/[%w%._/%-]+$") then path="/tmp/dhcp.leases" end
 local f=io.open(path,"r");if not f then return out end
 for l in f:lines() do
  local expires,mac,ip,host=l:match("^(%d+)%s+(%S+)%s+(%d+%.%d+%.%d+%.%d+)%s+(%S+)")
  if expires and (tonumber(expires)==0 or tonumber(expires)>os.time()) and not seen[ip] and #out<128 then
   seen[ip]=true;out[#out+1]={ip=ip,name=host=="*" and "Unnamed device" or host:sub(1,80),source="DHCP lease"}
  end
 end
 f:close();return out
end
local function clone_record(x)
 if type(x)~="table" then return x end
 local c={};for k,v in pairs(x) do c[k]=v end;return c
end
local function session_time(pid,up)
 if not pid or not up then return nil end
 local st=(read("/proc/"..pid.."/stat") or ""):match("^%d+ %(.+%) (.+)$")
 if not st then return nil end
 local fields={};for v in st:gmatch("%S+") do fields[#fields+1]=v end
 local ticks=tonumber(fields[20]);if not ticks then return nil end
 -- Linux ARM64 userspace clock ticks (USER_HZ=100).
 local sec=math.floor(up-ticks/100);if sec<0 then return nil end;return sec
end
local function status()
 local d=db();local n=selected(d);local r,pid=running();local proof=parse(read(R.."/proof.json"))
 if not r or not proof or proof.pid~=pid then proof=nil end
 local up=tonumber((read("/proc/uptime") or ""):match("^([%d.]+)"))
 if proof and (not up or type(proof.at)~="number" or up-proof.at>120) then proof=nil end
 local mem=read("/proc/meminfo") or "";local t=tonumber(mem:match("MemTotal:%s+(%d+)"));local a=tonumber(mem:match("MemAvailable:%s+(%d+)"))
 local mode=route_mode()
 local deadline=tonumber(read(R.."/route.deadline") or "")
 local trial=mode and deadline and math.max(0,math.floor(deadline-(up or 0))) or nil
 local health=live_health(pid,mode); local routeproof=health and health.router or nil; if mode and not routeproof then local q=parse(read(R.."/route-proof.json"));if q and q.pid==routepid() and q.at and up and up-q.at<=105 then routeproof=q end end; if health and health.local_proxy then proof=health.local_proxy end
 local pref=prefs();local raw=pref.global_exit;local e=raw and {country=raw.country,ip=raw.ip,ms=raw.ms,source=raw.outbound and source_name(raw.source) or "Legacy SOCKS5",protocol=raw.outbound and raw.outbound.type or "socks"} or nil;pref.global_exit=clone_record(e)
 local catalog=parse(read(R.."/subscription-catalog.json")) or {}
 local best=parse(read(R.."/subscription-best.json"))
 local pending=best and n and best.primary==n.id and type(best.at)=="number" and bootup()-best.at>=0 and bootup()-best.at<600 and {country=best.country,ip=best.ip,ms=best.ms} or nil
 local fresh=(catalog.schema==3 or catalog.schema==4) and type(catalog.at)=="number" and bootup()-catalog.at<7200 and bootup()>=catalog.at
 local blockproof=parse(read(R.."/adblock-proof.json"));local blockactive=mode and r and pref.adblock and blockproof and blockproof.pid==routepid() and blockproof.ok==true
 return {lan_ip=LAN_IP,cores={strxcore=run("test -x "..P.."/cores/strxcore"),xray=run("test -x "..P.."/cores/xray")},adblock={enabled=pref.adblock,verified=blockactive==true,scope="LAN DNS via VPN"},memory=memory_policy(),pending_exit=pending,clients=dhcp_clients(),subscription={installed=run("test -x "..SING),countries=fresh and catalog.countries or {},sources=fresh and catalog.sources or nil,age=fresh and math.floor(bootup()-catalog.at) or nil},switch_guard=read(R.."/switch.guard")~=nil,automation=pref,global_exit=e,chain_exit=public(byid(d,prefs().chain)),automation_notice=trim(read(R.."/automation.notice")),route_profile=route_profile(),health=health,session_uptime=r and session_time(pid,up) or nil,site_checks=(function() local a=parse(read(R.."/site-checks.json"));if a and a.pid==pid and a.route_pid==(mode and routepid() or nil) and r then return a end end)(),platform=platform_stats(),route_ready=route_ready(),route_mode=mode,route_trial=trial,route_proof=clone_record(routeproof),route_notice=trim(read(R.."/route.notice")),firewall=trim(capture(ROUTE.." detect 2>/dev/null")),running=r,ready=r and listening(pid) or false,pid=pid,verified=r and listening(pid) and proof and proof.ok==true or false,probe=clone_record(proof),active=public(n),nodes=list(d),scope=mode and (route_profile()=="full" and "LAN TCP/UDP IPv4/IPv6" or route_profile()=="udp4" and "LAN TCP/UDP IPv4" or "LAN TCP + DNS") or "loopback proxy only",socks="127.0.0.1:10881",http="127.0.0.1:10882",system=sysstats(),router_routing=mode~=nil,version="5.6.9-openwrt"}
end
local function lock(f)
 check(run("mkdir "..R.."/action.lock 2>/dev/null"),"Another operation is running")
 local ok,res=pcall(f);run("rmdir "..R.."/action.lock");if not ok then error(res,0) end;return res
end
local function testconfig(n,c)
 write(R.."/candidate.json",json.stringify(c or makeconfig(n)))
 local path=corepath(n)
 check(run("test -x "..path),"Selected core is not installed")
 local valid=run(P.."/timeout-local 15 "..P.."/core-env "..path.." run -test -c "..R.."/candidate.json >"..R.."/validation.log 2>&1");caplog(R.."/validation.log");if not valid then
  local log=read(R.."/validation.log") or ""
  if log:find("without TLS or other encryption is prohibited",1,true) then fail("Xray requires TLS or encryption for public IP VLESS. Use a TLS-enabled node, or explicitly select STRXCore for your existing unencrypted link.") end
  fail("Core rejected this configuration. Private validation log: /tmp/lanunvpn/validation.log")
 end
end
local function start_node(d,n)
 local e=getexit(d,n);local c=chainconfig(n,e);testconfig(n,c)
 if e and e.id=="subscription" then sing_start("active",e) end
 local ok,err=pcall(function()
 write(D.."/core.json",json.stringify(c));write(D.."/core.type",n.core.."\n")
 os.remove(R.."/proof.json");os.remove(R.."/health.json")
 check(run(SERVICE.." start"),"Failed to start core")
 local ready=false
 for i=1,7 do local live,p=running();if live and listening(p) then ready=true;break end;run("sleep 1") end
 if not ready then run(SERVICE.." stop");fail("Core did not open local ports") end
 local proof=route_trace(10881)
 if e and e.id=="subscription" then
  local primary=route_trace(10911);proof.ok=proof.ok and primary.ok and proof.ip~=primary.ip
 end
 proof=verify_exit(proof)
 if not proof.ok then run(SERVICE.." stop");fail("VPN HTTPS probe failed; core stopped") end
 local _,pid=running();proof.pid=pid;proof.at=bootup();write(R.."/proof.json",json.stringify(proof))
 end)
 if not ok then run(SERVICE.." stop");sing_stop("active");error(err,0) end
end
-- Shared start sequence: route validation and actual HTTPS/DNS probes before interception.
local function prepare_route(d,profile)
 local r,pid=running()
   check(r and listening(pid),"Start local proxy first");check(not route_mode(),"Disable LAN routing first")
   check(not run(ROUTE.." conflict"),"Another transparent proxy is active")
   check(capture("netstat -lntup 2>/dev/null | grep -E ':(10883|12389|12390) '")=="","Router mode ports already occupied")
   local n=check(selected(d),"Select a node first");os.remove(R.."/route.notice")
   check(not prefs().global_exit or profile=="compat","Subscription exits require TCP/DNS compatibility mode")
   if profile~="compat" then
    check(capture("netstat -lntup 2>/dev/null | grep -E ':(12391|12392) '")=="","Full-mode ports occupied")
    check(run("LANUN_PROFILE="..profile.." "..P.."/full-rules check >"..R.."/full-check.log 2>&1"),"Full firewall capability check failed")
   end
   write(R.."/route.profile",profile.."\n")
   write(R.."/route-core.json",json.stringify(routeconfig(n,profile,getexit(d,n))));write(R.."/route-core.type",n.core.."\n")
   local valid=run(P.."/timeout-local 15 "..P.."/core-env "..corepath(n).." run -test -c "..R.."/route-core.json >"..R.."/route-validation.log 2>&1");caplog(R.."/route-validation.log");if not valid then route_stop();fail("Router-mode core validation failed") end
   if profile~="compat" and not run(P.."/full-rules protect") then route_stop();fail("Full-mode listener protection failed") end
   if not run(ROUTE_SVC.." start") then route_stop();fail("Router-mode core failed to start") end
   local ready=false;for i=1,6 do if route_ready() then ready=true;break end;run("sleep 1") end
   if not ready then route_stop();fail("Router-mode listeners not ready") end
end
local function enable_route()
 local r=running()
   check(r and route_ready(),"Prepare router mode first")
   local trace=verify_exit(route_trace(10883))
   if not trace.ok then route_stop();fail("Router-mode proxy check failed; LAN unchanged") end
   if route_profile()=="full" then local v6=route_trace(10883,true);if not v6.ok then route_stop();fail("VPN exit IPv6 probe failed; use TCP/DNS mode") end end
   local dns,dns_exit=dns_probe(route_profile(),true)
   local configured=prefs().global_exit
   if configured and configured.outbound then dns=dns and dns_exit end
   if not dns then route_stop();fail("Router-mode DNS test failed; LAN unchanged") end
   os.remove(R.."/adblock-proof.json")
   if prefs().adblock then
    local blocked=run(P.."/timeout-local 15 /usr/bin/lua "..P.."/adblock-check.lua "..route_profile().." >/dev/null 2>&1")
    write(R.."/adblock-proof.json",json.stringify({pid=routepid(),ok=blocked,at=bootup()}))
   end
   trace.dns=true;trace.dns_exit=dns_exit;trace.pid=routepid();trace.at=bootup();write(R.."/route-proof.json",json.stringify(trace))
   if not run(ROUTE.." enable >"..R.."/route-apply.log 2>&1") then route_stop();fail("LAN firewall activation refused; LAN unchanged") end
end
local function start_lan(d,n,profile)
 -- Refuse interference before starting any service; START defaults to the proven compatibility mode.
 check(not route_mode() and not route_ready(),"Existing router mode; stop LanunVPN first")
 check(not run(ROUTE.." conflict"),"Another transparent proxy is active; stop it before starting LanunVPN")
 local ok,err=pcall(function()
  start_node(d,n)
  prepare_route(d,profile or "compat")
  enable_route()
  -- Keep the watchdog, but remove the trial deadline only after all preflight checks pass.
  check(run(ROUTE.." commit"),"Automatic LAN confirmation failed")
  check(route_mode(),"LAN routing not active after confirmation")
  write(R.."/route.notice","Automatic LAN routing enabled")
 end)
 if not ok then
  route_stop();run(SERVICE.." stop");sing_stop("active");os.remove(R.."/proof.json");os.remove(R.."/health.json")
  error(err,0)
 end
end
local function with_candidate(d,n,override,fn)
 local e=override;if override==nil then e=getexit(d,n) elseif override==false then e=nil end;local c=chainconfig(n,e,"candidate")
 local bridge=e and e.id=="subscription" and c.inbounds[#c.inbounds] or nil
 c.inbounds={{tag="probe",listen="127.0.0.1",port=10884,protocol="socks",settings={auth="noauth",udp=false}}}
 if bridge then c.inbounds[#c.inbounds+1]=bridge end
 check(capture("netstat -lnt 2>/dev/null | grep -E ':10884 '")=="","Candidate test port occupied")
 require_memory(bridge and "allow_chain_probe" or "allow_probe")
 testconfig(n,c);write(R.."/switch-candidate.json",json.stringify(c));write(R.."/switch-candidate.type",n.core.."\n")
 local svc="/etc/init.d/lanunvpn-candidate"
 local ok,result=pcall(function()
  if bridge then sing_start("candidate",e) end
  check(run(svc.." start"),"Candidate core failed to start")
  local ready=false;for i=1,5 do if capture("netstat -lnt 2>/dev/null | grep '127.0.0.1:10884 '")~="" then ready=true;break end;run("sleep 1") end
  check(ready,"Candidate listener unavailable")
  local q=fn(10884)
  if bridge and q.ok then
   q.dns=run(P.."/timeout-local 15 /usr/bin/lua "..P.."/dns-check.lua candidate both >/dev/null 2>&1")
   q.ok=q.ok and q.dns
  end
  return q
 end)
 run(svc.." stop >/dev/null 2>&1");if bridge then sing_stop("candidate") end;os.remove(R.."/switch-candidate.json");os.remove(R.."/switch-candidate.type")
 if not ok then error(result,0) end
 return result
end
local function probe_candidate(d,n,override)
 return with_candidate(d,n,override,function(port) return route_trace(port) end)
end
local GUARD=P.."/switch-guard"
local function exit_for(d,n,a)
 if a.global_exit then if a.global_exit.outbound then return sub_exit(a.global_exit,n) end;local e=check(directory_entry(a.global_exit.host,a.global_exit.port),"Invalid saved public exit");e.core=n.core;return e end
 if a.chain=="" then return false end
 return check(byid(d,a.chain),"GhostChain exit missing")
end
local function save_exit(d,a,newprimary)
 local oldnode=check(selected(d),"Select primary first")
 local n=newprimary or oldnode
 local oldselected=d.selected
 local old_nodes=newprimary and read(D.."/nodes.json") or nil
 local old=prefs()
 local old_raw=read(D.."/automation.json")
 local live,pid=running()
 local mode=route_mode()
 local profile=route_profile()
 check(not read(R.."/switch.guard"),"Previous switch protection remains; press STOP to restore original LAN")
 check(not (mode and read(R.."/route.deadline")),"Confirm or cancel current LAN trial before switching")
 if live then
  check(listening(pid),"Primary VPN not ready")
  check(not (route_ready() and not mode),"Cancel prepared router trial first")
  local candidate=exit_for(d,n,a)
  local q=probe_candidate(d,n,candidate)
  if a.global_exit then
   local primary=probe_candidate(d,n,false)
   q.ok=q.ok and primary.ok and q.country==a.global_exit.country and q.ip~=primary.ip
   if q.ok then a.global_exit.country=q.country;a.global_exit.primary=n.id;a.global_exit.primary_ip=primary.ip;a.global_exit.ip=q.ip;a.global_exit.ms=q.ms end
  end
  check(q.ok,"New exit failed pre-connect; existing connection unchanged")
  -- Do not alter existing firewall or cores until candidate HTTPS has passed.
  if mode then check(run(GUARD.." enable"),"Could not protect LAN during switch; existing connection unchanged") end
  local function restart(p,target)
   target=target or n
   route_stop();check(run(SERVICE.." stop"),"Could not stop old core");sing_stop("active")
   for i=1,5 do if not running() then break end;run("sleep 1") end
   check(not running() and not occupied(),"Previous listeners still occupied")
   if mode then start_lan(d,target,p) else start_node(d,target) end
  end
  local ok,err=pcall(function()
   write(D.."/automation.json",json.stringify(a))
   if newprimary then d.selected=n.id;write(D.."/nodes.json",json.stringify(d)) end
   restart(a.global_exit and "compat" or profile,n)
   write(R.."/automation.notice",newprimary and "Primary VPN switched and HTTPS verified" or "GhostChain exit switched and HTTPS verified")
   if mode then check(route_mode() and run(GUARD.." disable"),"Could not release LAN switch protection") end
  end)
  if not ok then
   local restored=pcall(function()
    if old_raw then write(D.."/automation.json",old_raw) else os.remove(D.."/automation.json") end
    if newprimary then d.selected=oldselected;check(old_nodes,"Original node database missing");write(D.."/nodes.json",old_nodes) end
    if old.auto_start then check(run("/etc/init.d/lanunvpn-boot enable"),"Unable to restore auto start") end
    restart(profile,oldnode)
    if mode then check(route_mode() and run(GUARD.." disable"),"Could not release LAN switch protection") end
   end)
   if restored then fail("Switch failed; previous VPN and routing restored")
   else
    route_stop();run(SERVICE.." stop");sing_stop("active");os.remove(R.."/proof.json");os.remove(R.."/health.json")
    if mode then fail("Exit and rollback failed. LAN switch protection retained; press STOP to restore internet.") end
    fail("Exit and rollback failed. VPN stopped.")
   end
  end
 else
  check(not mode and not route_ready(),"Stop prepared routing first")
  write(D.."/automation.json",json.stringify(a))
  if newprimary then d.selected=n.id;write(D.."/nodes.json",json.stringify(d)) end
 end
end
local function automation_tick()
 local a=prefs()
 if not a.auto_switch or #a.backup==0 or not memory_policy().allow_probe then return end
 local d=db();local n=selected(d);local r,pid=running();local mode=route_mode()
 -- Only act on fresh health samples, never during a trial or another protected switch.
 if not n or not r or read(R.."/switch.guard") or read(R.."/route.deadline") or (route_ready() and not mode) then return end
 local h=live_health(pid,mode);local q;if mode then q=h and h.router else q=h and h.local_proxy end
 local healthy=q and q.ok and (not mode or (q.dns and (route_profile()~="full" or q.ipv6)))
 if not q or healthy then os.remove(R.."/switch.fail");return end
 local prev=parse(read(R.."/switch.fail")) or {}
 if prev.at==q.at then return end
 local count=prev.pid==pid and prev.mode==mode and (tonumber(prev.count) or 0)+1 or 1
 write(R.."/switch.fail",json.stringify({pid=pid,mode=mode,at=q.at,count=count}))
 if count<3 then return end
 local last=tonumber(read(R.."/switch.cooldown") or "") or 0
 if last>0 and bootup()-last<180 then return end
 local ok=pcall(function() lock(function()
  local live,id=running();local current=prefs();local fresh=db()
  if not live or id~=pid or route_mode()~=mode or fresh.selected~=n.id or not current.auto_switch or read(R.."/switch.guard") or read(R.."/route.deadline") then return end
  write(R.."/switch.cooldown",tostring(bootup()))
  for _,v in ipairs(current.backup) do
   local candidate=byid(fresh,v)
   if candidate and candidate.id~=n.id and candidate.id~=current.chain then
    -- save_exit checks the backup with the current secondary, validates HTTPS/DNS,
    -- guards LAN traffic, and rolls back if the new core cannot be verified.
    local passed=pcall(save_exit,fresh,prefs(),candidate)
    if passed then
     invalidate_candidates();os.remove(R.."/switch.fail")
     write(R.."/automation.notice","Auto Switch: verified backup "..candidate.name);return
    end
    local still,now=running()
    if not still or now~=pid or read(R.."/switch.guard") then return end
   end
  end
  write(R.."/automation.notice","No verified backup for the current tunnel; existing configuration retained")
 end) end)
 if not ok then write(R.."/automation.notice","Auto Switch postponed: operation busy or failed") end
end
local function boot_reconnect(d)
 local old=prefs()
 if not old.auto_start or running() then return end
 check(not read(R.."/switch.guard"),"Previous switch protection remains")
 local n=check(selected(d),"Select a node first")
 local primary=prefs();primary.chain="";primary.global_exit=nil
 -- Primary is always verified first. Retain the saved exit for subsequent retry
 -- if initial primary startup fails; never start an unverified secondary first.
 local raw=read(D.."/automation.json")
 write(D.."/automation.json",json.stringify(primary))
 local ok,err=pcall(start_lan,d,n)
 if not ok then if raw then write(D.."/automation.json",raw) end;error(err,0) end
 if old.global_exit or old.chain~="" then
  local restored=pcall(save_exit,d,old)
  if restored then write(R.."/automation.notice","Auto Start: primary and saved secondary verified")
  elseif running() and route_mode() and not read(R.."/switch.guard") then write(R.."/automation.notice","Auto Start: primary connected; saved secondary unavailable")
  else fail("Auto Start: secondary failed and LAN protection retained") end
 else write(R.."/automation.notice","Auto Start: primary VPN verified") end
end
local function load_subscription(b,d,r,pid)
   check(r and listening(pid),"Connect primary VPN first")
   check(run("test -x "..SING),"Install sing-box core first")
   require_memory("allow_chain_probe")
   local cc=str(b.country,2,true);check(cc:match("^[A-Z][A-Z]$"),"Invalid country")
   local cat=check(parse(read(R.."/subscription-catalog.json")),"Refresh subscription first")
   check((cat.schema==3 or cat.schema==4) and bootup()-cat.at>=0 and bootup()-cat.at<7200,"Refresh expired subscription")
   local found;for _,k in ipairs(cat.countries) do if k.country==cc then found=k;break end end;check(found,"Country unavailable")
   local n=check(selected(d),"Select primary first")
   local policy=memory_policy()
   local audit=b.action=="audit_load"
   local cache=parse(read(R.."/subscription-candidates.json"))
   if not audit and not b.force and cache and cache.schema==3 and cache.primary==n.id and cache.country==cc and type(cache.at)=="number" and bootup()>=cache.at and bootup()-cache.at<math.min(600,policy.cache_seconds) and type(cache.entries)=="table" and #cache.entries>0 then
    return {count=#cache.entries,country=cc,batch=#cache.entries,vpn_count=cache.vpn_count,cached=true}
   end
   local primary=probe_candidate(d,n,false);check(primary.ok,"Primary VPN probe failed")
   local au,fl,prox,ipl,mh={},{},{},{},{}
   local limit=math.min(32,policy.batch*4)
   if found.sources and found.sources.Au1rxx then
    local body=subscription_fetch("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/singbox-"..cc..".json","subscription-shard.json",policy.shard_limit)
    if body then
     local cfg=parse(body);body=nil;collectgarbage("collect")
     if type(cfg)=="table" and type(cfg.outbounds)=="table" then
      for _,x in ipairs(cfg.outbounds) do local v=SUB.sanitize(x,public_ipv4);if v and SUB.encrypted(v) then au[#au+1]=v;if #au>=limit then break end end end
     end
     cfg=nil;collectgarbage("collect")
    end
   end
   if audit then
    local entries={}
    for i=1,math.min(#au,policy.batch) do entries[i]=au[i] end
    local token=trim(capture("openssl rand -hex 8"))
    check(#token==16 and token:match("^%x+$"),"Cannot create audit batch")
    write(R.."/subscription-audit.json",json.stringify({
     at=bootup(),token=token,country=cc,primary=n.id,primary_ip=primary.ip,entries=entries
    }))
    return {count=#entries,token=token}
   end
   if found.sources and found.sources.Flaafix then
    local body=flaafix_fetch()
    if body then fl=SUB.flaafix(body,public_ipv4,parse,cc,limit) end
    body=nil;collectgarbage("collect")
   end
   if found.sources and found.sources.Proxifly then
    local body=proxifly_fetch(cc)
    if body then prox=SUB.proxy_list(body,public_ipv4,"Proxifly",cc,limit) end
    body=nil;collectgarbage("collect")
   end
   -- Try IPLocate on demand for every selected country, including VPN-only catalog rows.
   local body=iplocate_fetch(cc)
   if body then ipl=SUB.proxy_list(body,public_ipv4,"IPLocate",cc,limit) end
   body=nil;collectgarbage("collect")
   if found.sources and found.sources.Mehdirzfx then mh=mehdi_fetch(cc,limit) end
   local entries,sources,vpn_count=SUB.prioritize(au,fl,prox,ipl,policy.batch,mh)
   write(R.."/subscription-candidates.json",json.stringify({schema=3,country=cc,primary=n.id,primary_ip=primary.ip,at=bootup(),entries=entries,sources=sources,vpn_count=vpn_count}))
   os.remove(R.."/subscription-best.json");os.remove(R.."/subscription-results.json")
   return {count=#entries,country=cc,batch=#entries,vpn_count=vpn_count,cached=false}
end
local function action(b)
 check(type(b)=="table","Expected JSON object");local op=b.action
 if op=="status" then return status() end
 if op=="telemetry" then return {system=sysstats(),memory=memory_policy()} end
 if op=="health_sample" then check(not os.getenv("REQUEST_METHOD"),"Local monitor only");sample_health();automation_tick()
 pcall(function() lock(function()
  for _,name in ipairs({"validation.log","route-validation.log","sing-validation.log","route-dns.log","full-check.log","route-apply.log"}) do caplog(R.."/"..name) end
  local audit=parse(read(R.."/subscription-audit.json"))
  if audit and bootup()-audit.at>=900 then os.remove(R.."/subscription-audit.json") end
  local c=parse(read(R.."/subscription-candidates.json"))
  if c and type(c.at)=="number" and bootup()-c.at>=900 then
   for _,name in ipairs({"subscription-candidates.json","subscription-results.json","subscription-best.json"}) do os.remove(R.."/"..name) end
  end
 end) end)
 local last=tonumber(read(R.."/subscription-refresh-at") or "") or -3600
 local cat=parse(read(R.."/subscription-catalog.json")) or {}
 if memory_policy().allow_catalog and bootup()-last>=300 and (cat.schema~=4 or not cat.at or bootup()-cat.at>=3600) then pcall(function() lock(function() write(R.."/subscription-refresh-at",tostring(bootup()));refresh_catalog() end) end) end
 return {ok=true} end
 return lock(function()
  local d=db();local r,pid=running()
  if op=="performance_save" then
   local mode=choice(b.mode,{"eco","balanced","performance"})
   write(D.."/performance.mode",mode.."\n")
  elseif op=="adblock_save" then
   check(type(b.enabled)=="boolean","Invalid adblock setting")
   local a=prefs()
   if a.adblock~=b.enabled then
    a.adblock=b.enabled;invalidate_candidates()
    if r then save_exit(d,a) else check(not route_mode() and not route_ready(),"Stop prepared routing first");write(D.."/automation.json",json.stringify(a)) end
    if not r then os.remove(R.."/adblock-proof.json") end
   end
  elseif op=="adblock_test" then
   check(prefs().adblock and r and route_mode() and route_ready(),"Enable Ad Block and start router VPN first")
   local rp=routepid();local blocked=run(P.."/timeout-local 15 /usr/bin/lua "..P.."/adblock-check.lua "..route_profile().." >/dev/null 2>&1")
   check(rp and routepid()==rp,"VPN changed during test")
   write(R.."/adblock-proof.json",json.stringify({pid=rp,ok=blocked,at=bootup()}))
  elseif op=="site_probe" then
   require_memory("allow_sites")
   check(r and listening(pid),"Start LanunVPN first")
   local mode=route_mode();local rp=mode and routepid() or nil
   local port=mode and 10883 or 10881
   local sites={{name="Google",url="https://www.google.com/generate_204"},{name="YouTube",url="https://www.youtube.com/"},{name="GitHub",url="https://github.com/"},{name="Cloudflare",url="https://www.cloudflare.com/cdn-cgi/trace"}}
   local results={}
   for _,x in ipairs(sites) do
    local out=capture("curl --silent --show-error --noproxy '' --socks5-hostname 127.0.0.1:"..port.." --connect-timeout 4 --max-time 6 -o /dev/null -w '%{http_code}' "..x.url.." 2>/dev/null")
    local code=tonumber((trim(out))) or 0
    results[#results+1]={name=x.name,http=code,ok=code>=200 and code<400}
   end
   local rr,pp=running();check(rr and pp==pid and route_mode()==mode and (not mode or routepid()==rp),"Tunnel changed during check")
   write(R.."/site-checks.json",json.stringify({pid=pid,route_pid=rp,at=bootup(),results=results}))
  elseif op=="node_probe" then
   local id=str(b.id,32,true);local n=check(byid(d,id),"Unknown node")
   return {test=probe_candidate(d,n,false)}
  elseif op=="automation_save" then
   local a=prefs();check(type(b.auto_start)=="boolean" and type(b.auto_switch)=="boolean","Invalid automation preference")
   check(type(b.backup)=="table" and #b.backup<=16,"Invalid backup list")
   local seen={};local backup={};for _,id in ipairs(b.backup) do check(type(id)=="string" and byid(d,id) and not seen[id],"Invalid backup node");seen[id]=true;backup[#backup+1]=id end
   a.auto_start=b.auto_start;a.auto_switch=b.auto_switch;a.backup=backup
   if a.auto_start then check(run("/etc/init.d/lanunvpn-boot enable"),"Could not enable boot service") else check(run("/etc/init.d/lanunvpn-boot disable"),"Could not disable boot service") end
   write(D.."/automation.json",json.stringify(a))
  elseif op=="subscription_refresh" then
   refresh_catalog()
  elseif op=="audit_test" then
   check(r and listening(pid),"Connect primary VPN first")
   require_memory("allow_chain_probe")
   local n=check(selected(d),"Select primary first")
   local batch=check(parse(read(R.."/subscription-audit.json")),"Load an audit batch first")
   check(batch.token==b.token and batch.primary==n.id and bootup()>=batch.at and bootup()-batch.at<900,
    "Audit batch changed or expired")
   local i=tonumber(b.index)
   local o=check(i and batch.entries[i],"Invalid audit candidate")
   local ok,q=pcall(probe_candidate,d,n,sub_exit({outbound=o},n))
   if i==#batch.entries then os.remove(R.."/subscription-audit.json") end
   if not ok then return {test={ok=false,reason="Candidate unavailable"}} end
   local reason
   if q.dns==false then reason="DNS failed"
   elseif not q.ok then reason="HTTPS failed"
   elseif q.country~=batch.country then reason="Exit country mismatch"
   elseif q.ip==batch.primary_ip then reason="Exit IP matches primary"
   elseif q.dns~=true or type(q.ms)~="number" then reason="Incomplete proof" end
   return {test={ok=not reason,ms=q.ms,reason=reason}}
  elseif op=="subscription_load" or op=="audit_load" then
   return load_subscription(b,d,r,pid)
  elseif op=="subscription_test" or op=="subscription_apply" then
   check(r and listening(pid),"Connect primary VPN first")
   local n=check(selected(d),"Select primary first")
   local cache=check(parse(read(R.."/subscription-candidates.json")),"Load country first")
   check(cache.schema==3 and cache.primary==n.id and bootup()>=cache.at and bootup()-cache.at<900,"Candidate cache expired")
   if op=="subscription_test" then
    require_memory("allow_chain_probe")
    local i=tonumber(b.index);local o=i and cache.entries[i];check(o,"Invalid candidate")
    local results=parse(read(R.."/subscription-results.json")) or {}
    if results.at~=cache.at or results.country~=cache.country or results.primary~=n.id then results={at=cache.at,country=cache.country,primary=n.id,tests={}} end
    local record=results.tests and results.tests[tostring(i)]
    if not b.force and record and type(record.at)=="number" and bootup()-record.at>=0 and bootup()-record.at<120 then return {test=record.test,cached=true} end
    if o.type=="socks" then
     for j=1,(cache.vpn_count or 0) do
      local prior=results.tests and results.tests[tostring(j)]
      check(prior and prior.test and prior.test.ok==false,"Finish encrypted VPN candidates before proxy fallback")
     end
    end
    local ok,q=pcall(probe_candidate,d,n,sub_exit({outbound=o},n))
    if not ok then q={ok=false} end
    q.ok=q.ok==true and type(q.ms)=="number" and q.ip~=cache.primary_ip and q.country==cache.country
    if q.ok then
     local best=parse(read(R.."/subscription-best.json"))
     if not best or q.ms<(best.ms or 999999) then write(R.."/subscription-best.json",json.stringify({country=cache.country,primary=n.id,primary_ip=cache.primary_ip,ip=q.ip,ms=q.ms,at=bootup(),outbound=o,source=source_name(cache.sources and cache.sources[i])})) end
    end
    results.tests[tostring(i)]={at=bootup(),test=q}
    write(R.."/subscription-results.json",json.stringify(results))
    return {test=q}
   end
   local best=check(parse(read(R.."/subscription-best.json")),"No verified country exit")
   check(best.primary==n.id and best.country==cache.country and bootup()-best.at<600,"Country proof expired");if b.country then check(b.country==best.country,"Country changed; verify the selected country again") end
   local a=prefs();a.chain="";a.global_exit=best;save_exit(d,a)
  elseif op=="chain_save" then
   local a=prefs();local id=str(b.id,32,false);
   if id~="" then check(r and listening(pid),"Connect primary VPN first");local n=check(selected(d),"Select primary first");local e=check(byid(d,id),"Unknown exit");testconfig(n,chainconfig(n,e)) end
   a.chain=id;a.global_exit=nil;save_exit(d,a)
  elseif op=="chain_test" then
   local n=check(selected(d),"Select primary first");check(getexit(d,n),"Choose a GhostChain exit first")
   local q=probe_candidate(d,n)
   local a=prefs().global_exit
   if a then local primary=probe_candidate(d,n,false);q.ok=q.ok and primary.ok and q.ip~=primary.ip and q.country==a.country end
   return {test=q}
  elseif op=="boot_start" then
   check(not os.getenv("REQUEST_METHOD"),"Boot command local only")
   boot_reconnect(d)
  elseif op=="add" then
   local n=validate(b.node);check(#d.nodes<64,"Node limit reached")
   testconfig(n);n.id=trim(capture("openssl rand -hex 8"));check(n.id:match("^%x+$") and #n.id==16,"Cannot generate node ID")
   d.nodes[#d.nodes+1]=n;if d.selected=="" then d.selected=n.id end;write(D.."/nodes.json",json.stringify(d))
  elseif op=="details" or op=="edit" then
   local id=str(b.id,32,true);local idx;for k,n in ipairs(d.nodes) do if n.id==id then idx=k end end;check(idx,"Unknown node")
   local old=d.nodes[idx]
   if op=="details" then local out={};for k,v in pairs(old) do if k~="credential" then out[k]=v end end;return {node=out} end
   check(not r or d.selected~=id,"Stop LanunVPN before editing the active node")
   check(not route_ready() or d.selected~=id,"Disable router mode before editing the active node")
   check(type(b.node)=="table","Invalid node")
   if b.node.credential=="" or b.node.credential==nil then b.node.credential=old.credential end
   local n=validate(b.node);testconfig(n);n.id=id;d.nodes[idx]=n;write(D.."/nodes.json",json.stringify(d));if d.selected==id then invalidate_candidates() end
  elseif op=="primary_select" then
   local id=str(b.id,32,true);local target=check(byid(d,id),"Unknown primary node")
   if d.selected~=id then
    local a=prefs();a.chain="";a.global_exit=nil
    if r then save_exit(d,a,target)
    else
     check(not route_mode() and not route_ready() and not read(R.."/switch.guard"),"Stop prepared routing first")
     write(D.."/automation.json",json.stringify(a));d.selected=id;write(D.."/nodes.json",json.stringify(d))
    end
    invalidate_candidates()
   end
  elseif op=="select" or op=="delete" then
   local id=str(b.id,32,true);local idx;for k,n in ipairs(d.nodes) do if n.id==id then idx=k end end;check(idx,"Unknown node")
   if op=="select" then check(not prefs().global_exit,"Disable public exit before selecting another primary");if prefs().chain~="" then local e=check(byid(d,prefs().chain),"GhostChain exit missing");check(e.id~=id and e.core==d.nodes[idx].core,"Choose compatible primary or disable GhostChain") end;check(not route_mode() and not route_ready(),"Disable router mode first");check(not r,"Stop LanunVPN before changing active node");d.selected=id
   else check(prefs().chain~=id,"Remove GhostChain exit first");check(not r or d.selected~=id,"Stop LanunVPN before deleting active node");table.remove(d.nodes,idx);if d.selected==id then d.selected=d.nodes[1] and d.nodes[1].id or "" end end
   write(D.."/nodes.json",json.stringify(d));invalidate_candidates()
  elseif op=="route_prepare" then
   prepare_route(d,(b.profile=="full" or b.profile=="udp4") and b.profile or "compat")
  elseif op=="route_enable" then
   enable_route()
  elseif op=="route_commit" then
   check(route_mode(),"Router mode is not active")
   check(run(ROUTE.." commit"),"Trial expired or not pending")
  elseif op=="route_disable" then route_stop()
  elseif op=="start" or op=="start_local" then
   check(not read(R.."/switch.guard"),"Press STOP to clear previous LAN switch protection");check(not r,"LanunVPN core already running");check(not occupied(),"Loopback port in use")
   local n=check(selected(d),"Add and select a node first");if op=="start" then local a=prefs();if a.global_exit or a.chain~="" then a.global_exit=nil;a.chain="";save_exit(d,a);invalidate_candidates() end end;if op=="start_local" then start_node(d,n) else start_lan(d,n) end
  elseif op=="stop" then
   route_stop();check(run(SERVICE.." stop"),"Failed to stop core");sing_stop("active");check(run(GUARD.." disable"),"Could not release LAN switch protection");os.remove(R.."/proof.json");for i=1,5 do if not running() then break end;run("sleep 1") end;check(not running(),"Core is still stopping; refresh status");local a=prefs();if a.global_exit or a.chain~="" then a.global_exit=nil;a.chain="";write(D.."/automation.json",json.stringify(a));invalidate_candidates() end
  elseif op=="probe" then
   check(r and listening(pid),"Start LanunVPN and wait for both proxy ports")
   local proof=verify_exit(route_trace(10881))
   proof.pid=pid;proof.at=bootup();write(R.."/proof.json",json.stringify(proof))
  else fail("Unsupported action") end
  return status()
 end)
end
local function reply(code,v)
 local label=({[200]="OK",[400]="Bad Request",[401]="Unauthorized",[403]="Forbidden",[405]="Method Not Allowed",[413]="Payload Too Large",[500]="Internal Server Error"})[code] or "Error"
 io.write("Status: "..code.." "..label.."\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n"..json.stringify(v).."\n")
end
local function lan_request()
 local remote=os.getenv("REMOTE_ADDR") or ""
 local prefix=LAN_IP:match("^(%d+%.%d+%.%d+%.)%d+$")
 local n=prefix and remote:sub(1,#prefix)==prefix and tonumber(remote:sub(#prefix+1))
 local canonical=n and n%1==0 and tostring(n)==remote:sub(#prefix+1)
 if not canonical or n<1 or n>254 then return false,"LAN clients only" end
 local host=LAN_IP..":10101";local base="http://"..host
 if os.getenv("HTTP_HOST")~=host then return false,"Host rejected" end
 local origin=os.getenv("HTTP_ORIGIN")
 if origin and origin~=base then return false,"Origin rejected" end
 if os.getenv("REQUEST_METHOD")=="POST" and origin~=base and (origin~=nil or (os.getenv("HTTP_REFERER") or ""):sub(1,#(base.."/"))~=(base.."/")) then return false,"Same-origin console request required" end
 local site=os.getenv("HTTP_SEC_FETCH_SITE")
 if site and site~="same-origin" and site~="none" then return false,"Cross-site request rejected" end
 return true
end
if os.getenv("REQUEST_METHOD") then
 local allowed,reason=lan_request();if not allowed then reply(403,{error=reason});return end
 local method=os.getenv("REQUEST_METHOD");local b
 if method=="GET" then b={action=os.getenv("QUERY_STRING")=="view=telemetry" and "telemetry" or "status"} elseif method=="POST" then
  local size=tonumber(os.getenv("CONTENT_LENGTH") or "0");if not size or size<1 or size>32768 or size%1~=0 then reply(413,{error="Invalid body length"});return end
  if (os.getenv("CONTENT_TYPE") or ""):match("^application/json")==nil then reply(400,{error="JSON required"});return end
  b=parse(io.read(size));if type(b)~="table" then reply(400,{error="Invalid JSON"});return end
 else reply(405,{error="Method not allowed"});return end
 local ok,v=pcall(action,b);if ok then reply(200,v)else reply(400,{error=type(v)=="string" and not v:find("backend.lua:") and v or "Operation failed"}) end
else
 local op=arg[1] or "status";local ok,v=pcall(action,{action=op});if ok then print(json.stringify(v)) else io.stderr:write("LanunVPN: operation failed\n");os.exit(1) end
end

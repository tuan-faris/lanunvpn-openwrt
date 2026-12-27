-- Multi-source catalog and isolated sing-box configuration. No provider routes or scripts accepted.
local M={}
local protocols={vless=true,vmess=true,trojan=true,shadowsocks=true}
local function txt(v,max) return type(v)=="string" and #v>0 and #v<=max and not v:find("[%z\r\n]") end
function M.catalog(body)
 local out,seen={},{}
 for line in body:gmatch("[^\r\n]+") do
  local cc,n=line:match("`([A-Z][A-Z])`%)%s*|%s*(%d+)%s*|")
  if cc and tonumber(n)>0 and not seen[cc] and line:find("singbox-"..cc..".json",1,true) then
   seen[cc]=true;out[#out+1]={country=cc,count=tonumber(n)}
  end
 end
 table.sort(out,function(a,b)return a.country<b.country end)
 return out
end
local function fields(src,names)
 local o={};if type(src)~="table" then return o end
 for _,k in ipairs(names) do local v=src[k];if type(v)=="boolean" or type(v)=="number" or txt(v,8192) then o[k]=v end end
 return o
end
function M.sanitize(x,public_ipv4)
 -- Public proxy fallback accepts only explicit unauthenticated SOCKS5 on public IPv4.
 if type(x)=="table" and x.type=="socks" then
  local port=tonumber(x.server_port)
  if x.version~="5" or not public_ipv4(x.server) or not port or port<1 or port>65535 or port%1~=0 then return nil end
  return {type="socks",server=x.server,server_port=port,version="5",tag="exit",detour="primary"}
 end
 if type(x)~="table" or not protocols[x.type] or not txt(x.server,253) then return nil end
 -- Restrict to public IPv4 or normal DNS names. DNS names are passed through primary SOCKS.
 local host=x.server
 if host:match("^[%d%.]+$") then if not public_ipv4(host) then return nil end
 elseif not host:match("^[%w][%w%.%-]*%.[%a][%w%-]*$") or host:lower():match("%.local$") or host:lower():match("%.localhost$") or host:lower():match("%.internal$") then return nil end
 local port=tonumber(x.server_port);if not port or port<1 or port>65535 or port%1~=0 then return nil end
 if x.type=="vless" or x.type=="vmess" then if not txt(x.uuid,80) then return nil end
 elseif not txt(x.password,1024) then return nil end
 local o=fields(x,{"type","server","uuid","password","method","flow","security","alter_id","packet_encoding"})
 o.server_port=port;o.tag="exit";o.detour="primary"
 if type(x.tls)=="table" and x.tls.enabled==true then
  o.tls=fields(x.tls,{"enabled","server_name"});o.tls.insecure=false
  if type(x.tls.alpn)=="table" then o.tls.alpn={};for _,v in ipairs(x.tls.alpn) do if txt(v,64) then o.tls.alpn[#o.tls.alpn+1]=v end end end
  if type(x.tls.utls)=="table" then o.tls.utls=fields(x.tls.utls,{"enabled","fingerprint"}) end
  if type(x.tls.reality)=="table" then o.tls.reality=fields(x.tls.reality,{"enabled","public_key","short_id"}) end
 end
 if type(x.transport)=="table" then
  local t=x.transport
  if not ({ws=true,http=true,httpupgrade=true,grpc=true})[t.type] then return nil end
  o.transport=fields(t,{"type","path","host","service_name","method","max_early_data","early_data_header_name"})
  if type(t.host)=="table" then local h={};for _,v in ipairs(t.host) do if txt(v,253) then h[#h+1]=v end end;o.transport.host=h end
  if type(t.headers)=="table" then local h=t.headers.Host or t.headers.host;if txt(h,253) then o.transport.headers={Host=h} end end
 end
 return o
end
-- Parse provider URI data only; never execute subscription scripts or inherit routing rules.
local function unescape(s)
 return (s:gsub("%%(%x%x)",function(h)return string.char(tonumber(h,16))end))
end
local function base64(s)
 local abc="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
 s=s:gsub("-","+"):gsub("_","/"):gsub("=+$","")
 if s:find("[^A-Za-z0-9+/]") or #s%4==1 then return nil end
 local out,n,b={},0,0
 for i=1,#s do
  local v=abc:find(s:sub(i,i),1,true);b=b*64+v-1;n=n+6
  if n>=8 then n=n-8;out[#out+1]=string.char(math.floor(b/2^n));b=b%2^n end
 end
 return table.concat(out)
end
local function country(label)
 label=unescape(label or "")
 -- UTF-8 regional-indicator pair: F0 9F 87 A6..BF.
 local a,b=label:match("\240\159\135([\166-\191])\240\159\135([\166-\191])")
 if a then return string.char(a:byte()-101,b:byte()-101) end
end
local function query(s)
 local q={}
 for k,v in (s or ""):gmatch("([^&=]+)=([^&]*)") do k=unescape(k);if q[k]~=nil then return nil end;q[k]=unescape(v) end
 return q
end
local function split(s)
 local a={};for v in (s or ""):gmatch("[^,]+") do a[#a+1]=v end;return a
end
function M.uri(line,public_ipv4,parse_json)
 if #line>8192 then return nil end
 local protocol,body=line:match("^([%w]+)://(.+)$")
 if not protocol then return nil end
 local raw,label=body:match("^([^#]+)#(.*)$");raw=raw or body
 local cc=country(label)
 local addr,params=raw:match("^([^?]+)%?(.*)$");addr=addr or raw
 local q=query(params);if not q then return nil end
 local auth,host,port=addr:match("^([^@]+)@([^:@]+):(%d+)/?$")
 if protocol=="vmess" and not auth and parse_json then
  local decoded=base64(addr);local ok,j=pcall(parse_json,decoded or "")
  if not ok or type(j)~="table" then return nil end
  cc=cc or country(j.ps);auth,host,port=j.id,j.add,j.port
  q={type=j.net,security=j.tls,host=j.host,path=j.path,sni=j.sni,fp=j.fp,encryption=j.scy,aid=j.aid,alpn=j.alpn}
 end
 if not cc or not auth or not host or not port then return nil end
 local x={type=protocol,server=host,server_port=tonumber(port)}
 auth=unescape(auth)
 if protocol=="vless" or protocol=="vmess" then
  if not auth:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") then return nil end
  x.uuid=auth
  if protocol=="vless" then
   if q.encryption and q.encryption~="" and q.encryption~="none" then return nil end
   if q.flow and q.flow~="" then if q.flow~="xtls-rprx-vision" then return nil end;x.flow=q.flow end
  else x.security=q.encryption~="none" and q.encryption or "none";x.security=x.security or "auto";x.alter_id=tonumber(q.aid) or 0 end
 elseif protocol=="trojan" then x.password=auth
 elseif protocol=="ss" then
  if q.plugin or q.security=="reality" or q.security=="tls" then return nil end
  local plain=auth:find(":",1,true) and auth or base64(auth)
  if not plain then return nil end
  x.type="shadowsocks";x.method,x.password=plain:match("^([^:]+):(.+)$")
  if not x.method or not x.password then return nil end
 else return nil end
 local sec=q.security or ""
 if sec=="tls" or sec=="reality" then
  x.tls={enabled=true,server_name=q.sni~="" and q.sni or host,insecure=false}
  if q.alpn and q.alpn~="" then x.tls.alpn=split(q.alpn) end
  if q.fp and q.fp~="" then x.tls.utls={enabled=true,fingerprint=q.fp} end
  if sec=="reality" then
   if not q.pbk or #q.pbk~=43 or q.pbk:find("[^%w_%-]") or (q.sid and (#q.sid>16 or #q.sid%2~=0 or q.sid:find("[^%x]"))) then return nil end
   if not x.tls.utls then x.tls.utls={enabled=true,fingerprint="chrome"} end
   x.tls.reality={enabled=true,public_key=q.pbk,short_id=q.sid or ""}
  end
 elseif x.type~="shadowsocks" then return nil end
 local t=q.type or "tcp"
 if t=="" or t=="tcp" or t=="raw" then
  if q.headerType and q.headerType~="" and q.headerType~="none" then return nil end
 elseif t=="ws" or t=="httpupgrade" then
  x.transport={type=t,path=q.path or "/"};if q.host and q.host~="" then if t=="ws" then x.transport.headers={Host=q.host} else x.transport.host=q.host end end
 elseif t=="grpc" then
  if q.mode and q.mode~="" and q.mode~="gun" then return nil end
  x.transport={type=t,service_name=q.serviceName or q.service_name or ""}
 elseif t=="http" or t=="h2" then x.transport={type="http",path=q.path or "/",host=split(q.host)}
 else return nil end -- XHTTP and unknown transports are not silently downgraded.
 if q.packetEncoding=="xudp" or q.packetEncoding=="packetaddr" then x.packet_encoding=q.packetEncoding end
 local o=M.sanitize(x,public_ipv4);if o then return o,cc end
end
local function identity(v)
 if type(v)~="table" then local s=tostring(v);return type(v)..#s..":"..s end
 local k={};for key in pairs(v) do k[#k+1]=key end
 table.sort(k,function(a,b)return tostring(a)<tostring(b) end)
 local parts={};for _,key in ipairs(k) do parts[#parts+1]=identity(key)..identity(v[key]) end
 return "{"..table.concat(parts).."}"
end
function M.flaafix(body,public_ipv4,parse_json,only,limit)
 local entries,counts,seen={}, {}, {}
 for line in body:gmatch("[^\r\n]+") do
  local o,cc=M.uri(line,public_ipv4,parse_json)
  if o and M.encrypted(o) and (not only or cc==only) then
   local key=cc..identity(o)
   if not seen[key] then
    seen[key]=true;counts[cc]=(counts[cc] or 0)+1
    if only then entries[#entries+1]=o;if #entries>=limit then break end end
   end
  end
 end
 return entries,counts
end
-- Bounded, plain/Base64 sub feeds selected from mehdirzfx/v2ray-sub.
function M.mehdi(body,public_ipv4,parse_json,only,limit,seen)
 local entries,counts={},{};seen=seen or {}
 if type(body)~="string" or #body>524288 then return entries,counts end
 if not body:find("://",1,true) then
  body=base64(body:gsub("%s+","")) or ""
 end
 for line in body:gmatch("[^\r\n]+") do
  local o,cc=M.uri(line:match("^%s*(.-)%s*$"),public_ipv4,parse_json)
  if o and M.encrypted(o) and (not only or cc==only) then
   local key=cc..identity(o)
   if not seen[key] then
    seen[key]=true;counts[cc]=(counts[cc] or 0)+1
    if only then entries[#entries+1]=o;if #entries>=limit then break end end
   end
  end
 end
 return entries,counts
end
function M.merge_catalog(au,fl,prox,ipl,mehdi)
 local map,list={},{}
 local function add(cc,source,n)
  if n>0 then
   if not map[cc] then map[cc]={country=cc,count=0,sources={}};list[#list+1]=map[cc] end
   local k=map[cc];k.count=k.count+n;k.sources[source]=n
  end
 end
 for _,v in ipairs(au or {}) do add(v.country,"Au1rxx",v.count) end
 for cc,n in pairs(fl or {}) do add(cc,"Flaafix",n) end
 for cc,n in pairs(prox or {}) do add(cc,"Proxifly",n) end
 for cc,n in pairs(ipl or {}) do add(cc,"IPLocate",n) end
 for cc,n in pairs(mehdi or {}) do add(cc,"Mehdirzfx",n) end
 table.sort(list,function(a,b)return a.country<b.country end);return list
end
function M.mix(au,fl,limit)
 local out,sources,seen={}, {}, {}
 for i=1,math.max(#au,#fl) do
  for _,v in ipairs({{o=au[i],s="Au1rxx"},{o=fl[i],s="Flaafix"}}) do
   if v.o then local key=identity(v.o)
    if not seen[key] then seen[key]=true;out[#out+1]=v.o;sources[#out]=v.s;if #out>=limit then return out,sources end end
   end
  end
 end
 return out,sources
end
function M.encrypted(o)
 if type(o)~="table" then return false end
 if o.tls and o.tls.enabled==true then return true end
 if o.type=="shadowsocks" then return type(o.method)=="string" and o.method~="none" and o.method~="plain" end
 return o.type=="vmess" and type(o.security)=="string" and o.security~="none" and o.security~="zero"
end
-- Proxifly CSV has explicit country; IPLocate country shard has plain URIs.
function M.proxy_list(body,public_ipv4,source,only,limit)
 local entries,counts,seen={}, {}, {}
 for line in body:gmatch("[^\r\n]+") do
  local ip,port,cc
  if source=="Proxifly" then ip,port,cc=line:match("^socks5://([%d%.]+):(%d+),([A-Z][A-Z]),")
  elseif source=="IPLocate" and only then ip,port=line:match("^socks5://([%d%.]+):(%d+)%s*$");cc=only end
  if ip and cc and (not only or cc==only) then
   local o=M.sanitize({type="socks",version="5",server=ip,server_port=tonumber(port)},public_ipv4)
   if o then
    local key=cc..":"..ip..":"..o.server_port
    if not seen[key] then
     seen[key]=true;counts[cc]=(counts[cc] or 0)+1
     if only then entries[#entries+1]=o;if #entries>=limit then break end end
    end
   end
  end
 end
 return entries,counts
end
function M.prioritize(au,fl,prox,ipl,batch,mehdi)
 local function only_encrypted(list)
  local out={};for _,o in ipairs(list) do if M.encrypted(o) then out[#out+1]=o end end;return out
 end
 local out,sources,seen={},{},{}
 local groups={{items=only_encrypted(au),name="Au1rxx"},{items=only_encrypted(fl),name="Flaafix"},{items=only_encrypted(mehdi or {}),name="Mehdirzfx"}}
 local max=math.max(#groups[1].items,#groups[2].items,#groups[3].items)
 for i=1,max do
  for _,g in ipairs(groups) do
   local o=g.items[i]
   if o and #out<batch then local key=identity(o);if not seen[key] then seen[key]=true;out[#out+1]=o;sources[#out]=g.name end end
  end
  if #out>=batch then break end
 end
 local vpn_count=#out
 local p,ps=M.mix(prox,ipl,batch)
 for i,o in ipairs(p) do out[#out+1]=o;sources[#sources+1]=ps[i]=="Au1rxx" and "Proxifly" or "IPLocate" end
 return out,sources,vpn_count
end
function M.config(outbound,primaryport,exitport,dnsport,adblock)
 local c={log={level="warn"},inbounds={{type="socks",tag="local",listen="127.0.0.1",listen_port=exitport}},
 outbounds={outbound,{type="socks",tag="primary",server="127.0.0.1",server_port=primaryport,version="5"}},
 route={final="exit"}}
 if dnsport then
  c.inbounds[#c.inbounds+1]={type="direct",tag="lanun-dns",listen="127.0.0.1",listen_port=dnsport}
  c.dns={servers={{type="https",tag="exit-doh",server=adblock and "94.140.14.14" or "1.1.1.1",server_port=443,path="/dns-query",tls={enabled=true,server_name=adblock and "dns.adguard-dns.com" or "cloudflare-dns.com"},detour="exit"}},final="exit-doh"}
  c.route.rules={{inbound={"lanun-dns"},action="hijack-dns"}}
 end
 return c
end
return M

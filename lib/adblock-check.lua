-- Verify an intercepted DNS query returns blocking response. No WAN fallback.
local nixio=require("nixio")
local profile=arg[1] or "compat"
assert(profile=="compat" or profile=="udp4" or profile=="full")
local f=io.open("/etc/lanunvpn/lan-ip","r");local host=f and f:read("*l") or "192.168.1.1";if f then f:close() end
assert(host:match("^%d+%.%d+%.%d+%.%d+$"),"Invalid LAN address"); local port=12390
if profile~="compat" then host,port="127.0.0.1",12392 end
local function query(name)
 local labels={}
 for label in name:gmatch("[^.]+") do labels[#labels+1]=string.char(#label)..label end
 local q=string.char(0x4c,0x41,1,0,0,1,0,0,0,0,0,0)..table.concat(labels)..string.char(0,0,1,0,1)
 local sock=assert(nixio.socket("inet","dgram"));assert(sock:connect(host,port));assert(sock:send(q)==#q)
 local r=nixio.poll({{fd=sock,events=nixio.poll_flags("in")}},4000)
 if not r or r<=0 then sock:close();return nil end
 local s=sock:recv(4096);sock:close()
 if not s or #s<12 or s:byte(1)~=0x4c or s:byte(2)~=0x41 or s:byte(3)<128 or s:byte(3)%4>=2 then return nil end
 return s
end
local function blocked(s)
 if not s then return false end
 local rcode=s:byte(4)%16
 if rcode==3 then return true end
 if rcode~=0 then return false end
 local n=s:byte(7)*256+s:byte(8);if n==0 then return false end
 local p=13
 local function skipname()
  while p<=#s do local b=s:byte(p);p=p+1
   if b==0 then return true elseif b>=192 then p=p+1;return p<=#s+1 elseif b>63 then return false else p=p+b end
  end
  return false
 end
 if not skipname() then return false end;p=p+4
 local found=false
 for _=1,n do
  if not skipname() or p+9>#s then return false end
  local t=s:byte(p)*256+s:byte(p+1);local len=s:byte(p+8)*256+s:byte(p+9);p=p+10
  if p+len-1>#s then return false end
  if t==1 and len==4 then
   if s:sub(p,p+3)~=string.char(0,0,0,0) then return false end;found=true
  end
  p=p+len
 end
 return found
end
-- AdGuard DNS returns NXDOMAIN or zero-address for known ad domains.
assert(blocked(query("ad.doubleclick.net")) or blocked(query("pagead2.googlesyndication.com")),"Ad blocking not verified")
print("Ad domain blocked")

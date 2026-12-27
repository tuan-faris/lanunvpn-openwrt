-- Probe UDP and optionally TCP DNS through the configured listener. No direct fallback.
local nixio=require("nixio")
local profile=arg[1] or "compat"
local f=io.open("/etc/lanunvpn/lan-ip","r");local host=f and f:read("*l") or "192.168.1.1";if f then f:close() end
assert(host:match("^%d+%.%d+%.%d+%.%d+$"),"Invalid LAN address"); local port=12390
if profile=="full" or profile=="udp4" then host,port="127.0.0.1",12392
elseif profile=="candidate" then host,port="127.0.0.1",10916 end
local q=string.char(0x4c,0x56,1,0,0,1,0,0,0,0,0,0,7).."example"..string.char(3).."com"..string.char(0,0,1,0,1)
local function wait(sock)
 local r=nixio.poll({{fd=sock,events=nixio.poll_flags("in")}},5000)
 assert(r and r>0,"DNS timeout")
end
local function exact(sock,n)
 local a=""
 while #a<n do wait(sock);local b=assert(sock:recv(n-#a));assert(#b>0,"DNS EOF");a=a..b end
 return a
end
local function validate(s)
 assert(#s>=12 and s:byte(1)==0x4c and s:byte(2)==0x56 and s:byte(3)>=128 and s:byte(4)%16==0 and s:byte(7)*256+s:byte(8)>0,"DNS response invalid")
end
local sock=assert(nixio.socket("inet","dgram"))
assert(sock:connect(host,port));assert(sock:send(q)==#q);wait(sock)
validate(assert(sock:recv(4096)));sock:close()
if arg[2]=="both" then
 sock=assert(nixio.socket("inet","stream"));assert(sock:connect(host,port))
 local framed=string.char(math.floor(#q/256),#q%256)..q
 assert(sock:send(framed)==#framed);local len=exact(sock,2)
 local n=len:byte(1)*256+len:byte(2);assert(n>=12 and n<=65535)
 validate(exact(sock,n));sock:close()
end
print("DNS verified")

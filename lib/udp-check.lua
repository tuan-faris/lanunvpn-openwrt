-- SOCKS5 UDP ASSOCIATE to a public STUN server, no direct fallback.
-- Tests non-DNS UDP through the route core, not the LAN TPROXY path.
local nixio=require("nixio")
local tcp=assert(nixio.socket("inet","stream"))
local udp=assert(nixio.socket("inet","dgram"))
local function wait(s)
 local a={{fd=s,events=nixio.poll_flags("in")}}
 assert(nixio.poll(a,5000)>0,"timeout")
end
local function exact(n)
 local t=""
 while #t<n do wait(tcp);local s=assert(tcp:recv(n-#t));assert(#s>0,"EOF");t=t..s end
 return t
end
assert(tcp:connect("127.0.0.1",10883))
assert(tcp:send(string.char(5,1,0)))
assert(exact(2)==string.char(5,0),"SOCKS authentication")
assert(tcp:send(string.char(5,3,0,1,0,0,0,0,0,0)))
local h=exact(4);assert(h:byte(1)==5 and h:byte(2)==0 and h:byte(4)==1,"UDP associate not supported")
local a=exact(4);assert(a==string.char(127,0,0,1) or a==string.char(0,0,0,0),"Non-loopback UDP relay")
local p=exact(2);local port=p:byte(1)*256+p:byte(2);assert(port>0)
assert(udp:connect("127.0.0.1",port))
local host="stun.cloudflare.com"
local tx="LanunUDPTest"
local msg=string.char(0,1,0,0,0x21,0x12,0xa4,0x42)..tx
local request=string.char(0,0,0,3,#host)..host..string.char(13,150)..msg
assert(udp:send(request));wait(udp)
local out=assert(udp:recv(4096))
local typ=out:byte(4);local start
if typ==1 then start=11 elseif typ==4 then start=23 elseif typ==3 then start=8+out:byte(5) else error("Invalid SOCKS response") end
local m=out:sub(start)
assert(#m>=20 and m:sub(1,2)==string.char(1,1) and m:sub(5,8)==string.char(0x21,0x12,0xa4,0x42) and m:sub(9,20)==tx,"Invalid STUN response")
tcp:close();udp:close();print("NON_DNS_UDP_VERIFIED")

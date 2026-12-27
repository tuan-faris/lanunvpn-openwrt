local M=dofile("lib/subscription.lua")
local o={type="socks",server="8.8.8.8",server_port=1080,tag="exit",detour="primary",version="5"}
local on=M.config(o,10911,10912,10915,true)
local off=M.config(o,10911,10912,10915,false)
assert(on.dns.servers[1].server=="94.140.14.14" and on.dns.servers[1].tls.server_name=="dns.adguard-dns.com" and on.dns.servers[1].detour=="exit")
assert(off.dns.servers[1].server=="1.1.1.1" and off.dns.servers[1].detour=="exit")
local response
package.preload.nixio=function()return {poll=function()return 1 end,poll_flags=function()return 1 end,socket=function()
 return {connect=function()return true end,send=function(_,q)return #q end,recv=function()return response end,close=function()end}
end}end
local function fake(rcode,ip)
 local hdr=string.char(0x4c,0x41,0x81,0x80+rcode,0,1,0,ip and 1 or 0,0,0,0,0)
 return hdr..string.char(1).."a"..string.char(0,0,1,0,1)..(ip and string.char(0xc0,12,0,1,0,1,0,0,0,0,0,4)..ip or "")
end
arg={"compat"}
response=fake(3);assert(pcall(dofile,"lib/adblock-check.lua"))
response=fake(0,string.char(0,0,0,0));assert(pcall(dofile,"lib/adblock-check.lua"))
response=fake(0,string.char(8,8,8,8));assert(not pcall(dofile,"lib/adblock-check.lua"))
response=fake(2);assert(not pcall(dofile,"lib/adblock-check.lua"))
print("Filtered DNS config, NXDOMAIN and zero-IP verification, normal answer and SERVFAIL rejection passed")

local M=dofile("lib/subscription.lua")
local function public(ip) return ip=="8.8.8.8" or ip=="9.9.9.9" or ip=="1.1.1.1" end
local p,pc=M.proxy_list("socks5://8.8.8.8:1080,RU,Moscow\nsocks5://8.8.8.8:1080,RU,Moscow\nhttp://9.9.9.9:80,RU,Moscow\nsocks5://192.168.1.1:1080,RU,Unknown\nsocks5://9.9.9.9:1080,JP,Tokyo",public,"Proxifly","RU",5)
assert(#p==1 and pc.RU==1 and not pc.JP)
local i,ic=M.proxy_list("socks5://8.8.8.8:1080\nsocks5://1.1.1.1:1080\nsocks4://9.9.9.9:1080\nsocks5://9.9.9.9:99999\nhttp://8.8.8.8:80",public,"IPLocate","RU",5)
assert(#i==2 and ic.RU==2)
local _,counts=M.proxy_list("socks5://8.8.8.8:1080,RU,Moscow\nsocks5://9.9.9.9:1080,JP,Tokyo",public,"Proxifly")
assert(counts.RU==1 and counts.JP==1)
local c=M.merge_catalog({{country="RU",count=1}},{RU=2},counts,ic);assert(#c==2 and c[2].sources.IPLocate==2 and c[2].count==6)
local enc={type="vless",server="8.8.8.8",server_port=443,uuid="id",tls={enabled=true},tag="exit",detour="primary"}
local non={type="vless",server="9.9.9.9",server_port=80,uuid="id"}
local entries,sources,n=M.prioritize({non,enc},{enc},p,i,3)
assert(n==1 and #entries==3 and sources[1]=="Au1rxx" and sources[2]=="Proxifly" and sources[3]=="IPLocate")
assert(entries[2].type=="socks" and entries[3].server=="1.1.1.1")
local safe=assert(M.sanitize(entries[2],public));assert(safe.detour=="primary" and safe.version=="5")
assert(not M.sanitize({type="socks",version="4",server="8.8.8.8",server_port=1080},public))
local cfg=M.config(safe,10911,10912,10915);assert(cfg.route.final=="exit" and cfg.dns.servers[1].detour=="exit" and cfg.outbounds[1].detour=="primary")
print("Four-source merge, country filtering, VPN-first priority, SOCKS5 dedupe, public-IP restriction, chained DNS passed")

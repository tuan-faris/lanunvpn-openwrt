local m=dofile("lib/subscription.lua")
local catalog=m.catalog([[| 🇸🇬 Singapore (`SG`) | 357 | [singbox-SG.json](https://example.org) |
| Japan (`JP`) | 148 | [singbox-JP.json](https://example.org) |
| None (`XX`) | 0 | [singbox-XX.json](https://example.org) |
| Invalid (`YY`) | 5 | missing |
| 🇸🇬 Singapore (`SG`) | 357 | [singbox-SG.json](https://example.org) |]])
assert(#catalog==2 and catalog[1].country=="JP" and catalog[2].count==357)
local function public(ip)return ip=="8.8.8.8" end
local v=assert(m.sanitize({type="vless",server="8.8.8.8",server_port=443,uuid="test",detour="direct",routing_mark=44,tls={enabled=true,insecure=true,server_name="test.example"},transport={type="ws",path="/",headers={Host="host.example",Cookie="secret"}}},public))
assert(v.detour=="primary" and v.tag=="exit" and not v.routing_mark and not v.tls.insecure and not v.transport.headers.Cookie)
assert(not m.sanitize({type="hysteria2",server="8.8.8.8",server_port=443,password="x"},public))
assert(not m.sanitize({type="trojan",server="192.168.1.1",server_port=443,password="x"},public))
assert(not m.sanitize({type="trojan",server="local.local",server_port=443,password="x"},public))
local c=m.config(v,10911,10912)
assert(#c.outbounds==2 and c.route.final=="exit" and c.outbounds[2].server=="127.0.0.1" and c.outbounds[2].server_port==10911 and c.inbounds[1].listen_port==10912)
print("Subscription catalog, sanitizer, supported protocol, loopback bridge and no direct fallback fixtures passed")

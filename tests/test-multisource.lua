local m=dofile("lib/subscription.lua")
local function public(ip)return ip=="8.8.8.8" or ip=="9.9.9.9" end
local id="12345678-1234-1234-1234-123456789abc"
local base="vless://"..id.."@8.8.8.8:443?security=reality&flow=xtls-rprx-vision&pbk="..string.rep("A",43).."&sid=0123&fp=chrome&sni=example.com"
local jp=base.."&type=tcp# 🇯🇵 Japan"
local sg=base.."&type=grpc&serviceName=test%2Fservice# %F0%9F%87%B8%F0%9F%87%AC Singapore"
local ws="vmess://"..id.."@9.9.9.9:443?security=tls&type=ws&host=example.com&path=%2Fws&allowInsecure=1# 🇯🇵 Japan"
local o,cc=m.uri(jp,public);assert(o and cc=="JP" and o.tls.reality.enabled and o.detour=="primary" and o.tls.insecure==false)
local g,gc=m.uri(sg,public);assert(g and gc=="SG" and g.transport.service_name=="test/service")
local w,wc=m.uri(ws,public);assert(w and wc=="JP" and w.transport.headers.Host=="example.com" and w.tls.insecure==false)
assert(not m.uri(base.."&type=xhttp# 🇯🇵 Japan",public))
assert(not m.uri(base.."&type=tcp&headerType=http# 🇯🇵 Japan",public))
assert(not m.uri(jp:gsub("8.8.8.8","192.168.1.1",1),public))
assert(not m.uri(base.."&type=tcp# no country code",public))
assert(not m.uri(base.."&type=tcp&security=tls# 🇯🇵 Japan",public))
local fixture=table.concat({"# profile",jp,jp,sg,ws},"\n")
local _,counts=m.flaafix(fixture,public);assert(counts.JP==2 and counts.SG==1)
local f=m.flaafix(fixture,public,nil,"JP",10);assert(#f==2)
local merged=m.merge_catalog({{country="JP",count=4},{country="MY",count=1}},counts)
assert(#merged==3 and merged[1].country=="JP" and merged[1].count==6 and merged[1].sources.Flaafix==2)
assert(#m.merge_catalog({},counts)==2 and #m.merge_catalog({{country="JP",count=1}}, {})==1)
local out,src=m.mix({o,g},{o,w},4);assert(#out==3 and src[1]=="Au1rxx" and src[3]=="Flaafix")
local alt,as=m.mix({g},{w},2);assert(#alt==2 and as[2]=="Flaafix")
assert(#m.mix({},f,1)==1)
print("Multi-source catalog, country URI parser, strict TLS, dedupe, fallback and candidate limits passed")

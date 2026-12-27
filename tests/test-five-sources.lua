local M=dofile('lib/subscription.lua')
local public=function(ip) return ip=='8.8.8.8' or ip=='9.9.9.9' end
local l='vless://00000000-0000-4000-8000-000000000001@8.8.8.8:443?security=tls&type=ws#🇯🇵 Japan'
local jp,c=M.mehdi(l..'\n'..l,public,nil,'JP',10,{})
assert(#jp==1 and c.JP==1)
local _,countries=M.mehdi(l,public,nil,nil,nil,{})
local cat=M.merge_catalog({}, {}, {}, {}, countries);assert(cat[1].sources.Mehdirzfx==1)
local o={type='vless',server='9.9.9.9',server_port=443,tls={enabled=true},uuid='test'}
local e,s,n=M.prioritize({jp[1]},{},{},{},4,{jp[1],o})
assert(n==2 and #e==2 and s[1]=='Au1rxx' and s[2]=='Mehdirzfx')
assert(M.warp_profile==nil)
assert(not M.sanitize({type='wireguard'},public))
local ui=assert(io.open('www/index.html')):read('*a');assert(not ui:find('Cloudflare WARP',1,true))
print('Five source merge, dedupe, priority and removed WARP UI/protocol passed')

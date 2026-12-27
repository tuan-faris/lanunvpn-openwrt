const fs=require('fs'),vm=require('vm'),assert=require('assert');
const source=fs.readFileSync('www/index.html','utf8').split('<script>').at(-1).split('</script>')[0];
const start=source.indexOf('const importDefaults='),end=source.indexOf('$("parseUri").onclick',start);
const ctx=vm.createContext({URL,TextDecoder,Uint8Array,atob});vm.runInContext(source.slice(start,end)+';this.parseLink=parseLink;this.parseImport=parseImport;',ctx);
const u='vless://00000000-0000-4000-8000-000000000001@192.0.2.1:80?security=none&encryption=none&type=ws&path=%2F&host=example.invalid#LANUNDATA%20(TEST)';
let n=ctx.parseLink(u);assert.equal(n.transport,'ws');assert.equal(n.port,80);assert.equal(n.hostHeader,'example.invalid');assert.equal(n.security,'none');assert.equal(n.path,'/');
n=ctx.parseLink(u.replace('type=ws','type=httpupgrade').replace('path=%2F','path=POST%20%2F%20HTTP%2F1.1%5Bcrlf%5D%5Bsplit%5D'));assert.equal(n.path,'POST / HTTP/1.1[crlf][split]');
console.log('VLESS WS and custom HTTPUpgrade URI parsing preserved all supplied fields.');
n=ctx.parseLink('ss://'+Buffer.from('aes-256-gcm:fixturepass').toString('base64url')+'@192.0.2.1:8388#Test');
assert.equal(n.method,'aes-256-gcm');assert.equal(n.credential,'fixturepass');assert.equal(n.protocol,'shadowsocks');assert.equal(n.port,8388);
assert.throws(()=>ctx.parseLink('ss://aes-256-gcm:fixturepass@192.0.2.1:8388?plugin=unsupported'));
console.log('SIP002 Shadowsocks parser: passed; unsupported plugins rejected.');

const v=Buffer.from(JSON.stringify({v:"2",ps:"日本",add:"example.invalid",port:"443",id:"00000000-0000-4000-8000-000000000001",aid:"0",net:"ws",tls:"tls",path:"/ws"})).toString("base64");
const vmess="vmess://"+v;
const ss="ss://"+Buffer.from("aes-256-gcm:fixturepass@192.0.2.1:8388").toString("base64url")+"#Legacy";
assert.equal(ctx.parseLink(ss).credential,"fixturepass");
const multi=u+"\r\n"+vmess+"\n"+ss+"\n"+"hysteria2://unsupported";
for(const encoded of [multi,Buffer.from(multi).toString("base64"),Buffer.from(multi).toString("base64url"),Buffer.from(multi).toString("base64").match(/.{1,76}/g).join("\n")]){
 const result=ctx.parseImport(encoded);assert.equal(result.entries.length,3);assert.equal(result.skipped,1);assert.equal(result.entries[1].node.name,"日本");
}
assert.equal(ctx.parseImport(Buffer.from(u).toString("base64url")).entries[0].node.path,"/");
assert.equal(ctx.parseImport(u+"\n"+u).entries.length,1);
assert.throws(()=>ctx.parseImport("https://example.invalid/subscription"));
assert.throws(()=>ctx.parseImport("abc"));
console.log("v2rayNG VMess, legacy SS, Base64/Base64URL, wrapped Base64, multi-node, invalid and duplicate cases passed");

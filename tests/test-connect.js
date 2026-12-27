const fs=require('fs'), vm=require('vm'), assert=require('assert');
const html=fs.readFileSync(__dirname+'/../www/index.html','utf8');
const orig=html.match(/<script>([\s\S]*?)<\/script>/)[1];new Function(orig);
const code=orig.slice(orig.indexOf('async function connectExit('),orig.indexOf('async function operate('));
async function scenario(responses,running=true){
 const calls=[],messages=[];
 const old={running,global_exit:{country:'US'}};
 let c={primaryReady:d=>!!d.running,busy:false,data:old,globalScan:null,countryName:x=>x,render(){},message:(m,e)=>messages.push({m,e}),api:async(op,o)=>{calls.push([op,o]);if(op==='status'||!op)return old;let next=responses.shift();if(next instanceof Error)throw next;return next}};
 vm.createContext(c);vm.runInContext(code,c);const ok=await c.connectExit('JP');assert.equal(c.busy,false);if(c.globalScan)assert.equal(c.globalScan.working,false);return {ok,calls,c,messages,old};
}
(async()=>{
 let a=await scenario([{count:5,batch:3},{test:{ok:false}},{test:{ok:true,ms:30}},{running:true,global_exit:{country:'JP'}}]);
 assert(a.ok);assert.deepEqual(a.calls.map(x=>x[0]),['subscription_load','subscription_test','subscription_test','subscription_apply']);assert(a.calls[0][1].force);assert.equal(a.calls[3][1].country,'JP');assert.equal(a.c.data.global_exit.country,'JP');
 let b=await scenario([{count:2,batch:2},{test:{ok:false}},{test:{ok:false}}]);assert(!b.ok);assert(!b.calls.some(x=>x[0]==='subscription_apply'));assert.equal(b.c.data.global_exit.country,'US');
 let c=await scenario([{count:1,batch:1},{test:{ok:true}},{running:false,global_exit:{country:'JP'}}],false);assert(!c.ok);assert.equal(c.calls.length,0);
 let d=await scenario([{count:1,batch:1},{test:{ok:true}},new Error('candidate failed')]);assert(!d.ok);assert.equal(d.c.data.global_exit.country,'US');
 let f=await scenario([{count:3,batch:3,vpn_count:2},{test:{ok:false}},{test:{ok:false}},{test:{ok:true}},{running:true,global_exit:{country:'JP',protocol:'socks'}}]);
 assert(f.ok);assert.equal(f.calls.filter(x=>x[0]==='subscription_test').length,3);assert(f.messages.some(x=>x.m.includes('public SOCKS5 fallback')));
 let g=await scenario([{count:3,batch:3,vpn_count:2},{test:{ok:true}},{running:true,global_exit:{country:'JP',protocol:'vless'}}]);assert(g.ok);assert.equal(g.calls.filter(x=>x[0]==='subscription_test').length,1);assert(!g.messages.some(x=>x.m.includes('public SOCKS5 fallback')));
 assert(!orig.includes('id="art"'));assert(!orig.includes('id="globalSave"'));assert(orig.includes('connectExit(globalCountry)'));
 console.log('One-click auto verification: success, no candidate, disconnected guard, apply failure, no hero and no second confirmation passed.');
})().catch(e=>{console.error(e);process.exit(1)});

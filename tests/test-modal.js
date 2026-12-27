const fs=require('fs'),vm=require('vm'),assert=require('assert');
const src=fs.readFileSync(__dirname+'/../www/index.html','utf8');
const code=src.slice(src.indexOf('let noticeTimer='),src.indexOf('function nav()'));
let timers=new Map(),id=0,els={};
function el(k){return els[k]??={open:false,dataset:{},setAttribute(){},showModal(){this.open=true},close(){this.open=false},focus(){},addEventListener(n,f){this[n]=f}}}
const ctx=vm.createContext({$:el,clearTimeout:i=>timers.delete(i),setTimeout:f=>{timers.set(++id,f);return id},busy:false});
vm.runInContext(code,ctx);
(async()=>{
ctx.message('Starting',false,'loading');assert(el('noticeDialog').open);assert(el('noticeActions').hidden);assert(!timers.size);el('noticeDialog').cancel({preventDefault(){}});assert(el('noticeDialog').open);
ctx.message('Complete');assert.equal(el('noticeDialog').dataset.kind,'success');assert(timers.size===1);[...timers.values()][0]();assert(!el('noticeDialog').open);
ctx.message('Failed',true);assert.equal(el('noticeDialog').dataset.kind,'error');assert(!timers.size);el('noticeOK').onclick();assert(!el('noticeDialog').open);
let p=ctx.confirmAction('Delete?');assert(!el('noticeCancel').hidden);el('noticeCancel').onclick();assert.equal(await p,false);
p=ctx.confirmAction('Delete?');el('noticeOK').onclick();assert.equal(await p,true);
ctx.reportOffline(Error('offline'));assert(el('noticeDialog').open);el('noticeOK').onclick();ctx.reportOffline(Error('offline'));assert(!el('noticeDialog').open);
ctx.monitorNotice({automation_notice:'initial'});ctx.monitorNotice({automation_notice:'new'});assert.equal(el('noticeText').textContent,'new');el('noticeOK').onclick();
console.log('Modal lifecycle, non-dismissible loader, success timer, persistent error, confirmation and offline deduplication passed');
})().catch(e=>{console.error(e);process.exit(1)})

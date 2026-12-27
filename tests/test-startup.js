const fs=require('fs'),vm=require('vm'),assert=require('assert');
const s=fs.readFileSync(__dirname+'/../www/index.html','utf8').match(/<script>([\s\S]*?)<\/script>/)[1];
new Function(s);
const code=s.slice(s.indexOf('async function loadConsole()'),s.indexOf('let dialogEpoch='));
async function test(fail){
 let renders=0,measurements=0,requests=0,els={};let c;
 const $=id=>els[id]??={dataset:{},open:['noticeDialog'].includes(id),innerHTML:''};
 const fresh={running:true,router_routing:true};
 c=vm.createContext({$,data:null,busy:false,polling:false,page:'Dashboard',formDirty:false,noticeKind:'',apiOffline:false,document:{activeElement:{tagName:'INPUT'}},api:async()=>{requests++;if(fail&&requests===1)throw Error('offline');return fresh},monitorNotice(){},render(){renders++;$('page').dataset.renderedPage='Dashboard';$('page').innerHTML='Connected'},measure(){measurements++},message(s,bad,k){c.noticeKind=k||'error';$('noticeDialog').open=true},dismissNotice(){c.noticeKind='';$('noticeDialog').open=false},reportOffline(){}});
 vm.runInContext(code,c);
 await c.bootstrapConsole();
 if(fail){assert($('page').innerHTML.includes('Retry'));assert.equal(c.data,null);assert.equal(c.noticeKind,'error');await c.bootstrapConsole()}
 assert.equal(renders,1);assert.equal($('page').innerHTML,'Connected');assert.equal(c.noticeKind,'');assert(!c.polling);assert.equal(measurements,0);
 // Later status polls must still respect open dialogs.
 $('noticeDialog').open=true;await c.loadConsole();assert.equal(renders,1);assert.equal(measurements,1);
}
(async()=>{await test(false);await test(true);console.log('Startup rendering with open modal/input focus, offline retry and background render guard passed')})().catch(e=>{console.error(e);process.exit(1)})

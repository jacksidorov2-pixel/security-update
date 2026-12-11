// Exercise the real async selection/cache implementation with deliberately out-of-order replies.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync('web/app.js','utf8');
const code=src.slice(src.indexOf('function stopView()'),src.indexOf('async function createJob'));
const ctx=vm.createContext({AbortController,assert,console});
vm.runInContext(`let token='test',devices=[{id:'a',label:'alpha',inventory_at:1,approval:'approved'},{id:'b',label:'beta',inventory_at:2,approval:'approved'}],selected=null,detail=null,tab='inventory',busy=false,epoch=0;
let viewRequest=null,viewGeneration=0,viewLoading=false,viewError='',renderedView=null;
const viewCache=new Map(),staticViews=new Set(['inventory','updates','changes']);
const calls=[],renders=[];function renderDevices(){} function renderDetail(){renders.push({id:detail.device.id,label:detail.device.label,loading:viewLoading,data:detail.inventory?.id})}
function api(path,method,body,signal){return new Promise(resolve=>calls.push({path,signal,resolve}))}
${code}
`,ctx);
vm.runInContext(`(async()=>{
 const first=select('a');assert.equal(renders.at(-1).id,'a');assert.equal(renders.at(-1).loading,true);assert.equal(calls[0].path,'/devices/a/view/inventory');
 const second=select('b');assert.equal(calls[0].signal.aborted,true);assert.equal(renders.at(-1).id,'b');
 calls[1].resolve({inventory:{id:'b'}});await second;calls[0].resolve({inventory:{id:'a'}});await first;assert.equal(detail.inventory.id,'b');
 const third=select('a');calls[2].resolve({inventory:{id:'a'}});await third;assert.equal(detail.inventory.id,'a');
 await select('b');assert.equal(calls.length,3);assert.equal(detail.inventory.id,'b');await loadView(true);assert.equal(calls.length,3);
 devices[1]={...devices[1],label:'beta-renamed'};await loadView(true);assert.equal(calls.length,3);assert.equal(renders.at(-1).label,'beta-renamed');
 switchTab('vulnerabilities');assert.equal(calls[3].path,'/devices/b/view/vulnerabilities');assert.equal(renders.at(-1).loading,true);
 calls[3].resolve({assessment:{status:'ok',items:[]}});await Promise.resolve();await Promise.resolve();assert.equal(detail.assessment.status,'ok');
 // Inventory changes while a request is running: never render the old revision as new.
 const race=loadView();assert.equal(calls.length,5);
 devices[1]={...devices[1],inventory_revision:3,inventory_at:3};
 calls[4].resolve({assessment:{status:'ok',items:[{cve:'OLD'}]}});await race;
 assert.equal(calls.length,6);assert.ok(!detail.assessment?.items?.some(x=>x.cve==='OLD'));
 calls[5].resolve({assessment:{status:'ok',items:[]}});await Promise.resolve();await Promise.resolve();
 assert.equal(detail.device.inventory_revision,3);assert.equal(detail.assessment.items.length,0);
 console.log('PASS: immediate device header, scoped tab requests, stale response cancellation, cached switching');
})()`,ctx).catch(e=>{console.error(e);process.exitCode=1});

// Agent fleet filters and request lifecycle: selections must not follow a new
// signed manifest and stale replies must not overwrite the visible fleet.
const fleetCode=src.slice(src.indexOf('const agentReasonLabels='),src.indexOf('async function assignAgents('));
const fleetCtx=vm.createContext({AbortController,assert,console});
vm.runInContext(`
let token='admin',epoch=1,mainSection='agents';const calls=[];
const controls={'agents-search':{value:''},'agents-filter':{value:''}};
const $=id=>controls[id];function api(path,method,body,signal){return new Promise(resolve=>calls.push({path,signal,resolve}))}
function error(e){throw e}
${fleetCode}
renderAgents=()=>{};
(async()=>{
 const a={id:'a',label:'alpha',eligible:true,managed_updater:{version:'0.4.11',online:true,supervisor:'configured'}};
 const b={id:'b',label:'beta',eligible:false,reason:'already_current',managed_updater:{version:'0.4.12',online:true,supervisor:'configured'}};
 const first=refreshAgents();calls[0].resolve({manifest:{sha256:'old'},devices:[a,b]});await first;
 assert.equal(filteredAgents().length,2);controls['agents-filter'].value='eligible';assert.equal(filteredAgents()[0].id,'a');
 controls['agents-search'].value='beta';assert.equal(filteredAgents().length,0);controls['agents-search'].value='';
 agentSelection.add('a');const second=refreshAgents();const third=refreshAgents();assert.equal(calls[1].signal.aborted,true);
 calls[2].resolve({manifest:{sha256:'new'},devices:[a,b]});await third;assert.equal(agentSelection.size,0);
 calls[1].resolve({manifest:{sha256:'old'},devices:[]});await second;assert.equal(agentFleet.manifest.sha256,'new');
 const groups=selectedTargets({manifests:[{sha256:'linux'},{sha256:'mac'}],devices:[
  {...a,target_manifest:{sha256:'linux',version:'0.8.1'}},
  {id:'m',eligible:true,target_manifest:{sha256:'mac',version:'0.8.1'}},
  {id:'bad',eligible:false,target_manifest:{sha256:'mac'}}]},['a','m','bad']);
 assert.equal(groups.length,2);assert.equal(groups[0].ids.join(','),'a');assert.equal(groups[1].ids.join(','),'m');
 console.log('PASS: signed releases grouped by exact digest');
 console.log('PASS: agent fleet filtering, manifest-bound selection and stale response cancellation');
})()`,fleetCtx).catch(e=>{console.error(e);process.exitCode=1});

// Catalog presence, unverified references, and a missing source must render
// differently; KEV alone must not be used as evidence of a public exploit.
const riskCtx=vm.createContext({assert});
vm.runInContext(src.slice(src.indexOf('const exploitLabels='),src.indexOf('function exploitDetail('))+ `
assert.equal(exploitLabel({kev:true}),'Нет данных');
assert.equal(exploitLabel({public_exploit:{status:'present',edb_fresh:true,verified_edb_id:1}}),'Есть');
assert.equal(exploitLabel({public_exploit:{status:'review',nvd_tagged_references:1}}),'Требуется проверка');
assert.equal(exploitLabel({public_exploit:{status:'not_found'}}),'Не найден');
assert.equal(exploitLabel({public_exploit:{status:'present',edb_checked_at:1,edb_fresh:false,verified_edb_id:1}}),'Есть · устар.');
`,riskCtx);
console.log('PASS: independent public exploit states, stale evidence and KEV distinction');

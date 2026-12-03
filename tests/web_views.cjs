// Exercise the real async selection/cache implementation with deliberately out-of-order replies.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync('web/app.js','utf8');
const code=src.slice(src.indexOf('function stopView()'),src.indexOf('async function createJob'));
const ctx=vm.createContext({AbortController,assert,console});
vm.runInContext(`let token='test',devices=[{id:'a',inventory_at:1,approval:'approved'},{id:'b',inventory_at:2,approval:'approved'}],selected=null,detail=null,tab='inventory',busy=false,epoch=0;
let viewRequest=null,viewGeneration=0,viewLoading=false,viewError='',renderedView=null;
const viewCache=new Map(),staticViews=new Set(['inventory','updates','changes']);
const calls=[],renders=[];function renderDevices(){} function renderDetail(){renders.push({id:detail.device.id,loading:viewLoading,data:detail.inventory?.id})}
function api(path,method,body,signal){return new Promise(resolve=>calls.push({path,signal,resolve}))}
${code}
`,ctx);
vm.runInContext(`(async()=>{
 const first=select('a');assert.equal(renders.at(-1).id,'a');assert.equal(renders.at(-1).loading,true);assert.equal(calls[0].path,'/devices/a/view/inventory');
 const second=select('b');assert.equal(calls[0].signal.aborted,true);assert.equal(renders.at(-1).id,'b');
 calls[1].resolve({inventory:{id:'b'}});await second;calls[0].resolve({inventory:{id:'a'}});await first;assert.equal(detail.inventory.id,'b');
 const third=select('a');calls[2].resolve({inventory:{id:'a'}});await third;assert.equal(detail.inventory.id,'a');
 await select('b');assert.equal(calls.length,3);assert.equal(detail.inventory.id,'b');await loadView(true);assert.equal(calls.length,3);
 switchTab('vulnerabilities');assert.equal(calls[3].path,'/devices/b/view/vulnerabilities');assert.equal(renders.at(-1).loading,true);
 calls[3].resolve({assessment:{status:'ok',items:[]}});await Promise.resolve();await Promise.resolve();assert.equal(detail.assessment.status,'ok');
 console.log('PASS: immediate device header, scoped tab requests, stale response cancellation, cached switching');
})()`,ctx).catch(e=>{console.error(e);process.exitCode=1});

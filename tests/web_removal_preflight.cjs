// Exercise the actual independent removal-preflight dialog, without any deletion.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync('web/app.js','utf8'),html=fs.readFileSync('web/index.html','utf8');
function E(tag){return {tag,children:[],textContent:'',open:false,disabled:false,checked:false,append(...x){this.children.push(...x)},replaceChildren(...x){this.children=x},addEventListener(n,f){this[n]=f},setAttribute(n,v){this[n]=v},showModal(){this.open=true}}}
const controls=Object.fromEntries([...html.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],E('div')]));
const requests=[],confirmations=[];
const ctx=vm.createContext({assert,console,E,controls,requests,confirmations});
const start=src.indexOf('const removalStates='),end=src.indexOf('const policyLevels=',start);assert.ok(start>=0&&end>start);
vm.runInContext(`
const $=id=>{assert.ok(controls[id],id);return controls[id]};
let epoch=0;
function el(tag,cls='',text=''){const e=E(tag);e.textContent=text;return e}
function add(parent,...children){parent.append(...children);return parent}
function row(name,sub,value){return add(E('div'),el('b','',name),el('small','',sub),el('span','',value))}
function title(c,t){c.append(el('b','',t))}
function button(t,fn){const b=el('button','',t);b.click=fn;return b}
function confirm(text){confirmations.push(text);return true}
function api(path,method,body){return new Promise(resolve=>requests.push({path,method,body,resolve}))}
function refresh(){} function refreshAgents(){} function error(e){throw e}
const a={id:'a',label:'headless',platform:'linux',approval:'approved',removal_preflight:{supported:true,execution_enabled:false,latest:null}};
const b={...a,id:'b',label:'old Linux',removal_preflight:{supported:false,execution_enabled:false,latest:null}};
const c={...a,id:'c',label:'running',removal_preflight:{supported:true,execution_enabled:false,latest:{id:'j',status:'running'}}};
const m={...b,id:'m',label:'Mac',platform:'macos'};
function filteredAgents(){return [a,b,c,m]}
`+src.slice(start,end)+`
(async()=>{
 assert.ok(removalEligible(a));assert.ok(!removalEligible(b)&&!removalEligible(c)&&!removalEligible(m));
 assert.ok(!removalEligible({...a,revoked:true}));
 assert.ok(!removalEligible({...a,removal_preflight:{supported:true,execution_enabled:true}}));
 controls['removal-preflight-open'].click();
 assert.equal(removalSelection.size,0);
 assert.equal(controls['removal-preflight-submit'].disabled,true);
 const cb=controls['removal-preflight-list'].children.map(x=>x.children[0].children[0]);
 assert.equal(cb[0].disabled,false);assert.ok(cb.slice(1).every(x=>x.disabled));
 cb[0].checked=true;cb[0].change();
 assert.equal(controls['removal-preflight-submit'].disabled,false);
 const req=controls['removal-preflight-submit'].click();
 assert.equal(requests[0].path,'/agents/removal-preflight');
 assert.equal(JSON.stringify(requests[0].body),JSON.stringify({device_ids:['a']}));
 assert.ok(confirmations[0].includes('Удаление не выполняется'));
 requests[0].resolve({created:1,results:[{device_id:'a',status:'queued'}]});await req;
 assert.equal(controls['removal-preflight-submit'].disabled,true);
 openRemovalPreflight([a]);assert.equal(removalSelection.size,1);
 const late=controls['removal-preflight-submit'].click();controls['removal-preflight-dialog'].close();
 openRemovalPreflight([b]);requests[1].resolve({created:1,results:[{device_id:'a',status:'queued'}]});await late;
 assert.equal(removalSelection.size,0);
 assert.equal(controls['removal-preflight-list'].children[0].children[0].children[1].textContent,'old Linux');
 const view=E('div'),target={...a,removal_preflight:{supported:true,execution_enabled:false,latest:{id:'p',status:'checked',result:{layout:'headless'}}},headless_removal:{eligible:true,latest:null}};
 drawHeadlessRemoval(view,target,false);
 const btt=view.children.find(x=>x.tag==='button');assert.ok(btt);
 const allow=btt.click();assert.equal(requests[2].path,'/devices/a/headless-removal');
 assert.equal(JSON.stringify(requests[2].body),JSON.stringify({preflight_id:'p',confirmation:'REMOVE_HEADLESS'}));
 requests[2].resolve({id:'j',status:'awaiting_local'});await allow;
 const view2=E('div');drawHeadlessRemoval(view2,{...target,headless_removal:{eligible:false,latest:{id:'j',status:'awaiting_local'}}},false);
 assert.ok(view2.children.some(x=>x.textContent.includes('sudo /usr/local/bin/isec-agent remove-headless')));
 const cancel=view2.children.find(x=>x.tag==='button').click();assert.equal(requests[3].path,'/devices/a/headless-removal/j/cancel');requests[3].resolve({ok:true});await cancel;
 const managed={...a,managed_removal:{supported:true,eligible:true,latest:null}};
 const denied={...b,managed_removal:{supported:false,eligible:false,latest:null}};
 openManagedRemoval([managed,denied]);
 assert.equal(managedRemovalSelection.size,0);
 const boxes=controls['managed-removal-list'].children.map(x=>x.children[0].children[0]);
 assert.ok(!boxes[0].disabled&&boxes[1].disabled);
 boxes[0].checked=true;boxes[0].change();
 assert.equal(controls['managed-removal-submit'].disabled,true);
 controls['managed-removal-confirm'].value='REMOVE';controls['managed-removal-confirm'].input();
 assert.equal(controls['managed-removal-submit'].disabled,false);
 const remove=controls['managed-removal-submit'].click();
 assert.equal(requests[4].path,'/agents/managed-removal');
 assert.equal(JSON.stringify(requests[4].body),JSON.stringify({device_ids:['a'],confirmation:'REMOVE_MANAGED_AGENTS'}));
 requests[4].resolve({created:1,results:[{device_id:'a',status:'queued'}]});await remove;
 assert.equal(controls['managed-removal-submit'].disabled,true);
 const active=E('div');drawManagedRemoval(active,{...managed,managed_removal:{eligible:false,latest:{id:'j',status:'queued'}}},false);
 const cancelManaged=active.children.find(x=>x.tag==='button').click();
 assert.equal(requests[5].path,'/devices/a/managed-removal/j/cancel');requests[5].resolve({ok:true});await cancelManaged;
 console.log('PASS: explicit managed removal selection and typed confirmation, exact bulk request and cancellation');
 console.log('PASS: independent bulk/individual preflight, unsupported/active/revoked devices, exact request, explicit confirmation and stale response isolation');
})()`,ctx).catch(e=>{console.error(e);process.exitCode=1});

// Exercise the real renderers, not copies of UI logic. The lightweight DOM
// distinguishes visible text from data available on explicit disclosure.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync('web/app.js','utf8'),html=fs.readFileSync('web/index.html','utf8');
const slice=(a,b)=>{const start=src.indexOf(a),end=src.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return src.slice(start,end)};
function E(tag){return {tag,children:[],textContent:'',open:false,hidden:false,value:'',dataset:{},classList:{toggle(){},add(){}},append(...cs){this.children.push(...cs)},replaceChildren(...cs){this.children=cs},addEventListener(n,f){this[n]=f},setAttribute(n,v){this[n]=v}}}
function flatten(e,visible=false){if(visible&&e.hidden)return [];return [e,...((visible&&e.tag==='details'&&!e.open)?e.children.slice(0,1):e.children).flatMap(c=>flatten(c,visible))]}
function contents(e,visible=false){return flatten(e,visible).map(v=>v.textContent).join(' ')}
const controls=Object.fromEntries([...html.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],E('div')]));
assert.equal(Object.keys(controls).length,[...html.matchAll(/\bid="([^"]+)"/g)].length,'duplicate HTML ids');
const menu=E('details');menu.open=true;
const ctx=vm.createContext({assert,console,E,flatten,contents,AbortController,document:{createElement:E,querySelectorAll:()=>[menu]},controls,menu});
vm.runInContext(
slice('function el(','async function api(')+
slice('const disclosureState=','function appleAdvisoryUrl(')+
slice('function title(','function renderDetail(')+
slice('function drawAgentReleases(','const deliveryLabels=')+
slice('const deliveryLabels=','function title(')+
slice('const fleetSections=','function priorityPill(')+
slice('const agentReasonLabels=','async function assignAgents(')+
slice('function sourceCard(','function drawSources(')+`
const $=id=>{assert.ok(controls[id],id);return controls[id]};
let mainSection='ws',token='test',epoch=0,detail,selected='d',tab='inventory',renderedView=null;
const labels={failed:'Ошибка',succeeded:'Готово',awaiting_user:'Ожидает согласия'};
function stopMosaic(){} function stopSocEvents(){} function stopSocAnalytics(){} function stopSocHistory(){} function stopView(){} function stopCves(){} function stopUpdates(){} function stopPolicies(){} function stopSources(){}
function refresh(){} function error(e){throw e}
const sourceNames={test:'Источник'},sourcePhases={error:'Ошибка',ready:'Готово'},sourceDescriptions={test:'Описание'};
function sourceAction(){}
for(const section of ['overview','ws','servers','unknown','cve','updates','agents','policies','sources']){
  menu.open=true;setSection(section,false);
  assert.equal(controls.metrics.hidden,section!=='ws');assert.equal(controls['registration-menu'].hidden,!['ws','servers','unknown'].includes(section));assert.equal(controls['workstation-actions'].hidden,section!=='ws');
  assert.equal(menu.open,false);
  assert.ok(controls['section-heading'].textContent);
  assert.equal(['overview-view','workstations-view','vulnerabilities-view','updates-view','agents-view','policies-view','sources-view'].filter(id=>!controls[id].hidden).length,1);
}
assert.equal(sectionFromHash('#devices/servers'),'servers');
assert.equal(sectionFromHash('#servers'),'servers');
assert.equal(sectionFromHash('#software/vulnerabilities'),'cve');
assert.equal(sectionFromHash('#unknown'),'unknown');
assert.equal(sectionFromHash('#__proto__'),null);
setSection('ws',false);controls.filter.value='station';selected='w';tab='jobs';
setSection('servers',false);assert.equal(controls.filter.value,'');controls.filter.value='srv';selected='s';tab='agent';
setSection('overview',false);setSection('ws',false);
assert.equal(controls.filter.value,'station');assert.equal(selected,'w');assert.equal(tab,'jobs');
setSection('servers',false);assert.equal(controls.filter.value,'srv');assert.equal(selected,'s');assert.equal(tab,'agent');
assert.equal(controls['device-subnav'].hidden,false);assert.equal(controls['software-subnav'].hidden,true);
setSection('cve',false);assert.equal(softwareView,'cve');assert.equal(controls['device-subnav'].hidden,true);assert.equal(controls['software-subnav'].hidden,false);
const uuid='ab'.repeat(32),reg=renderRegistration({enrollment:{hostname:'registered-host',username:'operator',arch:'aarch64',hardware_uuid:uuid}});
assert.equal(reg.tag,'section');assert.ok(contents(reg,true).includes(uuid));assert.ok(!contents(reg,true).includes('Hardware UUID'));assert.equal(flatten(reg).filter(x=>x.tag==='dt').length,4);
assert.ok(contents(renderRegistration({}),true).includes('Недоступно'));
resetNavigation();assert.equal(fleetView,'ws');assert.equal(softwareView,'updates');
const secret='LONG-TECHNICAL-TLS-ERROR';
const sc=sourceCard({id:'test',enabled:true,queued:false,interval_hours:24,min_hours:1,max_hours:72,fresh:false,activity:{phase:'error',error:secret},metadata:{records:19}});
assert.ok(contents(sc,true).includes('Ошибка синхронизации'));
assert.ok(!contents(sc,true).includes(secret));assert.ok(contents(sc).includes(secret));
const sd=flatten(sc).find(x=>x.tag==='details');sd.open=true;assert.ok(contents(sc,true).includes(secret));
const rpmCard=sourceCard({id:'rpm',enabled:true,fresh:true,activity:{phase:'ready'},metadata:{scopes:[
  {scope:'fedora/43/x86_64',records:1,fresh:true,import_reports:[{repository:'updates',updates:6,accepted:2,records:1,
    non_security:1,wrong_vendor_or_status:1,no_supported_cve:1,no_eligible_package:1,modular_packages:0,wrong_arch:1,invalid_package_or_release:0}]},
  {scope:'fedora/43/aarch64',records:4,fresh:true,import_reports:[{repository:'updates',updates:2,accepted:2,records:4,
    non_security:0,wrong_vendor_or_status:0,no_supported_cve:0,no_eligible_package:0,modular_packages:0,wrong_arch:0,
    invalid_package_or_release:0,references:{direct:0,bugzilla:4,unrecognized:1}}]},
  {scope:'fedora/44/x86_64',records:4,fresh:false,import_reports:null}
]}});
assert.ok(!contents(rpmCard,true).includes('Принято бюллетеней'));
assert.ok(!contents(rpmCard,true).includes('Bugzilla с CVE'));
for(const e of flatten(rpmCard).filter(x=>x.tag==='details'))e.open=true;
for(const label of ['fedora/43/x86_64','2 / 6','без распознанной CVE: 1','другая архитектура: 1',
  'прямые CVE: 0','Bugzilla с CVE: 4','Разбивка ссылок появится после нового импорта',
  'Уникальных записей после удаления дублей: 1','Нет статистики импорта'])assert.ok(contents(rpmCard,true).includes(label),label);
assert.ok(!contents(rpmCard,true).includes('undefined'));
const stale=sourceCard({id:'test',enabled:true,fresh:false,activity:{phase:'ready'},metadata:{}});
assert.ok(contents(stale,true).includes('Данные устарели'));
const manifest={version:'0.8.15',platform:'linux',arch:'x86_64',size:1024,sha256:'SECRET-DIGEST'};
detail={release_catalog:{status:'published',eligible:true,bootstrap_ready:true,managed_updater:{version:'0.8.13',online:true,supervisor:'configured',public_key:'SECRET-KEY'},manifest},agent_releases:[]};
const a=E('div');drawAgentReleases(a,{id:'d',agent_version:'0.8.13',approval:'approved'},null);
assert.ok(contents(a,true).includes('0.8.13'));assert.ok(contents(a,true).includes('0.8.15'));
assert.ok(!contents(a).includes('SECRET-DIGEST'));assert.ok(!contents(a).includes('SECRET-KEY'));
assert.equal(flatten(a,true).find(x=>x.textContent.includes('Назначить обновление агента')).disabled,false);
const p=E('div');drawPatches(p,{id:'d'},[{id:'patch',plan:{updates:[{source:'apt',name:'PACKAGE-METADATA',installed:'1',target:'2'}]},status:'failed',message:'Ошибка установки',created_at:1}]);
assert.ok(contents(p,true).includes('Ошибка установки'));assert.ok(!contents(p,true).includes('PACKAGE-METADATA'));assert.ok(contents(p).includes('PACKAGE-METADATA'));
const devices=[{id:'d',label:'Station',platform:'linux',agent_version:'0.8.13',eligible:true,managed_updater:{version:'0.8.13',online:true,supervisor:'configured'},last_error:{kind:'agent',message:'DETAILED-ERROR'},target_manifest:manifest}];
agentFleet={devices,manifests:[manifest],bootstrap_ready:true};controls['agents-search'].value='';controls['agents-filter'].value='';
renderAgents();assert.equal(controls['agents-rows'].children[0].children.length,6);
assert.ok(contents(controls['agents-rows'],true).includes('Station'));
assert.ok(contents(controls['agents-rows'],true).includes('Последняя ошибка'));
assert.ok(!contents(controls['agents-rows'],true).includes('DETAILED-ERROR'));
assert.ok(contents(controls['agents-rows']).includes('DETAILED-ERROR'));
assert.ok(!contents(controls['agent-release-info']).includes('SECRET-DIGEST'));
agentFleet={devices:[{...devices[0],eligible:false,target_manifest:null,reason:'not_published'}],manifests:[],bootstrap_ready:true};
renderAgents();assert.ok(contents(controls['agent-release-info']).includes('не означает, что установленный агент устарел'));
assert.ok(contents(controls['agents-rows'],true).includes('Нет опубликованной цели'));
assert.equal(controls['agents-rows'].children[0].children[0].children[0].disabled,true);
console.log('PASS: contextual section chrome, compact sources and agents, retained errors and actions, collapsed patch evidence');
`,ctx);
// HTML retains all operational controls and all six section targets.
for(const id of ['servers-tab','unknown-tab','environment-filter','approve-fleet','approve-all-cves','approve-update-fleet','approve-update-os','enroll-open','enroll-keys-open','audit-open','agents-approve','policy-save','policy-member-status','cve-rows','update-rows','source-cards'])assert.ok(controls[id],id);
assert.ok(html.includes('<summary>Массовые действия</summary>'));
const primary=html.match(/<nav class="tabs primary-tabs"[\s\S]*?<\/nav>/)[0];assert.ok(primary.includes('id="devices-tab"')&&primary.includes('id="software-tab"'));assert.ok(!/id="(?:ws|servers|unknown|updates|cve)-tab"/.test(primary));assert.ok(!html.includes('id="mosaic-table-toggle"'));
assert.ok(!html.includes('Безопасный режим пилота'));
console.log('PASS: preserved registration, audit, approval, filtering and policy controls');

const mosaicCtx=vm.createContext({assert,console});
vm.runInContext(slice('function roleSection(','function renderDevices(')+slice('const mosaicStates=','function mosaicOpen(')+slice('function aggregateStates(','function renderAggregateStates(')+`
const fleet=[
{id:'a',label:'alpha',platform:'linux',approval:'approved',inventory_revision:2,inventory_at:1000,classification:{role:'server'},available_count:4},
{id:'b',label:'beta',platform:'macos',approval:'approved',inventory_revision:1,inventory_at:1000,classification:{role:'workstation'},available_count:0},
{id:'c',label:'gamma',platform:'linux',approval:'pending',inventory_revision:0,inventory_at:null},
{id:'d',label:'delta',platform:'linux',approval:'approved',revoked:true,inventory_revision:1,inventory_at:1000},
{id:'e',label:'epsilon',platform:'macos',approval:'approved',inventory_revision:2,inventory_at:1000,available_count:null}
];
const payload={devices:[
{id:'a',revision:2,inventory_at:1000,state:'p1',counts:{confirmed:2,kev:1,exploit_epss:1}},
{id:'b',revision:0,inventory_at:1000,state:'clear',counts:{confirmed:0}},
{id:'e',revision:2,inventory_at:1000,state:'review',counts:{confirmed:0,review:4}}
]};
const m=Object.fromEntries(mosaicModel(fleet,payload,'risk','','',1001).map(x=>[x.d.id,x.state]));
assert.deepEqual(m,{a:'p1',b:'indexing',c:'pending',e:'review'});
assert.equal(mosaicModel(fleet,payload,'risk','linux','kev',1001).map(x=>x.d.id).join(','),'a');
assert.equal(mosaicModel(fleet,payload,'risk','macos','kev',1001).length,0);
const u=Object.fromEntries(mosaicModel(fleet,payload,'updates','','',1001).map(x=>[x.d.id,x.state]));
assert.deepEqual(u,{a:'updates',b:'no_updates',c:'pending',e:'unknown'});
assert.equal(mosaicModel(fleet,payload,'updates','linux','',90000)[0].state,'stale');
assert.equal(mosaicModel(fleet,payload,'risk','linux','kev',90000).length,0);
assert.equal(mosaicModel(fleet,payload,'risk','linux','',90000).find(x=>x.d.id==='a').state,'stale');
assert.equal(scopeFleet(fleet,{role:'server',platform:'linux'}).map(x=>x.id).join(','),'a');
assert.equal(scopeFleet([{...fleet[0],policy_group_id:'g',classification:{role:'server',environment:'prod'}}],{group:'g',environment:'prod'}).length,1);
assert.equal(scopeFleet([{...fleet[0],policy_group_id:'g'}],{group:'none'}).length,0);
assert.equal(sameScope({role:'server'},{role:'server',platform:''}),true);
assert.equal(sameScope({role:'server'},{role:'workstation'}),false);
assert.equal(mosaicModel(fleet,null,'risk','linux','',1001).find(x=>x.d.id==='a').state,'indexing');
const big=Array.from({length:10000},(_,i)=>({d:{id:String(i),platform:i%2?'linux':'macos',classification:{role:i%3===0?'server':i%3===1?'workstation':'unknown'}},state:i%2?'p1':'stale'}));
for(const n of [1500,10000]){const groups=aggregateStates(big.slice(0,n));assert.ok(groups.length<=6);assert.equal(groups.reduce((sum,g)=>sum+g.total,0),n);}
console.log('PASS: risk evidence model and bounded aggregate grouping for 1500/10000 synthetic devices');
`,mosaicCtx);

const socCtx=vm.createContext({assert,console});
vm.runInContext(slice('function roleSection(','function renderDevices(')+slice('const mosaicStates=','function mosaicOpen(')+slice('function socRanked(','function renderSocPriorities(')+`
const fleet=[
{id:'a',label:'alpha',platform:'linux',approval:'approved',inventory_revision:2,inventory_at:1000},
{id:'b',label:'beta',platform:'macos',approval:'approved',inventory_revision:1,inventory_at:1000},
{id:'c',label:'gamma',platform:'linux',approval:'approved',inventory_revision:3,inventory_at:1000},
{id:'d',label:'delta',platform:'linux',approval:'approved',revoked:true,inventory_revision:1,inventory_at:1000}
];
const payload={devices:[
{id:'a',revision:2,inventory_at:1000,state:'p2',counts:{confirmed:4,kev:0}},
{id:'b',revision:1,inventory_at:1000,state:'p1',counts:{confirmed:2,kev:1}},
{id:'c',revision:2,inventory_at:1000,state:'p1',counts:{confirmed:99,kev:1}},
{id:'d',revision:1,inventory_at:1000,state:'p1',counts:{confirmed:99,kev:1}}
]};
assert.equal(socRanked(fleet,payload,1001).map(x=>x.d.id).join(','),'b,a');
assert.equal(socRanked(fleet,payload,90000).length,0);
assert.equal(socRanked(fleet,null,1001).length,0);
console.log('PASS: current operational risk ordering excludes revoked, stale and mismatched revisions');
`,socCtx);

const analyticsCtx=vm.createContext({assert,console});
vm.runInContext(slice('function scopeCoherent(','function syncSocScopeOptions(')+slice('function socApplications(','function renderSocApplications(')+slice('function socSourceState(','function renderSocSources(')+`
const fleet=[{id:'a',approval:'approved',inventory_revision:2,inventory_at:1000}];
const payload={devices:[{id:'a',revision:2,inventory_at:1000,counts:{confirmed:1}}],applications:{total_components:1,items:[]}};
assert.equal(socApplications(fleet,payload,1001).total_components,1);
assert.equal(socApplications(fleet,payload,90000),null);
assert.equal(socApplications([{...fleet[0],inventory_revision:3}],payload,1001),null);
assert.equal(socApplications(fleet,null,1001),null);
assert.equal(socSourceState({enabled:true,fresh:false,metadata:{checked_at:10}}).kind,'stale');
assert.equal(socSourceState({enabled:true,fresh:true,activity:{phase:'error'}}).kind,'p1');
assert.equal(socSourceState({enabled:false,fresh:true}).kind,'unknown');
assert.equal(socSourceState({id:'nvd:annual',enabled:true,total:10,loaded:10,indexed:9}).kind,'partial');
assert.equal(socSourceState({id:'nvd:annual',enabled:true,total:10,loaded:10,indexed:10}).kind,'clear');
console.log('PASS: application snapshot guard and independent feed health states');
`,analyticsCtx);

const historyCtx=vm.createContext({assert,console});
vm.runInContext(slice('function historyNumber(','function historyLabel(')+slice('function historySegments(','function renderHistoryChart(')+`
const rows=[{risk:{confirmed_pairs:4},sla:{evaluated_members:1,open_pairs:4,no_deadline_pairs:1,overdue_pairs:1},events:{successful_reports:3,failed_reports:1}},{risk:null,sla:null,events:null},{risk:{confirmed_pairs:0},sla:{evaluated_members:1,open_pairs:0,no_deadline_pairs:0,overdue_pairs:0},events:{successful_reports:0,failed_reports:0}}];
const charts=historySeries(rows);
assert.equal(charts.length,6);
assert.deepEqual(charts[0].series[0].values,[4,null,0]);
assert.deepEqual(charts[4].series[0].values,[75,null,null]);
assert.deepEqual(charts[5].series[0].values,[66.7,null,null]);
assert.deepEqual(historySegments([4,null,0,2,null]),[[[0,4]],[[2,0],[3,2]]]);
assert.equal(historySla({sla:{evaluated_members:0,open_pairs:9,no_deadline_pairs:0,overdue_pairs:1}}),null);
const realRows=[
 {from:0,observed_at:10,risk:{confirmed_pairs:4}},
 {from:3600,observed_at:3610,risk:{confirmed_pairs:6,severity_pairs:{critical:1,high:2,medium:1,low:1,unknown:1}}},
 {from:7200,observed_at:null,risk:null},
 {from:10800,observed_at:10810,risk:{confirmed_pairs:3,severity_pairs:{critical:0,high:1,medium:1,low:1,unknown:0}}}
];
const total=pulseModel(realRows,'total'),severity=pulseModel(realRows,'severity');
assert.equal(total.lastTotal,3);assert.equal(total.delta,-1);
assert.deepEqual(total.series[0].values,[4,6,null,3]);
assert.deepEqual(severity.series[0].values,[null,1,null,0]);
assert.deepEqual(severity.series[1].values,[null,2,null,1]);
assert.equal(pulseModel([...realRows,{observed_at:14410,risk:{confirmed_pairs:null}}],'total').lastTotal,null);
assert.equal(pulseModel([{observed_at:1,risk:{confirmed_pairs:3,severity_pairs:{critical:1,high:1,medium:1,low:1,unknown:0}}}],'severity').series[0].values[0],null);
assert.equal(pulseModel([],'total').lastTotal,null);
console.log('PASS: Risk Pulse historical schema, exact severity totals, null gaps, zero counts and delta');
console.log('PASS: history preserves gaps, zero counts, explicit denominators and separate report/SLA metrics');
`,historyCtx);

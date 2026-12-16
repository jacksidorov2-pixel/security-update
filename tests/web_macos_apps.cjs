// Render the actual application inventory/update functions with a small safe DOM.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync('web/app.js','utf8');
function E(tag){return {tag,children:[],value:'',textContent:'',append(...cs){this.children.push(...cs)},replaceChildren(...cs){this.children=cs},addEventListener(name,fn){this[name]=fn},setAttribute(name,v){this[name]=v}}}
function flatten(e){return [e,...e.children.flatMap(flatten)]}
function contents(e){return flatten(e).map(x=>x.textContent).join(' ')}
function visible(e){return [e.textContent,...((e.tag==='details'&&!e.open)?e.children.slice(0,1):e.children).map(visible)].join(' ')}
const ctx=vm.createContext({assert,console,E,flatten,contents,visible,document:{createElement:E}});
vm.runInContext(src.slice(src.indexOf('function el('),src.indexOf('async function api('))+src.slice(src.indexOf('function title('),src.indexOf('function title(')+src.slice(src.indexOf('function title(')).indexOf('\n',src.slice(src.indexOf('function title(')).indexOf('\n')+1))+src.slice(src.indexOf('function majorPolicyText('),src.indexOf('function appleAdvisoryUrl(')),ctx);
vm.runInContext(`
const checkedUpdates=new Map();let detail={eligible_updates:[{source:'app_store_review',name:'123:org.example.demo',installed:'1.9',target:'1.10'}]};
let approved,majorApproved,mauApproved;function approveMau(d,u,name){mauApproved={d,u,name}}function approveMajor(d,u){majorApproved={d,u}}function approveStore(d,u,name){approved={d,u,name}}function approveUpdates(){throw Error('unexpected approval')}function approveDeviceAll(){throw Error('unexpected approval')}
const app={name:'Demo <script>',scope:'global',relative_path:'Demo <script>.app',bundle_id:'org.example.demo',team_id:'AB12345678',signer:'Example',signature:'signed_metadata',origin:'app_store_receipt',store_receipt:true,store_id:'123',short_version:'1.9',build_version:'42',store_catalog:{country:'us',version:'1.10',minimum_os:'14.0',state:'newer'}};
const inv={platform:'macos',mac_apps:[app],packages:[],sources:[],available:[{source:'app_store_review',name:'123:org.example.demo',target:'1.10'}]};
const ui=E('div');drawMacApps(ui,inv);assert.ok(contents(ui).includes('Demo <script>'));assert.ok(contents(ui).includes('Сборка 42'));assert.ok(contents(ui).includes('Team AB12345678'));assert.ok(contents(ui).includes('только обзор'));assert.ok(visible(ui).includes('Demo <script>'));assert.ok(visible(ui).includes('1.9'));assert.ok(!visible(ui).includes('Team AB12345678'));assert.ok(!visible(ui).includes('Сборка 42'));
const filter=flatten(ui).find(x=>x.tag==='select');filter.value='homebrew_receipt';filter.change();assert.ok(!contents(ui).includes('Demo <script>'));
filter.value='app_store_receipt';filter.change();assert.ok(contents(ui).includes('Demo <script>'));
detail.apple_update_diagnostics={catalog_status:'unavailable',products:[{product:'macOS',installed:'27.2.1@26B131',status:'catalog_unavailable',exact_targets:[],candidate_targets:[]}],review_only_count:0,retry:{state:'scheduled',attempts:1,max_attempts:3,next_at:1770000000}};
const updates=E('div');drawUpdates(updates,{id:'mac',platform:'macos',approval:'approved'},inv);
assert.ok(visible(updates).includes('Каталог Apple недоступен или не получен'));assert.ok(visible(updates).includes('Повторная проверка каталога запланирована: попытка 2 из 3'));assert.ok(visible(updates).includes('Ноль подтверждённых обновлений не означает'));assert.ok(contents(updates).includes('Demo <script>'));assert.ok(contents(updates).includes('регион US'));assert.ok(!visible(updates).includes('регион US'));assert.ok(visible(updates).includes('только обзор'));assert.equal(flatten(updates).filter(e=>e.type==='checkbox').length,0);
assert.equal(flatten(updates).find(e=>e.textContent==='Одобрить все обновления').disabled,true);
detail.apple_update_diagnostics={catalog_status:'unavailable',products:[{product:'macOS',installed:'27.2.1@26B131',status:'catalog_unavailable',exact_targets:[],candidate_targets:[]}],review_only_count:0,retry:{state:'exhausted',attempts:3,max_attempts:3,next_at:1770000000,notification:{state:'delivered',attempts:1,max_attempts:5,delivered_at:1770000100}}};
const notified=E('div');drawUpdates(notified,{id:'mac-notified',platform:'macos',approval:'approved'},inv);
assert.ok(visible(notified).includes('Автоматические повторные проверки исчерпаны'));
assert.ok(visible(notified).includes('Оператор уведомлён в Mattermost'));
detail.apple_update_diagnostics={catalog_status:'ok',agent_version:'0.8.37',clt_status:'receipt_format_unrecognized',products:[{product:'macOS',installed:'27.2.1@26B131',status:'review_only_catalog',exact_targets:[],candidate_targets:[]},{product:'Command Line Tools for Xcode',status:'installed_unknown',exact_targets:[],candidate_targets:[]}],review_only_count:2};
const cltDiag=E('div');drawUpdates(cltDiag,{id:'mac-clt',platform:'macos',approval:'approved'},inv);
assert.ok(visible(cltDiag).includes('агент 0.8.37'));
assert.ok(visible(cltDiag).includes('Формат версии Apple receipt не распознан'));
const pages={...app,name:'Pages',relative_path:'Pages.app',bundle_id:'com.apple.iWork.Pages',store_id:'409201541',apple_signature_verified:true};
const candidate={source:'app_store_manual',name:'409201541:com.apple.iWork.Pages',installed:'1.9',target:'1.10'};
const pilot={...inv,mac_apps:[pages],available:[{source:'app_store_review',name:candidate.name,target:candidate.target}]};
detail={eligible_updates:[candidate],app_store_updates:[candidate]};
const manual=E('div');drawUpdates(manual,{id:'mac',platform:'macos',approval:'approved'},pilot);
assert.equal(flatten(manual).filter(e=>e.type==='checkbox').length,0);
assert.equal(flatten(manual).find(e=>e.textContent==='Одобрить все обновления').disabled,true);
flatten(manual).find(e=>e.textContent==='Поручить обновление в App Store').click();assert.deepEqual(approved.u,candidate);assert.equal(approved.name,'Pages');
const revoked=E('div');drawUpdates(revoked,{id:'mac',platform:'macos',approval:'approved',revoked:true},pilot);
assert.ok(!flatten(revoked).some(e=>e.textContent==='Поручить обновление в App Store'));
const major={source:'apple',name:'macOS',installed:'26.2@25C100',target:'27.1@26B200'};
const minor={source:'apple',name:'macOS',installed:'26.2@25C100',target:'26.3@25D200'};
const mac={...inv,os_version:'26.2',mac_apps:[],packages:[{source:'apple',name:'macOS',version:major.installed}],available:[{source:'apple',name:'macOS',target:minor.target},{source:'apple_major_review',name:'macOS',target:major.target}]};
detail={eligible_updates:[minor],macos_major_updates:[major]};
for(const pref of [null,{major:26,keep_current:true},{major:26,keep_current:false}]){
  const ui=E('div');drawUpdates(ui,{id:'mac-test',platform:'macos',approval:'approved'},{...mac,macos_major_policy:pref});
  const btn=flatten(ui).find(e=>e.textContent==='Одобрить мажорный переход');
  assert.equal(!!btn,pref?.keep_current===false);
  assert.equal(flatten(ui).filter(e=>e.type==='checkbox').length,1);
  if(btn){btn.click();assert.deepEqual(majorApproved.u,major)}
}
const blocked=E('div');drawUpdates(blocked,{id:'revoked',platform:'macos',approval:'approved',revoked:true},{...mac,macos_major_policy:{major:26,keep_current:false}});assert.ok(!flatten(blocked).some(e=>e.textContent==='Одобрить мажорный переход'));
const mau={name:'Microsoft Word',scope:'global',relative_path:'Microsoft Word.app',bundle_id:'com.microsoft.Word',team_id:'UBF8T346G9',signature:'signed_metadata',origin:'unattributed',short_version:'16.39.0',build_version:'16.39.20071300',microsoft_update:{app_id:'MSWD2019',installed:'16.39.0@20071300',target:'16.40@20081000'}};
const offer={source:'microsoft_office_review',name:'MSWD2019',target:mau.microsoft_update.target};
const office={...inv,mac_apps:[mau],available:[offer],sources:[{source:'microsoft_office_catalog',state:'ok'}]};
detail={eligible_updates:[{...offer,installed:mau.microsoft_update.installed}]};
const m=E('div');drawUpdates(m,{id:'mac-office',platform:'macos',approval:'approved'},office);
assert.ok(contents(m).includes('Microsoft Word'));assert.ok(contents(m).includes('16.39.0@20071300'));assert.ok(contents(m).includes('16.40@20081000'));
assert.ok(contents(m).includes('только обзор'));assert.equal(flatten(m).filter(e=>e.type==='checkbox').length,0);
assert.equal(flatten(m).find(e=>e.textContent==='Одобрить все обновления').disabled,true);
const mi=E('div');drawMacApps(mi,office);assert.ok(contents(mi).includes('подпись Microsoft проверена'));
const ready={...mau,microsoft_signature_verified:true,microsoft_update:{...mau.microsoft_update,native_ready:true}};
const nu={source:'microsoft_office',name:'MSWD2019',installed:ready.microsoft_update.installed,target:ready.microsoft_update.target};
detail={eligible_updates:[nu],microsoft_office_updates:[nu]};
for(const [approved,revoked,app] of [['approved',false,ready],['pending',false,ready],['approved',true,ready],['approved',false,mau]]){
  const root=E('div');drawUpdates(root,{id:'mac-office',platform:'macos',approval:approved,revoked},{...office,mac_apps:[app]});
  const btn=flatten(root).find(e=>e.textContent==='Одобрить обновление Office');
  assert.equal(!!btn,approved==='approved'&&!revoked&&app===ready);
  assert.equal(flatten(root).filter(e=>e.type==='checkbox').length,0);
  if(btn){btn.click();assert.deepEqual(mauApproved.u,nu);assert.equal(mauApproved.name,'Microsoft Word')}
}
const serverView=E('div');drawUpdates(serverView,{id:'mac-server',platform:'macos',approval:'approved',classification:{role:'server'}},pilot);
assert.ok(!flatten(serverView).some(e=>e.textContent==='Поручить обновление в App Store'));
assert.ok(!flatten(serverView).some(e=>e.textContent==='Одобрить все обновления'));
console.log('PASS: macOS inventory filtering, literal app names, regional review and no approval controls for App Store');
`,ctx);

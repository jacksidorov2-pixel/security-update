// Render the actual application inventory/update functions with a small safe DOM.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync('web/app.js','utf8');
function E(tag){return {tag,children:[],value:'',textContent:'',append(...cs){this.children.push(...cs)},replaceChildren(...cs){this.children=cs},addEventListener(name,fn){this[name]=fn},setAttribute(name,v){this[name]=v}}}
function flatten(e){return [e,...e.children.flatMap(flatten)]}
function contents(e){return flatten(e).map(x=>x.textContent).join(' ')}
const ctx=vm.createContext({assert,console,E,flatten,contents,document:{createElement:E}});
vm.runInContext(src.slice(src.indexOf('function el('),src.indexOf('async function api('))+src.slice(src.indexOf('function title('),src.indexOf('function title(')+src.slice(src.indexOf('function title(')).indexOf('\n',src.slice(src.indexOf('function title(')).indexOf('\n')+1))+src.slice(src.indexOf('function drawUpdates('),src.indexOf('function appleAdvisoryUrl(')),ctx);
vm.runInContext(`
const checkedUpdates=new Map();let detail={eligible_updates:[{source:'app_store_review',name:'123:org.example.demo',installed:'1.9',target:'1.10'}]};
function approveUpdates(){throw Error('unexpected approval')}function approveDeviceAll(){throw Error('unexpected approval')}
const app={name:'Demo <script>',scope:'global',relative_path:'Demo <script>.app',bundle_id:'org.example.demo',team_id:'AB12345678',signer:'Example',signature:'signed_metadata',origin:'app_store_receipt',store_receipt:true,store_id:'123',short_version:'1.9',build_version:'42',store_catalog:{country:'us',version:'1.10',minimum_os:'14.0',state:'newer'}};
const inv={platform:'macos',mac_apps:[app],packages:[],sources:[],available:[{source:'app_store_review',name:'123:org.example.demo',target:'1.10'}]};
const ui=E('div');drawMacApps(ui,inv);assert.ok(contents(ui).includes('Demo <script>'));assert.ok(contents(ui).includes('Сборка 42'));assert.ok(contents(ui).includes('Team AB12345678'));assert.ok(contents(ui).includes('только обзор'));
const filter=flatten(ui).find(x=>x.tag==='select');filter.value='homebrew_receipt';filter.change();assert.ok(!contents(ui).includes('Demo <script>'));
filter.value='app_store_receipt';filter.change();assert.ok(contents(ui).includes('Demo <script>'));
const updates=E('div');drawUpdates(updates,{id:'mac',platform:'macos',approval:'approved'},inv);
assert.ok(contents(updates).includes('Demo <script>'));assert.ok(contents(updates).includes('регион US'));assert.equal(flatten(updates).filter(e=>e.type==='checkbox').length,0);
assert.equal(flatten(updates).find(e=>e.textContent==='Одобрить все обновления').disabled,true);
console.log('PASS: macOS inventory filtering, literal app names, regional review and no approval controls for App Store');
`,ctx);

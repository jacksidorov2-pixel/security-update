'use strict';
// Browser regression against the disposable real server from policy_smoke.py.
// Chrome DevTools pipe needs no npm dependency, web driver or open debug port.
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {spawn,execFileSync}=require('node:child_process');
const base=process.env.ISEC_BROWSER_BASE,admin=process.env.ISEC_BROWSER_ADMIN,group=process.env.ISEC_BROWSER_GROUP;
assert(base&&admin&&group);
assert(/^http:\/\/127\.0\.0\.1:\d+$/.test(base),'test only against local disposable server');
let chrome=process.env.CHROME_BIN;
if(!chrome){for(const cmd of ['google-chrome','chromium','chromium-browser']){try{chrome=execFileSync('which',[cmd],{encoding:'utf8'}).trim();break}catch{}}}
assert(chrome,'Chromium is required in CI');
const profile=fs.mkdtempSync(path.join(os.tmpdir(),'isec-dashboard-browser-'));
const child=spawn(chrome,['--headless=new','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-default-apps','--no-first-run','--no-default-browser-check','--remote-debugging-pipe','--user-data-dir='+profile,'about:blank'],{stdio:['ignore','ignore','pipe','pipe','pipe']});
let stderr='',buf='',id=0,sessionId;const pending=new Map(),exceptions=[];
child.stderr.on('data',d=>{stderr=(stderr+d.toString()).slice(-4000)});
function rejectAll(e){for(const p of pending.values()){clearTimeout(p.timer);p.reject(e)}pending.clear()}
child.on('error',rejectAll);child.on('exit',code=>rejectAll(Error('Chrome exited '+code+' '+stderr)));
child.stdio[4].setEncoding('utf8');
child.stdio[4].on('data',chunk=>{
  buf+=chunk;
  let end;while((end=buf.indexOf('\0'))!==-1){
    const raw=buf.slice(0,end);buf=buf.slice(end+1);if(!raw)continue;
    const m=JSON.parse(raw);
    if(m.id){const p=pending.get(m.id);if(!p)continue;pending.delete(m.id);clearTimeout(p.timer);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result)}
    else if(m.method==='Runtime.exceptionThrown'&&m.sessionId===sessionId){exceptions.push(m.params.exceptionDetails.exception?.description||m.params.exceptionDetails.text)}
  }
});
function send(method,params={},session){
  const n=++id;
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{pending.delete(n);reject(Error('CDP timeout: '+method+' '+stderr))},15000);
    pending.set(n,{resolve,reject,timer});
    child.stdio[3].write(JSON.stringify({id:n,method,params,...(session?{sessionId:session}:{})})+'\0');
  });
}
async function evaluate(expression,userGesture=false){
  const out=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture},sessionId);
  if(out.exceptionDetails)throw Error(out.exceptionDetails.exception?.description||out.exceptionDetails.text);
  return out.result.value;
}
const pause=ms=>new Promise(r=>setTimeout(r,ms));
async function wait(expr,label){
  for(let i=0;i<120;i++){if(await evaluate(expr))return;await pause(150)}
  const debug=await evaluate("({risk:document.getElementById('mosaic-status')?.textContent,sla:document.getElementById('soc-sla-status')?.textContent,history:document.getElementById('soc-history-status')?.textContent,error:document.getElementById('global-error')?.textContent,login:document.getElementById('login-error')?.textContent})");
  throw Error(label+' '+JSON.stringify(debug)+' '+exceptions.join('\n'));
}
async function choose(id,value){await evaluate("(()=>{const e=document.getElementById("+JSON.stringify(id)+");e.value="+JSON.stringify(value)+";if(e.value!=="+JSON.stringify(value)+")throw Error('missing option');e.dispatchEvent(new Event('change',{bubbles:true}));return true})()")}
function kpi(label,value){return "[...document.querySelectorAll('#mosaic-kpis .soc-kpi')].some(e=>e.querySelector('span')?.textContent==="+JSON.stringify(label)+"&&e.querySelector('strong')?.textContent==="+JSON.stringify(value)+")"}
(async()=>{
  const {targetId}=await send('Target.createTarget',{url:'about:blank'});
  ({sessionId}=await send('Target.attachToTarget',{targetId,flatten:true}));
  await send('Page.enable',{},sessionId);await send('Runtime.enable',{},sessionId);
  await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false},sessionId);
  await send('Page.navigate',{url:base+'/'},sessionId);
  await wait("document.readyState==='complete'&&!!document.getElementById('login-form')",'login page');
  await evaluate("document.getElementById('token').value="+JSON.stringify(admin)+";document.getElementById('login-form').requestSubmit()");
  await wait("!document.getElementById('dashboard').hidden&&"+kpi('Управляемые устройства','2'),'fleet overview');
  await wait(kpi('Уникальные CVE','5'),'current CVEs');
  assert.equal(await evaluate("document.querySelectorAll('.infraskop-logo .brand-node').length"),4);
  assert.equal(await evaluate("document.querySelector('.infraskop-logo').getAttribute('aria-label')"),'Инфраскоп');
  await choose('soc-history-period','24h');
  await wait("document.getElementById('pulse-total').textContent==='10'&&document.querySelector('#pulse-chart .pulse-stroke')",'real historical pulse');
  await choose('pulse-mode','severity');
  await wait("document.querySelectorAll('#pulse-chart .pulse-line').length===5",'five severity layers');
  assert.equal(await evaluate("document.querySelectorAll('#pulse-chart .pulse-stroke').length"),0,'severity series must not bridge missing hour');
  await choose('pulse-mode','total');
  await evaluate("document.getElementById('motion-toggle').click()");
  assert.equal(await evaluate("document.documentElement.dataset.motion"),'off');
  assert.equal(await evaluate("getComputedStyle(document.querySelector('.brand-node')).animationName"),'none');
  await evaluate("document.getElementById('motion-toggle').click()");
  await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]},sessionId);
  assert.equal(await evaluate("getComputedStyle(document.querySelector('.brand-node')).animationName"),'none');
  await send('Emulation.setEmulatedMedia',{features:[]},sessionId);
  await evaluate("document.getElementById('motion-toggle').click()");
  assert.equal(await evaluate("document.documentElement.dataset.motion"),'off');
  await wait("document.getElementById('soc-sla-status').textContent.includes('В политиках: 1 / 2')",'fleet SLA');
  await wait("[...document.getElementById('soc-scope-group').options].some(o=>o.value==="+JSON.stringify(group)+")",'group option');
  await choose('soc-scope-group',group);
  await wait(kpi('Управляемые устройства','1')+"&&"+kpi('Уникальные CVE','5')+"&&document.getElementById('soc-sla-status').textContent.includes('В политиках: 1 / 1')",'scoped risk and SLA');
  assert.equal(await evaluate("document.querySelectorAll('#mosaic-groups .soc-aggregate-group').length"),1);
  assert.equal(await evaluate("document.querySelectorAll('#mosaic-groups [data-mosaic-id]').length"),0);
  assert(await evaluate("document.getElementById('soc-distributions').textContent.includes('Оценено 1 из 1')"));
  await choose('soc-scope-group','none');
  await wait(kpi('Управляемые устройства','1')+"&&document.getElementById('soc-sla-status').textContent.includes('В политиках: 0 / 1')",'ungrouped scope');
  await choose('soc-scope-role','server');
  await wait(kpi('Управляемые устройства','0')+"&&"+kpi('Уникальные CVE','—')+"&&document.getElementById('soc-sla-status').textContent.includes('В политиках: 0 / 0')",'empty scope is not a clean fleet');
  assert.equal(await evaluate("document.querySelectorAll('#mosaic-groups .soc-aggregate-group').length"),0);
  await evaluate("document.getElementById('soc-scope-reset').click()");
  await wait(kpi('Управляемые устройства','2')+"&&"+kpi('Уникальные CVE','5'),'reset scope');
  // Actual navigation, role separation, per-role filters, direct links and both themes.
  assert.equal(await evaluate("document.querySelectorAll('.primary-tabs button').length"),6);
  await evaluate("document.getElementById('devices-tab').click()");
  await wait("!document.getElementById('workstations-view').hidden&&location.hash==='#devices/workstations'",'devices default');
  await evaluate("document.getElementById('filter').value='Manual';document.getElementById('filter').dispatchEvent(new Event('input'))");
  await wait("document.querySelectorAll('#device-rows tr').length===1&&document.querySelector('#device-rows tr .device-name')?.textContent==='Manual Linux'",'workstation filter selects the distinct reported hostname');
  await evaluate("document.querySelector('#device-rows tr').click()");
  await wait("document.querySelectorAll('#detail .registration-fields dt').length===4",'visible registration');
  assert.equal(await evaluate("document.querySelector('#detail .registration-summary').closest('details')===null"),true);
  await evaluate("document.getElementById('servers-tab').click()");
  await wait("location.hash==='#devices/servers'&&document.getElementById('workstation-actions').hidden&&document.querySelectorAll('#device-rows tr').length===0",'server list isolation');
  assert.equal(await evaluate("document.getElementById('filter').value"),'');
  await evaluate("document.getElementById('filter').value='server-filter';document.getElementById('filter').dispatchEvent(new Event('input'))");
  await evaluate("document.getElementById('ws-tab').click()");
  await wait("document.getElementById('filter').value==='Manual'&&document.querySelectorAll('#detail .registration-fields dt').length===4",'restored workstation filter and card');
  await evaluate("document.getElementById('software-tab').click()");
  await wait("location.hash==='#software/updates'&&!document.getElementById('updates-view').hidden",'software default');
  await evaluate("document.getElementById('update-search').value='git';document.getElementById('update-search').dispatchEvent(new Event('input'))");
  await evaluate("document.getElementById('cve-tab').click()");
  await wait("location.hash==='#software/vulnerabilities'&&!document.getElementById('vulnerabilities-view').hidden",'software CVE');
  await evaluate("document.getElementById('cve-search').value='CVE-2025';document.getElementById('cve-search').dispatchEvent(new Event('input'))");
  await evaluate("document.getElementById('overview-tab').click();document.getElementById('software-tab').click()");
  await wait("location.hash==='#software/vulnerabilities'&&document.getElementById('cve-search').value==='CVE-2025'",'software tab restored');
  await evaluate("document.getElementById('updates-tab').click()");
  assert.equal(await evaluate("document.getElementById('update-search').value"),'git');
  await evaluate("location.hash='#servers'");
  await wait("!document.getElementById('device-subnav').hidden&&document.getElementById('servers-tab').getAttribute('aria-pressed')==='true'&&document.getElementById('filter').value==='server-filter'",'legacy deep link');
  await choose('theme-choice','light');assert.equal(await evaluate("document.documentElement.dataset.theme"),'light');
  assert.equal(await evaluate("getComputedStyle(document.body).backgroundColor"),'rgb(243, 245, 246)');
  assert.equal(await evaluate("getComputedStyle(document.querySelector('.infraskop-logo')).color"),'rgb(36, 46, 53)');
  await choose('theme-choice','dark');assert.equal(await evaluate("document.documentElement.dataset.theme"),'dark');
  assert.equal(await evaluate("getComputedStyle(document.body).backgroundColor"),'rgb(11, 18, 32)');
  assert.equal(await evaluate("getComputedStyle(document.querySelector('.infraskop-logo')).color"),'rgb(233, 241, 251)');
  await evaluate("document.getElementById('overview-tab').click()");
  await wait(kpi('Управляемые устройства','2'),'return overview');
  if(await evaluate("document.fullscreenEnabled&&typeof document.getElementById('overview-view').requestFullscreen==='function'")){
    await evaluate("document.getElementById('soc-fullscreen').click()",true);
    await wait("document.fullscreenElement===document.getElementById('overview-view')&&document.getElementById('soc-fullscreen').getAttribute('aria-pressed')==='true'",'SOC fullscreen');
    await evaluate("document.getElementById('soc-fullscreen').click()",true);
    await wait("document.fullscreenElement===null&&document.getElementById('soc-fullscreen').getAttribute('aria-pressed')==='false'",'exit SOC fullscreen');
  }else assert.equal(await evaluate("document.getElementById('soc-fullscreen').disabled"),true);
  await choose('soc-history-detail-period','24h');
  await wait("document.querySelectorAll('#soc-history tbody tr').length===24",'hourly history');
  await choose('soc-history-detail-period','90d');
  await wait("document.querySelectorAll('#soc-history tbody tr').length===90",'daily history');
  // Customize real existing widgets without changing data, then persist only layout.
  await evaluate("document.getElementById('layout-configure').click()");
  assert.equal(await evaluate("document.querySelectorAll('#layout-grid .layout-widget').length"),10);
  await evaluate("document.querySelector('[data-widget=events] button[aria-label^=Выше]').click()");
  assert.equal(await evaluate("[...document.getElementById('layout-grid').children].map(x=>x.dataset.widget).indexOf('events')"),4);
  await evaluate("(()=>{const w=document.querySelector('[data-widget=apps]');const s=w.querySelector('select');s.value='half';s.dispatchEvent(new Event('change'));w.querySelector('.layout-tools button:last-of-type').click()})()");
  assert.equal(await evaluate("document.querySelector('[data-widget=apps]').dataset.suppressed"),'true');
  await evaluate("document.getElementById('layout-cancel').click()");
  assert.equal(await evaluate("document.getElementById('layout-grid').hidden"),true);
  await evaluate("document.getElementById('layout-configure').click();document.querySelector('[data-widget=events] button[aria-label^=Выше]').click();document.querySelector('[data-widget=apps] .layout-tools button:last-of-type').click();document.getElementById('layout-save').click()");
  assert.equal(await evaluate("document.querySelector('[data-widget=apps]').hidden"),true);
  assert.equal(await evaluate("JSON.parse(localStorage.getItem('infraskop.dashboard.layout.v1')).widgets.find(x=>x.id==='apps').hidden"),true);
  assert.equal(await evaluate("JSON.parse(localStorage.getItem('infraskop.dashboard.layout.v1')).version"),2);
  assert.equal(await evaluate("Object.keys(JSON.parse(localStorage.getItem('infraskop.dashboard.layout.v1'))).sort().join(',')"),'version,widgets');
  // Independent named boards, default persistence, and legacy layout compatibility.
  await evaluate("document.getElementById('layout-profile-name').value='SOC SLA';document.getElementById('layout-profile-new').click()");
  const customId=await evaluate("document.getElementById('layout-profile').value");
  assert.notEqual(customId,'standard');
  assert.equal(await evaluate("document.querySelector('[data-widget=pulse]').hidden"),false);
  assert.equal(await evaluate("document.querySelector('[data-widget=kpi]').hidden"),true);
  await evaluate("document.getElementById('layout-configure').click()");
  assert.equal(await evaluate("document.getElementById('layout-profile').disabled"),true);
  await evaluate("document.querySelector('[data-widget=sla] .layout-tools button:not(.layout-handle):last-of-type').click();document.querySelector('[data-widget=pulse] [data-setting=period]').value='24h';document.querySelector('[data-widget=pulse] [data-setting=period]').dispatchEvent(new Event('change'));document.querySelector('[data-widget=pulse] [data-setting=metric]').value='severity';document.querySelector('[data-widget=pulse] [data-setting=metric]').dispatchEvent(new Event('change'));document.querySelector('[data-widget=states] [data-setting=metric]').value='updates';document.querySelector('[data-widget=states] [data-setting=metric]').dispatchEvent(new Event('change'));document.querySelector('[data-widget=events] [data-setting=category]').value='risk';document.querySelector('[data-widget=events] [data-setting=category]').dispatchEvent(new Event('change'));document.querySelector('[data-widget=history] [data-setting=period]').value='90d';document.querySelector('[data-widget=history] [data-setting=period]').dispatchEvent(new Event('change'));document.getElementById('layout-save').click()");
  assert.equal(await evaluate("document.querySelector('[data-widget=sla]').hidden"),false);
  assert.deepEqual(await evaluate("({pulsePeriod:document.getElementById('soc-history-period').value,pulseMetric:document.getElementById('pulse-mode').value,stateMetric:document.getElementById('mosaic-mode').value,eventCategory:document.getElementById('soc-event-category').value,historyPeriod:document.getElementById('soc-history-detail-period').value})"),{pulsePeriod:'24h',pulseMetric:'severity',stateMetric:'updates',eventCategory:'risk',historyPeriod:'90d'});
  assert.equal(await evaluate("JSON.parse(localStorage.getItem('infraskop.dashboard.profiles.v1')).version"),2);
  assert.equal(await evaluate("JSON.parse(localStorage.getItem('infraskop.dashboard.profiles.v1')).profiles[0].widgets.find(x=>x.id==='history').settings.period"),'90d');
  await evaluate("document.getElementById('layout-profile-default').click()");
  await evaluate("document.getElementById('layout-profile-name').value='SOC Copy';document.getElementById('layout-profile-copy').click()");
  const copyId=await evaluate("document.getElementById('layout-profile').value");
  assert.notEqual(copyId,customId);
  assert.equal(await evaluate("document.querySelector('[data-widget=sla]').hidden"),false);
  await evaluate("document.getElementById('layout-profile-name').value='SOC Renamed';document.getElementById('layout-profile-rename').click()");
  assert.equal(await evaluate("document.getElementById('layout-profile').selectedOptions[0].textContent"),'SOC Renamed');
  await evaluate("window.confirm=()=>true;document.getElementById('layout-profile-delete').click()");
  assert.equal(await evaluate("document.getElementById('layout-profile').value"),'standard');
  assert.equal(await evaluate("document.querySelector('[data-widget=apps]').hidden"),true);
  assert.equal(await evaluate("JSON.parse(localStorage.getItem('infraskop.dashboard.profiles.v1')).profiles.length"),1);
  await choose('layout-profile',customId);
  await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false},sessionId);
  await pause(250);
  const widths=await evaluate("(()=>{const e=document.getElementById('overview-view');return {client:e.clientWidth,scroll:e.scrollWidth,viewport:document.documentElement.clientWidth}})()");
  assert(widths.client>0&&widths.client<=widths.viewport+2&&widths.scroll<=widths.client+4,JSON.stringify(widths));
  await choose('theme-choice','light');
  await pause(250);
  const lightWidths=await evaluate("(()=>{const e=document.getElementById('overview-view');return {client:e.clientWidth,scroll:e.scrollWidth,viewport:document.documentElement.clientWidth}})()");
  assert(lightWidths.client>0&&lightWidths.client<=lightWidths.viewport+2&&lightWidths.scroll<=lightWidths.client+4,JSON.stringify(lightWidths));
  await evaluate("document.getElementById('logout').click()");
  await wait("document.getElementById('dashboard').hidden&&document.getElementById('mosaic-kpis').childElementCount===0&&document.getElementById('soc-history').childElementCount===0",'logout clears dashboard');
  assert.equal(await evaluate("document.getElementById('soc-scope-group').options.length"),2);
  assert.equal(await evaluate("document.getElementById('pulse-total').textContent"),'—');
  assert.equal(await evaluate("document.getElementById('pulse-table').childElementCount"),0);
  assert.deepEqual(exceptions,[]);
  await send('Page.navigate',{url:base+'/?navigation-test=1#software/vulnerabilities'},sessionId);
  await wait("location.search==='?navigation-test=1'&&document.readyState==='complete'&&document.getElementById('login-form')&&!document.getElementById('login').hidden",'direct-link login after full navigation');
  assert.equal(await evaluate("document.documentElement.dataset.theme"),'light');
  assert.equal(await evaluate("document.documentElement.dataset.motion"),'off');
  assert.equal(await evaluate("document.getElementById('layout-profile').value"),customId);
  assert.equal(await evaluate("document.querySelector('[data-widget=sla]').hidden"),false);
  assert.equal(await evaluate("document.querySelector('[data-widget=kpi]').hidden"),true);
  await choose('layout-profile','standard');
  assert.equal(await evaluate("document.querySelector('[data-widget=apps]').hidden"),true);
  assert.equal(await evaluate("[...document.getElementById('layout-grid').children].map(x=>x.dataset.widget).indexOf('events')"),4);
  await evaluate("document.getElementById('token').value="+JSON.stringify(admin)+";document.getElementById('login-form').requestSubmit()");
  await wait("!document.getElementById('vulnerabilities-view').hidden&&location.hash==='#software/vulnerabilities'",'direct link after login');
  assert.equal(await evaluate("document.getElementById('cve-search').value"),'');
  await evaluate("document.getElementById('overview-tab').click();document.getElementById('layout-configure').click();document.getElementById('layout-reset').click();document.getElementById('layout-save').click()");
  assert.equal(await evaluate("document.getElementById('layout-grid').hidden"),true);
  assert.equal(await evaluate("document.getElementById('mosaic-kpis').parentElement.id"),'overview-view');
  await choose('layout-profile',customId);
  await evaluate("window.confirm=()=>true;document.getElementById('layout-profile-delete').click()");
  assert.equal(await evaluate("JSON.parse(localStorage.getItem('infraskop.dashboard.profiles.v1')).defaultId"),'standard');
  assert.deepEqual(exceptions,[]);
  console.log('PASS: real Chromium login, scope, grouped navigation, registration, theme persistence, direct links, history, pulse, approved brand motion, mobile and logout');
})().catch(err=>{console.error(err.message);process.exitCode=1}).finally(async()=>{
  try{child.kill('SIGTERM');await Promise.race([new Promise(r=>child.once('exit',r)),pause(1500)]);if(child.exitCode===null)child.kill('SIGKILL')}catch{}
  fs.rmSync(profile,{recursive:true,force:true,maxRetries:3,retryDelay:100});
});

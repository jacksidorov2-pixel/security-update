'use strict';
const $=id=>document.getElementById(id);let token='',devices=[],selected=null,detail=null,tab='inventory',busy=false,epoch=0;
let viewRequest=null,viewGeneration=0,viewLoading=false,viewError='',renderedView=null;
const viewCache=new Map(),staticViews=new Set(['inventory','updates','changes']);
const labels={queued:'В очереди',leased:'Получено агентом',awaiting_user:'Ожидает сотрудника',running:'Установка выполняется',succeeded:'Команда завершена',failed:'Ошибка',manual_review:'Ручная проверка',reboot_required:'Нужна перезагрузка',installed_pending_restart:'Ожидает запуска новой версии',cancelled:'Отменено',expired:'Истекло',ok:'Проверено',cached:'Кэш',unavailable:'Не подтверждено',not_supported:'Не поддерживается'};
function el(tag,cls='',text=''){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==''&&text!=null)e.textContent=String(text);return e}
function add(parent,...children){for(const c of children)parent.append(c);return parent}
function pill(text,kind=''){return el('span','pill '+kind,text)}
function time(t){return t?new Date(t*1000).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'}):'—'}
function button(text,fn,cls='ghost'){const x=el('button',cls,text);x.type='button';x.addEventListener('click',fn);return x}
async function api(path,method='GET',body,signal){const r=await fetch('/api/v1/admin'+path,{method,headers:{Authorization:'Bearer '+token,...(body===undefined?{}:{'Content-Type':'application/json'})},...(body===undefined?{}:{body:JSON.stringify(body)}),cache:'no-store',redirect:'error',signal});if(r.status===401){throw Error('Неверные учётные данные или токен отозван')}const data=await r.json();if(!r.ok)throw Error(data.error||`HTTP ${r.status}`);return data}
function error(e){$('global-error').textContent=e?.message||String(e)}
function clearError(){$('global-error').textContent=''}
function metric(label,value,cls=''){return add(el('div','metric'),el('span','',label),el('strong',cls,value))}
function renderMetrics(pending){const active=devices.filter(d=>!d.revoked);$('metrics').replaceChildren(metric('Устройства',active.length),metric('На связи',active.filter(d=>d.online).length,'green'),metric('Пакеты с обновлениями',active.reduce((a,d)=>a+(d.available_count??0),0)),metric('Активные задания',pending,'green'))}
function state(d){return d.revoked?pill('Отозвано','bad'):d.approval==='pending'?pill('Ожидает одобрения','warning'):d.online?pill('● На связи','ok'):pill('○ Не в сети','warning')}
function renderDevices(){let query=$('filter').value.trim().toLowerCase(),plat=$('platform-filter').value,status=$('status-filter').value;const filtered=devices.filter(d=>[d.label,d.hostname,d.os_version].some(x=>String(x||'').toLowerCase().includes(query))&&(!plat||d.platform===plat)&&(!status||(status==='revoked'?d.revoked:status==='pending'?d.approval==='pending'&&!d.revoked:status==='online'?d.online&&d.approval!=='pending':!d.online&&!d.revoked&&d.approval!=='pending')));$('device-count').textContent=`Показано ${filtered.length} из ${devices.length}`;$('empty').hidden=filtered.length>0;const rows=$('device-rows');rows.replaceChildren();for(const d of filtered){const tr=el('tr',d.id===selected?'selected':'');tr.tabIndex=0;tr.addEventListener('click',()=>select(d.id));tr.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select(d.id)}});let name=add(el('td'),el('div','device-name',d.label),el('div','device-sub',d.os_version||d.platform));let risks=el('td','num',d.package_count==null?'—':'В карточке');add(tr,name,add(el('td'),state(d)),el('td','num',d.package_count??'—'),el('td','num',d.available_count??'—'),risks,el('td','device-sub',time(d.last_seen)));rows.append(tr)}}
function stopView(){viewRequest?.abort();viewRequest=null;viewGeneration++;}
function cacheKey(id,section){return id+':'+section}
function cachedView(d,section){const v=viewCache.get(cacheKey(d.id,section));return v&&v.inventory_at===d.inventory_at?v:null}
function rememberView(d,section,data){const key=cacheKey(d.id,section);viewCache.delete(key);viewCache.set(key,{inventory_at:d.inventory_at,data});while(viewCache.size>30)viewCache.delete(viewCache.keys().next().value)}
function viewModel(d,section,data){const assessment=section==='updates'?cachedView(d,'vulnerabilities')?.data?.assessment:undefined;return {device:d,assessment,...data}}
async function loadView(background=false){
  const d=devices.find(x=>x.id===selected);if(!d)return;
  const section=tab,key=cacheKey(d.id,section),e=epoch,cached=cachedView(d,section);
  if(background&&viewRequest)return; // never interrupt an explicit tab switch with a timer
  stopView();const generation=viewGeneration;
  const same=renderedView===key&&detail?.device?.id===d.id;
  if(d.approval==='pending'&&!d.revoked){detail={device:d};viewLoading=false;viewError='';renderedView=key;renderDetail();return}
  if(cached&&staticViews.has(section)){
    const changed=!same||detail.device.inventory_at!==d.inventory_at||detail.device.revoked!==d.revoked||detail.device.approval!==d.approval;
    detail=viewModel(d,section,cached.data);viewLoading=false;viewError='';renderedView=key;if(!background||changed)renderDetail();return;
  }
  if(!background||!same){detail=viewModel(d,section,cached?.data||{});viewLoading=!cached;viewError='';renderedView=key;renderDetail()}
  else if(!cached){viewLoading=true;viewError='';detail={device:d};renderDetail()}
  const controller=new AbortController();viewRequest=controller;
  try{
    const result=await api('/devices/'+encodeURIComponent(d.id)+'/view/'+encodeURIComponent(section),'GET',undefined,controller.signal);
    if(e!==epoch||generation!==viewGeneration||selected!==d.id||tab!==section)return;
    const latest=devices.find(x=>x.id===d.id)||d;
    // Do not label an older snapshot as a newer one if a refresh raced this request.
    rememberView(d,section,result);
    const changed=!!viewError||!cached||JSON.stringify(cached.data)!==JSON.stringify(result)||detail?.device?.revoked!==latest.revoked||detail?.device?.approval!==latest.approval;
    detail=viewModel(latest,section,result);viewLoading=false;viewError='';renderedView=key;
    if(!background||changed)renderDetail();
  }catch(err){if(err.name==='AbortError'||e!==epoch||generation!==viewGeneration)return;viewLoading=false;viewError=err.message;renderDetail()}
  finally{if(viewRequest===controller)viewRequest=null}
}
async function refresh(){if(!token||busy)return;busy=true;const e=epoch;try{const data=await api('/devices');if(e!==epoch)return;devices=data.devices;renderMetrics(data.pending_jobs);renderDevices();$('connection').className='pill ok';$('connection').textContent='● Сервер доступен';clearError();if(selected)await loadView(true)}catch(err){if(e===epoch){$('connection').className='pill bad';$('connection').textContent='Ошибка связи';error(err)}}finally{busy=false}}
async function select(id,reset=true){stopView();selected=id;if(reset)tab='inventory';renderedView=null;detail=null;renderDevices();await loadView()}
function switchTab(id){tab=id;void loadView()}
async function createJob(kind){if(!selected)return;try{await api('/devices/'+selected+'/jobs','POST',{kind});await refresh()}catch(e){error(e)}}
const checkedUpdates=new Map();
async function approveUpdates(d,updates){
  if(!updates.length||updates.length>100){error(Error('Выберите от 1 до 100 пакетов.'));return}
  if(!confirm('Одобрить '+updates.length+' точных версий? Сотрудник получит окно с предложением установки.'))return;
  try{await api('/devices/'+d.id+'/patches','POST',{updates});checkedUpdates.delete(d.id);viewCache.delete(cacheKey(d.id,'jobs'));if(selected===d.id){switchTab('jobs')}await refresh()}catch(e){error(e)}
}
function drawUpdates(c,d,inv){
  title(c,'Каталог доступных обновлений');
  const checked=checkedUpdates.get(d.id)||new Map();checkedUpdates.set(d.id,checked);
  const supported=p=>!d.revoked&&d.approval==='approved'&&((p.source==='apt'&&inv.native_apt===true)||(p.source==='snap'&&inv.native_snap===true));
  const key=p=>p.source+':'+p.name;
  if(!detail.assessment)c.append(el('p','muted','Сопоставление CVE загружается отдельно во вкладке «Уязвимости».'))
  const affected=new Map();for(const x of (detail.assessment?.items||[])){for(const n of x.binaries){const prev=affected.get(n)||[];prev.push(x);affected.set(n,prev)}}
  const installed=new Map(inv.packages.map(p=>[key(p),p.version]));
  const exactSnap=v=>typeof v==='string'&&/^\S+@rev[1-9]\d{0,9}$/.test(v);
  const candidates=inv.available.filter(p=>supported(p)&&installed.has(key(p))&&installed.get(key(p))!==p.target&&(p.source!=='snap'||exactSnap(p.target)&&exactSnap(installed.get(key(p)))));
  const allowed=new Map(candidates.map(p=>[key(p),{source:p.source,name:p.name,installed:installed.get(key(p)),target:p.target}]));
  for(const [name,v] of checked){const current=allowed.get(name);if(!current||current.target!==v.target||current.installed!==v.installed)checked.delete(name)}
  c.append(el('p','muted','Одобряются точные версии APT и ревизии Snap. APT не устанавливает незапланированные зависимости; Snap использует штатный менеджер snapd.'));
  if(!inv.native_snap&&inv.available.some(p=>p.source==='snap'))c.append(el('p','warning','Обновления Snap найдены, но для установки требуется агент 0.4.1 и успешное сканирование Snap.'));
  if(!candidates.length)c.append(el('p','muted','Нет доступных для одобрения обновлений. Источники только для обзора не включаются в задание.'));
  const actions=el('div','actions'),count=el('span','muted');
  const approve=button('Одобрить выбранные',()=>approveUpdates(d,Array.from(checked.values())),'primary');
  const updateCount=()=>{count.textContent='Выбрано: '+checked.size;approve.disabled=!checked.size||checked.size>100};
  const field=el('input');field.placeholder='Поиск по пакету';const list=el('div','detail-list');
  const draw=()=>{list.replaceChildren();const q=field.value.toLowerCase();const found=inv.available.filter(p=>p.name.toLowerCase().includes(q)||p.source.toLowerCase().includes(q));for(const p of found.slice(0,300)){
    const k=key(p),item=el('div','list-row'),left=el('div'),selectable=allowed.has(k);
    if(selectable){const box=el('input','check');box.type='checkbox';box.checked=checked.has(k);box.setAttribute('aria-label','Выбрать '+p.source+' '+p.name);box.addEventListener('change',()=>{if(box.checked)checked.set(k,allowed.get(k));else checked.delete(k);updateCount()});left.append(box)}
    left.append(el('b','',p.name),el('small','',p.source+(selectable?' · '+installed.get(k):' · только обзор')));const risks=p.source==='apt'?(affected.get(p.name)||[]):[];if(risks.length)left.append(el('small','','Совпадений CVE: '+risks.length+' · '+[...new Set(risks.map(x=>x.priority))].join(', ')));list.append(add(item,left,el('div','value',p.target)))}
    if(!found.length)list.append(el('p','empty','Нет найденных обновлений. Проверьте статус индексов.'));if(found.length>300)list.append(el('p','muted','Показано 300 из '+found.length));updateCount()};
  const all=button('Выбрать первые 100 доступных',()=>{checked.clear();for(const p of candidates.slice(0,100))checked.set(key(p),allowed.get(key(p)));draw()});all.disabled=!candidates.length;
  actions.append(approve,all,button('Снять выбор',()=>{checked.clear();draw()}),count);
  if(!d.revoked&&d.approval==='approved')c.append(actions);c.append(field,list);field.addEventListener('input',draw);draw()
}
function drawVulnerabilities(c,a,feed){
  title(c,'Уязвимости · Ubuntu OSV');
  const phases={idle:'Ожидание синхронизации',queued:'В очереди',downloading:'Загрузка базы',importing:'Импорт в SQLite',ready:'Синхронизация завершена',error:'Ошибка синхронизации',disabled:'Синхронизация отключена'};
  if(feed){
    const active=['queued','downloading','importing'].includes(feed.phase);
    const line=el('div','actions');line.append(pill(phases[feed.phase]||feed.phase,feed.phase==='ready'?'ok':feed.phase==='error'?'bad':'warning'));
    const sync=button('↻ Синхронизировать базу',async()=>{sync.disabled=true;try{await api('/vulnerability-feed','POST',{});await refresh()}catch(e){error(e);sync.disabled=false}});sync.disabled=active||feed.phase==='disabled';line.append(sync);c.append(line);
    if(feed.attempt_at)c.append(el('small','muted','Последняя попытка: '+time(feed.attempt_at)));
    if(feed.phase==='downloading'||feed.phase==='importing'){
      const mb=n=>(n/1048576).toFixed(1)+' МБ';
      c.append(el('p','muted','Получено: '+mb(feed.downloaded||0)+(feed.total?' / '+mb(feed.total):'')));
    }
    if(feed.rows!=null)c.append(el('small','muted','Записей пакет/CVE: '+feed.rows));
    if(feed.error)c.append(el('p','error',feed.error));
  }
  const status={ok:'База актуальна',stale:'База устарела — требуется синхронизация',feed_unavailable:'База ещё не загружена или недоступна',unsupported:'ОС пока не поддерживается',no_inventory:'Нет инвентаризации',release_not_covered:'Релиз отсутствует в базе',incomplete_inventory:'Требуется полная инвентаризация новым агентом'};
  c.append(pill(status[a.status]||a.status,a.status==='ok'?'ok':'warning'));
  if(a.fetched_at)c.append(el('p','muted','Время загрузки базы: '+time(a.fetched_at)));
  c.append(el('p','muted','Сопоставление точных исходных версий из Canonical OSV. Только стандартный Ubuntu APT, без Ubuntu Pro, Snap и сторонних приложений. Отсутствие совпадений не гарантирует безопасность.'));
  if(!['ok','stale'].includes(a.status))return;
  c.append(el('p','',`Совпадений: ${a.total} · Critical: ${a.critical} · High: ${a.high}`));
  const field=el('input');field.placeholder='Поиск CVE, пакета, критичности';const list=el('div','detail-list');
  const draw=()=>{list.replaceChildren();const q=field.value.toLowerCase();for(const x of a.items.filter(x=>[x.cve,x.source_package,x.priority].some(v=>v.toLowerCase().includes(q))).slice(0,300)){
      const item=el('div','list-row');const body=add(el('div'),el('b','',x.cve+' · '+x.source_package),el('small','','Исходная версия: '+x.source_version),el('small','','Пакеты: '+x.binaries.join(', ')),el('small','',x.state==='reported_needs_review'?'Сообщено поставщиком; требуется проверка статуса':'Исправленная исходная версия: '+x.fixed_source_version));const link=el('a','', 'Canonical ↗');link.href='https://ubuntu.com/security/'+encodeURIComponent(x.cve);link.target='_blank';link.rel='noopener noreferrer';body.append(link);item.append(body,pill(x.priority,x.priority==='critical'||x.priority==='high'?'bad':'warning'));list.append(item)
  }if(!list.children.length)list.append(el('p','empty','Нет совпадений в выбранном охвате.'));};field.addEventListener('input',draw);c.append(field,list);draw()
}
function drawAgentReleases(c,d,inv){
  title(c,'Обновление самого агента');
  c.append(row('Версия пользовательского агента','По последней инвентаризации',d.agent_version||'—'));
  const cat=detail.release_catalog, worker=cat?.managed_updater;
  c.append(el('p','muted','Тихое обновление только самого агента. Установка ОС и приложений по-прежнему требует согласия сотрудника.'));
  if(worker){
    c.append(row('Системный модуль обновления',worker.online?'На связи · '+time(worker.last_seen):'Последняя связь: '+time(worker.last_seen),worker.version));
    c.append(row('Доверенный ключ подписи','Отпечаток публичного ключа',worker.public_key.slice(0,16)+'…'));
  }else c.append(el('p','warning','Требуется агент 0.4.3 и системный модуль. Публичный ключ будет получен по HTTPS автоматически.'));
  if(cat&&!cat.bootstrap_ready)c.append(el('p','warning','Публичный ключ подписи ещё не опубликован на сервере. Новые устройства не смогут закрепить его автоматически.'));
  if(cat?.status==='published'){
    const m=cat.manifest;
    c.append(row('Опубликованная версия',m.platform+' · '+m.arch+' · '+(m.size/1048576).toFixed(1)+' МБ',m.version));
    c.append(el('p','muted','SHA-256: '+m.sha256));
    const b=button('↑ Назначить обновление агента',async()=>{
      if(!confirm('Назначить подписанное обновление агента до '+m.version+'? Установка и перезапуск выполнятся в фоне, без действий сотрудника.'))return;
      try{await api('/devices/'+d.id+'/releases','POST',{sha256:m.sha256});await refresh()}catch(e){error(e)}
    },'primary');
    b.disabled=!cat.eligible||d.revoked||d.approval!=='approved';
    c.append(b);if(!cat.eligible)c.append(el('p','muted','Системный модуль не настроен, давно не выходил на связь, либо версия, архитектура или ключ не подходят.'));
  }else c.append(el('p','muted','На сервере ещё не опубликован подписанный релиз агента.'));
  title(c,'История назначений агента');
  for(const r of detail.agent_releases||[]){
    const body=add(el('div'),el('b','','Версия '+r.manifest.version),el('small','',time(r.created_at)),el('small','',r.message||'Ожидает системного модуля'));
    const side=add(el('div'),pill(r.status==='succeeded'?'Новая версия подтверждена':labels[r.status]||r.status,r.status==='succeeded'?'ok':r.status==='failed'?'bad':'warning'));
    if(['queued','manual_review'].includes(r.status))side.append(button('Закрыть',async()=>{if(confirm('Отозвать задание обновления агента?'))try{await api('/devices/'+d.id+'/releases/'+r.id+'/cancel','POST');await refresh()}catch(e){error(e)}}));
    c.append(add(el('div','list-row'),body,side));
  }
}
const deliveryLabels={received:'Агент получил задание',missing_zenity:'Агент получил задание, но не установлен zenity',missing_pkexec:'Агент получил задание, но не установлен pkexec',waiting_session:'Агент получил задание, ожидает графический сеанс сотрудника',presenting:'Агент запускает окно подтверждения',dialog_error:'Не удалось открыть окно подтверждения; агент повторит попытку',consent_waiting_scan:'Сотрудник подтвердил, ожидается завершение фоновой инвентаризации',deferred:'Сотрудник отложил или пропустил уведомление',consented:'Согласие получено — установка начата'};
function drawPatches(c,d,patches){
  title(c,'Одобренные установки и отчёты');const list=el('div','detail-list');
  for(const p of patches){
    const block=el('div','list-row'),body=add(el('div'),el('b','',[...new Set(p.plan.updates.map(u=>(u.source||'apt').toUpperCase()))].join(' + ')+' · '+p.plan.updates.length+' пакетов'),el('small','','Одобрено: '+time(p.created_at)),el('small','',p.message||'Ожидает локального согласия'));
    if(p.status==='awaiting_user'){body.append(el('small','',p.received_at?(deliveryLabels[p.delivery_state]||'Агент получил задание')+' · '+time(p.delivery_at):'Ожидает подтверждения доставки агентом (0.4.6+)'));body.append(el('small','','Напоминаний: '+p.reminders+' · следующее: '+time(p.next_reminder)));}
    for(const u of p.plan.updates){const r=p.report?.packages?.find(x=>x.name===u.name&&(x.source||'apt')===(u.source||'apt'));body.append(el('small','',(u.source||'apt')+' · '+u.name+': '+u.installed+' → '+u.target+(r?' · факт: '+(r.after??'не проверено'):'')))}
    if(p.report)body.append(el('small','','Код: '+(p.report.exit_code??'не запускалось')+' · перезагрузка: '+(p.report.reboot_required===true?'да':p.report.reboot_required===false?'нет':'не определено')));
    const side=add(el('div'),pill(labels[p.status]||p.status,p.status==='succeeded'?'ok':p.status==='failed'?'bad':'warning'));
    if(p.status==='awaiting_user'||p.status==='manual_review'&&p.message.startsWith('Lease expired'))side.append(button('Закрыть',async()=>{if(confirm('Отозвать задание?'))try{await api('/devices/'+d.id+'/patches/'+p.id+'/cancel','POST');await refresh()}catch(e){error(e)}}));
    list.append(add(block,body,side))
  }
  if(!patches.length)list.append(el('p','empty','Одобренных установок нет.'));c.append(list)
}
function title(parent,text){parent.append(el('div','section-title',text))}
function row(name,sub,value){return add(el('div','list-row'),add(el('div'),el('b','',name),el('small','',sub)),el('div','value',value))}
function renderDetail(){if(!detail)return;const d=detail.device,inv=detail.inventory,root=$('detail');root.replaceChildren();let head=add(el('div','card-head'),el('h2','',d.label),state(d));root.append(head);let c=el('div','content');root.append(c);c.append(el('p','muted',`${d.os_version||d.platform} · агент ${d.agent_version||'не зарегистрирован'} · связь ${time(d.last_seen)}`));c.append(el('div','mono',d.id));const acts=el('div','actions');if(!d.revoked){if(d.approval==='pending'){acts.append(button('Одобрить устройство',async()=>{if(confirm('Одобрить регистрацию этого устройства? Проверьте его имя и данные.'))try{await api('/devices/'+d.id+'/approve','POST');await refresh()}catch(e){error(e)}},'primary'))}else add(acts,button('↻ Сканировать',()=>createJob('scan')),button('↑ Одобрить обновления',()=>switchTab('updates'),'primary'));acts.append(button('Отозвать',async()=>{if(confirm('Отозвать учётные данные устройства?'))try{await api('/devices/'+d.id+'/revoke','POST');await refresh()}catch(e){error(e)}},'danger'))}c.append(acts);if(d.enrollment){title(c,'Данные регистрации (со слов агента)');for(const [k,v] of [['Имя',d.enrollment.hostname],['Пользователь',d.enrollment.username],['Архитектура',d.enrollment.arch],['Hardware UUID',d.enrollment.hardware_uuid]])c.append(row(k,'',v||'Не доступно'))}if(d.approval==='pending'&&!d.revoked){c.append(el('p','muted','До одобрения инвентаризация и задания недоступны.'));return}if(d.reboot_required===true)c.append(pill('Требуется перезагрузка','warning'));const tabs=el('div','tabs');for(const [id,name]of[['inventory','Инвентаризация'],['vulnerabilities','Уязвимости'],['updates','Обновления'],['jobs','Задания'],['agent','Агент'],['changes','История']]){tabs.append(button(name,()=>switchTab(id),id===tab?'active':''))}c.append(tabs);
if(viewLoading){c.append(el('p','muted','Загрузка раздела…'));return}if(viewError){c.append(el('p','error',viewError),button('Повторить',()=>loadView()));return}
if(tab==='vulnerabilities'){drawVulnerabilities(c,detail.assessment,detail.feed_sync);return}
if(tab==='agent'){drawAgentReleases(c,d,inv);return}
if(tab==='inventory'||tab==='updates'){if(!inv){c.append(el('div','empty','Агент ещё не отправил первую инвентаризацию.'));return}c.append(el('p','muted',`Последний снимок: ${time(d.inventory_at)}. Кэшированные списки не гарантируют отсутствие обновлений.`));const sources=el('div','source-list');for(const s of inv.sources){const p=pill(`${s.source}: ${labels[s.state]||s.state}`,s.state==='ok'?'ok':s.state==='cached'?'':'warning');p.title=s.detail;sources.append(p)}c.append(sources);if(tab==='updates'){drawUpdates(c,d,inv);return}const field=el('input');field.placeholder='Поиск по названию или источнику';c.append(field);const list=el('div','detail-list');c.append(list);const packageRows=tab==='inventory'?inv.packages:inv.available;const draw=()=>{list.replaceChildren();const q=field.value.toLowerCase();const found=packageRows.filter(p=>`${p.name} ${p.source}`.toLowerCase().includes(q));for(const p of found.slice(0,300))list.append(row(p.name,p.source,p.version||p.target));if(!found.length)list.append(el('p','empty','Нет записей. Проверьте статусы источников.'));if(found.length>300)list.append(el('p','muted',`Показано 300 из ${found.length}; уточните поиск.`))};field.addEventListener('input',draw);draw()}
if(tab==='jobs'){drawPatches(c,d,detail.patches||[]);title(c,'Очередь и история сканирований');const list=el('div','detail-list');for(const j of detail.jobs){const item=el('div','list-row');const body=add(el('div'),el('b','',j.kind==='scan'?'Сканирование':'Запрос обновления'),el('small','',time(j.created_at)),el('small','',j.message||'—'),el('small','',j.exit_code==null?'':`Код: ${j.exit_code}`));const side=add(el('div'),pill(labels[j.status]||j.status,j.status==='succeeded'?'ok':j.status==='failed'?'bad':'warning'));if(['queued','leased','awaiting_user'].includes(j.status)||(j.status==='manual_review'&&j.message.startsWith('Lease expired'))){side.append(button('Закрыть',async()=>{if(confirm('Закрыть это задание?'))try{await api(`/devices/${d.id}/jobs/${j.id}/cancel`,'POST');await refresh()}catch(e){error(e)}}))}add(item,body,side);list.append(item)}if(!detail.jobs.length)list.append(el('p','empty','Заданий нет.'));c.append(list)}
if(tab==='changes'){title(c,'Изменения установленных версий');c.append(el('p','muted','Сравнение подтверждённых снимков; актуальная оценка CVE — на отдельной вкладке.'));for(const h of detail.changes){const block=el('div','detail-list');block.append(row(time(h.ts),'Количество изменений',h.details.total));for(const item of h.details.items){block.append(row(item.name,item.source,`${(item.before||[]).join(', ')||'—'} → ${(item.after||[]).join(', ')||'—'}`))}if(h.details.total>h.details.items.length)block.append(el('p','muted','Список сокращён.'));c.append(block)}if(!detail.changes.length)c.append(el('p','empty','Нет подтверждённых изменений.'))}}
$('login-form').addEventListener('submit',async e=>{e.preventDefault();token=$('token').value;try{const data=await api('/devices');epoch++;devices=data.devices;$('login').hidden=true;$('dashboard').hidden=false;$('logout').hidden=false;$('token').value='';$('login-error').textContent='';renderMetrics(data.pending_jobs);renderDevices();$('connection').className='pill ok';$('connection').textContent='● Сервер доступен'}catch(err){token='';$('login-error').textContent=err.message}});
$('logout').addEventListener('click',()=>{epoch++;stopView();viewCache.clear();renderedView=null;token='';checkedUpdates.clear();devices=[];selected=null;detail=null;$('dashboard').hidden=true;$('login').hidden=false;$('logout').hidden=true;$('connection').className='pill';$('connection').textContent='Не подключено';$('config-output').value='';$('device-rows').replaceChildren();$('detail').replaceChildren(el('div','empty','Выберите устройство'));for(const d of document.querySelectorAll('dialog[open]'))d.close()});$('refresh').addEventListener('click',refresh);for(const id of ['filter','platform-filter','status-filter'])$(id).addEventListener('input',renderDevices);
function defaultAgentOrigin(){const u=new URL(location.href);u.protocol='https:';u.port='8443';return u.origin}
function agentOrigin(raw){const u=new URL(raw);if(u.protocol!=='https:'||u.username||u.password||u.pathname!=='/'||u.search||u.hash||!/^https:\/\/[a-zA-Z0-9.:[\]-]+$/.test(u.origin))throw Error('Введите HTTPS-адрес API без пути');return u.origin}
function refreshInstallCommand(){const output=$('install-command');try{const url=agentOrigin($('install-server').value),key=$('key-output').value;if(!/^[a-f0-9]{64}$/.test(key))throw Error('Неверный ключ регистрации');output.value="curl -q --proto '=https' --tlsv1.2 -fsS '"+url+"/install.sh' | sudo bash -s -- '"+url+"' '"+key+"'";$('copy-install').disabled=false}catch{output.value='';$('copy-install').disabled=true}}
$('enroll-open').addEventListener('click',()=>{$('enroll-form').reset();$('manual-server').value=defaultAgentOrigin();$('enroll-form').hidden=false;$('enroll-result').hidden=true;$('config-output').value='';$('enroll-error').textContent='';$('enroll').showModal()});$('enroll-form').addEventListener('submit',async e=>{e.preventDefault();const submit=e.target.querySelector('button[type="submit"]');submit.disabled=true;const f=new FormData(e.target);try{const origin=agentOrigin(f.get('server'));const d=await api('/devices','POST',{label:f.get('label'),platform:f.get('platform')});$('config-output').value=JSON.stringify({server:origin,device_id:d.device_id,token:d.token,interval_seconds:60,inventory_interval_seconds:3600,allow_local_http:false,updater_path:null,ca_certificate:null},null,2);$('enroll-form').hidden=true;$('enroll-result').hidden=false;await refresh()}catch(err){$('enroll-error').textContent=err.message}finally{submit.disabled=false}});$('copy-config').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('config-output').value);$('copy-config').textContent='Скопировано'}catch{$('config-output').focus();$('config-output').select()}});$('enroll').addEventListener('close',()=>{$('config-output').value='';$('copy-config').textContent='Копировать JSON'});for(const x of document.querySelectorAll('[data-close]'))x.addEventListener('click',()=>$(x.dataset.close).close());$('audit-open').addEventListener('click',async()=>{$('audit').showModal();const list=$('audit-events');list.replaceChildren(el('p','muted','Загрузка…'));try{const a=await api('/audit');list.replaceChildren(...a.events.map(x=>row(x.action,`${time(x.ts)} · ${x.actor} · ${x.device_id}`,x.detail)))}catch(e){list.replaceChildren(el('p','error',e.message))}});async function loadEnrollmentKeys(){
    const list=$('key-list');list.replaceChildren(el('p','muted','Загрузка…'));
    try{const data=await api('/enrollment-keys');list.replaceChildren();
        for(const k of data.keys){const expired=k.expires_at<=Date.now()/1000;const side=add(el('div'),pill(k.revoked?'Отозван':expired?'Истёк':k.uses>=k.max_uses?'Исчерпан':'Активен',k.revoked?'bad':''));
        if(!k.revoked&&!expired&&k.uses<k.max_uses)side.append(button('Отозвать',async()=>{if(confirm('Запретить новые регистрации по этому ключу?'))try{await api('/enrollment-keys/'+k.id+'/revoke','POST');await loadEnrollmentKeys()}catch(e){$('key-error').textContent=e.message}},'danger'));
        list.append(add(el('div','list-row'),add(el('div'),el('b','',k.label),el('small','',k.uses+' / '+k.max_uses+' · до '+time(k.expires_at)),el('small','',k.auto_approve?'Автоматическое одобрение':'Ручное одобрение')),side))}
        if(!data.keys.length)list.append(el('p','muted','Ключей пока нет.'));
    }catch(e){list.replaceChildren(el('p','error',e.message))}
}
$('enroll-keys-open').addEventListener('click',()=>{$('enroll-keys-form').reset();$('key-result').hidden=true;$('key-output').value='';$('key-error').textContent='';$('enroll-keys').showModal();loadEnrollmentKeys()});
$('enroll-keys-form').addEventListener('submit',async e=>{e.preventDefault();const submit=e.target.querySelector('button[type="submit"]');submit.disabled=true;$('key-error').textContent='';const f=new FormData(e.target);try{const result=await api('/enrollment-keys','POST',{label:f.get('label'),ttl_minutes:Number(f.get('ttl_minutes')),max_uses:Number(f.get('max_uses')),auto_approve:f.has('auto_approve')});if(!$('enroll-keys').open)return;$('key-output').value=result.key;$('install-server').value=defaultAgentOrigin();refreshInstallCommand();$('key-result').hidden=false;await loadEnrollmentKeys()}catch(e){$('key-error').textContent=e.message}finally{submit.disabled=false}});
$('copy-key').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('key-output').value);$('copy-key').textContent='Скопировано'}catch{$('key-output').focus();$('key-output').select()}});
$('install-server').addEventListener('input',refreshInstallCommand);
$('copy-install').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('install-command').value);$('copy-install').textContent='Скопировано'}catch{$('install-command').focus();$('install-command').select()}});
$('enroll-keys').addEventListener('close',()=>{$('install-command').value='';$('copy-install').textContent='Копировать команду установки';$('key-output').value='';$('key-result').hidden=true;$('copy-key').textContent='Копировать ключ'});
setInterval(refresh,20000);

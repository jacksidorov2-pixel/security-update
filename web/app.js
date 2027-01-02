'use strict';
const $=id=>document.getElementById(id);let token='',devices=[],selected=null,detail=null,tab='inventory',busy=false,epoch=0;
let viewRequest=null,viewGeneration=0,viewLoading=false,viewError='',renderedView=null;
const viewCache=new Map(),staticViews=new Set(['inventory','updates','changes']);
const labels={queued:'В очереди',leased:'Получено агентом',awaiting_user:'Ожидает сотрудника',awaiting_operator:'Ожидает повторной отправки',awaiting_store:'Ожидает ручного обновления App Store',running:'Установка выполняется',succeeded:'Команда завершена',failed:'Ошибка',manual_review:'Ручная проверка',reboot_required:'Нужна перезагрузка',installed_pending_restart:'Ожидает запуска новой версии',cancelled:'Отменено',expired:'Истекло',ok:'Проверено',cached:'Кэш',unavailable:'Не подтверждено',not_supported:'Не поддерживается'};
function el(tag,cls='',text=''){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==''&&text!=null)e.textContent=String(text);return e}
function add(parent,...children){for(const c of children)parent.append(c);return parent}
function pill(text,kind=''){return el('span','pill '+kind,text)}
function time(t){return t?new Date(t*1000).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'}):'—'}
function button(text,fn,cls='ghost'){const x=el('button',cls,text);x.type='button';x.addEventListener('click',fn);return x}
async function api(path,method='GET',body,signal){const r=await fetch('/api/v1/admin'+path,{method,headers:{Authorization:'Bearer '+token,...(body===undefined?{}:{'Content-Type':'application/json'})},...(body===undefined?{}:{body:JSON.stringify(body)}),cache:'no-store',redirect:'error',signal});if(r.status===401){throw Error('Неверные учётные данные или токен отозван')}const data=await r.json();if(!r.ok)throw Error(data.error||`HTTP ${r.status}`);return data}
function error(e){$('global-error').textContent=e?.message||String(e)}
function clearError(){$('global-error').textContent=''}
function metric(label,value,cls=''){return add(el('div','metric'),el('span','',label),el('strong',cls,value))}
function renderMetrics(pending,summary={}){const active=devices.filter(d=>!d.revoked);$('metrics').replaceChildren(metric('Устройства',active.length),metric('На связи',active.filter(d=>d.online).length,'green'),metric('Пакеты с обновлениями',active.reduce((a,d)=>a+(d.available_count??0),0)),metric('Активные задания',pending,'green'),metric('Устройств с совпадениями',summary.evaluated?summary.affected+' / '+summary.evaluated+(summary.refreshing?' ↻':''):'—'),metric('Уникальных CVE',summary.evaluated?summary.unique_cves:'—'))}
function state(d){return d.archived_at?pill('Архив',''):d.revoked?pill('Отозвано','bad'):d.approval==='pending'?pill('Ожидает одобрения','warning'):d.online?pill('● На связи','ok'):pill('○ Не в сети','warning')}
function roleSection(d){return d?.classification?.role==='server'?'servers':d?.classification?.role==='workstation'?'ws':'unknown'}
function roleName(role){return ({server:'Сервер',workstation:'Рабочая станция',unknown:'Не определена'})[role]||'Не определена'}
function renderDevices(){
  if(!['ws','servers','unknown'].includes(mainSection))return;
  const actionMenu=$('workstation-actions')?.querySelector('.action-menu');if(actionMenu&&!$('bulk-delete-records')){const bulk=button('Удалить несколько записей',bulkDeleteDevices,'danger');bulk.id='bulk-delete-records';actionMenu.append(bulk)}
  const statusField=$('status-filter');if(!statusField.querySelector('option[value="archived"]')){const option=el('option','','Архив');option.value='archived';statusField.append(option)}
  const scope=mainSection,query=$('filter').value.trim().toLowerCase(),plat=$('platform-filter').value,status=statusField.value,env=$('environment-filter');
  const scoped=devices.filter(d=>roleSection(d)===scope&&(!d.archived_at||status==='archived')),wanted=env.value;
  env.replaceChildren();const all=el('option','','Все окружения');all.value='';env.append(all);
  for(const name of [...new Set(scoped.map(d=>d.classification?.environment).filter(Boolean))].sort()){const opt=el('option','',name);opt.value=name;env.append(opt)}
  if(wanted&&![...new Set(scoped.map(d=>d.classification?.environment))].includes(wanted)){const opt=el('option','','Нет устройств: '+wanted);opt.value=wanted;env.append(opt)}env.value=wanted;
  const filtered=scoped.filter(d=>[d.label,d.hostname,d.os_version,d.arch,d.classification?.environment].some(x=>String(x||'').toLowerCase().includes(query))&&(!plat||d.platform===plat)&&(!env.value||d.classification?.environment===env.value)&&(!status||(status==='archived'?!!d.archived_at:status==='revoked'?d.revoked&&!d.archived_at:status==='pending'?d.approval==='pending'&&!d.revoked:status==='online'?d.online&&d.approval!=='pending':!d.online&&!d.revoked&&d.approval!=='pending')));
  $('device-count').textContent=`Показано ${filtered.length} из ${scoped.length}`;$('empty').hidden=filtered.length>0;
  $('empty').textContent=scope==='unknown'?'Нет устройств без определённой роли.':'Нет устройств в выбранном разделе.';
  const rows=$('device-rows');rows.replaceChildren();
  for(const d of filtered){
    const tr=el('tr',d.id===selected?'selected':'');tr.tabIndex=0;
    tr.addEventListener('click',()=>select(d.id));tr.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select(d.id)}});
    const subtitle=[d.os_version||d.platform,d.arch,d.classification?.environment].filter(Boolean).join(' · ');
    const name=add(el('td'),el('div','device-name',d.hostname||d.label),el('div','device-sub',subtitle));
    if(d.reboot_required===true)name.append(el('small','warning','Перезагрузка'));
    add(tr,name,add(el('td'),state(d)),el('td','num',d.package_count??'—'),el('td','num',d.available_count??'—'),el('td','num',riskLabel(d.cve)),el('td','device-sub',time(d.last_seen)),el('td','num',d.active_jobs??'—'));rows.append(tr)
  }
  if(['ws','servers','unknown'].includes(mainSection)&&selected&&!scoped.some(d=>d.id===selected)){
    stopView();selected=null;detail=null;renderedView=null;$('detail').replaceChildren(el('div','empty','Выберите устройство'));
  }
}
async function changeRole(d,role,environment){
  if(!confirm('Сохранить роль и окружение? Незавершённые рабочие поручения для сервера или неопределённой роли будут закрыты без запуска.'))return;
  try{const updated=await api('/devices/'+encodeURIComponent(d.id)+'/role','POST',{role,environment,revision:d.classification?.revision??0});
    const next={...d,classification:updated};devices=devices.map(x=>x.id===d.id?next:x);viewCache.delete(cacheKey(d.id,'updates'));checkedUpdates.delete(d.id);
    setSection(roleSection(next),false);await select(d.id);await refresh();
  }catch(e){error(e)}
}
function stopView(){viewRequest?.abort();viewRequest=null;viewGeneration++;}
function cacheKey(id,section){return id+':'+section}
function cachedView(d,section){const v=viewCache.get(cacheKey(d.id,section));return v&&v.inventory_at===(d.inventory_revision??d.inventory_at)&&v.role_revision===d.classification?.revision?v:null}
function rememberView(d,section,data){const key=cacheKey(d.id,section);viewCache.delete(key);viewCache.set(key,{inventory_at:d.inventory_revision??d.inventory_at,role_revision:d.classification?.revision,data});while(viewCache.size>30)viewCache.delete(viewCache.keys().next().value)}
function viewModel(d,section,data){const assessment=section==='updates'?cachedView(d,'vulnerabilities')?.data?.assessment:undefined;return {device:d,assessment,...data}}
async function loadView(background=false){
  const d=devices.find(x=>x.id===selected);if(!d)return;
  const section=tab,key=cacheKey(d.id,section),e=epoch,cached=cachedView(d,section);
  if(background&&viewRequest)return; // never interrupt an explicit tab switch with a timer
  stopView();const generation=viewGeneration;
  const same=renderedView===key&&detail?.device?.id===d.id;
  if(d.approval==='pending'&&!d.revoked){detail={device:d};viewLoading=false;viewError='';renderedView=key;renderDetail();return}
  if(cached&&staticViews.has(section)){
    const changed=!same||detail.device.inventory_revision!==d.inventory_revision||detail.device.label!==d.label||detail.device.inventory_at!==d.inventory_at||detail.device.revoked!==d.revoked||detail.device.approval!==d.approval||detail.device.classification?.revision!==d.classification?.revision;
    detail=viewModel(d,section,cached.data);viewLoading=false;viewError='';renderedView=key;if(!background||changed)renderDetail();return;
  }
  if(!background||!same){detail=viewModel(d,section,cached?.data||{});viewLoading=!cached;viewError='';renderedView=key;renderDetail()}
  else if(!cached&&!(section==='vulnerabilities'&&detail?.assessment)){viewLoading=true;viewError='';detail={device:d};renderDetail()}
  const controller=new AbortController();viewRequest=controller;
  try{
    const result=await api('/devices/'+encodeURIComponent(d.id)+'/view/'+encodeURIComponent(section),'GET',undefined,controller.signal);
    if(e!==epoch||generation!==viewGeneration||selected!==d.id||tab!==section)return;
    const latest=devices.find(x=>x.id===d.id)||d;
    // Do not label an older snapshot as a newer one if a refresh raced this request.
    if((latest.inventory_revision??latest.inventory_at)!==(d.inventory_revision??d.inventory_at)||latest.classification?.revision!==d.classification?.revision){viewRequest=null;void loadView();return}
    rememberView(d,section,result);
    const changed=!!viewError||!cached||JSON.stringify(cached.data)!==JSON.stringify(result)||detail?.device?.label!==latest.label||detail?.device?.revoked!==latest.revoked||detail?.device?.approval!==latest.approval||detail?.device?.classification?.revision!==latest.classification?.revision;
    detail=viewModel(latest,section,result);viewLoading=false;viewError='';renderedView=key;
    if(!background||changed)renderDetail();
  }catch(err){if(err.name==='AbortError'||e!==epoch||generation!==viewGeneration)return;viewLoading=false;viewError=err.message;renderDetail()}
  finally{if(viewRequest===controller)viewRequest=null}
}
async function refresh(){if(!token||busy)return;busy=true;const e=epoch;try{const data=await api('/devices');if(e!==epoch)return;devices=data.devices;mosaicFleetTime=data.server_time;renderMetrics(data.pending_jobs,data.vulnerability_summary);renderDevices();$('connection').className='pill ok';$('connection').textContent='● Сервер доступен';clearError();if(mainSection==='overview'){renderMosaic();void refreshMosaic(true);void refreshSocEvents(true);void refreshSocAnalytics(true);void refreshSocHistory(true);}else if(mainSection==='cve')void refreshCves(true);else if(mainSection==='updates')void refreshUpdateCatalog(true);else if(mainSection==='agents')void refreshAgents(true);else if(mainSection==='policies')void refreshPolicies(true);else if(mainSection==='sources')void refreshSources(true);else if(selected)void loadView(true)}catch(err){if(e===epoch){$('connection').className='pill bad';$('connection').textContent='Ошибка связи';if(mainSection==='overview'){stopMosaic();mosaicPayload=null;mosaicFleetTime=null;mosaicError=err.message;renderMosaic();stopSocEvents();resetSocAnalytics();resetSocHistory();$('soc-event-status').textContent='Нет связи · последние полученные события'}error(err)}}finally{busy=false}}
async function select(id,reset=true){stopView();selected=id;if(reset)tab='inventory';renderedView=null;detail=null;renderDevices();await loadView()}
function switchTab(id){tab=id;void loadView()}
async function createJob(kind){if(!selected)return;try{await api('/devices/'+selected+'/jobs','POST',{kind});await refresh()}catch(e){error(e)}}
const checkedUpdates=new Map();
async function approveUpdates(d,updates){
  if(!updates.length){error(Error('Выберите пакеты.'));return}
  if(!confirm('Одобрить '+updates.length+' точных версий? Сотрудник получит окно с предложением установки.'))return;
  try{await api('/devices/'+d.id+'/patches','POST',{updates});checkedUpdates.delete(d.id);viewCache.delete(cacheKey(d.id,'jobs'));if(selected===d.id){switchTab('jobs')}await refresh()}catch(e){error(e)}
}
async function approveStore(d,u,name){
  if(!confirm('Поручить сотруднику ручное обновление '+name+' до '+u.target+' в штатном App Store? Агент не устанавливает приложения. Проверка точной версии — в течение 24 часов.'))return;
  try{await api('/devices/'+d.id+'/patches/store','POST',{updates:[u]});viewCache.delete(cacheKey(d.id,'jobs'));if(selected===d.id)switchTab('jobs');await refresh()}catch(e){error(e)}
}
async function approveMau(d,u,name){
  if(!confirm('Одобрить '+name+' '+u.installed+' → '+u.target+' через Microsoft AutoUpdate? Только эта точная сборка, отдельное локальное согласие. Сотрудник должен закрыть приложение.'))return;
  try{await api('/devices/'+d.id+'/patches/microsoft','POST',{updates:[u]});viewCache.delete(cacheKey(d.id,'jobs'));if(selected===d.id)switchTab('jobs');await refresh()}catch(e){error(e)}
}
async function approveMajor(d,u){
  if(!confirm('Одобрить мажорный переход macOS '+u.installed+' → '+u.target+'? Сотрудник подтвердил, что текущая версия для работы не нужна. Потребуется отдельное локальное согласие, системная авторизация и возможная перезагрузка.'))return;
  try{await api('/devices/'+d.id+'/patches/major','POST',{updates:[u]});viewCache.delete(cacheKey(d.id,'jobs'));if(selected===d.id)switchTab('jobs');await refresh()}catch(e){error(e)}
}
function majorPolicyText(inv){
  const p=inv.macos_major_policy;
  if(!p)return 'Совместимость macOS: ответ не получен. Мажорные переходы заблокированы, минорные доступны.';
  return p.keep_current?'macOS '+p.major+': текущая версия нужна для разработки / работы. Только минорные обновления.':'macOS '+p.major+': текущая версия не требуется. Мажорный переход можно одобрить отдельно.';
}
// Deliberately separate from workstation checkboxes and approval handlers.
// Only a human-requested fetch loads this panel; no auto-created plans.
function drawServerPlans(c,d){
  title(c,'Серверные планы');
  const panel=el('div','detail-list'),open=button('Открыть планы обновлений',()=>load());
  c.append(open,panel);
  const route='/devices/'+d.id+'/server-plans';
  const states={awaiting_review:'Ожидает проверки',cancelled:'Отменён',stale:'Данные изменились',expired:'Истёк'};
  let loading=false;
  async function load(){
    if(loading)return;loading=true;open.disabled=true;panel.replaceChildren(el('p','muted','Загрузка планов…'));
    try{
      const data=await api(route);
      if(selected!==d.id||!panel.isConnected)return;
      render(data);
    }catch(e){panel.replaceChildren(el('p','error',e.message))}
    finally{loading=false;open.disabled=false}
  }
  function render(data){
    panel.replaceChildren(el('p','muted','Точные версии для проверки администратором. План не разрешает установку и не запускает команды.'));
    if(data.execution_enabled!==false){panel.append(el('p','error','Неожиданный режим сервера'));return}
    const current=data.current;
    if(current){
      title(panel,'Действующий план');
      panel.append(row(current.id,states[current.status], 'До '+time(current.expires_at)));
      const items=disclosure('Пакеты ('+current.plan.updates.length+')','server-plan-'+current.id);
      for(const u of current.plan.updates)items.append(row(u.name,u.source||'apt',u.installed+' → '+u.target));
      panel.append(items);
      panel.append(button('Отменить план',async()=>{
        if(!confirm('Отменить этот план проверки?'))return;
        try{await api(route+'/'+current.id+'/cancel','POST',{});await load()}catch(e){error(e)}
      },'danger'));
    }else if(!data.eligible){
      panel.append(el('p','muted','Нужен одобренный Linux-сервер, системный агент 0.8.29 или новее и актуальная инвентаризация.'));
    }else{
      const candidates=data.candidates||[],checked=new Map(),field=el('input'),manager=el('select');
      field.placeholder='Поиск по пакету';
      for(const [v,n] of [['apt','APT'],['rpm','RPM / DNF / Zypper']]){if(!candidates.some(u=>(u.source||'apt')===v))continue;const o=el('option','',n);o.value=v;manager.append(o)}
      if(!candidates.length)panel.append(el('p','muted','Нет точных предложений нативных пакетов для плана.'));
      else{
        const list=el('div','detail-list'),count=el('span','muted'),pager=el('div','actions');
        let page=0,submitting=false;
        const create=button('Создать план проверки',async()=>{
          if(submitting||!checked.size||!confirm('Сохранить точные версии для проверки администратора? Установка не будет запущена.'))return;
          submitting=true;create.disabled=true;
          try{await api(route,'POST',{inventory_revision:data.inventory_revision,plan:{updates:[...checked.values()]}});await load()}
          catch(e){error(e);submitting=false;updateCount()}
        },'primary');
        function updateCount(){count.textContent='Выбрано: '+checked.size;create.disabled=submitting||!checked.size}
        function filtered(){const q=field.value.trim().toLowerCase();return candidates.filter(u=>(u.source||'apt')===manager.value&&u.name.toLowerCase().includes(q))}
        function draw(){
          list.replaceChildren();pager.replaceChildren();const found=filtered();
          page=Math.min(page,Math.max(0,Math.ceil(found.length/100)-1));
          for(const u of found.slice(page*100,(page+1)*100)){
            const x=el('input','check');x.type='checkbox';x.checked=checked.has(u.name);x.setAttribute('aria-label','План: '+u.name);
            x.addEventListener('change',()=>{
              if(x.checked&&checked.size>=data.max_packages){x.checked=false;error(Error('Лимит плана: '+data.max_packages));return}
              if(x.checked)checked.set(u.name,u);else checked.delete(u.name);updateCount()
            });
            list.append(add(el('div','list-row'),add(el('div'),x,el('b','',u.name),el('small','',u.installed)),el('div','value',u.target)));
          }
          if(!found.length)list.append(el('p','muted','Нет пакетов по запросу.'));
          if(found.length>100){const prev=button('Назад',()=>{page--;draw()}),next=button('Далее',()=>{page++;draw()});prev.disabled=page===0;next.disabled=(page+1)*100>=found.length;pager.append(prev,el('span','muted',String(page*100+1)+'–'+Math.min((page+1)*100,found.length)+' из '+found.length),next)}
          updateCount();
        }
        manager.addEventListener('change',()=>{checked.clear();page=0;draw()});field.addEventListener('input',()=>{page=0;draw()});
        panel.append(manager,field,add(el('div','actions'),create,button('Снять выбор',()=>{checked.clear();draw()}),count),list,pager);draw();
      }
    }
    if(data.history?.length){
      const history=disclosure('История планов','server-plan-history-'+d.id);
      for(const h of data.history)history.append(row(h.id, time(h.created_at)+' · '+h.packages+' пакетов',states[h.status]||h.status));
      panel.append(history);
    }
  }
}
function appleOfferText(status){
  return ({catalog_unavailable:'Каталог Apple недоступен или не получен',installed_unknown:'Не подтверждена установленная версия',candidate:'В последнем снимке есть точное предложение',blocked:'Точное предложение есть, но не прошло проверки назначения',review_only_catalog:'Есть предложения только для обзора; соответствие исправлению не подтверждено',not_offered:'В последнем каталоге нет подходящего точного предложения'})[status]||'Нет данных о каталоге Apple';
}
function drawAppleUpdateDiagnostics(c,d,diag){
  if(!diag)return;
  const panel=disclosure('Диагностика Apple Software Update','apple-update-diagnostics-'+d.id);
  panel.open=diag.catalog_status!=='ok'||diag.products?.some(p=>p.product==='macOS'&&p.status!=='candidate');
  panel.append(el('small','muted','Снимок устройства: '+time(d.inventory_at)+' · агент '+(diag.agent_version||'—')+' · каталог не является гарантией текущей доступности.'));
  for(const p of diag.products||[]){
    const candidate=p.status==='candidate';
    const item=el('div','list-row'),left=el('div');
    left.append(el('b','',p.product),el('small',candidate?'muted':'warning',appleOfferText(p.status)),el('small','muted','Установлено: '+(p.installed||'нет данных')));
    if(p.product==='Command Line Tools for Xcode'&&p.status==='installed_unknown'){
      const reasons={executable_missing:'Исполняемый файл CLT отсутствует; установка не подтверждена',executable_untrusted:'Не подтверждена защита исполняемого файла CLT',executable_unreadable:'Не удалось проверить исполняемый файл CLT',receipt_format_unrecognized:'Формат версии Apple receipt не распознан',receipt_query_nonzero:'Apple receipt отсутствует или pkgutil вернул ошибку',receipt_query_timeout:'Истекло время проверки Apple receipt',receipt_query_failed:'Не удалось запросить Apple receipt'};
      left.append(el('small','muted',reasons[diag.clt_status]||'Для уточнения причины нужен новый снимок агента.'));
    }
    const targets=p.candidate_targets?.length?p.candidate_targets:p.exact_targets||[];
    item.append(left,el('div','value',targets.join(', ')||'—'));panel.append(item)
  }
  if(diag.catalog_status!=='ok')panel.append(el('p','warning','Ноль подтверждённых обновлений не означает, что исправления отсутствуют.'));
  if(diag.review_only_count)panel.append(el('small','muted','Предложения только для обзора: '+diag.review_only_count));
  if(diag.unattributed_review_count)panel.append(el('small','muted','Из них не сопоставлены с продуктом: '+diag.unattributed_review_count));
  if(diag.retry){const exhausted=diag.retry.state==='exhausted';panel.append(el('small',exhausted?'warning':'muted',exhausted?'Автоматические повторные проверки исчерпаны; требуется проверка оператора.':'Повторная проверка каталога запланирована: попытка '+(diag.retry.attempts+1)+' из '+diag.retry.max_attempts+' · '+time(diag.retry.next_at)));const notice=diag.retry.notification;if(notice){const failed=notice.state==='failed';const delivered=notice.state==='delivered';panel.append(el('small',failed?'warning':'muted',delivered?'Оператор уведомлён в Mattermost.':failed?'Уведомление Mattermost не доставлено после ограниченных повторов.':'Доставка уведомления Mattermost будет повторена автоматически.'));}}
  c.append(panel)
}
function drawUpdates(c,d,inv){
  if(d.platform==='linux'&&d.classification?.role==='server')drawServerPlans(c,d);
  title(c,'Каталог доступных обновлений');
  if(d.classification?.automatic?.headless_inventory_only===true)c.append(el('p','muted','Системный агент: установка обновлений пока недоступна. Серверные планы предназначены для проверки.'));
  else if(d.classification&&d.classification.role!=='workstation')c.append(el('p','muted','Обзор обновлений. Для сервера требуется отдельный режим обслуживания; неопределённая роль требует подтверждения.'));
  const checked=checkedUpdates.get(d.id)||new Map();checkedUpdates.set(d.id,checked);
  const key=p=>(p.source||'apt')+':'+p.name;
  const guidance=disclosure('Правила и диагностика обновлений','update-guidance-'+d.id);
  if(!detail.assessment)guidance.append(el('p','muted','Сопоставление CVE загружается отдельно во вкладке «Уязвимости».'));
  const affected=new Map();for(const x of (detail.assessment?.items||[])){for(const n of x.binaries){const prev=affected.get(n)||[];prev.push(x);affected.set(n,prev)}}
  const installed=new Map(inv.packages.map(p=>[key(p),p.version]));
  const storeRows=new Map((inv.mac_apps||[]).filter(a=>a.origin==='app_store_receipt'&&a.store_id&&a.bundle_id&&a.store_catalog?.state==='newer').map(a=>[a.store_id+':'+a.bundle_id,a]));
  const mauRows=new Map((inv.mac_apps||[]).filter(a=>a.microsoft_update).map(a=>[a.microsoft_update.app_id,a]));
  // Only the server's validated exact candidates can be selected. Multiple
  // installed RPM versions, stale capability flags and unknown sources stay read-only.
  const mauAllowed=new Map((!d.revoked&&d.approval==='approved'&&(!d.classification||d.classification.role==='workstation'&&d.classification.automatic?.headless_inventory_only!==true)?(detail.microsoft_office_updates||[]):[]).filter(u=>u.source==='microsoft_office').map(u=>[u.name,u]));
  const storeAllowed=new Map((!d.revoked&&d.approval==='approved'&&(!d.classification||d.classification.role==='workstation'&&d.classification.automatic?.headless_inventory_only!==true)?(detail.app_store_updates||[]):[]).filter(u=>u.source==='app_store_manual').map(u=>[u.name,u]));
  const majorAllowed=new Map((!d.revoked&&d.approval==='approved'&&(!d.classification||d.classification.role==='workstation'&&d.classification.automatic?.headless_inventory_only!==true)&&inv.macos_major_policy?.keep_current===false?(detail.macos_major_updates||[]):[]).filter(u=>u.source==='apple'&&u.name==='macOS').map(u=>[u.target,u]));
  const eligible=!d.revoked&&d.approval==='approved'&&(!d.classification||d.classification.role==='workstation'&&d.classification.automatic?.headless_inventory_only!==true)?(detail.eligible_updates||[]).filter(u=>!['app_store_review','app_store_manual','apple_major_review','microsoft_office_review','microsoft_office'].includes(u.source)).map(u=>({...u,source:u.source||'apt'})):[];
  const allowed=new Map(eligible.map(u=>[key(u),u]));
  const samePin=(a,b)=>JSON.stringify(a?.cask_pin||null)===JSON.stringify(b?.cask_pin||null);
  const selectableUpdate=p=>!['app_store_review','app_store_manual','apple_major_review','microsoft_office_review','microsoft_office'].includes(p.source)&&allowed.get(key(p))?.target===p.target&&samePin(allowed.get(key(p)),p);
  const candidates=inv.available.filter(selectableUpdate);
  const rpmOrigins=new Map();if(inv.sources.some(s=>s.source==='rpm_candidate_origin'&&s.state==='ok'))for(const e of (inv.rpm_candidate_origins||[])){const k=e.name+'|'+e.target;const repos=rpmOrigins.get(k)||new Set();repos.add(e.repo);rpmOrigins.set(k,repos)}
  for(const [name,v] of checked){const current=allowed.get(name);if(!current||current.target!==v.target||current.installed!==v.installed||!samePin(current,v))checked.delete(name)}
  guidance.append(el('p','muted','Одобряются точные версии APT, Snap, RPM (DNF4/DNF5/Zypper), Flatpak, Apple (macOS, Safari) и Homebrew Formula и app-only Cask по проверяемому рецепту. Обязательные зависимости APT, DNF и Flatpak учитываются в отчёте; повторного одобрения не требуется. Прочие источники доступны для обзора.'));
  if(d.platform==='macos'||inv.platform==='macos')c.append(el('p',inv.macos_major_policy?.keep_current===false?'muted':'warning',majorPolicyText(inv)));
  if(d.platform==='macos'||inv.platform==='macos')drawAppleUpdateDiagnostics(c,d,detail.apple_update_diagnostics);
  if(d.platform==='macos'||inv.platform==='macos')guidance.append(el('p','muted','Apple: точная версия macOS и номер сборки после @, либо версия Safari. Установка в локальном Terminal с системной авторизацией; агент не запрашивает автоматическую перезагрузку. Homebrew: официальный рецепт, локальное согласие, повторная проверка и контроль результата. Для Cask необходимы SHA-256, receipt, подпись и закрытое приложение. Непроверенные рецепты остаются в обзоре. App Store: отдельное ручное поручение при проверенной подписи и точном предложении для Mac; публичная версия не гарантирует предложение для учётной записи.'));
  if(inv.sources.some(s=>s.source==='microsoft_office_catalog'))guidance.append(el('p','muted','Microsoft AutoUpdate: локальные предложения Word, Excel и PowerPoint с проверенной подписью Microsoft и точной сборкой. Отдельное одобрение одного точного предложения при подтверждённой регистрации и защищённом bundle. Остальные предложения — только обзор. Агент не меняет настройки MAU.'));
  if(!inv.native_snap&&inv.available.some(p=>p.source==='snap'))c.append(el('p','warning','Обновления Snap найдены, но для установки требуется агент 0.4.1 и успешное сканирование Snap.'));
  const zypper=inv.sources.find(s=>s.source==='rpm_updates'&&s.detail?.startsWith('Zypper'));
  if(zypper)(zypper.state==='cached'?guidance:c).append(el('p',zypper.state==='cached'?'muted':'warning',zypper.state==='cached'?(inv.native_rpm&&inv.sources.some(s=>s.source==='zypper_native'&&s.state==='ok')?'Zypper: точные пакеты из локального кэша. Установка требует локального согласия и проверки транзакции; dist-upgrade недоступен.':'Zypper: каталог из локального кэша; только обзор для этого агента.'):'Zypper: полный каталог недоступен. Проверьте локальный кэш репозиториев и повторите сканирование.'));
  else if(!inv.native_rpm&&inv.available.some(p=>p.source==='rpm'))c.append(el('p','warning','RPM: для выполнения плана требуется DNF4 с системным Python API или DNF5 и актуальный агент.'));
  if(inv.available.some(p=>p.source.startsWith('flatpak_')&&!allowed.has(key(p))))guidance.append(el('p','muted','Flatpak: для установки требуется агент 0.7.2+, штатный libflatpak GI и подписанный доступный репозиторий. Пользовательская и системная области обрабатываются отдельно.'));
  if(!candidates.length)c.append(el('p','muted','Нет подтверждённых кандидатов для обычного одобрения. Это не означает, что всё ПО обновлено. Мажорные переходы, App Store и точное обновление Office оформляются отдельно.'));
  const actions=el('div','actions'),count=el('span','muted');
  const approve=button('Одобрить выбранные',()=>approveUpdates(d,Array.from(checked.values())),'primary');
  const updateCount=()=>{count.textContent='Выбрано: '+checked.size;approve.disabled=!checked.size};
  const field=el('input');field.placeholder='Поиск по пакету';const list=el('div','detail-list');
  let page=0;const pager=el("div","actions");const draw=()=>{list.replaceChildren();pager.replaceChildren();const q=field.value.toLowerCase();const found=inv.available.filter(p=>p.name.toLowerCase().includes(q)||p.source.toLowerCase().includes(q)||(p.source==='app_store_review'&&(storeRows.get(p.name)?.name||'').toLowerCase().includes(q))||(p.source==='microsoft_office_review'&&(mauRows.get(p.name)?.name||'').toLowerCase().includes(q)));page=Math.min(page,Math.max(0,Math.ceil(found.length/100)-1));for(const p of found.slice(page*100,(page+1)*100)){
    const k=key(p),item=el('div','list-row'),left=el('div'),selectable=selectableUpdate(p),major=p.source==='apple_major_review'?majorAllowed.get(p.target):null,store=p.source==='app_store_review'?storeRows.get(p.name):null,mau=p.source==='microsoft_office_review'?mauRows.get(p.name):null,old=mau?.microsoft_update?.installed||store?.short_version||(p.source==='apple_major_review'?(major?.installed||installed.get('apple:macOS')||inv.os_version):null)||installed.get(p.source==='homebrew_formula_review'?key({...p,source:'homebrew_formula'}):k);
    const office=mau?.microsoft_signature_verified&&mau.microsoft_update?.native_ready&&mauAllowed.get(p.name)?.installed===old&&mauAllowed.get(p.name)?.target===p.target?mauAllowed.get(p.name):null;
    const manual=store&&store.apple_signature_verified&&storeAllowed.get(p.name)?.installed===old&&storeAllowed.get(p.name)?.target===p.target?storeAllowed.get(p.name):null;
    if(selectable){const box=el('input','check');box.type='checkbox';box.checked=checked.has(k);box.setAttribute('aria-label','Выбрать '+p.source+' '+p.name);box.addEventListener('change',()=>{if(box.checked)checked.set(k,allowed.get(k));else checked.delete(k);updateCount()});left.append(box)}
    left.append(el('b','',mau?.name||store?.name||(p.source==='apple_major_review'?'macOS · мажорный переход':p.name)),el('small','',(mau?'Microsoft AutoUpdate':store?'App Store':p.source==='apple_major_review'?'Apple · отдельное одобрение':p.source)+(old?' · '+old:'')+(selectable?'':office?' · отдельное одобрение':manual?' · ручное поручение':major?' · разрешено сотрудником':p.source==='apple_major_review'?' · заблокировано / не подтверждено':' · только обзор')));const metadata=disclosure('Сведения о пакете','update-meta-'+d.id+'-'+k+'-'+p.target);if(store)metadata.append(el('small','muted',store.bundle_id+' · ID '+store.store_id+' · регион '+store.store_catalog.country.toUpperCase()+' · macOS ≥ '+store.store_catalog.minimum_os+' · проверяйте в App Store вручную'));if(mau)metadata.append(el('small','muted',mau.bundle_id+' · Team '+mau.team_id+' · MAU ID '+p.name+' · локальное предложение; подпись проверена'));if(p.cask_pin)metadata.append(el('small','muted',p.cask_pin.bundle_id+' · Team '+p.cask_pin.team_id+' · SHA-256 '+p.cask_pin.sha256.slice(0,16)+'…'));if(p.source==='rpm'&&rpmOrigins.has(p.name+'|'+p.target))metadata.append(el('small','muted','Версия найдена также в репозиториях: '+[...rpmOrigins.get(p.name+'|'+p.target)].join(', ')));if(store||mau||p.cask_pin||(p.source==='rpm'&&rpmOrigins.has(p.name+'|'+p.target)))left.append(metadata);const risks=['apt','apple'].includes(p.source)?(affected.get(p.name)||[]):[];if(risks.length)left.append(el('small','',(p.source==='apple'?'Потенциальных совпадений CVE: ':'Совпадений CVE: ')+risks.length+' · '+[...new Set(risks.map(x=>x.priority))].join(', ')));const right=el('div','value',p.target);if(office)right.append(button('Одобрить обновление Office',()=>approveMau(d,office,mau.name),'primary'));if(manual)right.append(button('Поручить обновление в App Store',()=>approveStore(d,manual,store.name),'primary'));if(major)right.append(button('Одобрить мажорный переход',()=>approveMajor(d,major),'primary'));list.append(add(item,left,right))}
    if(!found.length)list.append(el('p','empty',q?'Нет предложений по запросу.':d.platform==='macos'?'Подтверждённых предложений нет. Проверьте также приложения без подтверждённого предложения ниже.':'Нет найденных обновлений. Проверьте статус индексов.'));if(found.length>100){const prev=button('Назад',()=>{page--;draw()}),next=button('Далее',()=>{page++;draw()});prev.disabled=page===0;next.disabled=(page+1)*100>=found.length;pager.append(prev,el('span','muted',`${page*100+1}–${Math.min((page+1)*100,found.length)} из ${found.length}`),next)}updateCount()};
  const all=button('Выбрать все доступные',()=>{checked.clear();for(const p of candidates)checked.set(key(p),allowed.get(key(p)));draw()});all.disabled=!candidates.length;
  const approveAll=button('Одобрить все обновления',()=>approveDeviceAll(d),'primary');approveAll.disabled=!candidates.length;actions.append(approveAll,approve,all,button('Снять выбор',()=>{checked.clear();draw()}),count);
  if(!d.revoked&&d.approval==='approved'&&(!d.classification||d.classification.role==='workstation'&&d.classification.automatic?.headless_inventory_only!==true))c.append(actions);c.append(field,list,pager,guidance);field.addEventListener('input',()=>{page=0;draw()});draw();
  const catalog=detail.macos_catalog||[];if(catalog.length){
    const group=disclosure('Приложения без подтверждённого предложения ('+catalog.length+')','mac-unconfirmed-'+d.id);if(!inv.available.length)group.open=true;
    const search=el('input');search.placeholder='Поиск приложения';const rows=el('div','detail-list'),nav=el('div','actions');let current=0;
    const render=()=>{rows.replaceChildren();nav.replaceChildren();const q=search.value.toLowerCase(),items=catalog.filter(a=>((a.name||'')+' '+(a.bundle_id||'')).toLowerCase().includes(q));current=Math.min(current,Math.max(0,Math.ceil(items.length/100)-1));for(const a of items.slice(current*100,(current+1)*100)){const why=a.store_state==='incompatible'?'Требуется другая версия macOS':a.origin==='system'?'Через обновление macOS':a.origin==='app_store_receipt'?'Проверьте App Store':a.origin==='homebrew_receipt'?'Проверьте Homebrew':'Обновление вручную через производителя';const entry=row(a.name,why+' · '+(a.relative_path||a.bundle_id||''),a.installed||'Версия неизвестна');rows.append(entry)}if(items.length>100){const prev=button('Назад',()=>{current--;render()}),next=button('Далее',()=>{current++;render()});prev.disabled=current===0;next.disabled=(current+1)*100>=items.length;nav.append(prev,el('span','muted',`${current*100+1}–${Math.min((current+1)*100,items.length)} из ${items.length}`),next)}};
    search.addEventListener('input',()=>{current=0;render()});group.append(search,rows,nav);c.append(group);render()
  }
}
const macOrigins={system:'Системное',app_store_receipt:'Признак App Store',homebrew_receipt:'Receipt Homebrew',unattributed:'Источник не установлен',conflicting_evidence:'Противоречивые признаки'};
const macScopes={system:'/System/Applications/',global:'/Applications/',user:'~/Applications/'};
const macSignatures={unavailable:'Нет сведений',ad_hoc:'Ad hoc',signed_metadata:'Метаданные подписи',identifier_mismatch:'Не совпадает идентификатор'};
const macStoreStates={newer:'Найдена более новая версия',same:'Та же версия',older:'Каталог старее установленной',incompatible:'Требуется другая версия macOS',unknown_version:'Сравнение версий не подтверждено'};
function drawMacApps(c,inv){
  const apps=inv.mac_apps||[];if(!apps.length&&!inv.sources.some(s=>s.source==='app_store_receipts'))return;
  title(c,'Приложения macOS');
  const explain=disclosure('Об инвентаризации приложений','mac-app-explain-'+(typeof selected==='undefined'?'':selected));explain.append(el('p','muted','Показаны фактические сведения из bundle и признаки источника установки. Receipt и метаданные подписи не доказывают подлинность или доверие. Неопознанные приложения не считаются установленными вручную автоматически.'));
  const counts=Object.keys(macOrigins).map(o=>macOrigins[o]+': '+apps.filter(a=>a.origin===o).length);
  c.append(el('p','muted',apps.length+' приложений'));explain.append(el('p','muted',counts.join(' · ')));
  const field=el('input');field.placeholder='Имя, Bundle ID, Team ID, подпись или путь';
  const filter=el('select');for(const [v,t] of [['','Все источники'],...Object.entries(macOrigins)]){const o=el('option','',t);o.value=v;filter.append(o)}
  const list=el('div','detail-list');
  const draw=()=>{list.replaceChildren();const q=field.value.trim().toLowerCase();
    const found=apps.filter(a=>(!filter.value||filter.value===a.origin)&&[a.name,a.bundle_id,a.team_id,a.signer,a.relative_path,a.store_id,a.homebrew_receipt?.key].some(v=>String(v||'').toLowerCase().includes(q)));
    for(const a of found.slice(0,300)){
      const r=el('div','list-row'),left=el('div');
      left.append(el('b','',a.name),el('small','',macOrigins[a.origin]||a.origin));
      const meta=disclosure('Сведения','mac-app-'+(typeof selected==='undefined'?'':selected)+'-'+a.scope+'-'+a.relative_path);
      meta.append(el('small','muted',(macScopes[a.scope]||'')+a.relative_path));
      if(a.bundle_id)meta.append(el('small','',a.bundle_id));
      meta.append(el('small','muted',(macSignatures[a.signature]||a.signature)+(a.team_id?' · Team '+a.team_id:'')+(a.signer?' · '+a.signer:'')));
      if(a.microsoft_update)left.append(el('small','muted','Microsoft AutoUpdate: '+a.microsoft_update.installed+' → '+a.microsoft_update.target+(a.microsoft_update.native_ready?' · отдельное одобрение':' · только обзор')));
      if(a.microsoft_update)meta.append(el('small','muted','Microsoft AutoUpdate · подпись Microsoft проверена'));
      if(a.microsoft_signature_verified&&!a.microsoft_update)meta.append(el('small','muted','Подпись Microsoft и установленная сборка проверены агентом'));
      if(a.apple_signature_verified)meta.append(el('small','muted','Подпись Apple проверена агентом'));
      if(a.homebrew_receipt)meta.append(el('small','muted','Homebrew: '+a.homebrew_receipt.key+' · receipt '+a.homebrew_receipt.version));
      if(a.store_receipt)meta.append(el('small','muted','Признак App Store'+(a.store_id?' · ID '+a.store_id:' · ID не найден')));
      if(a.store_catalog){const o=a.store_catalog;left.append(el('small','muted','App Store '+o.country.toUpperCase()+': '+o.version+' · macOS ≥ '+o.minimum_os+' · '+(macStoreStates[o.state]||o.state)+' · только обзор'))}
      else if(a.origin==='app_store_receipt')left.append(el('small','muted','Публичный каталог не подтверждён'));
      const version=add(el('div','value'),el('div','',a.short_version||'Версия неизвестна'));if(a.build_version)meta.append(el('small','muted','Сборка '+a.build_version));left.append(meta);
      list.append(add(r,left,version));
    }
    if(!found.length)list.append(el('p','empty','Нет записей. Проверьте статусы источников.'));if(found.length>300)list.append(el('p','muted','Показано 300 из '+found.length));
  };
  c.append(field,filter,list,explain);field.addEventListener('input',draw);filter.addEventListener('change',draw);draw();
}
const disclosureState=new Map();
function disclosure(label,key){
  const d=el('details','disclosure');d.append(el('summary','',label));
  if(key){d.open=disclosureState.get(key)===true;d.addEventListener('toggle',()=>{if(d.open){if(disclosureState.size>=500)disclosureState.delete(disclosureState.keys().next().value);disclosureState.set(key,true)}else disclosureState.delete(key)})}
  return d
}
function appleAdvisoryUrl(f){return /^\d{6}$/.test(f.advisory_id||'')?'https://support.apple.com/en-us/'+f.advisory_id:'https://support.apple.com/en-us/100100'}
function drawVulnerabilities(c,a,feed){
  if(!a){c.append(el('p','empty','Нет оценки уязвимостей.'));return}
  const main=c;const diagnostic=disclosure('Диагностика оценки', 'vuln-diagnostics-'+(typeof selected==='undefined'?'':selected));
  c=diagnostic;
  const vendor=a.vendor, apple=vendor==='apple', deb=vendor==='debian', rpm=['fedora','rhel','rocky','almalinux'].includes(vendor), rhel=vendor==='rhel', rpmNames={fedora:'Fedora',rhel:'RHEL',rocky:'Rocky Linux',almalinux:'AlmaLinux'};
  title(c,'Уязвимости'+(apple?' · Apple Security Advisories':deb?' · Debian Security Tracker':vendor==='canonical'?' · Ubuntu OSV':rpm?' · '+rpmNames[vendor]+(rhel?' DNF + Red Hat VEX':' DNF + updateinfo'):''));
  const phases={idle:'Ожидание синхронизации',queued:'В очереди',downloading:'Загрузка базы',importing:'Импорт в SQLite',ready:'Синхронизация завершена',error:'Ошибка синхронизации',disabled:'Синхронизация отключена'};
  if(feed){
    const active=['queued','downloading','importing'].includes(feed.phase);
    const line=el('div','actions');line.append(pill(phases[feed.phase]||feed.phase,feed.phase==='ready'?'ok':feed.phase==='error'?'bad':'warning'));
    const sync=button('↻ Синхронизировать базу',async()=>{sync.disabled=true;try{await api('/sources/'+(apple?'apple':rhel?'rhel':rpm?'rpm':deb?'debian':'canonical')+'/refresh','POST',{});await refresh()}catch(e){error(e);sync.disabled=false}});sync.disabled=active||feed.phase==='disabled';line.append(sync);c.append(line);
    if(feed.attempt_at)c.append(el('small','muted','Последняя попытка: '+time(feed.attempt_at)));
    if(feed.phase==='downloading'||feed.phase==='importing'){
      const mb=n=>(n/1048576).toFixed(1)+' МБ';
      c.append(el('p','muted','Получено: '+mb(feed.downloaded||0)+(feed.total?' / '+mb(feed.total):'')));
    }
    if(feed.rows!=null)c.append(el('small','muted','Записей пакет/CVE: '+feed.rows));
    if(feed.error)c.append(el('p','error',feed.error));
  }
  const status={partial:'Частичная оценка по данным поставщика',agent_upgrade_required:'Требуется обновить агент',ok:'База актуальна',stale:'База устарела — требуется синхронизация',feed_unavailable:'База ещё не загружена или недоступна',unsupported:'ОС пока не поддерживается',no_inventory:'Нет инвентаризации',release_not_covered:'Релиз отсутствует в базе',incomplete_inventory:'Требуется полная инвентаризация новым агентом'};
  c.append(pill(status[a.status]||a.status,a.status==='ok'?'ok':'warning'));
  c.append(el('p','muted','Инвентаризация получена: '+time(a.inventory_at)+' · Оценка CVE: '+time(a.assessed_at)));
  if(a.assessed_at&&a.inventory_at&&a.assessed_at>a.inventory_at){
    c.append(el('small','muted','Оценка относится к версиям из сохранённого снимка. Текущее состояние устройства может отличаться.'));
  }
  if(a.fetched_at)c.append(el('p','muted',(rpm?'Снимок DNF: ':'Время загрузки базы: ')+time(a.fetched_at)));
  c.append(el('p','muted',apple?'Бюллетени Apple: потенциальные совпадения с более поздними исправлениями в той же ветке macOS либо Safari для этой ветки macOS. Apple не указывает полный диапазон затронутых версий; номер сборки показан для диагностики, но не доказывает уязвимость. CVSS, KEV и EPSS добавляются отдельно. Автоматическое и массовое одобрение по CVE отключено; точные обновления доступны во вкладке «Обновления».':deb?'Debian '+(a.release||'11–13')+': сопоставление исходных версий APT с Debian Security Tracker. Совпадения требуют проверки происхождения пакетов; backports и сторонние репозитории не охвачены. Ручное массовое одобрение по CVE доступно при подходящем кандидате из доверенного локальным APT репозитория Debian (агент 0.7.4+). Автополитики пока отключены.':vendor==='canonical'?'Сопоставление точных исходных версий из Canonical OSV. Только стандартный Ubuntu APT, без Ubuntu Pro, Snap и сторонних приложений.':rpm?(rhel?'Red Hat Product Security CSAF VEX: сообщения о компонентах RHEL 8–10 без подтверждённой версии и результаты локальных DNF advisories. Совпадения VEX требуют проверки; EUS, модули, сторонние RPM исключены. ':'Локальные DNF advisories и централизованные updateinfo официальных репозиториев. Сопоставление по точному бинарному имени, архитектуре и EVR; центральные совпадения требуют проверки. Не все CVE и пакеты охвачены. ' )+'Ручное одобрение RPM по CVE доступно при проверенном локальном advisory, источнике и точной версии; прочие совпадения — только обзор.':'Для этой ОС пока нет подтверждённого источника оценки CVE.'));
  c.append(el('small','muted','Отсутствие совпадений не гарантирует безопасность.'));
  if(apple&&a.os_build){
    c.append(row('Сборка macOS','Ветка '+a.release,a.os_build));
    c.append(row('Safari',a.safari_covered?'Бюллетени для этой ветки':a.safari_version?'Нет отдельных бюллетеней Safari для этой ветки macOS':'Версия Safari не получена',a.safari_version||'—'));
    if(a.latest_macos_fix)c.append(row('Последнее исправление macOS в загруженных бюллетенях',a.macos_at_or_after_latest_fix?'Установленная версия не ниже опубликованного исправления — более поздние исправления не обнаружены':'В базе есть более позднее исправление',a.latest_macos_fix));
    if(a.latest_safari_fix)c.append(row('Последнее отдельное исправление Safari',a.safari_at_or_after_latest_fix?'Версия не ниже исправления':'В базе есть более позднее исправление',a.latest_safari_fix));
    if(!a.macos_covered)c.append(el('p','warning','В текущем индексе Apple нет обычных бюллетеней для этой ветки macOS.'));
  }
  if(deb&&a.excluded_backports)c.append(el('small','warning','Исключено пакетов backports: '+a.excluded_backports));
  if(rhel){if(a.native_status)c.append(el('small','muted','Снимок DNF: '+(status[a.native_status]||a.native_status)));const central={ready:'Снимок VEX актуален',stale:'Снимок VEX устарел',feed_unavailable:'Снимок VEX ещё недоступен',agent_upgrade_required:'Для VEX нужен агент 0.7.5 и данные исходных RPM'};c.append(pill(central[a.central_status]||'Нет статуса VEX',a.central_status==='ready'?'ok':'warning'));if(a.central_feed?.snapshot)c.append(el('small','muted','Архив: '+a.central_feed.snapshot+' · '+time(a.central_feed.source_at)));if(a.review_cves!=null)c.append(el('p','muted',`CVE с неподтверждённой затронутой версией: ${a.review_cves}; исследуются производителем: ${a.investigating_cves||0}. Эти совпадения включены в общий счётчик.`));}
  if(rpm&&!rhel&&a.central_status){const central={ready:'Центральный снимок актуален',stale:'Центральный снимок устарел',feed_unavailable:'Центральный снимок ещё недоступен',agent_upgrade_required:'Для центрального сопоставления нужен агент 0.7.6 и локальные RPM-метаданные',unsupported:'Область не поддерживается'};c.append(pill(central[a.central_status]||a.central_status,a.central_status==='ready'?'ok':'warning'));if(a.central_feed)c.append(el('small','muted',a.central_feed.scope+' · '+time(a.central_feed.checked_at)));if(a.review_cves!=null)c.append(el('p','muted','CVE для дополнительной проверки по центральному updateinfo: '+a.review_cves));}
  if(a.supplemental){
    const v=a.supplemental,mac=Array.isArray(v.app_coverage);
    c.append(el('p','muted',`Дополнительная оценка NVD: ${v.status==='feed_unavailable'?'индекс ещё недоступен':v.status==='index_pending'?'ожидается первый импорт':'частичное покрытие'} · CPE: ${v.nvd_years} годовых архивов · CNA affected: ${v.affected_years??0}${v.scope_years!==undefined?' · обновлённый индекс условий ОС: '+v.scope_years:''} · совпадений NVD: ${v.nvd_matches} (из них CNA affected: ${v.cna_matches??0}).`));
    if(mac){
      c.append(el('p','muted',`Встроенные компоненты macOS: ${v.system_components}. Они обновляются вместе с ОС; индивидуальное покрытие CVE не гарантируется. Отдельные приложения и вспомогательные программы: ${v.standalone_apps}; идентифицировано в индексе NVD: ${v.standalone_mapped}/${v.standalone_apps}.`));
      const names={catalog_match:'Идентификатор найден в NVD',no_catalog_match:'Нет сопоставления CPE/CNA',signature_unavailable:'Недостаточно данных о подписи',identity_unavailable:'Нет идентификатора продукта',version_unsupported:'Формат версии не поддерживается',index_unavailable:'Индекс недоступен'};
      const gaps=el('details');gaps.append(el('summary','','Покрытие отдельных приложений'));for(const row of v.app_coverage){gaps.append(el('p','muted',`${row.name} · ${row.version??'версия неизвестна'} · ${names[row.state]||row.state}`))}if(v.standalone_apps>v.app_coverage.length)gaps.append(el('p','muted','Показаны первые '+v.app_coverage.length+' записей.'));c.append(gaps);
    }else{
      c.append(el('p','muted',`Сопоставлено записей ПО: ${v.mapped_records}/${v.inventory_records} · без сопоставления: ${v.unmapped_records}.`));
      if(v.unmapped_examples?.length){const gaps=el('details');gaps.append(el('summary','','Примеры ПО без сопоставления CPE/CNA'));gaps.append(el('p','muted',v.unmapped_examples.join(', ')));c.append(gaps)}
    }
    c.append(el('p','warning','Дополнительные совпадения требуют проверки (на RPM возможны backport-исправления); они не разрешают автоматическое обновление. Нулевая оценка не означает отсутствие уязвимостей.'));
    if(a.primary_status&&!['ok','stale','partial'].includes(a.primary_status))c.append(el('p','warning','Основной источник: '+(status[a.primary_status]||a.primary_status)));
  }
  c=main;
  c.append(add(el('div','finding-summary'),el('b','','Уязвимости: '+riskLabel({total:a.cve_count??a.total}))));
  if(!['ok','stale','partial'].includes(a.status)){c.append(diagnostic);return}
  const field=el('input');field.placeholder='Поиск CVE, пакета, критичности';const list=el('div','detail-list');let shown=100;const more=button('Показать ещё',()=>{shown+=100;draw()});const counter=el('p','muted');
  const draw=()=>{list.replaceChildren();const q=field.value.toLowerCase();const filtered=a.items.filter(x=>[x.cve,x.source_package,x.priority].some(v=>String(v||'').toLowerCase().includes(q)));counter.textContent=`Показано ${Math.min(shown,filtered.length)} из ${filtered.length}`;more.hidden=shown>=filtered.length;for(const x of filtered.slice(0,shown)){
      const item=disclosure('', 'finding-'+(typeof selected==='undefined'?'':selected)+'-'+x.cve+'-'+x.source_package+'-'+x.source_version);const body=add(el('div','finding-evidence'),el('small','',(apple?'Установленная версия: ':rpm?'Установленный EVR: ':'Исходная версия: ')+x.source_version),el('small','','Пакеты: '+(x.binaries||[]).join(', ')),el('small','',x.evidence==='nvd_cna_affected_review'?'NVD/CNA affected: '+(x.affected_status==='unknown'?'точная версия указана, применимость не определена':'версия указана поставщиком как affected')+' · '+x.upstream_version+' · требуется проверка':x.evidence==='nvd_applicability_review'?'NVD/CPE: потенциальное совпадение, требуется проверка версии и платформы'+(rpm?' / backport':''):apple?'Исправление опубликовано в '+x.fixed_source_version+' · потенциальное совпадение, нужна проверка':x.state==='vendor_investigating'?'Поставщик исследует затронутость — требуется проверка':x.evidence==='central_rpm_updateinfo'?'Центральное advisory: '+x.fixed_source_version+' · '+x.repository+' · требуется проверка':x.state==='reported_needs_review'?'Сообщено поставщиком; точная затронутая версия не доказана':rpm?'Версия advisory: '+x.fixed_source_version+' · '+x.repository:'Исправленная исходная версия: '+x.fixed_source_version));const link=el('a','',x.vendor==='nvd'?'NVD ↗':apple?'Apple ↗':deb?'Debian ↗':vendor==='rhel'?'Red Hat ↗':rpm?'NVD ↗':'Canonical ↗');link.href=x.vendor==='nvd'?'https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(x.cve):apple?appleAdvisoryUrl(x):(deb?'https://security-tracker.debian.org/tracker/':vendor==='rhel'?'https://access.redhat.com/security/cve/':rpm?'https://nvd.nist.gov/vuln/detail/':'https://ubuntu.com/security/')+encodeURIComponent(x.cve);link.target='_blank';link.rel='noopener noreferrer';body.append(link);if(x.apple_fix_offer){const offer=x.apple_fix_offer;body.append(el('small',offer.status==='candidate'?'muted':'warning','Каталог устройства: '+appleOfferText(offer.status)+(offer.target?' · '+offer.target:'')+'. Применимость CVE требует проверки.'));}let renderedRisk=false;const renderRisk=()=>{if(item.open&&!renderedRisk&&x.risk){renderedRisk=true;riskDetail(body,x.risk,x.cve)}};item.addEventListener('toggle',renderRisk);renderRisk()
      const summary=item.children[0];summary.append(add(el('span','finding-id'),el('b','',x.cve+' · '+x.source_package),el('small','muted',x.source_version)),add(el('span','finding-signals'),priorityPill(x.priority),riskPill(x.risk),el('small','muted','CVSS '+riskScore(x.risk,'cvss')+' · EPSS '+riskScore(x.risk,'epss')+' · KEV '+kevLabel(x.risk)+' · Эксплойт: '+exploitLabel(x.risk))));item.classList?.add('finding');item.append(body);list.append(item)
  }if(!list.children.length)list.append(el('p','empty','Нет совпадений в выбранном охвате.'));};field.addEventListener('input',()=>{shown=100;draw()});c.append(field,counter,list,more,diagnostic);draw()
}
function drawAgentReleases(c,d,inv){
  title(c,'Обновление самого агента');
  const headless=d.classification?.automatic?.headless_inventory_only===true;
  c.append(row(headless?'Версия системного агента (без GUI)':'Версия агента','По последней инвентаризации',d.agent_version||'—'));
  const cat=detail.release_catalog, worker=cat?.managed_updater;
  const tech=disclosure('Диагностика агента','agent-tech-'+d.id);
  tech.append(el('p','muted',headless?'Подписанное самообновление системного агента выполняется без GUI и пользовательской сессии. Серверные планы установки ПО остаются отдельным процессом.':'Обновление агента выполняется в фоне. Установка ОС и приложений требует согласия сотрудника.'));
  if(headless)tech.append(el('p','muted','Проверка на сервере Linux: systemctl status isec-agent-headless.service isec-agent-updater.timer; journalctl -u isec-agent-updater.service -u isec-agent-headless.service -n 80 --no-pager'));
  if(worker){
    c.append(row('Системный модуль обновления',worker.online?'На связи · '+time(worker.last_seen):'Последняя связь: '+time(worker.last_seen),worker.version));
    tech.append(row('Supervisor','Состояние системного модуля',supervisorLabel(worker.supervisor)));
    if(worker.supervisor!=='configured')c.append(el('p','warning','Системный модуль требует проверки.'));
    if(worker.version&&d.agent_version&&worker.version!==d.agent_version)c.append(el('p','warning','Версия модуля и последней инвентаризации различается. Установка бинарника ещё не подтверждает запуск основной службы. Проверьте следующий снимок.'));
  }else c.append(el('p','warning','Требуется системный модуль обновления.'));
  if(cat&&!cat.bootstrap_ready)c.append(el('p','warning','Публичный ключ подписи ещё не опубликован на сервере. Новые устройства не смогут закрепить его автоматически.'));
  if(cat?.status==='published'){
    const m=cat.manifest;
    c.append(row('Опубликованная версия',m.platform+' · '+m.arch+' · '+(m.size/1048576).toFixed(1)+' МБ',m.version));

    const b=button('↑ Назначить обновление агента',async()=>{
      if(!confirm('Назначить подписанное обновление агента до '+m.version+'? Установка и перезапуск выполнятся в фоне, без действий сотрудника.'))return;
      try{await api('/devices/'+d.id+'/releases','POST',{sha256:m.sha256});await refresh()}catch(e){error(e)}
    },'primary');
    b.disabled=!cat.eligible||d.revoked||d.approval!=='approved';
    c.append(b);if(!cat.eligible)c.append(el('p','muted',agentReasonLabels[cat.reason]||'Системный модуль не готов к обновлению.'));
  }else c.append(el('p','muted','Нет опубликованной версии агента.'));
  c.append(tech);
  if(cat?.removal_preflight)drawRemovalStatus(c,{...d,removal_preflight:cat.removal_preflight,headless_removal:cat.headless_removal,managed_removal:cat.managed_removal},false);
  title(c,'История назначений агента');
  for(const r of detail.agent_releases||[]){
    const body=add(el('div'),el('b','','Версия '+r.manifest.version),el('small','',time(r.created_at)),el('small','',r.message||'Ожидает системного модуля'));
    const side=add(el('div'),pill(r.status==='succeeded'?'Новая версия подтверждена':labels[r.status]||r.status,r.status==='succeeded'?'ok':r.status==='failed'?'bad':'warning'));
    if(['queued','manual_review','installed_pending_restart'].includes(r.status))side.append(button('Закрыть',async()=>{if(confirm(r.status==='installed_pending_restart'?'Закрыть неподтверждённое назначение? Это не откатывает бинарник на ПК. Сначала проверьте или восстановите агент.':'Отозвать задание обновления агента?'))try{await api('/devices/'+d.id+'/releases/'+r.id+'/cancel','POST');await refresh()}catch(e){error(e)}}));
    if(['failed','expired','cancelled'].includes(r.status)&&cat?.eligible&&cat?.manifest?.version===r.manifest.version&&!d.revoked)side.append(button('Повторить',()=>assignAgents([d.id],cat.manifest,'Повторить назначение текущей подписанной версии?')));
    c.append(add(el('div','list-row'),body,side));
  }
}
const deliveryLabels={received:'Агент получил задание',missing_zenity:'Агент получил задание, но не установлен zenity',missing_pkexec:'Агент получил задание, но не установлен pkexec',waiting_session:'Агент получил задание, ожидает графический сеанс сотрудника',waiting_terminal:'Сотрудник открыл Terminal для локального подтверждения',presenting:'Агент запускает окно подтверждения',dialog_error:'Не удалось открыть окно подтверждения; агент повторит попытку',consent_waiting_scan:'Сотрудник подтвердил, выполняется предварительная проверка',deferred:'Сотрудник отложил или пропустил уведомление',consented:'Согласие получено — проверка плана или установка'};
function drawPatches(c,d,patches){
  title(c,'Одобренные установки и отчёты');const list=el('div','detail-list');
  for(const p of patches){
    const office=p.plan.updates.length===1&&p.plan.updates[0].source==='microsoft_office';
    const bundle=p.plan.updates.length===1&&p.plan.updates[0].source==='macos_bundle_manual';
    const store=bundle||p.plan.updates.length===1&&p.plan.updates[0].source==='app_store_manual';
    const major=p.plan.updates.some(u=>u.source==='apple'&&u.name==='macOS'&&u.installed.split('.')[0]!==u.target.split('.')[0]);
    const block=el('div','list-row'),body=add(el('div'),el('b','',office?'Microsoft AutoUpdate · точная сборка':bundle?'Приложение macOS · ручное поручение':store?'App Store · ручное поручение':major?'macOS · мажорный переход':[...new Set(p.plan.updates.map(u=>(u.source||'apt').toUpperCase()))].join(' + ')+' · '+p.plan.updates.length+' пакетов'),el('small','','Одобрено: '+time(p.created_at)),el('small','',p.message||'Ожидает локального согласия'));
    if(p.policy_group)body.append(pill('Политика: '+p.policy_group,'ok'));
    if(p.status==='awaiting_user'){body.append(el('small','',p.received_at?(deliveryLabels[p.delivery_state]||'Агент получил задание')+' · '+time(p.delivery_at):'Ожидает подтверждения доставки агентом (0.4.6+)'));body.append(el('small','','Напоминаний: '+p.reminders+' · следующее: '+time(p.next_reminder)));}
    const actual=p.proposal?.updates||p.plan.updates,initial=new Set(p.plan.updates.map(u=>(u.source||'apt')+':'+u.name));
    const extra=actual.filter(u=>!initial.has((u.source||'apt')+':'+u.name));
    if(extra.length)body.append(el('p','muted','Дополнительные обязательные зависимости: '+extra.length+' · отдельного одобрения не требуется'));
    const reports=new Map((p.report?.packages||[]).map(r=>[(r.source||'apt')+':'+r.name,r]));const details=el('div');const packages=disclosure('Пакеты и результат ('+actual.length+')','patch-packages-'+d.id+'-'+p.id);
    const appendUpdates=(items)=>{for(const u of items){const key=(u.source||'apt')+':'+u.name,r=reports.get(key);details.append(el('small','',(initial.has(key)?'':'Зависимость · ')+(u.source||'apt')+' · '+u.name+': '+(u.installed||'новый пакет')+' → '+u.target+(r?' · факт: '+(r.after??'не проверено'):'')))}};appendUpdates(actual.slice(0,50));packages.append(details);if(actual.length>50){const expand=button('Показать все '+actual.length,()=>{appendUpdates(actual.slice(50));expand.remove()});packages.append(expand)}body.append(packages)
    if(store){body.append(el('small','muted',p.status==='awaiting_store'?'Ожидается новая инвентаризация (до 24 часов); агент не устанавливает приложение.':p.status==='succeeded'?'Целевая версия обнаружена. Установка агентом не выполнялась.':'Установка агентом не выполняется.'));}
    if(p.report&&!store)body.append(el('small','','Код: '+(p.report.exit_code??'не запускалось')+' · перезагрузка: '+(p.report.reboot_required===true?'да':p.report.reboot_required===false?'нет':'не определено')));
    const side=add(el('div'),pill(store&&p.status==='succeeded'?'Целевая версия подтверждена':bundle&&p.status==='awaiting_store'?'Ожидает ручного обновления':bundle&&p.status==='running'?'Подготовка поручения':store&&p.status==='running'?'Подготовка App Store':labels[p.status]||p.status,p.status==='succeeded'?'ok':p.status==='failed'?'bad':'warning'));
    if(office&&p.status==='manual_review'&&p.message.startsWith('MAU review required:'))side.append(button('Закрыть проверку Office',async()=>{if(confirm('Убедитесь, что штатный MAU больше не выполняет обновление. Закрыть запись? Это не отменяет нативную установку.'))try{await api('/devices/'+d.id+'/patches/'+p.id+'/cancel','POST');await refresh()}catch(e){error(e)}}));
    if(store&&p.status==='awaiting_store')side.append(button('Закрыть проверку',async()=>{if(confirm('Закрыть наблюдение? Это не отменяет действия сотрудника в штатном обновляющем модуле.'))try{await api('/devices/'+d.id+'/patches/'+p.id+'/cancel','POST');await refresh()}catch(e){error(e)}}));
    if(p.status==='reboot_required'&&p.plan?.updates?.some(u=>u.source==='apple')){side.append(button('Закрыть запись',async()=>{if(confirm('Закрыть запись о проверке? Это не отменяет обновление, уже подготовленное Apple.'))try{await api('/devices/'+d.id+'/patches/'+p.id+'/cancel','POST');await refresh()}catch(e){error(e)}}));}
    if(['awaiting_user','awaiting_operator'].includes(p.status)||p.status==='manual_review'&&p.message.startsWith('Lease expired'))side.append(button('Закрыть',async()=>{if(confirm('Отозвать задание?'))try{await api('/devices/'+d.id+'/patches/'+p.id+'/cancel','POST');await refresh()}catch(e){error(e)}}));
    if(['failed','manual_review','reboot_required','succeeded'].includes(p.status)){
      side.append(button('Проверить заново',async()=>{if(confirm('Запросить свежую инвентаризацию? Старый план установки не будет запущен повторно.'))await createJob('scan')}));
      side.append(button('Оставшиеся CVE',()=>switchTab('vulnerabilities')));
      if(['failed','manual_review'].includes(p.status))side.append(button('Актуальные обновления',()=>switchTab('updates')));
    }
    list.append(add(block,body,side))
  }
  if(!patches.length)list.append(el('p','empty','Одобренных установок нет.'));c.append(list)
}
function title(parent,text){parent.append(el('div','section-title',text))}
function row(name,sub,value){return add(el('div','list-row'),add(el('div'),el('b','',name),el('small','',sub)),el('div','value',value))}
function renderRegistration(d){
  const reg=el('section','registration-summary');reg.setAttribute('aria-label','Данные регистрации');
  reg.append(el('h3','','Данные регистрации'));
  const list=el('dl','registration-fields'),e=d.enrollment||{};
  for(const [name,value] of [['Имя при регистрации',e.hostname],['Пользователь',e.username],['Архитектура',e.arch],['UUID',e.hardware_uuid]]){
    const dd=el('dd',name==='UUID'?'registration-uuid':'',value||'Недоступно');if(value)dd.title=String(value);
    list.append(add(el('div'),el('dt','',name),dd));
  }
  reg.append(list);if(d.revoked)reg.append(button('Удалить отозванный агент',()=>issueRevokedRemovalPermit(d),'danger'));return reg;
}
async function restoreRegistration(d){
  if(d.archived_at){await unarchiveDevice(d);return}
  const confirmation=prompt('Восстановление '+d.label+' без переустановки. Продолжайте только если агент установлен, защищённая конфигурация сохранена, токен НЕ скомпрометирован, локальные операции завершены. Введите точный ID устройства для подтверждения:\n'+d.id);
  if(confirmation!==d.id)return;
  try{const result=await api('/devices/'+encodeURIComponent(d.id)+'/restore','POST',{confirmation,credentials_safe:true});viewCache.clear();await refresh();if(mainSection==='agents')await refreshAgents();if(result.approval==='pending')alert('Регистрация восстановлена, но требуется одобрение.');else alert('Регистрация восстановлена. Ожидается реальная связь и новый снимок агента.')}catch(e){error(e)}
}
async function blockCompromisedRegistration(d){
  const confirmation=prompt('Отозвать скомпрометированный токен '+d.label+'? Восстановление старого токена будет заблокировано. Операция не удаляет агент и не останавливает начатые локальные действия. Введите ID:\n'+d.id);
  if(confirmation!==d.id)return;
  try{await api('/devices/'+encodeURIComponent(d.id)+'/revoke-compromised','POST',{confirmation});viewCache.clear();await refresh();if(mainSection==='agents')await refreshAgents()}catch(e){error(e)}
}
async function issueRebindPermit(d){
  const reason=prompt('Одноразовый rebind заменит токен, сохранив ID, историю, роль, группу и статус одобрения. Старый токен будет навсегда выведен из оборота. Укажите причину:');
  if(!reason?.trim())return;
  const confirmation=prompt('Сначала проверьте устройство и источник запроса. Введите точный ID:\n'+d.id);
  if(confirmation!==d.id)return;
  try{
    const result=await api('/devices/'+encodeURIComponent(d.id)+'/rebind-permits','POST',{confirmation,reason:reason.trim(),ttl_minutes:15});
    prompt('Разрешение показывается один раз и действует 15 минут. Сохраните его в приватный файл chmod 600, не передавайте в командной строке и не публикуйте. Требуется агент 0.8.33+:',result.permit);
  }catch(e){error(e)}
}
async function issueRevokedRemovalPermit(d){
  const reason=prompt('Разрешение удаляет только стандартные компоненты этого уже отозванного агента. Обычный доступ не восстанавливается. Укажите причину:');
  if(!reason?.trim())return;
  const confirmation=prompt('Проверьте устройство и наличие штатного root-worker. Введите точный ID:\n'+d.id);
  if(confirmation!==d.id)return;
  try{
    const result=await api('/devices/'+encodeURIComponent(d.id)+'/revoked-removal-permits','POST',{confirmation,reason:reason.trim(),ttl_minutes:15});
    prompt('Разрешение показывается один раз и действует 15 минут. Сохраните только в локальный файл 0600. Оно не даёт доступа к инвентаризации или заданиям:',result.permit);
    const command=d.platform==='macos'?"sudo '/Library/Application Support/ISEC Update/removal-worker' remove-revoked --permit-file /private/permit":"sudo /etc/isec-update/removal-worker remove-revoked --permit-file /private/permit";
    alert('Запустите локально на проверенном устройстве агентом 0.8.34+:\n'+command+'\n\nЕсли штатного worker нет или версия старее, используйте документированный локальный путь удаления; сервер не может выполнить его удалённо.');
  }catch(e){error(e)}
}
async function archiveDevice(d){
  const reason=prompt('Архив скрывает устройство из рабочих списков и текущей аналитики. Регистрация будет отозвана, задания в очереди отменены, история сохранится. Укажите причину архивирования:');
  if(!reason?.trim())return;
  const confirmation=prompt('Введите точный ID устройства для подтверждения:\n'+d.id);
  if(confirmation!==d.id)return;
  try{await api('/devices/'+encodeURIComponent(d.id)+'/archive','POST',{confirmation,reason:reason.trim(),stop_management:true});viewCache.clear();await refresh()}catch(e){error(e)}
}
async function unarchiveDevice(d){
  const confirmation=prompt('Вернуть запись из архива? Регистрация останется отозванной до отдельного безопасного восстановления. Введите точный ID:\n'+d.id);
  if(confirmation!==d.id)return;
  try{await api('/devices/'+encodeURIComponent(d.id)+'/unarchive','POST',{confirmation});viewCache.clear();await refresh()}catch(e){error(e)}
}
async function deleteDevice(d){
  const reason=prompt('Окончательное удаление стирает запись, инвентаризацию, задания и привязки. Исторические агрегаты и минимальный аудит операции сохраняются. Агент может остаться установленным. Укажите причину:');
  if(!reason?.trim())return;
  if(!confirm('Подтвердите, что агент может оставаться установленным и удаление записи само по себе не является деинсталляцией.'))return;
  const confirmation=prompt('Действие необратимо. Введите точный ID устройства:\n'+d.id);
  if(confirmation!==d.id)return;
  try{await api('/devices/'+encodeURIComponent(d.id)+'/delete','POST',{confirmation,reason:reason.trim(),stop_management:true,agent_may_remain:true});viewCache.clear();selected=null;detail=null;await refresh()}catch(e){error(e)}
}
async function bulkDeleteDevices(){
  const raw=prompt('Введите ID отозванных или архивных устройств через пробел, запятую или с новой строки. Активные устройства массово удалять нельзя.');
  if(!raw?.trim())return;
  const ids=[...new Set(raw.split(/[\s,]+/).filter(Boolean))];
  const known=new Map(devices.map(d=>[d.id,d]));
  if(!ids.length||ids.length>100||ids.some(id=>!known.has(id)||!known.get(id).revoked)){error(Error('Разрешены от 1 до 100 известных отозванных или архивных устройств.'));return}
  const reason=prompt('Укажите общую причину окончательного удаления '+ids.length+' записей:');
  if(!reason?.trim())return;
  if(!confirm('Подтвердите, что агенты могут оставаться установленными и удаление записей не является деинсталляцией. Вся группа будет проверена до начала транзакции.'))return;
  const expected='DELETE '+ids.length,confirmation=prompt('Для необратимого удаления введите '+expected);
  if(confirmation!==expected)return;
  try{await api('/devices/delete','POST',{ids,confirmation,reason:reason.trim(),agent_may_remain:true});viewCache.clear();selected=null;detail=null;await refresh()}catch(e){error(e)}
}
function renderDetail(){if(!detail)return;const d=detail.device,inv=detail.inventory,root=$('detail');root.replaceChildren();let head=add(el('div','card-head'),el('h2','',d.label),state(d));root.append(head);let c=el('div','content');root.append(c);c.append(el('p','muted',`${d.os_version||d.platform} · агент ${d.agent_version||'не зарегистрирован'} · связь ${time(d.last_seen)}`));const acts=el('div','actions');const management=disclosure('Управление устройством','device-management-'+d.id);management.append(el('div','mono',d.id));const classification=d.classification||{},role=classification.role||'unknown';c.append(el('p','muted',roleName(role)+(classification.environment?' · '+classification.environment:'')+(classification.override?' · вручную':'')));
  const roleInfo=disclosure('Роль и окружение','device-role-'+d.id);
  const observed=classification.automatic||{},sessionText=observed.active_session===true?'Есть активная сессия':observed.active_session===false?'Нет активной сессии':'Сессия не определена';
  const ipText=Array.isArray(observed.ips)?(observed.ips.join(', ')||'Нет глобальных адресов')+(observed.ips_truncated?' …':''):'Нет данных агента';
  roleInfo.append(row('Автоматическая роль','',roleName(classification.automatic?.role)),row('Признаки','',(classification.automatic?.evidence||[]).join(', ')||'—'),row('Архитектура','',d.arch||'—'),row('IP-адреса','',ipText),row('Графическая среда','',observed.gui===true?'Графическая сессия обнаружена':'Не определена'),row('Пользовательская сессия','',sessionText));
  if(observed.headless_inventory_only===true)roleInfo.append(row('Режим агента','','Системный · инвентаризация и сканирование'));
  if(d.archived_at){acts.append(button('Вернуть из архива',()=>unarchiveDevice(d),'primary'));c.append(el('p','muted','В архиве с '+time(d.archived_at)+(d.archived_reason?' · '+d.archived_reason:'')))}else{acts.append(button('Архивировать',()=>archiveDevice(d),'ghost'))}
  acts.append(button('Удалить запись',()=>deleteDevice(d),'danger'));
  if(!d.revoked){const field=el('select');for(const [v,n] of [['auto','Автоматически'],['workstation','Рабочая станция'],['server','Сервер'],['unknown','Не определена']]){const opt=el('option','',n);opt.value=v;field.append(opt)}field.value=classification.override||'auto';const environment=el('input');environment.placeholder='Окружение (production, test…)';environment.value=classification.environment||'';environment.maxLength=80;roleInfo.append(field,environment,button('Сохранить',()=>changeRole(d,field.value==='auto'?null:field.value,environment.value.trim()),'primary'))}management.append(roleInfo);if(!d.revoked){if(d.approval==='pending'){acts.append(button('Одобрить устройство',async()=>{if(confirm('Одобрить регистрацию этого устройства? Проверьте его имя и данные.'))try{await api('/devices/'+d.id+'/approve','POST');await refresh()}catch(e){error(e)}},'primary'))}else add(acts,button('↻ Сканировать',()=>createJob('scan')),button(role==='workstation'?'↑ Одобрить обновления':'Обновления',()=>switchTab('updates'),role==='workstation'?'primary':'ghost'));management.append(button('Отозвать',async()=>{if(confirm('Отозвать регистрацию? Агент останется установленным; уже начатые локальные операции не останавливаются. Для скомпрометированного токена используйте отдельное действие.'))try{await api('/devices/'+d.id+'/revoke','POST');await refresh()}catch(e){error(e)}},'danger'))}else if(!d.archived_at){management.append(button('Восстановить регистрацию',()=>restoreRegistration(d),'primary'),button('Безопасный rebind',()=>issueRebindPermit(d),'ghost'));c.append(el('p','muted','Обычное восстановление допустимо только при сохранённом нескомпрометированном токене. Rebind выдаёт ограниченное одноразовое разрешение и заменяет токен через агент 0.8.33+.'))}if(!d.archived_at)management.append(button('Отозвать скомпрометированный токен',()=>blockCompromisedRegistration(d),'danger'));c.append(acts,renderRegistration(d),management);if(!d.revoked&&d.restore_pending_inventory&&d.approval==='approved')c.append(el('p','muted','Ожидается новый снимок. Ранее собранная инвентаризация, если есть, является исторической.'));if(d.approval==='pending'&&!d.revoked){c.append(el('p','muted','До одобрения инвентаризация и задания недоступны.'));return}if(d.reboot_required===true)c.append(pill('Требуется перезагрузка','warning'));const tabs=el('div','tabs');for(const [id,name]of[['inventory','Инвентаризация'],['vulnerabilities','Уязвимости'],['updates','Обновления'],['jobs','Задания'],['agent','Агент'],['changes','История']]){tabs.append(button(name,()=>switchTab(id),id===tab?'active':''))}c.append(tabs);
if(viewLoading){c.append(el('p','muted','Загрузка раздела…'));return}if(viewError){c.append(el('p','error',viewError),button('Повторить',()=>loadView()));return}
if(tab==='vulnerabilities'){drawVulnerabilities(c,detail.assessment,detail.feed_sync);return}
if(tab==='agent'){drawAgentReleases(c,d,inv);return}
if(tab==='inventory'||tab==='updates'){if(!inv){c.append(el('div','empty','Агент ещё не отправил первую инвентаризацию.'));return}c.append(el('p','muted',`Последний снимок: ${time(d.inventory_at)}. Кэшированные списки не гарантируют отсутствие обновлений.`));const sources=el('div','source-list');for(const s of inv.sources){const p=pill(`${s.source}: ${labels[s.state]||s.state}`,s.state==='ok'?'ok':s.state==='cached'?'':'warning');p.title=s.detail;sources.append(p)}const info=disclosure('Статусы источников инвентаризации','inventory-sources-'+d.id);info.append(sources);c.append(info);if(tab==='updates'){drawUpdates(c,d,inv);return}if(inv.platform==='macos'){c.append(el('p','muted',majorPolicyText(inv)));drawMacApps(c,inv);title(c,'Все установленные записи')}const field=el('input');field.placeholder='Поиск по названию или источнику';c.append(field);const list=el('div','detail-list');c.append(list);const packageRows=tab==='inventory'?inv.packages:inv.available;const draw=()=>{list.replaceChildren();const q=field.value.toLowerCase();const found=packageRows.filter(p=>`${p.name} ${p.source}`.toLowerCase().includes(q));for(const p of found.slice(0,300))list.append(row(p.name,p.source,p.version||p.target));if(!found.length)list.append(el('p','empty','Нет записей. Проверьте статусы источников.'));if(found.length>300)list.append(el('p','muted',`Показано 300 из ${found.length}; уточните поиск.`))};field.addEventListener('input',draw);draw()}
if(tab==='jobs'){drawPatches(c,d,detail.patches||[]);title(c,'Очередь и история сканирований');const list=el('div','detail-list');for(const j of detail.jobs){const item=el('div','list-row');const body=add(el('div'),el('b','',j.kind==='scan'?'Сканирование':'Запрос обновления'),el('small','',time(j.created_at)),el('small','',j.message||'—'),el('small','',j.exit_code==null?'':`Код: ${j.exit_code}`));const side=add(el('div'),pill(labels[j.status]||j.status,j.status==='succeeded'?'ok':j.status==='failed'?'bad':'warning'));if(['queued','leased','awaiting_user'].includes(j.status)||(j.status==='manual_review'&&j.message.startsWith('Lease expired'))){side.append(button('Закрыть',async()=>{if(confirm('Закрыть это задание?'))try{await api(`/devices/${d.id}/jobs/${j.id}/cancel`,'POST');await refresh()}catch(e){error(e)}}))}add(item,body,side);list.append(item)}if(!detail.jobs.length)list.append(el('p','empty','Заданий нет.'));c.append(list)}
if(tab==='changes'){title(c,'Изменения установленных версий');c.append(el('p','muted','Сравнение подтверждённых снимков; актуальная оценка CVE — на отдельной вкладке.'));for(const h of detail.changes){const block=el('div','detail-list');block.append(row(time(h.ts),'Количество изменений',h.details.total));for(const item of h.details.items){block.append(row(item.name,item.source,`${(item.before||[]).join(', ')||'—'} → ${(item.after||[]).join(', ')||'—'}`))}if(h.details.total>h.details.items.length)block.append(el('p','muted','Список сокращён.'));c.append(block)}if(!detail.changes.length)c.append(el('p','empty','Нет подтверждённых изменений.'))}}
$('login-form').addEventListener('submit',async e=>{e.preventDefault();token=$('token').value;try{const data=await api('/devices');epoch++;devices=data.devices;mosaicFleetTime=data.server_time;$('login').hidden=true;$('dashboard').hidden=false;$('logout').hidden=false;$('token').value='';$('login-error').textContent='';renderMetrics(data.pending_jobs,data.vulnerability_summary);setSection(sectionFromHash(location.hash)||'overview');$('connection').className='pill ok';$('connection').textContent='● Сервер доступен'}catch(err){token='';$('login-error').textContent=err.message}});
$('logout').addEventListener('click',()=>{if(document.fullscreenElement===$('overview-view'))void document.exitFullscreen().catch(()=>{});disclosureState.clear();epoch++;stopView();stopCves();resetSources();resetUpdates();resetAgents();resetPolicies();cveSelected=null;cveOffset=0;$('cve-rows').replaceChildren();$('cve-detail').replaceChildren(el('div','empty','Выберите CVE'));resetMosaic();resetSocEvents();resetSocAnalytics();resetSocHistory();setSection('overview',false);resetNavigation();viewCache.clear();renderedView=null;token='';checkedUpdates.clear();devices=[];selected=null;detail=null;$('dashboard').hidden=true;$('login').hidden=false;$('logout').hidden=true;$('connection').className='pill';$('connection').textContent='Не подключено';$('config-output').value='';$('device-rows').replaceChildren();$('detail').replaceChildren(el('div','empty','Выберите устройство'));for(const d of document.querySelectorAll('dialog[open]'))d.close()});$('refresh').addEventListener('click',refresh);for(const id of ['filter','platform-filter','status-filter','environment-filter'])$(id).addEventListener('input',renderDevices);
function defaultAgentOrigin(){const u=new URL(location.href);u.protocol='https:';u.port='8443';return u.origin}
function agentOrigin(raw){const u=new URL(raw);if(u.protocol!=='https:'||u.username||u.password||u.pathname!=='/'||u.search||u.hash||!/^https:\/\/[a-zA-Z0-9.:[\]-]+$/.test(u.origin))throw Error('Введите HTTPS-адрес API без пути');return u.origin}
function buildInstallCommand(raw,key,mode){
  const url=agentOrigin(raw);
  if(!/^[a-f0-9]{64}$/.test(key))throw Error('Неверный ключ регистрации');
  if(!['workstation','headless'].includes(mode))throw Error('Неизвестный режим установки');
  return "curl -q --proto '=https' --tlsv1.2 -fsS '"+url+"/install.sh' | sudo bash -s -- "+(mode==='headless'?'--headless ':'')+"'"+url+"' '"+key+"'";
}
function refreshInstallCommand(){
  const output=$('install-command'),copy=$('copy-install'),mode=$('install-mode').value;
  $('install-guidance').textContent=mode==='headless'?'Выполните на Linux-сервере с systemd. GUI, обычная учётная запись сотрудника и пользовательская сессия не требуются. Создаётся отдельная системная служба; существующая обычная установка не преобразуется автоматически.':'Запустите в терминале сотрудника. ОС и архитектура определяются автоматически. Нужна одна административная установка; следующие подписанные обновления агента выполняются автоматически.';
  copy.textContent='Копировать команду установки';
  try{output.value=buildInstallCommand($('install-server').value,$('key-output').value,mode);copy.disabled=false}
  catch{output.value='';copy.disabled=true}
}
let enrollmentDialogGeneration=0;
function resetInstallSecret(){
  $('key-output').value='';$('install-command').value='';$('key-result').hidden=true;
  $('copy-key').textContent='Копировать ключ';$('copy-install').textContent='Копировать команду установки';$('copy-install').disabled=true;
}
$('enroll-open').addEventListener('click',()=>{$('enroll-form').reset();$('manual-server').value=defaultAgentOrigin();$('enroll-form').hidden=false;$('enroll-result').hidden=true;$('config-output').value='';$('enroll-error').textContent='';$('enroll').showModal()});$('enroll-form').addEventListener('submit',async e=>{e.preventDefault();const submit=e.target.querySelector('button[type="submit"]');submit.disabled=true;const f=new FormData(e.target);try{const origin=agentOrigin(f.get('server'));const d=await api('/devices','POST',{label:f.get('label'),platform:f.get('platform')});$('config-output').value=JSON.stringify({server:origin,device_id:d.device_id,token:d.token,interval_seconds:60,inventory_interval_seconds:3600,allow_local_http:false,updater_path:null,ca_certificate:null},null,2);$('enroll-form').hidden=true;$('enroll-result').hidden=false;await refresh()}catch(err){$('enroll-error').textContent=err.message}finally{submit.disabled=false}});$('copy-config').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('config-output').value);$('copy-config').textContent='Скопировано'}catch{$('config-output').focus();$('config-output').select()}});$('enroll').addEventListener('close',()=>{$('config-output').value='';$('copy-config').textContent='Копировать JSON'});for(const x of document.querySelectorAll('[data-close]'))x.addEventListener('click',()=>$(x.dataset.close).close());$('audit-open').addEventListener('click',async()=>{$('audit').showModal();const list=$('audit-events');list.replaceChildren(el('p','muted','Загрузка…'));try{const a=await api('/audit');list.replaceChildren(...a.events.map(x=>row(x.action,`${time(x.ts)} · ${x.actor} · ${x.device_id}`,x.detail)))}catch(e){list.replaceChildren(el('p','error',e.message))}});async function loadEnrollmentKeys(){
    const list=$('key-list');list.replaceChildren(el('p','muted','Загрузка…'));
    try{const data=await api('/enrollment-keys');list.replaceChildren();
        for(const k of data.keys){const expired=k.expires_at<=Date.now()/1000;const side=add(el('div'),pill(k.revoked?'Отозван':expired?'Истёк':k.uses>=k.max_uses?'Исчерпан':'Активен',k.revoked?'bad':''));
        if(!k.revoked&&!expired&&k.uses<k.max_uses)side.append(button('Отозвать',async()=>{if(confirm('Запретить новые регистрации по этому ключу?'))try{await api('/enrollment-keys/'+k.id+'/revoke','POST');await loadEnrollmentKeys()}catch(e){$('key-error').textContent=e.message}},'danger'));
        list.append(add(el('div','list-row'),add(el('div'),el('b','',k.label),el('small','',k.uses+' / '+k.max_uses+' · до '+time(k.expires_at)),el('small','',k.auto_approve?'Автоматическое одобрение':'Ручное одобрение')),side))}
        if(!data.keys.length)list.append(el('p','muted','Ключей пока нет.'));
    }catch(e){list.replaceChildren(el('p','error',e.message))}
}
$('enroll-keys-open').addEventListener('click',()=>{enrollmentDialogGeneration++;$('enroll-keys-form').reset();resetInstallSecret();$('install-mode').value=mainSection==='servers'?'headless':'workstation';$('key-error').textContent='';$('enroll-keys').showModal();loadEnrollmentKeys()});
$('enroll-keys-form').addEventListener('submit',async e=>{
  e.preventDefault();const submit=e.target.querySelector('button[type="submit"]');submit.disabled=true;
  const generation=enrollmentDialogGeneration,requestEpoch=epoch;resetInstallSecret();$('key-error').textContent='';
  const f=new FormData(e.target);
  try{
    const result=await api('/enrollment-keys','POST',{label:f.get('label'),ttl_minutes:Number(f.get('ttl_minutes')),max_uses:Number(f.get('max_uses')),auto_approve:f.has('auto_approve')});
    if(!$('enroll-keys').open||generation!==enrollmentDialogGeneration||requestEpoch!==epoch)return;
    $('key-output').value=result.key;$('install-server').value=defaultAgentOrigin();refreshInstallCommand();$('key-result').hidden=false;await loadEnrollmentKeys()
  }catch(e){if(generation===enrollmentDialogGeneration&&requestEpoch===epoch&&$('enroll-keys').open)$('key-error').textContent=e.message}
  finally{submit.disabled=false}
});
$('copy-key').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('key-output').value);$('copy-key').textContent='Скопировано'}catch{$('key-output').focus();$('key-output').select()}});
$('install-server').addEventListener('input',refreshInstallCommand);
$('install-mode').addEventListener('change',refreshInstallCommand);
$('copy-install').addEventListener('click',async()=>{if($('copy-install').disabled||!$('install-command').value)return;try{await navigator.clipboard.writeText($('install-command').value);$('copy-install').textContent='Скопировано'}catch{$('install-command').focus();$('install-command').select()}});
$('enroll-keys').addEventListener('close',()=>{enrollmentDialogGeneration++;resetInstallSecret()});

let mainSection='overview',cveOffset=0,cveTotal=0,cveSelected=null,cveRequest=null,cveDetailRequest=null,cveTimer=null;
function riskLabel(r){return r?.total!=null?String(r.total):'—'}
function stopCves(){riskFeedRequest?.abort();riskFeedRequest=null;cveRequest?.abort();cveDetailRequest?.abort();cveRequest=null;cveDetailRequest=null;clearTimeout(cveTimer)}
// View preferences are local to the authenticated session; no tokens,
// device identifiers or filter text are persisted in URLs or local storage.
const fleetSections=new Set(['ws','servers','unknown']),softwareSections=new Set(['updates','cve']);
const sectionRoutes={overview:'overview',ws:'devices/workstations',servers:'devices/servers',unknown:'devices/unknown',updates:'software/updates',cve:'software/vulnerabilities',agents:'agents',policies:'policies',sources:'sources'};
const fleetFilterIds=['filter','platform-filter','status-filter','environment-filter'];
const fleetStates=new Map();
let fleetView='ws',softwareView='updates';
function sectionFromHash(hash){
  const route=String(hash||'').replace(/^#\/?/,'').replace(/\/$/,'');
  const aliases={devices:'ws',workstations:'ws',servers:'servers',unknown:'unknown','without-role':'unknown',ws:'ws',software:'updates',updates:'updates',vulnerabilities:'cve',cve:'cve'};
  return Object.keys(sectionRoutes).find(k=>sectionRoutes[k]===route)||(Object.hasOwn(aliases,route)?aliases[route]:null);
}
function saveFleetState(section){
  if(!fleetSections.has(section))return;
  fleetStates.set(section,{selected,tab,filters:Object.fromEntries(fleetFilterIds.map(id=>[id,$(id).value]))});
}
function restoreFleetState(section){
  stopView();const stored=fleetStates.get(section);
  selected=stored?.selected||null;tab=stored?.tab||'inventory';detail=null;renderedView=null;
  for(const id of fleetFilterIds){
    const input=$(id),value=stored?.filters?.[id]||'';
    if(id==='environment-filter'){
      input.replaceChildren();const all=el('option','','Все окружения');all.value='';input.append(all);
      if(value){const opt=el('option','',value);opt.value=value;input.append(opt)}
    }
    input.value=value;
  }
  $('detail').replaceChildren(el('div','empty',selected?'Загрузка устройства…':'Выберите устройство'));
}
function updateSectionUrl(section){
  if(typeof location==='undefined'||typeof history==='undefined')return;
  const hash='#'+sectionRoutes[section];
  if(location.hash!==hash)history.pushState(null,'',hash);
}
function resetNavigation(){
  fleetStates.clear();fleetView='ws';softwareView='updates';
  for(const id of fleetFilterIds)$(id).value='';
  for(const id of ['cve-search','cve-priority','cve-risk','cve-exploit','cve-min-cvss','cve-min-epss'])$(id).value='';
  for(const id of ['cve-kev','cve-exploit-epss'])$(id).checked=false;
  $('cve-sort').value='risk';$('mosaic-mode').value='risk';$('soc-history-period').value='7d';const detailPeriod=typeof document.getElementById==='function'?document.getElementById('soc-history-detail-period'):null;if(detailPeriod)detailPeriod.value='7d';$('pulse-mode').value='total';$('mosaic-page').textContent='';
  if(typeof history!=='undefined'&&typeof location!=='undefined')history.replaceState(null,'',location.pathname+location.search);
}
function setSection(section,load=true){
  if(!Object.hasOwn(sectionRoutes,section))section='overview';
  const previous=mainSection,fleet=fleetSections.has(section),software=softwareSections.has(section);
  if(previous!==section){saveFleetState(previous);if(fleet)restoreFleetState(section)}
  if(fleet)fleetView=section;if(software)softwareView=section;
  mainSection=section;
  if(section!=='overview'&&document.fullscreenElement===$('overview-view'))void document.exitFullscreen().catch(()=>{});
  updateSectionUrl(section);
  $('section-heading').textContent=fleet?'Устройства':software?'Программное обеспечение':({overview:'Обзор безопасности',agents:'Агенты',policies:'Политики',sources:'Источники данных'})[section]||'Инфраскоп';
  $('metrics').hidden=section!=='ws';$('registration-menu').hidden=!fleet;$('workstation-actions').hidden=section!=='ws';$('device-list-heading').textContent=({ws:'Рабочие станции',servers:'Серверы',unknown:'Устройства без роли'})[section]||'Устройства';
  $('device-subnav').hidden=!fleet;$('software-subnav').hidden=!software;
  for(const menu of document.querySelectorAll('.action-menu'))menu.open=false;
  for(const [id,active] of [['overview-tab',section==='overview'],['devices-tab',fleet],['software-tab',software],['agents-tab',section==='agents'],['policies-tab',section==='policies'],['sources-tab',section==='sources'],['ws-tab',section==='ws'],['servers-tab',section==='servers'],['unknown-tab',section==='unknown'],['updates-tab',section==='updates'],['cve-tab',section==='cve']]){
    $(id).classList.toggle('active',active);$(id).setAttribute('aria-pressed',String(active));
  }
  for(const [key,viewId] of [['overview','overview-view'],['ws','workstations-view'],['cve','vulnerabilities-view'],['updates','updates-view'],['agents','agents-view'],['policies','policies-view'],['sources','sources-view']])$(viewId).hidden=key==='ws'?!fleet:section!==key;
  if(!fleet)stopView();if(section!=='overview'){stopMosaic();stopSocEvents();stopSocAnalytics();stopSocHistory();}if(section!=='cve')stopCves();if(section!=='updates')stopUpdates();if(section!=='agents')stopAgents();if(section!=='policies')stopPolicies();if(section!=='sources')stopSources();
  if(load){if(fleet)renderDevices();if(section==='overview'){void refreshMosaic();void refreshSocEvents(true);void refreshSocAnalytics();void refreshSocHistory();}else if(section==='cve')void refreshCves();else if(section==='updates')void refreshUpdateCatalog();else if(section==='agents')void refreshAgents();else if(section==='policies')void refreshPolicies();else if(section==='sources')void refreshSources();else if(fleet&&selected)void loadView()}
}

function priorityPill(priority){return pill(priority||'unknown',priority==='critical'||priority==='high'?'bad':'warning')}
const riskPriorities={p1:'P1 · срочно',p2:'P2 · высокий',p3:'P3 · средний',p4:'P4 · низкий',unknown:'Не определён'};
const riskReasons={kev:'Эксплуатация подтверждена CISA',vendor_critical:'Critical по поставщику',cvss_and_epss:'CVSS ≥ 9 и EPSS ≥ 20%',vendor_high:'High по поставщику',cvss_critical:'CVSS ≥ 9',epss_high:'EPSS ≥ 10%',public_exploit:'Верифицированная запись о публичном эксплойте / PoC',exploit_and_epss:'Публичный эксплойт и высокий актуальный EPSS',medium_or_cvss:'Medium по поставщику или CVSS ≥ 4',low_or_cvss:'Низкая важность или низкий CVSS',insufficient_data:'Недостаточно данных'};
const riskStatus={fresh:'актуально',stale:'устарело',not_scored:'нет оценки',not_loaded:'нет данных'};
function riskPill(r){return pill(riskPriorities[r?.priority]||riskPriorities.unknown,['p1','p2'].includes(r?.priority)?'bad':r?.priority==='p3'?'warning':'')}
function riskScore(r,kind){const score=r?.[kind]?.score;if(score==null)return '—';return (kind==='cvss'?score.toFixed(1):(score*100).toFixed(2)+'%')+(r[kind+'_status']==='stale'?' · устар.':'')}
function kevLabel(r){return r?.kev===true?'Да'+(r.kev_status==='stale'?' · устар.':''):r?.kev===false?'Нет':'—'}
const exploitLabels={present:'Есть',review:'Требуется проверка',not_found:'Не найден',unknown:'Нет данных'};
function exploitLabel(r){const e=r?.public_exploit;return (exploitLabels[e?.status]||exploitLabels.unknown)+(e?.edb_checked_at&&!e.edb_fresh&&['present','review'].includes(e?.status)&&(e.verified_edb_id||e.review_edb_id)?' · устар.':'')}
function exploitPill(r){return pill(exploitLabel(r),r?.public_exploit?.status==='present'?'bad':r?.public_exploit?.status==='review'?'warning':'')}
function exploitDetail(c,r){
  const e=r?.public_exploit;if(!e)return;
  title(c,'Публичный эксплойт / PoC');
  c.append(add(el('div','actions'),exploitPill(r),e.combined?pill('Высокий EPSS + эксплойт','bad'):el('span','muted','Порог EPSS: '+(e.epss_threshold*100).toFixed(1)+'%')));
  if(e.edb_checked_at)c.append(row('Exploit-DB','Проверка каталога: '+time(e.edb_checked_at),e.edb_fresh?'Актуально':'Последние известные данные'));
  for(const [key,label] of [['verified_edb_id','Верифицированная запись'],['review_edb_id','Неверифицированная запись']]){
    if(e[key])c.append(row(label,'Exploit-DB · точная связь CVE','EDB-ID '+e[key]));
  }
  if(e.nvd_tagged_references!=null)c.append(row('NVD','Метки Exploit — только свидетельство для проверки'+(e.nvd_checked_at?' · '+time(e.nvd_checked_at):''),String(e.nvd_tagged_references)+(e.nvd_fresh?'':' · устар.')));
  c.append(el('p','muted','Наличие записи о публичном PoC не гарантирует эксплуатацию установленной версии. KEV подтверждает эксплуатацию в атаках, но не публичность. Приоритет — для аналитика, не разрешение на установку.'));
}
function riskDetail(c,r,id){
  if(!r)return;title(c,'Приоритет устранения');
  c.append(add(el('div','actions'),riskPill(r),pill('KEV: '+kevLabel(r),r.kev===true?'bad':''),el('small','muted','CVSS '+riskScore(r,'cvss')+' · EPSS '+riskScore(r,'epss')+' · Эксплойт: '+exploitLabel(r))));
  c.append(el('p','muted',riskReasons[r.reason]||r.reason));
  const main=c;c=disclosure('Обоснование и источники риска');
  c.append(row('CVSS',r.cvss?(r.cvss.version+' · '+r.cvss.source+' · '+r.cvss.metric_type):'Оценка не получена',riskScore(r,'cvss')));
  if(r.cvss)c.append(el('p','muted risk-vector',r.cvss.vector));
  c.append(row('EPSS',r.epss?('Дата: '+r.epss.score_date+' · процентиль: '+(r.epss.percentile*100).toFixed(1)+'%'):'Оценка не получена',riskScore(r,'epss')));
  exploitDetail(c,r);
  if(r.kev_details)c.append(row('CISA KEV','Добавлено: '+r.kev_details.date_added+' · срок CISA (не наш SLA): '+r.kev_details.due_date,'Ransomware: '+(r.kev_details.ransomware||'—')));
  c.append(el('p','muted','NVD: '+(riskStatus[r.cvss_status]||'—')+' · EPSS: '+(riskStatus[r.epss_status]||'—')+' · KEV: '+(riskStatus[r.kev_status]||'—')));
  const link=el('a','','NVD ↗');link.href='https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(id);link.target='_blank';link.rel='noopener noreferrer';c.append(link);main.append(c);
}
let riskFeedRequest=null;
async function refreshRiskFeeds(){
  if(!token||mainSection!=='cve'||riskFeedRequest)return;
  const req=new AbortController();riskFeedRequest=req;const e=epoch;
  try{
    const a=await api('/risk-feeds','GET',undefined,req.signal);if(req!==riskFeedRequest||e!==epoch)return;
    const root=$('risk-feed-status');root.replaceChildren(el('strong','','Источники оценки риска'));
    const line=el('div','actions');const labels={kev:'CISA KEV',epss:'EPSS',exploitdb:'Exploit-DB','nvd:modified':'NVD · изменения'};
    const phases={ready:'готово',downloading:'загрузка',importing:'импорт',error:'ошибка',pending:'ожидание',disabled:'отключено'};
    for(const [key,name] of Object.entries(labels)){
      const f=a.sources?.[key];const m=f?.metadata;const st=f?.activity?.phase;
      const label=name+': '+(phases[st]||'нет данных')+(m?' · '+(key==='epss'?m.source_date:time(m.checked_at)):'')+(m&&!f.fresh?' · устарело':'');
      const p=pill(label,st==='error'?'bad':f?.fresh?'ok':'warning');if(f?.activity?.error){p.title=f.activity.error;p.addEventListener('click',()=>setSection('sources'));p.classList.add('source-error-link')}line.append(p);
    }
    const annual=a.annual_activity;const loaded=a.nvd_years_indexed===a.nvd_years_total;
    const n=pill('NVD · годы: '+(a.nvd_years_indexed??a.nvd_years_loaded)+'/'+a.nvd_years_total+(annual?.phase==='downloading'?' · загрузка':annual?.phase==='importing'?' · импорт':annual?.phase==='error'?' · ошибка':''),loaded?'ok':'warning');if(annual?.error)n.title=annual.error;line.append(n);line.append(button('Подробнее →',()=>setSection('sources')));root.append(line);
    if(!loaded)root.append(el('small','muted','Исторические CVSS загружаются постепенно. Отсутствие оценок не означает отсутствие риска.'));
    $('risk-sync').disabled=!a.enabled||a.queued;
  }catch(err){if(err.name!=='AbortError'&&e===epoch)$('risk-feed-status').replaceChildren(el('span','warning','Не удалось получить статусы источников риска'))}finally{if(riskFeedRequest===req)riskFeedRequest=null}
}
async function refreshCves(background=false){if(!token||mainSection!=='cve'||(background&&cveRequest))return;if($('risk-feed-disclosure').open)void refreshRiskFeeds();cveRequest?.abort();const req=new AbortController();cveRequest=req;const e=epoch;try{const q=new URLSearchParams({q:$('cve-search').value,priority:$('cve-priority').value,risk:$('cve-risk').value,kev:$('cve-kev').checked,exploit:$('cve-exploit').value,exploit_epss:$('cve-exploit-epss').checked,sort:$('cve-sort').value,offset:cveOffset,limit:100});for(const [id,key,scale] of [['cve-min-cvss','min_cvss',1],['cve-min-epss','min_epss',100]]){const f=$(id);if(f.value&&f.checkValidity())q.set(key,Number(f.value)/scale)}const a=await api('/vulnerabilities?'+q,'GET',undefined,req.signal);if(req!==cveRequest||e!==epoch)return;cveTotal=a.total;if(cveOffset>=a.total&&cveOffset>0){cveOffset=Math.max(0,Math.floor((a.total-1)/100)*100);cveRequest=null;void refreshCves();return}$('cve-count').textContent=`CVE: ${a.unique_cves} · станций с совпадениями: ${a.affected} · оценено: ${a.evaluated} из ${a.devices}`+(a.indexing?' · в обработке: '+a.indexing:'')+(a.stale?' · устаревшие данные: '+a.stale:'')+(a.risk_summary?' · P1: '+a.risk_summary.urgent+' · KEV: '+a.risk_summary.kev+' · Эксплойт: '+(a.risk_summary.public_exploits??0)+' · EPSS + эксплойт: '+(a.risk_summary.exploit_epss??0):'');const rows=$('cve-rows');rows.replaceChildren();for(const x of a.items){const tr=el('tr',x.cve===cveSelected?'selected':'');tr.tabIndex=0;tr.addEventListener('click',()=>showCve(x.cve));tr.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();showCve(x.cve)}});add(tr,add(el('td','device-name'),el('div','',x.cve)),add(el('td'),priorityPill(x.priority)),add(el('td'),riskPill(x.risk)),el('td','num',riskScore(x.risk,'cvss')),el('td','num',riskScore(x.risk,'epss')),add(el('td'),pill(kevLabel(x.risk),x.risk?.kev===true?'bad':'')),add(el('td'),exploitPill(x.risk)),el('td','num',String(x.device_count)),el('td','num',x.fixable_devices),el('td','num',x.update_count));rows.append(tr)}$('cve-empty').hidden=a.items.length>0;$('cve-page').textContent=a.total?`${cveOffset+1}–${Math.min(cveOffset+100,a.total)} из ${a.total}`:'0';$('cve-prev').disabled=cveOffset===0;$('cve-next').disabled=cveOffset+100>=a.total;$('approve-all-cves').disabled=!a.unique_cves;if(!background&&cveSelected)void showCve(cveSelected)}catch(err){if(err.name!=='AbortError'&&e===epoch)error(err)}finally{if(cveRequest===req)cveRequest=null}}
async function showCve(id){cveSelected=id;cveDetailRequest?.abort();const req=new AbortController();cveDetailRequest=req;const e=epoch;for(const tr of $('cve-rows').children)tr.classList.toggle('selected',tr.firstElementChild.firstElementChild.textContent===id);const root=$('cve-detail');root.replaceChildren(el('p','muted','Загрузка '+id+'…'));try{const a=await api('/vulnerabilities/'+encodeURIComponent(id),'GET',undefined,req.signal);if(req!==cveDetailRequest||e!==epoch)return;root.replaceChildren(add(el('div','card-head'),el('h2','',a.cve),priorityPill(a.priority)));const c=el('div','content');root.append(c);c.append(el('p','muted',`Станций с совпадениями: ${a.device_count} · доступно исправление на ${a.fixable_devices} станциях`));const risk=disclosure('Оценка риска и источники','registry-risk-'+id);risk.append(el('p','muted','Только потенциальные совпадения: '+(a.review_devices||0)));c.append(add(el('div','finding-summary'),riskPill(a.risk),el('span','num','CVSS '+riskScore(a.risk,'cvss')),el('span','num','EPSS '+riskScore(a.risk,'epss')),pill('KEV: '+kevLabel(a.risk),a.risk?.kev===true?'bad':''),exploitPill(a.risk)));riskDetail(risk,a.risk,id);for(const [vendor,label,url] of [['canonical','Canonical','https://ubuntu.com/security/'],['debian','Debian','https://security-tracker.debian.org/tracker/'],['rhel','Red Hat','https://access.redhat.com/security/cve/'],['fedora','NVD','https://nvd.nist.gov/vuln/detail/'],['nvd','NVD (CPE)','https://nvd.nist.gov/vuln/detail/'],['rocky','NVD (Rocky)','https://nvd.nist.gov/vuln/detail/'],['almalinux','NVD (AlmaLinux)','https://nvd.nist.gov/vuln/detail/']]){if(a.devices.some(d=>d.findings.some(f=>f.vendor===vendor))){const link=el('a','',label+' ↗');link.href=url+encodeURIComponent(id);link.target='_blank';link.rel='noopener noreferrer';risk.append(add(el('div'),link));}}c.append(risk);const approve=button('Одобрить исправления на всех затронутых ПК',()=>bulkApprove('/vulnerabilities/'+encodeURIComponent(id)+'/approve','Одобрить доступные исправления '+id+' для всех затронутых станций?'),'primary');approve.disabled=!a.fixable_devices;c.append(add(el('div','actions'),approve));c.append(el('p','muted','Для каждой станции сервер использует её точные версии пакетов. Неоценённые, устаревшие и неподтверждённые исправления пропускаются.'));for(const d of a.devices){const block=el('div','cve-device');block.append(add(el('div','card-head'),el('h3','',d.label),button('Открыть ПК',()=>{setSection('ws',false);void select(d.device_id)})));block.append(el('p','muted',d.os+' · снимок '+time(d.inventory_at)));for(const f of d.findings){block.append(row(f.source_package,(f.vendor==='kaspersky'?'Kaspersky · проверить антивирусные базы · ':f.vendor==='nvd'?'NVD/CPE · потенциальное совпадение · ':f.vendor==='apple'?'Apple · потенциальное совпадение · ':f.vendor==='debian'?'Debian · требуется проверка происхождения · ':f.state==='vendor_investigating'?'VEX · исследуется поставщиком · ':f.evidence==='redhat_vex'?'VEX · потенциальное совпадение · ':f.evidence==='central_rpm_updateinfo'?'updateinfo · потенциальное совпадение · ':'')+'Установлено: '+f.source_version,f.fixed_source_version?(f.evidence==='central_rpm_updateinfo'?'Версия advisory: ':'Версия исправления: ')+f.fixed_source_version:'Нет подтверждённой версии'));if(f.vendor==='apple'||f.vendor==='kaspersky'){const link=el('a','',f.vendor==='apple'?'Бюллетень Apple ↗':'Бюллетень Kaspersky ↗');link.href=f.vendor==='apple'?appleAdvisoryUrl(f):'https://support.kaspersky.com/vulnerability/list-of-advisories/12430#181125';link.target='_blank';link.rel='noopener noreferrer';block.append(link)}}if(d.updates.length){for(const u of d.updates)block.append(row(u.name,u.source+(u.rpm_pin?' · '+u.rpm_pin.repo+' · '+u.rpm_pin.source_package:''),u.installed+' → '+u.target))}else block.append(el('p','warning','Подтверждённого доступного исправления нет.'));c.append(block)}}catch(err){if(err.name!=='AbortError'&&e===epoch)root.replaceChildren(el('p','error',err.message))}finally{if(cveDetailRequest===req)cveDetailRequest=null}}
const bulkLabels={awaiting_user:'Создано задание',extended:'Задание дополнено',already_approved:'Уже одобрено',skipped:'Пропущено'};
function showBulk(a){const root=$('bulk-result');root.replaceChildren(el('p','muted',`Новых: ${a.created} · дополнено: ${a.extended} · уже одобрено: ${a.already_approved} · пропущено: ${a.skipped}`));if(a.unassessed)root.append(el('p','warning','Устройств без актуальной оценки CVE: '+a.unassessed));for(const d of a.devices||[])root.append(row(d.label,d.result.reason||((d.result.packages??d.result.update_count??d.result.count??'')+' пакетов'),bulkLabels[d.result.status]||d.result.status));$('bulk-dialog').showModal()}
let bulkBusy=false;
async function bulkApprove(path,prompt,body={}){if(bulkBusy||!confirm(prompt+' Сотрудники должны подтвердить установку.'))return;bulkBusy=true;try{const a=await api(path,'POST',body);showBulk(a);await refresh();if(mainSection==='cve')void refreshCves()}catch(e){error(e)}finally{bulkBusy=false}}
async function approveDeviceAll(d){if(!confirm('Одобрить все доступные поддерживаемые обновления на '+d.label+'? Сотрудник должен подтвердить установку.'))return;try{const a=await api('/devices/'+d.id+'/patches/all','POST',{});checkedUpdates.delete(d.id);showBulk({created:Number(a.status==='awaiting_user'),extended:Number(a.status==='extended'),already_approved:Number(a.status==='already_approved'),skipped:0,devices:[{label:d.label,result:a}]});if(selected===d.id)switchTab('jobs');await refresh()}catch(e){error(e)}}
$('risk-sync').addEventListener('click',async()=>{try{await api('/risk-feeds','POST',{});await refreshRiskFeeds()}catch(e){error(e)}});
$('overview-tab').addEventListener('click',()=>setSection('overview'));$('devices-tab').addEventListener('click',()=>setSection(fleetView));$('software-tab').addEventListener('click',()=>setSection(softwareView));window.addEventListener('hashchange',()=>{if(token){const next=sectionFromHash(location.hash)||'overview';if(next!==mainSection)setSection(next)}});$('ws-tab').addEventListener('click',()=>setSection('ws'));$('servers-tab').addEventListener('click',()=>setSection('servers'));$('unknown-tab').addEventListener('click',()=>setSection('unknown'));$('cve-tab').addEventListener('click',()=>setSection('cve'));$('approve-fleet').addEventListener('click',()=>bulkApprove('/updates/approve-all','Одобрить все доступные поддерживаемые обновления на всех зарегистрированных станциях?'));$('approve-all-cves').addEventListener('click',()=>bulkApprove('/vulnerabilities/approve-all','Одобрить все подтверждённые доступные исправления CVE на всех станциях?'));$('refresh-cves').addEventListener('click',()=>refreshCves());$('sync-cves').addEventListener('click',async()=>{setSection('sources')});$('cve-prev').addEventListener('click',()=>{cveOffset=Math.max(0,cveOffset-100);void refreshCves()});$('cve-next').addEventListener('click',()=>{cveOffset+=100;void refreshCves()});for(const id of ['cve-search','cve-priority','cve-risk','cve-kev','cve-exploit','cve-exploit-epss','cve-min-cvss','cve-min-epss','cve-sort'])$(id)?.addEventListener('input',()=>{cveOffset=0;clearTimeout(cveTimer);cveTimer=setTimeout(()=>refreshCves(),200)});

let updateOffset=0,updateTotal=0,updateSelected=null,updateRequest=null,updateDetailRequest=null,updateTimer=null;
function stopUpdates(){updateRequest?.abort();updateDetailRequest?.abort();updateRequest=null;updateDetailRequest=null;clearTimeout(updateTimer)}
function clearUpdateDetail(){updateDetailRequest?.abort();updateDetailRequest=null;updateSelected=null;$('update-detail').replaceChildren(add(el('div','empty'),el('h2','','Выберите обновление'),el('p','','Станции и фактические версии ПО.')))}
function resetUpdates(){stopUpdates();updateOffset=0;updateTotal=0;clearUpdateDetail();$('update-rows').replaceChildren();$('update-groups').replaceChildren();$('update-os').replaceChildren(Object.assign(el('option','','Все ОС'),{value:''}));$('update-search').value=''}
function updateKey(x){return {os:x.os,source:x.source,name:x.name,target:x.target}}
function osLabel(os){return os.replace(/^linux · /,'Linux · ').replace(/^macos · /,'macOS · ')}
function chooseUpdateOs(os){$('update-os').value=os;updateOffset=0;clearUpdateDetail();void refreshUpdateCatalog()}
async function refreshUpdateCatalog(background=false){
  if(!token||mainSection!=='updates'||(background&&updateRequest))return;
  updateRequest?.abort();const req=new AbortController();updateRequest=req;const e=epoch;
  try{
    const os=$('update-os').value,q=new URLSearchParams({os,q:$('update-search').value,offset:updateOffset,limit:100});
    const a=await api('/updates?'+q,'GET',undefined,req.signal);if(req!==updateRequest||e!==epoch)return;
    const select=$('update-os');select.replaceChildren(Object.assign(el('option','','Все ОС'),{value:''}));
    const groups=$('update-groups');groups.replaceChildren();
    for(const g of a.groups){
      select.append(Object.assign(el('option','',osLabel(g.os)),{value:g.os}));
      groups.append(button(osLabel(g.os)+' · '+g.update_count,()=>chooseUpdateOs(g.os),g.os===os?'primary':'ghost'));
    }
    if(os&&!a.groups.some(g=>g.os===os)){updateOffset=0;clearUpdateDetail();updateRequest=null;void refreshUpdateCatalog();return}
    select.value=os;const group=a.groups.find(g=>g.os===os);
    $('approve-update-os').disabled=!group?.eligible_count;$('approve-update-fleet').disabled=!a.groups.some(g=>g.eligible_count);
    updateTotal=a.total;if(updateOffset>=a.total&&updateOffset>0){updateOffset=Math.max(0,Math.floor((a.total-1)/100)*100);updateRequest=null;void refreshUpdateCatalog();return}
    $('update-count').textContent='Позиций: '+a.total+' · групп ОС: '+a.groups.length+(a.indexing?' · в обработке: '+a.indexing:'');
    const rows=$('update-rows');rows.replaceChildren();
    for(const x of a.items){
      const k=updateKey(x),id=JSON.stringify(k),tr=el('tr',id===updateSelected?'selected':'');tr.tabIndex=0;
      tr.addEventListener('click',()=>showUpdate(k));tr.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();void showUpdate(k)}});
      add(tr,add(el('td'),el('div','device-name',x.name),el('small','device-sub',osLabel(x.os)+' · '+x.source)),el('td','value',x.target),el('td','num',x.device_count),add(el('td'),pill(String(x.eligible_devices),x.eligible_devices?'ok':'warning')));tr.dataset.update=id;rows.append(tr);
    }
    $('update-empty').hidden=a.items.length>0;$('update-prev').disabled=updateOffset===0;$('update-next').disabled=updateOffset+100>=a.total;$('update-page').textContent=a.total?String(updateOffset+1)+'–'+Math.min(updateOffset+100,a.total)+' из '+a.total:'0';
  }catch(err){if(err.name!=='AbortError'&&e===epoch){$('update-count').textContent=err.message;error(err)}}finally{if(updateRequest===req)updateRequest=null}
}
async function showUpdate(k){
  updateSelected=JSON.stringify(k);updateDetailRequest?.abort();const req=new AbortController();updateDetailRequest=req;const e=epoch;
  for(const tr of $('update-rows').children)tr.classList.toggle('selected',tr.dataset.update===updateSelected);
  const root=$('update-detail');root.replaceChildren(el('p','muted','Загрузка…'));
  try{
    const a=await api('/updates/detail?'+new URLSearchParams(k),'GET',undefined,req.signal);if(req!==updateDetailRequest||e!==epoch)return;
    const count=a.devices.filter(d=>d.eligible).length;
    root.replaceChildren(add(el('div','card-head'),el('h2','',k.name),pill(k.source)));
    const c=el('div','content');root.append(c);c.append(el('p','muted',osLabel(k.os)+' · '+k.target+' · станций: '+a.devices.length+' · доступно к одобрению: '+count));
    const approve=button('Одобрить на всех подходящих станциях',()=>bulkApprove('/updates/approve','Одобрить '+k.name+' → '+k.target+' для '+osLabel(k.os)+'?',k),'primary');approve.disabled=!count;c.append(approve);
    for(const d of a.devices){const item=row(d.label,(d.installed||'Версия не определена')+' → '+d.target+' · '+time(d.inventory_at),d.eligible?'Доступно':'Только обзор / устарело');c.append(item)}
  }catch(err){if(err.name!=='AbortError'&&e===epoch)root.replaceChildren(el('p','error',err.message))}finally{if(updateDetailRequest===req)updateDetailRequest=null}
}
$('updates-tab').addEventListener('click',()=>setSection('updates'));
$('refresh-updates').addEventListener('click',()=>refreshUpdateCatalog());
$('update-os').addEventListener('change',()=>chooseUpdateOs($('update-os').value));
$('update-search').addEventListener('input',()=>{updateOffset=0;clearUpdateDetail();clearTimeout(updateTimer);updateTimer=setTimeout(()=>refreshUpdateCatalog(),200)});
$('update-prev').addEventListener('click',()=>{updateOffset=Math.max(0,updateOffset-100);void refreshUpdateCatalog()});
$('update-next').addEventListener('click',()=>{updateOffset+=100;void refreshUpdateCatalog()});
$('approve-update-fleet').addEventListener('click',()=>bulkApprove('/updates/approve-all','Одобрить все доступные поддерживаемые обновления на всех станциях?'));
$('approve-update-os').addEventListener('click',()=>{const os=$('update-os').value;if(os)void bulkApprove('/updates/approve-os','Одобрить все доступные обновления для '+osLabel(os)+'?',{os})});
const agentReasonLabels={device_not_approved_linux:'Отозвано / не одобрено / неподдерживаемая ОС',updater_missing:'Нет системного модуля',heartbeat_stale:'Связь с модулем устарела',already_current:'Уже актуальная версия',incompatible:'Несовместимая архитектура, версия или ключ',release_active:'Есть активное / неподтверждённое назначение',patch_active:'Сначала завершите задание обновления ПО',not_published:'Нет опубликованной цели',removal_pending:'Выполняется удаление агента'};
function supervisorLabel(v){return ({configured:'Настроен',legacy:'Старая схема',unknown:'Не определён'})[v]||'Нет данных (старый агент)'}
let agentFleet=null,agentSelection=new Set(),agentRequest=null,agentBusy=false;
function stopAgents(){agentRequest?.abort();agentRequest=null}
function resetAgents(){stopAgents();agentFleet=null;agentSelection.clear();$('agents-rows').replaceChildren();$('agent-release-info').replaceChildren();$('agents-search').value='';$('agents-filter').value='';$('agents-count').textContent='Загрузка…';$('agents-approve').disabled=true}
function filteredAgents(){
  const q=$('agents-search').value.trim().toLowerCase(),f=$('agents-filter').value;
  return (agentFleet?.devices||[]).filter(d=>{
    const w=d.managed_updater,active=['queued','running','installed_pending_restart','manual_review'].includes(d.latest_release?.status);
    if(q&&![d.label,d.os_version,d.agent_version,w?.version].some(v=>String(v||'').toLowerCase().includes(q)))return false;
    return !f||(f==='eligible'?d.eligible:f==='active'?active:f==='attention'?(!d.revoked&&d.approval==='approved'&&(!w?.online||w?.supervisor!=='configured'||['failed','manual_review','expired'].includes(d.latest_release?.status)||d.reboot_required)):f==='online'?w?.online:f==='current'?d.reason==='already_current':true);
  })
}
function fleetManifests(a){return a?.manifests|| (a?.manifest?[a.manifest]:[])}
function fleetTarget(a,d){return d.target_manifest||(!a?.manifests?a?.manifest:null)}
function fleetSignature(a){return fleetManifests(a).map(m=>m.sha256).sort().join(',')}
function selectedTargets(a,ids){
  const wanted=new Set(ids), groups=new Map();
  for(const d of a?.devices||[]){const m=fleetTarget(a,d);if(!wanted.has(d.id)||!d.eligible||!m)continue;
    if(!groups.has(m.sha256))groups.set(m.sha256,{manifest:m,ids:[]});
    groups.get(m.sha256).ids.push(d.id);
  }return [...groups.values()];
}
function updateAgentSelection(){
  $('agents-selected').textContent='Выбрано: '+agentSelection.size;
  $('agents-approve').disabled=!agentSelection.size||!fleetManifests(agentFleet).length||agentBusy;
  $('agents-clear').disabled=!agentSelection.size;$('agents-select').disabled=!filteredAgents().some(d=>d.eligible);
}
function openAgentDevice(d,section){
  setSection(roleSection(devices.find(x=>x.id===d.id)||d),false);selected=d.id;tab=section;stopView();renderedView=null;detail=null;renderDevices();void loadView();
}
function renderAgents(){
  const a=agentFleet;if(!a)return;
  const valid=new Set(a.devices.filter(d=>d.eligible).map(d=>d.id));for(const id of agentSelection)if(!valid.has(id))agentSelection.delete(id);
  const filtered=filteredAgents(),rows=$('agents-rows');rows.replaceChildren();
  $('agents-count').textContent='Устройств: '+a.devices.length+' · доступно к обновлению: '+valid.size+' · системных модулей на связи: '+a.devices.filter(d=>d.managed_updater?.online).length+' · показано: '+filtered.length;
  const info=$('agent-release-info');info.replaceChildren();
  if(fleetManifests(a).length){const versions=disclosure('Доступные версии','agent-versions');for(const m of fleetManifests(a))versions.append(row(m.platform+' · '+m.arch,'',m.version));info.append(versions);}
  else info.append(el('p','muted','Нет опубликованных версий агента. Это не означает, что установленный агент устарел.'));
  if(!a.bootstrap_ready)info.append(el('p','warning','Публичный ключ для первоначального доверия не опубликован.'));
  for(const d of filtered){
    const w=d.managed_updater,r=d.latest_release,e=d.last_error;
    const tr=el('tr'),check=el('input');check.type='checkbox';check.className='check';check.disabled=!d.eligible||agentBusy;check.checked=agentSelection.has(d.id);check.setAttribute('aria-label','Выбрать '+d.label);check.addEventListener('change',()=>{if(check.checked)agentSelection.add(d.id);else agentSelection.delete(d.id);updateAgentSelection()});
    const known=devices.find(x=>x.id===d.id),headless=known?.classification?.automatic?.headless_inventory_only===true;
    const name=add(el('td'),el('b','device-name',d.label),el('small','device-sub',(d.os_version||d.platform)+(headless?' · без GUI':'')),button('Карточка',()=>openAgentDevice(d,'agent')));
    if(d.revoked)name.append(button('Восстановить регистрацию',()=>restoreRegistration(d)));const user=add(el('td'),el('b','',d.agent_version||'—'),el('small','device-sub','Снимок: '+time(d.inventory_at)));
    const system=add(el('td'),w?pill(w.online?'● На связи':'○ Не в сети',w.online?'ok':'warning'):pill('Нет модуля','warning'),el('small','device-sub',w?(w.version+' · '+time(w.last_seen)):'—'));
    if(w&&w.supervisor!=='configured')system.append(el('small','warning',supervisorLabel(w.supervisor)));
    const history=el('td');
    if(r){history.append(pill(r.status==='succeeded'?'Подтверждён':labels[r.status]||r.status,r.status==='succeeded'?'ok':r.status==='failed'?'bad':'warning'),el('small','device-sub',r.version+' · '+time(r.updated_at)),el('small','device-sub',r.message||''));if(['queued','manual_review','installed_pending_restart'].includes(r.status))history.append(button('Закрыть',async()=>{if(confirm('Закрыть назначение '+d.label+'? Это не откатывает бинарник. Убедитесь, что установка не выполняется.'))try{await api('/devices/'+d.id+'/releases/'+r.id+'/cancel','POST');await refreshAgents()}catch(err){error(err)}}));}
    else history.append(el('small','muted','Назначений нет'));
    const diag=add(el('td'),pill(d.eligible?'Можно обновить':agentReasonLabels[d.reason]||'Недоступно',d.eligible?'ok':d.reason==='not_published'?'':'warning'));
    const target=fleetTarget(a,d);if(target)diag.append(el('small','device-sub','Цель: '+target.version+' · '+target.platform+' / '+target.arch));
    if(w&&d.agent_version&&w.version!==d.agent_version)diag.append(el('small','warning','Модуль и инвентаризация: разные версии; проверьте запуск службы и следующий снимок'));
    if(d.reboot_required===true)diag.append(el('small','warning','Требуется перезагрузка'));
    if(d.removal_preflight)drawRemovalStatus(diag,d,true);
    if(e){const history=disclosure('Последняя ошибка','agent-error-'+d.id);history.append(el('small','device-sub',time(e.updated_at)),el('small','device-sub',e.message||labels[e.status]),button('Детали',()=>openAgentDevice(d,e.kind==='agent'?'agent':'jobs')));diag.append(history)}
    add(tr,add(el('td'),check),name,user,system,history,diag);rows.append(tr);
  }
  $('agents-empty').hidden=filtered.length!==0;updateAgentSelection();
}
async function refreshAgents(background=false){
  if(!token||mainSection!=='agents'||(background&&agentRequest))return;
  agentRequest?.abort();const req=new AbortController();agentRequest=req;const e=epoch;
  try{const a=await api('/agents','GET',undefined,req.signal);if(req!==agentRequest||e!==epoch)return;
    if(fleetSignature(agentFleet)!==fleetSignature(a))agentSelection.clear();agentFleet=a;renderAgents();
  }catch(err){if(err.name!=='AbortError'&&e===epoch){$('agents-count').textContent=err.message;error(err)}}finally{if(agentRequest===req)agentRequest=null}
}
async function assignAgents(ids,m,prompt){
  if(agentBusy||!ids.length||!m||!confirm(prompt+' Версия '+m.version+'; станций: '+ids.length+'. Обновление самого агента выполняется без действий сотрудника.'))return;
  agentBusy=true;const e=epoch;updateAgentSelection();
  try{const a=await api('/agents/releases','POST',{sha256:m.sha256,device_ids:ids});if(e!==epoch)return;
    for(const id of ids)agentSelection.delete(id);
    const root=$('bulk-result');root.replaceChildren(el('p','muted','Версия '+a.version+' · назначено: '+a.created+' · пропущено: '+a.skipped));
    for(const d of a.devices)root.append(row(d.label,agentReasonLabels[d.result.reason]||'',d.result.status==='queued'?'Назначено':'Пропущено'));
    $('bulk-dialog').showModal();await refresh();await refreshAgents();
  }catch(err){if(e===epoch)error(err)}finally{agentBusy=false;updateAgentSelection()}
}
$('agents-tab').addEventListener('click',()=>setSection('agents'));
$('refresh-agents').addEventListener('click',()=>refreshAgents());
for(const id of ['agents-search','agents-filter'])$(id).addEventListener('input',renderAgents);
$('agents-select').addEventListener('click',()=>{for(const d of filteredAgents())if(d.eligible)agentSelection.add(d.id);renderAgents()});
$('agents-clear').addEventListener('click',()=>{agentSelection.clear();renderAgents()});
async function assignSelectedTargets(){
  if(agentBusy)return;
  const groups=selectedTargets(agentFleet,[...agentSelection]);if(!groups.length)return;
  const description=groups.map(g=>g.manifest.platform+' / '+g.manifest.arch+' → '+g.manifest.version+': '+g.ids.length).join('\n');
  if(!confirm('Назначить подписанные обновления выбранным агентам?\n'+description+'\nБез действий сотрудника; только сам агент.'))return;
  agentBusy=true;const e=epoch;updateAgentSelection();const root=$('bulk-result');root.replaceChildren();
  try{
    for(const g of groups){
      if(e!==epoch)return;
      try{
        const a=await api('/agents/releases','POST',{sha256:g.manifest.sha256,device_ids:g.ids});if(e!==epoch)return;
        for(const id of g.ids)agentSelection.delete(id);
        root.append(el('p','muted',g.manifest.platform+' / '+g.manifest.arch+' · '+a.version+' · назначено: '+a.created+' · пропущено: '+a.skipped));
        for(const d of a.devices)root.append(row(d.label,agentReasonLabels[d.result.reason]||'',d.result.status==='queued'?'Назначено':'Пропущено'));
      }catch(err){if(e!==epoch)return;root.append(el('p','warning',g.manifest.platform+' / '+g.manifest.arch+': '+err.message));}
    }
    $('bulk-dialog').showModal();await refresh();await refreshAgents();
  }finally{agentBusy=false;updateAgentSelection()}
}
$('agents-approve').addEventListener('click',assignSelectedTargets);
const removalStates={queued:'Ожидает проверки',running:'Проверка выполняется',checked:'Системные компоненты проверены',blocked:'Есть ограничения',cancelled:'Проверка отменена',expired:'Срок проверки истёк',unsupported:'Агент не поддерживает проверку',already_pending:'Проверка уже назначена'};
const removalChecks={protected_install:'Защищённые системные файлы',system_service_present:'Системная headless-служба',updater_timer_present:'Таймер самообновления'};
function removalActive(d){return ['queued','running'].includes(d.removal_preflight?.latest?.status)}
function removalEligible(d){return !d.revoked&&d.approval==='approved'&&d.removal_preflight?.supported===true&&d.removal_preflight.execution_enabled===false&&!removalActive(d)}
function drawRemovalStatus(c,d,compact){
  const info=d.removal_preflight,j=info.latest;
  if(!compact)title(c,'Проверка перед удалением');
  if(j){
    c.append(el('small','device-sub',removalStates[j.status]||'Неизвестный результат'));
    if(!compact&&j.result){
      c.append(row('Режим установки','',({desktop:'Обычный Linux',headless:'Linux headless',unknown:'Не определён'})[j.result.layout]||'—'));
      for(const [key,name] of Object.entries(removalChecks))c.append(row(name,'',j.result[key]===true?'Да':'Нет'));
    }
    if(j.status==='queued'&&!d.revoked)c.append(button('Отменить проверку',async()=>{
      if(!confirm('Отменить диагностику '+d.label+'?'))return;
      try{await api('/devices/'+d.id+'/removal-preflight/'+j.id+'/cancel','POST',{});await refresh();await refreshAgents()}catch(e){error(e)}
    }));
  }
  if(removalEligible(d))c.append(button('Проверить перед удалением',()=>openRemovalPreflight([d])));
  else if(!info.supported&&!compact)c.append(el('p','muted','Проверка пока не поддерживается этим агентом.'));
  if(!compact)c.append(el('p','muted','Это диагностика, а не деинсталляция. Даже успешная проверка не разрешает удаление.'));
  if(d.headless_removal)drawHeadlessRemoval(c,d,compact);
  if(d.managed_removal)drawManagedRemoval(c,d,compact);
}
const headlessRemovalStates={awaiting_local:'Ожидает администратора на сервере',running:'Локальное удаление',manual_review:'Требуется проверить / завершить локально',core_removed:'Системные компоненты удалены по отчёту агента; доступ отозван',cancelled:'Разрешение отменено',expired:'Разрешение истекло'};
function drawHeadlessRemoval(c,d,compact){
  const info=d.headless_removal,j=info.latest;
  if(j)c.append(el('small','device-sub',headlessRemovalStates[j.status]||'Неизвестный статус удаления'));
  if(j?.status==='awaiting_local'){
    if(!compact)c.append(el('p','muted','В SSH-терминале целевого сервера: sudo /usr/local/bin/isec-agent remove-headless. Подтвердите ID устройства. Разрешение действует 24 часа.'));
    c.append(button('Отменить разрешение',async()=>{if(confirm('Отменить разрешение удаления '+d.label+'?'))try{await api('/devices/'+d.id+'/headless-removal/'+j.id+'/cancel','POST',{});await refresh();await refreshAgents()}catch(e){error(e)}}));
  }
  if(!compact&&['running','manual_review'].includes(j?.status))c.append(el('p','muted','При прерывании локальной операции: sudo /etc/isec-update/headless-removal-helper remove-headless. Не переустанавливайте агент до завершения.'));
  if(info.eligible===true&&!d.revoked&&d.removal_preflight?.latest?.result?.layout==='headless'){
    c.append(button('Разрешить удаление headless',async()=>{
      if(!confirm('Разрешить удаление системных компонентов агента '+d.label+'? Потребуется отдельное подтверждение root-администратора на целевом сервере.'))return;
      try{await api('/devices/'+d.id+'/headless-removal','POST',{preflight_id:d.removal_preflight.latest.id,confirmation:'REMOVE_HEADLESS'});await refresh();await refreshAgents()}catch(e){error(e)}
    },'danger'));
  }
}
let removalDialogGeneration=0,removalTargets=[],removalSelection=new Set(),removalBusy=false;
function openRemovalPreflight(list){
  removalDialogGeneration++;removalBusy=false;removalTargets=list.slice();removalSelection.clear();
  const panel=$('removal-preflight-list');panel.replaceChildren();$('removal-preflight-error').textContent='';
  const update=()=>{$('removal-preflight-submit').disabled=removalBusy||!removalSelection.size};
  for(const d of removalTargets){
    const cb=el('input');cb.type='checkbox';cb.disabled=!removalEligible(d);cb.setAttribute('aria-label','Проверить '+d.label);
    // Individual action selects only that explicit device; bulk defaults empty.
    cb.checked=!cb.disabled&&removalTargets.length===1;
    if(cb.checked)removalSelection.add(d.id);
    cb.addEventListener('change',()=>{if(cb.checked){if(removalSelection.size>=500){cb.checked=false;return}removalSelection.add(d.id)}else removalSelection.delete(d.id);update()});
    const note=removalEligible(d)?'Доступна проверка':removalActive(d)?'Проверка уже назначена':'Недоступно';
    panel.append(add(el('div','list-row'),add(el('div'),cb,el('b','',d.label),el('small','',d.platform+' · '+note))));
  }
  if(!removalTargets.length)panel.append(el('p','muted','Нет устройств в текущем списке.'));
  update();$('removal-preflight-dialog').showModal();
}
$('removal-preflight-open').addEventListener('click',()=>openRemovalPreflight(filteredAgents()));
$('removal-preflight-dialog').addEventListener('close',()=>{removalDialogGeneration++;removalTargets=[];removalSelection.clear();removalBusy=false;$('removal-preflight-list').replaceChildren();$('removal-preflight-submit').disabled=true});
$('removal-preflight-submit').addEventListener('click',async()=>{
  if(removalBusy||!removalSelection.size)return;
  const ids=[...removalSelection],targets=removalTargets.slice(),g=removalDialogGeneration,e=epoch;
  if(!confirm('Назначить только диагностику системных компонентов для '+ids.length+' устройств? Удаление не выполняется.'))return;
  removalBusy=true;$('removal-preflight-submit').disabled=true;
  try{
    const a=await api('/agents/removal-preflight','POST',{device_ids:ids});
    if(g!==removalDialogGeneration||e!==epoch)return;
    const panel=$('removal-preflight-list');panel.replaceChildren(el('p','muted','Назначено проверок: '+a.created));
    for(const result of a.results)panel.append(row(targets.find(d=>d.id===result.device_id)?.label||result.device_id,'',removalStates[result.status]||result.status));
    removalSelection.clear();await refresh();await refreshAgents();
  }catch(err){if(g===removalDialogGeneration&&e===epoch)$('removal-preflight-error').textContent=err.message}
  finally{if(g===removalDialogGeneration){removalBusy=false;$('removal-preflight-submit').disabled=!removalSelection.size}}
});
const managedRemovalStates={queued:'Ожидает подключения',running:'Удаление выполняется',manual_review:'Результат не подтверждён — требуется проверка',core_removed:'Основные компоненты удалены; регистрация отозвана',removed:'Удалён',cancelled:'Отменено',expired:'Срок истёк',unsupported:'Модуль удаления не подключён',busy:'Активные задания',already_pending:'Уже назначено'};
function managedRemovalEligible(d){return d.approval==='approved'&&!d.revoked&&d.managed_removal?.eligible===true}
function drawManagedRemoval(c,d,compact){
  const info=d.managed_removal,j=info.latest;
  if(!compact)title(c,'Централизованное удаление');
  if(j)c.append(el('small','device-sub',managedRemovalStates[j.status]||'Неизвестный статус удаления'));
  if(j?.status==='queued'&&!d.revoked)c.append(button('Отменить удаление',async()=>{
    if(!confirm('Отменить ещё не начатое удаление '+d.label+'?'))return;
    try{await api('/devices/'+d.id+'/managed-removal/'+j.id+'/cancel','POST',{});await refresh();await refreshAgents()}catch(e){error(e)}
  }));
  if(managedRemovalEligible(d))c.append(button('Удалить агент',()=>openManagedRemoval([d]),'danger'));
  if(!compact&&!info.supported&&!d.revoked)c.append(el('p','muted','Требуется агент 0.8.32+ и отдельный системный модуль удаления, подключённый штатным установщиком.'));
  if(!compact&&j?.status==='manual_review')c.append(el('p','warning','Не считайте потерю связи удалением. Проверьте локальный журнал модуля и завершите восстановление.'));
}
let managedRemovalGeneration=0,managedRemovalTargets=[],managedRemovalSelection=new Set(),managedRemovalBusy=false;
function updateManagedRemoval(){ $('managed-removal-submit').disabled=managedRemovalBusy||!managedRemovalSelection.size||$('managed-removal-confirm').value!=='REMOVE'}
function openManagedRemoval(list){
  managedRemovalGeneration++;managedRemovalBusy=false;managedRemovalTargets=list.slice();managedRemovalSelection.clear();
  $('managed-removal-confirm').value='';$('managed-removal-error').textContent='';
  const panel=$('managed-removal-list');panel.replaceChildren();
  for(const d of managedRemovalTargets){
    const cb=el('input');cb.type='checkbox';cb.disabled=!managedRemovalEligible(d);cb.setAttribute('aria-label','Удалить '+d.label);
    // Even the individual destructive action starts with an unchecked box.
    cb.checked=false;
    cb.addEventListener('change',()=>{if(cb.checked){if(managedRemovalSelection.size>=500){cb.checked=false;return}managedRemovalSelection.add(d.id)}else managedRemovalSelection.delete(d.id);updateManagedRemoval()});
    panel.append(add(el('div','list-row'),add(el('div'),cb,el('b','',d.label),el('small','',d.platform+' · '+(managedRemovalEligible(d)?'Доступно':managedRemovalStates[d.managed_removal?.latest?.status]||'Недоступно')))));
  }
  if(!list.length)panel.append(el('p','muted','Нет устройств в текущем списке.'));
  updateManagedRemoval();$('managed-removal-dialog').showModal();
}
$('managed-removal-open').addEventListener('click',()=>openManagedRemoval(filteredAgents()));
$('managed-removal-confirm').addEventListener('input',updateManagedRemoval);
$('managed-removal-dialog').addEventListener('close',()=>{managedRemovalGeneration++;managedRemovalTargets=[];managedRemovalSelection.clear();managedRemovalBusy=false;$('managed-removal-confirm').value='';$('managed-removal-list').replaceChildren();updateManagedRemoval()});
$('managed-removal-submit').addEventListener('click',async()=>{
  if(managedRemovalBusy||!managedRemovalSelection.size||$('managed-removal-confirm').value!=='REMOVE')return;
  const ids=[...managedRemovalSelection],targets=managedRemovalTargets.slice(),g=managedRemovalGeneration,e=epoch;
  if(!confirm('Деинсталлировать агенты на '+ids.length+' выбранных устройствах? Установка и регистрация других устройств не затрагиваются.'))return;
  managedRemovalBusy=true;updateManagedRemoval();
  try{
    const a=await api('/agents/managed-removal','POST',{device_ids:ids,confirmation:'REMOVE_MANAGED_AGENTS'});
    if(g!==managedRemovalGeneration||e!==epoch)return;
    const panel=$('managed-removal-list');panel.replaceChildren(el('p','muted','Назначено: '+a.created));
    for(const result of a.results)panel.append(row(targets.find(d=>d.id===result.device_id)?.label||result.device_id,'',managedRemovalStates[result.status]||result.status));
    managedRemovalSelection.clear();$('managed-removal-confirm').value='';await refresh();await refreshAgents();
  }catch(err){if(g===managedRemovalGeneration&&e===epoch)$('managed-removal-error').textContent=err.message}
  finally{if(g===managedRemovalGeneration){managedRemovalBusy=false;updateManagedRemoval()}}
});
const policyLevels=['critical','high','medium','low'];
const policyLabels={ok:'Оценено',pending:'Ожидает проверки',indexing:'Индексация',no_inventory:'Нет снимка',old_inventory:'Устаревший снимок',stale:'Устаревшая база',feed_unavailable:'База недоступна',incomplete_inventory:'Неполная инвентаризация',release_not_covered:'ОС не покрыта',unsupported:'Не поддерживается',disabled:'Предварительная оценка',no_candidates:'Нет новых подходящих исправлений',assigned:'Назначено',blocked:'Задание заблокировано',unassessed:'Не оценено',changed:'Данные изменились'};
let policyCatalog=null,policySelected=null,policyDraft=null,policyMembers=new Set(),policyRequest=null,policySlaRequest=null,policyOffset=0,policyBusy=false;
function stopPolicies(){policyRequest?.abort();policySlaRequest?.abort();policyRequest=null;policySlaRequest=null}
function resetPolicies(){stopPolicies();policyCatalog=null;policySelected=null;policyDraft=null;policyMembers.clear();policyOffset=0;$('policy-groups').replaceChildren();$('policy-sla').replaceChildren();$('policy-details').hidden=true;$('policy-form').hidden=true;$('policy-placeholder').hidden=false;$('policy-heading').textContent='Выберите группу';$('policy-state').replaceChildren()}
function selectedPolicy(){return policyCatalog?.groups.find(g=>g.id===policySelected)}
function policyTotals(g){const values=Object.values(g.sla||{});return {total:values.reduce((n,x)=>n+x.total,0),overdue:values.reduce((n,x)=>n+x.overdue,0),fixable:values.reduce((n,x)=>n+x.fixable,0)}}
function renderPolicyGroups(){
  const p=policyCatalog;if(!p)return;
  $('policy-count').textContent='Групп: '+p.groups.length+' · автоматическая проверка каждые '+p.interval_seconds+' с';
  const root=$('policy-groups');root.replaceChildren();
  for(const g of p.groups){const t=policyTotals(g),b=button(g.name,()=>choosePolicy(g.id),g.id===policySelected?'primary':'ghost');
    const card=add(el('div','policy-group'),add(el('div','card-head'),b,pill(g.enabled?'Автоодобрение':'Предпросмотр',g.enabled?'ok':'warning')),el('p','muted','Станций: '+g.members.length+' · совпадений CVE: '+t.total),pill('Просрочено: '+t.overdue,t.overdue?'bad':'ok'));
    root.append(card);
  }
  if(!p.groups.length)root.append(el('p','empty','Групп пока нет. Создайте тестовую группу.'));
}
function renderPolicySummary(){
  const g=selectedPolicy();if(policyDraft)return;
  $('policy-details').hidden=!g;$('policy-placeholder').hidden=!!g;$('policy-form').hidden=true;
  $('policy-heading').textContent=g?.name||'Выберите группу';$('policy-state').replaceChildren();
  if(!g)return;
  $('policy-state').append(pill(g.enabled?'Включено':'Выключено',g.enabled?'ok':'warning'));
  const root=$('policy-summary'),t=policyTotals(g);root.replaceChildren(el('p','muted','Совпадений CVE на станциях: '+t.total+' · просрочено: '+t.overdue+' · доступно не исключённых исправлений: '+t.fixable));
  const rules=disclosure('Правила SLA и одобрения','policy-rules-'+g.id);const risks=el('div','source-list');for(const level of [...policyLevels,'unknown']){const a=g.sla[level],r=g.rules[level];if(!a)continue;risks.append(pill(level+': '+a.total+' · '+a.overdue+' проср.',a.overdue?'bad':a.total?'warning':'ok'));if(r)rules.append(row(level,r.auto_approve?'Автоматическое одобрение':'Ручное одобрение',r.sla_hours+' ч'));}
  rules.append(el('p','muted','Автоодобрение доступно только для доказанных APT-исправлений Ubuntu.'));root.append(risks,rules,el('small','warning','Неоценённые и старые снимки не подтверждают безопасность.'));
  const rows=$('policy-member-status');rows.replaceChildren();
  for(const m of g.members){const result=m.result||{},j=m.latest_job;
    const body=add(el('div'),el('b','',m.label),el('small','',policyLabels[m.status]||m.status),el('small','','Проверка: '+time(m.last_evaluated)),el('small','',policyLabels[result.status]||result.status||''),el('small','',result.reason||''));
    if(result.candidates!=null)body.append(el('small','','Новых кандидатов: '+result.candidates));
    if(j)body.append(el('small','','Последнее задание: '+(labels[j.status]||j.status)+' · '+time(j.updated_at)),el('small','',j.message||''));
    const side=add(el('div'),pill(m.revoked?'Отозвано':m.status==='ok'?'Оценено':'Не оценено',m.revoked?'bad':m.status==='ok'?'ok':'warning'),button('Задания',()=>openAgentDevice({id:m.device_id},'jobs')));
    rows.append(add(el('div','list-row'),body,side));
  }
  if(!g.members.length)rows.append(el('p','empty','В группе нет устройств.'));
}
async function refreshPolicies(background=false){
  if(!token||mainSection!=='policies'||(background&&policyRequest))return;
  policyRequest?.abort();const req=new AbortController();policyRequest=req;const e=epoch;
  try{const a=await api('/policies','GET',undefined,req.signal);if(req!==policyRequest||e!==epoch)return;
    policyCatalog=a;renderPolicyGroups();renderPolicySummary();
    if(policyDraft?.id&&selectedPolicy()?.revision!==policyDraft.revision)$('policy-form-error').textContent='Группа изменилась в другой сессии. Отмените редактирование и откройте заново.';
    if(!policyDraft&&policySelected&&!background)void refreshPolicySla();
  }catch(err){if(err.name!=='AbortError'&&e===epoch)error(err)}finally{if(policyRequest===req)policyRequest=null}
}
function choosePolicy(id){if(policyDraft&&!confirm('Отменить несохранённые изменения?'))return;policyDraft=null;policySelected=id;policyOffset=0;$('policy-overdue').checked=false;renderPolicyGroups();renderPolicySummary();void refreshPolicySla()}
function renderPolicyDevices(){
  if(!policyDraft||!policyCatalog)return;
  const q=$('policy-device-search').value.trim().toLowerCase(),root=$('policy-device-list');root.replaceChildren();
  for(const d of policyCatalog.devices){
    if(d.revoked||d.approval!=='approved'||(d.classification?.role!=='workstation'&&!policyMembers.has(d.id))||!d.label.toLowerCase().includes(q))continue;
    const check=el('input');check.type='checkbox';check.className='check';check.checked=policyMembers.has(d.id);
    check.disabled=!!d.group_id&&d.group_id!==policyDraft.id;check.addEventListener('change',()=>{if(check.checked)policyMembers.add(d.id);else policyMembers.delete(d.id);$('policy-member-count').textContent='Выбрано станций: '+policyMembers.size});
    const group=policyCatalog.groups.find(g=>g.id===d.group_id);
    root.append(add(el('label','policy-check'),check,el('span','',d.label+' · '+d.platform+(check.disabled?' · '+(group?.name||'другая группа'):''))));
  }
  $('policy-member-count').textContent='Выбрано станций: '+policyMembers.size;
}
function editPolicy(g){
  if(!policyCatalog||policyBusy)return;
  policyDraft={id:g?.id||null,revision:g?.revision||null};policyMembers=new Set((g?.members||[]).filter(m=>!m.revoked).map(m=>m.device_id));
  $('policy-details').hidden=true;$('policy-placeholder').hidden=true;$('policy-form').hidden=false;$('policy-heading').textContent=g?'Настройка · '+g.name:'Новая группа';$('policy-state').replaceChildren();$('policy-form-error').textContent='';
  $('policy-name').value=g?.name||'';$('policy-enabled').checked=!!g?.enabled;$('policy-exclusions').value=(g?.exclusions||[]).join('\n');$('policy-protected').textContent=policyCatalog.protected_patterns.join(', ');$('policy-device-search').value='';
  const rules=$('policy-rules');rules.replaceChildren();for(const level of policyLevels){
    const val=(g?.rules||policyCatalog.default_rules)[level],auto=el('input');auto.type='checkbox';auto.className='check';auto.id='policy-auto-'+level;auto.checked=val.auto_approve;
    const hours=el('input');hours.type='number';hours.min='1';hours.max='8760';hours.required=true;hours.id='policy-hours-'+level;hours.value=val.sla_hours;
    rules.append(add(el('div','policy-rule'),priorityPill(level),add(el('label','policy-check'),auto,el('span','','Автоодобрение')),add(el('label','','SLA, часов'),hours)));
  }
  renderPolicyDevices();
}
async function refreshPolicySla(){
  const g=selectedPolicy();if(!g||policyDraft||mainSection!=='policies')return;policySlaRequest?.abort();const req=new AbortController();policySlaRequest=req;const e=epoch;
  const root=$('policy-sla');root.replaceChildren(el('p','muted','Загрузка…'));
  try{const a=await api('/policies/'+g.id+'/sla?'+new URLSearchParams({offset:policyOffset,overdue:$('policy-overdue').checked}),'GET',undefined,req.signal);
    if(req!==policySlaRequest||epoch!==e||policySelected!==g.id)return;root.replaceChildren();
    for(const f of a.items){const body=add(el('div'),el('b','',f.cve+' · '+f.label),el('small','','Обнаружено: '+time(f.first_seen)+' · срок: '+time(f.deadline)),el('small','',f.excluded?'Исключение политики':f.fixable?'Есть подтверждённое исправление':'Подтверждённого исправления нет'),el('small','',f.assessment!=='ok'?'Последняя оценка неактуальна: '+(policyLabels[f.assessment]||f.assessment):''));
      const side=add(el('div'),priorityPill(f.priority),pill(f.overdue?'Просрочено':f.deadline?'В сроке':'Без SLA',f.overdue?'bad':'warning'),button('CVE',()=>{setSection('cve',false);void showCve(f.cve);void refreshCves()}));root.append(add(el('div','list-row'),body,side));}
    if(!a.items.length)root.append(el('p','empty','Нет совпадений по выбранному фильтру.'));
    $('policy-page').textContent=a.total?String(policyOffset+1)+'–'+Math.min(policyOffset+100,a.total)+' из '+a.total:'0';$('policy-prev').disabled=policyOffset===0;$('policy-next').disabled=policyOffset+100>=a.total;
  }catch(err){if(err.name!=='AbortError'&&e===epoch)root.replaceChildren(el('p','error',err.message))}finally{if(policySlaRequest===req)policySlaRequest=null}
}
$('policy-form').addEventListener('submit',async e=>{
  e.preventDefault();if(!policyDraft||policyBusy)return;
  const rules={};for(const level of policyLevels)rules[level]={auto_approve:$('policy-auto-'+level).checked,sla_hours:Number($('policy-hours-'+level).value)};
  const enabled=$('policy-enabled').checked;
  if((enabled||policyDraft.id)&&!confirm((enabled?'Включить автоматическое назначение подходящих исправлений? ':'Сохранить настройки? ')+'Ожидающие задания старой политики будут закрыты; начатая установка не прерывается. Сотрудник подтверждает установку.'))return;
  const body={...policyDraft,name:$('policy-name').value,enabled,rules,exclusions:$('policy-exclusions').value.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean),device_ids:[...policyMembers]};
  const epochAt=epoch;policyBusy=true;$('policy-save').disabled=true;
  try{const a=await api('/policies','POST',body);if(epochAt!==epoch)return;policySelected=a.id;policyDraft=null;policyOffset=0;await refreshPolicies();if(selectedPolicy())await runPolicy(false)}
  catch(err){if(epochAt===epoch)$('policy-form-error').textContent=err.message}finally{policyBusy=false;$('policy-save').disabled=false}
});
async function runPolicy(confirmRun=true){
  const g=selectedPolicy();if(!g||!token||(confirmRun&&g.enabled&&!confirm('Проверить и назначить доступные исправления по активной политике?')))return;
  $('policy-run').disabled=true;const e=epoch;try{await api('/policies/'+g.id+'/run','POST',{});if(e===epoch)await refreshPolicies()}catch(err){if(e===epoch)error(err)}finally{$('policy-run').disabled=false}
}
$('policies-tab').addEventListener('click',()=>setSection('policies'));
$('policy-refresh').addEventListener('click',()=>refreshPolicies());
$('policy-new').addEventListener('click',()=>{if(policyDraft&&!confirm('Отменить несохранённые изменения?'))return;policySelected=null;editPolicy(null)});
$('policy-edit').addEventListener('click',()=>editPolicy(selectedPolicy()));
$('policy-cancel').addEventListener('click',()=>{policyDraft=null;renderPolicyGroups();renderPolicySummary();void refreshPolicySla()});
$('policy-device-search').addEventListener('input',renderPolicyDevices);
$('policy-run').addEventListener('click',()=>runPolicy());
$('policy-archive').addEventListener('click',async()=>{const g=selectedPolicy();if(!g||!confirm('Архивировать группу? Ожидающие задания политики будут закрыты. История сохранится.'))return;try{await api('/policies/'+g.id+'/archive','POST',{revision:g.revision});policySelected=null;policyOffset=0;await refreshPolicies()}catch(err){error(err)}});
$('policy-overdue').addEventListener('change',()=>{policyOffset=0;void refreshPolicySla()});
$('policy-prev').addEventListener('click',()=>{policyOffset=Math.max(0,policyOffset-100);void refreshPolicySla()});
$('policy-next').addEventListener('click',()=>{policyOffset+=100;void refreshPolicySla()});
setInterval(refresh,20000);

const sourceNames={canonical:'Canonical Ubuntu OSV',debian:'Debian Security Tracker',rhel:'Red Hat CSAF VEX',rpm:'RPM updateinfo · Fedora / Rocky / AlmaLinux',apple:'Apple Security Advisories',kev:'CISA KEV',epss:'FIRST EPSS',exploitdb:'Exploit-DB · метаданные','nvd:modified':'NIST NVD · изменения','nvd:annual':'NIST NVD · история'};
const sourceDescriptions={canonical:'Точные затронутые исходные версии Ubuntu APT и исправления от Canonical.',debian:'Исходные пакеты и версии исправлений Debian 11–13; ручное одобрение по CVE при наличии подтверждённого кандидата APT.',rhel:'Официальный еженедельный снимок VEX Red Hat (RHEL 8–10, компоненты без подтверждённой исправляющей версии). Автоматическая первая загрузка при наличии RHEL или вручную; проверка нового архива раз в сутки.',rpm:'Официальные метаданные security advisories для релизов и архитектур зарегистрированных станций. Fedora updates; Rocky и AlmaLinux BaseOS/AppStream. Совпадения требуют проверки.',apple:'Официальный индекс Apple macOS и Safari. Возможные совпадения по ветке и версии; не доказательство затронутости. Первая загрузка при наличии одобренного Mac или вручную.',kev:'Подтверждённая эксплуатация CVE.',epss:'Ежедневные вероятности эксплуатации CVE.',exploitdb:'Точные связи CVE с публичными записями PoC/эксплойтов. Только метаданные, без кода и исполнения.', 'nvd:modified':'Изменения CVE и оценок CVSS.', 'nvd:annual':'История CVE с 2002 года, по одному годовому архиву за проход.'};
const sourcePhases={idle:'Ожидание',pending:'Ожидание',queued:'В очереди',downloading:'Загружается',importing:'Импортируется',ready:'Готово',error:'Ошибка',disabled:'Отключено'};
let sourceRequest=null,sourceData=null,sourceBusy=false,sourceGeneration=0;
function stopSources(){sourceRequest?.abort();sourceRequest=null;sourceGeneration++}
function resetSources(){stopSources();sourceData=null;$('source-cards').replaceChildren(el('p','muted','Загрузка…'))}
function sourceCard(x){
  const a=x.activity||{},m=x.metadata||{},phase=!x.enabled?'disabled':x.queued?'queued':a.phase||'pending';
  const card=el('div','source-card');
  card.append(add(el('div','card-head'),el('h3','',sourceNames[x.id]||x.id),pill(sourcePhases[phase]||phase,phase==='ready'?'ok':phase==='error'?'bad':'warning')));
  card.append(el('p','muted',x.id==='nvd:annual'?(x.indexed??0)+' / '+x.total+' архивов':(m.records??m.rows??'—')+' записей · '+time(m.checked_at)));
  const detail=disclosure('Подробнее и настройки','source-'+x.id);detail.append(el('p','muted',sourceDescriptions[x.id]||''));
  if(x.id==='nvd:annual'){
    detail.append(row('Загружено лет','Исторические CVE',x.loaded+' / '+x.total));
    detail.append(row('Переиндексировано для сопоставления ПО','Расширенный CPE-индекс',(x.indexed??0)+' / '+x.total));
    if(a.feed)detail.append(row('Последний архив','Текущая операция',a.feed.replace('nvd:','')));
    const years=Object.entries(x.years||{}).sort((a,b)=>b[0].localeCompare(a[0]));
    const count=years.reduce((a,[,m])=>a+(m.records||0),0);
    detail.append(row('Записей в годовых файлах','Без modified',count.toLocaleString('ru-RU')));
    const oldest=years.map(([,v])=>v.checked_at).filter(Boolean).sort((a,b)=>a-b)[0];
    detail.append(row('Последняя проверка старейшего файла','',time(oldest)));
    if(years.length){
      const section=el('details','source-years');section.append(el('summary','','Архивы по годам'));
      for(const [k,v] of years)section.append(row(k.replace('nvd:',''),(v.records||0).toLocaleString('ru-RU')+' записей',time(v.checked_at)));
      detail.append(section);
    }
  }else{
    detail.append(row('Последняя успешная загрузка','',time(m.checked_at)));
    if(m.source_date)detail.append(row('Дата данных','',m.source_date));
    if(m.snapshot){detail.append(row('Снимок поставщика',m.snapshot,time(m.source_at)));detail.append(row('Документов VEX','',m.documents?.toLocaleString('ru-RU')??'—'));}
    detail.append(row('Записей',['canonical','debian','rhel','rpm','apple'].includes(x.id)?'Релиз / пакет / CVE':'CVE',(m.records??m.rows)?.toLocaleString('ru-RU')??'—'));
    if(x.id==='apple')detail.append(row('Бюллетеней Apple','',m.documents?.toLocaleString('ru-RU')??'—'));
    if(x.id==='rpm'&&m.scopes?.length){
      const list=el('details','source-years');
      list.append(el('summary','','Загруженные области'));
      for(const s of m.scopes){
        list.append(row(s.scope,(s.records||0).toLocaleString('ru-RU')+' записей',time(s.checked_at)+(s.fresh?'':' · устарело')));
        if(!s.import_reports?.length)list.append(el('small','muted','Нет статистики импорта для этого снимка.'));
        for(const r of s.import_reports||[]){
          list.append(row(r.repository,'Принято бюллетеней из полученных',r.accepted+' / '+r.updates));
          list.append(el('p','muted','Исключены бюллетени · не связаны с безопасностью: '+r.non_security+
            ' · другой поставщик или статус: '+r.wrong_vendor_or_status+' · без распознанной CVE: '+r.no_supported_cve+
            ' · без подходящих пакетов: '+r.no_eligible_package));
          list.append(el('p','muted','Исключены пакеты · модульные: '+r.modular_packages+
            ' · другая архитектура: '+r.wrong_arch+' · имя, версия или релиз: '+r.invalid_package_or_release));
          if(r.references){
            const refs=r.references;
            list.append(el('p','muted','Ссылки в бюллетенях до отбора пакетов · прямые CVE: '+refs.direct+
              ' · Bugzilla с CVE: '+refs.bugzilla+' · без распознанной CVE: '+refs.unrecognized));
          }else{
            list.append(el('small','muted','Разбивка ссылок появится после нового импорта.'));
          }
          list.append(el('small','muted','Уникальных записей после удаления дублей: '+r.records));
        }
      }
      list.append(el('small','muted','Данные последнего успешного импорта. Доля принятых бюллетеней не измеряет полноту обнаружения CVE.'));
      detail.append(list);
    }
    detail.append(row('Актуальность','',x.fresh===true?'Актуально':x.fresh===false?'Устарело / нет данных':'Нет данных'));
  }
  detail.append(row('Последняя попытка','',time(a.attempt_at)));
  if(a.phase==='downloading'&&a.downloaded!=null)detail.append(el('p','muted',(a.downloaded/1048576).toFixed(1)+(a.total?' / '+(a.total/1048576).toFixed(1):'')+' МБ'));
  if(a.error){card.append(el('small','warning','Ошибка синхронизации · подробности в настройках'));detail.append(el('p','source-error',a.error));}
  else if(x.fresh===false)card.append(el('small','warning','Данные устарели или ещё недоступны'));
  if(!x.enabled)detail.append(el('p','warning','Автоматическая загрузка отключена настройкой службы.'));
  const controls=el('div','actions source-controls');const label=el('label','','Период, ч');
  const input=el('input');input.type='number';input.min=x.min_hours;input.max=x.max_hours;input.step=1;input.value=x.interval_hours;input.dataset.source=x.id;label.append(input);
  const save=button('Сохранить',async()=>{if(!input.checkValidity()||!input.value)return;await sourceAction('/sources/'+encodeURIComponent(x.id)+'/settings',{hours:Number(input.value)})});
  const run=button(x.id==='nvd:annual'?'Проверить следующий год':'Синхронизировать',()=>sourceAction('/sources/'+encodeURIComponent(x.id)+'/refresh',{}),'primary');
  run.disabled=!x.enabled||x.queued||['downloading','importing','queued'].includes(phase);
  controls.append(label,save);detail.append(controls);card.append(add(el('div','actions'),run),detail);return card
}
function drawSources(){const root=$('source-cards');root.replaceChildren(...(sourceData?.items||[]).map(sourceCard))}
async function refreshSources(background=false){
  if(!token||mainSection!=='sources'||sourceRequest||(background&&(sourceBusy||$('source-cards').contains(document.activeElement))))return;
  const req=new AbortController();sourceRequest=req;const e=epoch,g=sourceGeneration;
  try{const a=await api('/sources','GET',undefined,req.signal);if(e!==epoch||g!==sourceGeneration||req!==sourceRequest)return;sourceData=a;drawSources()}
  catch(err){if(err.name!=='AbortError'&&e===epoch&&g===sourceGeneration)error(err)}
  finally{if(sourceRequest===req)sourceRequest=null}
}
async function sourceAction(path,body){
  if(sourceBusy)return;sourceBusy=true;const e=epoch;
  try{await api(path,'POST',body);if(e===epoch){sourceRequest?.abort();sourceRequest=null;await refreshSources()}}
  catch(err){if(e===epoch)error(err)}
  finally{sourceBusy=false}
}
$('sources-tab').addEventListener('click',()=>setSection('sources'));
$('sources-refresh').addEventListener('click',()=>refreshSources());

$('risk-feed-disclosure').addEventListener('toggle',()=>{if($('risk-feed-disclosure').open)void refreshRiskFeeds()});

let mosaicRequest=null,mosaicPayload=null,mosaicError='',mosaicRenderKey='',mosaicFleetTime=null;
const mosaicStates={p1:'P1 · срочно',p2:'P2 · высокий',p3:'P3 · средний',p4:'P4 · низкий',clear:'Нет подтверждённых совпадений',review:'Требуется проверка',partial:'Неполное покрытие',stale:'Устаревшие данные',indexing:'Расчёт',no_inventory:'Нет инвентаризации',unavailable:'Нет оценки',unknown:'Не определён',pending:'Ожидает одобрения',updates:'Есть обновления',no_updates:'Нет предложений',reboot:'Перезагрузка',active:'Активные задания'};
const socScopeControls={role:'soc-scope-role',platform:'mosaic-os',environment:'soc-scope-env',group:'soc-scope-group'};
function scopeFromUi(){return Object.fromEntries(Object.entries(socScopeControls).map(([k,id])=>[k,$(id).value]))}
function scopeQuery(scope){const q=new URLSearchParams(Object.entries(scope).filter(([,v])=>v));return q.size?'?'+q:''}
function sameScope(a,b){return !!a&&['role','platform','environment','group'].every(k=>(a[k]||'')===(b[k]||''))}
function scopeFleet(fleet,scope){
  return fleet.filter(d=>!d.revoked&&(!scope.role||(d.classification?.role||'unknown')===scope.role)&&(!scope.platform||d.platform===scope.platform)&&(!scope.environment||(d.classification?.environment||'')===scope.environment)&&(!scope.group||(scope.group==='none'?!d.policy_group_id:d.policy_group_id===scope.group)));
}
function scopeCoherent(fleet,payload,t){
  if(!payload||!t)return false;
  const approved=fleet.filter(d=>!d.revoked&&d.approval==='approved'),byId=new Map((payload.devices||[]).map(x=>[x.id,x]));
  return byId.size===approved.length&&approved.every(d=>{
    const row=byId.get(d.id);return row?.revision===d.inventory_revision&&row?.inventory_at===d.inventory_at&&(!row.counts||(d.inventory_at&&t-d.inventory_at<=86400));
  });
}
function syncSocScopeOptions(){
  const active=devices.filter(d=>!d.revoked),envs=new Map(),groups=new Map();
  for(const d of active){const env=d.classification?.environment;if(env)envs.set(env,env);if(d.policy_group_id)groups.set(d.policy_group_id,d.policy_group_name||d.policy_group_id)}
  for(const [id,entries,base] of [['soc-scope-env',envs,[['','Все окружения']]],['soc-scope-group',groups,[['','Все группы'],['none','Без группы']]]]){
    const select=$(id),value=select.value,options=[...base,...[...entries].sort((a,b)=>a[1].localeCompare(b[1]))];
    if(value&&!options.some(([k])=>k===value))options.push([value,'Недоступный охват: '+value]);
    const key=JSON.stringify(options);if(select.dataset.options===key)continue;
    select.dataset.options=key;select.replaceChildren(...options.map(([k,label])=>{const o=el('option','',label);o.value=k;return o}));select.value=value;
  }
}
function stopMosaic(){mosaicRequest?.abort();mosaicRequest=null}
function resetMosaic(){stopMosaic();mosaicPayload=null;mosaicError='';mosaicRenderKey='';mosaicFleetTime=null;$('mosaic-kpis').replaceChildren();$('mosaic-groups').replaceChildren();$('soc-distributions').replaceChildren();$('mosaic-status').textContent='Ожидание данных';for(const id of Object.values(socScopeControls))$(id).value='';$('mosaic-priority').value='';$('mosaic-signal').value='';for(const [id,base] of [['soc-scope-env',[['','Все окружения']]],['soc-scope-group',[['','Все группы'],['none','Без группы']]]]){const select=$(id);delete select.dataset.options;select.replaceChildren(...base.map(([k,label])=>{const o=el('option','',label);o.value=k;return o}));}}
function mosaicModel(fleet,payload,mode,os,signal,serverTime){
  const evidence=new Map((payload?.devices||[]).map(x=>[x.id,x]));
  return fleet.filter(d=>!d.revoked&&(!os||d.platform===os)).map(d=>{
    const raw=evidence.get(d.id),match=raw?.revision===d.inventory_revision&&raw?.inventory_at===d.inventory_at;
    const fresh=!!serverTime&&!!d.inventory_at&&serverTime-d.inventory_at<=86400;
    const risk=match&&fresh?raw:null;
    let state=d.approval!=='approved'?'pending':!serverTime?'unavailable':!d.inventory_at?'no_inventory':!fresh?'stale':risk?.state||'indexing';
    if(mode==='updates'&&d.approval==='approved'){
      state=!d.inventory_at?'no_inventory':!serverTime||serverTime-d.inventory_at>86400?'stale':d.reboot_required===true?'reboot':d.active_jobs>0?'active':d.available_count==null?'unknown':d.available_count>0?'updates':'no_updates';
    }
    return {d,risk,state:mosaicStates[state]?state:'unknown'};
  }).filter(x=>!signal||Number(x.risk?.counts?.[signal])>0)
    .sort((a,b)=>roleSection(a.d).localeCompare(roleSection(b.d))||String(a.d.platform).localeCompare(String(b.d.platform))||String(a.d.hostname||a.d.label).localeCompare(String(b.d.hostname||b.d.label))||a.d.id.localeCompare(b.d.id));
}
function mosaicOpen(d,mode){
  setSection(roleSection(d),false);
  tab=mode==='updates'?'updates':'vulnerabilities';
  void select(d.id,false);
}
function renderMosaic(force=false){
  if(mainSection!=='overview')return;
  syncSocScopeOptions();const scope=scopeFromUi();
  const mode=$('mosaic-mode').value||'risk',signal=$('mosaic-signal').value,priority=$('mosaic-priority').value;
  const active=scopeFleet(devices,scope),model=mosaicModel(active,mosaicPayload,mode,'',signal,mosaicFleetTime).filter(x=>!priority||x.risk?.counts?.priority===priority&&x.risk.counts.confirmed>0);
  const groups=aggregateStates(model);
  const key=JSON.stringify([groups,mosaicPayload?.summary,mosaicPayload?.indexed_at,mosaicError,!!mosaicFleetTime,active.length,active.filter(d=>d.approval==='approved').length,aggregateStates(active.filter(d=>d.approval==='approved').map(d=>({d,state:'unknown'}))),active.filter(d=>d.approval==='approved'&&d.online).length,active.filter(d=>d.approval==='approved'&&d.active_jobs>0).length,active.filter(d=>d.approval==='approved'&&d.inventory_at&&mosaicFleetTime-d.inventory_at>86400).length,active.filter(d=>d.approval==='approved'&&!d.inventory_at).length,active.filter(d=>d.approval==='approved'&&d.inventory_at&&mosaicFleetTime-d.inventory_at<=86400&&d.available_count!=null).length,active.filter(d=>d.approval==='approved'&&d.inventory_at&&mosaicFleetTime-d.inventory_at<=86400&&d.available_count>0).length,scope,mode,priority,signal,scopeCoherent(active,mosaicPayload,mosaicFleetTime)]);
  renderSocPriorities(active,mosaicPayload,mosaicFleetTime);
  renderSocApplications(active,mosaicPayload,mosaicFleetTime);
  if(!force&&key===mosaicRenderKey)return;
  mosaicRenderKey=key;
  const approved=active.filter(d=>d.approval==='approved'),summary=mosaicPayload?.summary;
  const coherent=!!summary&&!mosaicError&&sameScope(mosaicPayload.scope,scope)&&scopeCoherent(active,mosaicPayload,mosaicFleetTime);
  const known=coherent&&summary.evaluated_devices>0, fleetKnown=!!mosaicFleetTime;
  const fresh=approved.filter(d=>d.inventory_at&&fleetKnown&&mosaicFleetTime-d.inventory_at<=86400);
  const stale=approved.filter(d=>d.inventory_at&&fleetKnown&&mosaicFleetTime-d.inventory_at>86400).length;
  const updateKnown=fresh.filter(d=>d.available_count!=null);
  const updateDevices=updateKnown.filter(d=>d.available_count>0).length;
  const kpi=(name,value,sub)=>add(el('div','soc-kpi'),el('span','',name),el('strong','',value),el('small','',sub));
  $('mosaic-kpis').replaceChildren(
    kpi('Управляемые устройства',fleetKnown?approved.length:'—',fleetKnown?active.length-approved.length+' ожидают одобрения':'Нет актуального списка'),
    kpi('На связи',fleetKnown?approved.filter(d=>d.online).length:'—',fleetKnown?approved.filter(d=>!d.online).length+' офлайн':'Нет связи с сервером'),
    kpi('Затронутые устройства',known?summary.affected_devices:'—',coherent?'Оценено '+summary.evaluated_devices+' / '+approved.length:'Ожидается актуальная оценка'),
    kpi('Уникальные CVE',known?summary.unique_confirmed_cves:'—',known?summary.confirmed_pairs+' пар устройство–CVE':'Нет текущей оценки'),
    kpi('Устаревшие снимки',fleetKnown?stale:'—',fleetKnown?approved.filter(d=>!d.inventory_at).length+' без инвентаризации':'Нет актуального списка'),
    kpi('Есть обновления',updateKnown.length?updateDevices:'—','Из '+updateKnown.length+' с актуальным числом предложений'),
    kpi('Устройства с заданиями',fleetKnown?approved.filter(d=>d.active_jobs>0).length:'—','Сканирования и обновления'),
    kpi('Неполные данные',coherent?summary.incomplete_devices:'—',coherent?summary.partial_devices+' с неполным покрытием':'Включая отсутствующие оценки')
  );
  renderSocDistributions(approved,coherent?summary:null,fleetKnown);
  $('mosaic-status').textContent=mosaicError?'Ошибка получения оценки: '+mosaicError:mosaicPayload?'Индекс: '+time(mosaicPayload.indexed_at):'Ожидание оценки…';
  renderAggregateStates(groups,mode,!!mosaicFleetTime);
}
function aggregateStates(model){
  const groups=new Map();
  for(const item of model){
    const role=roleSection(item.d),platform=['linux','macos'].includes(item.d.platform)?item.d.platform:'other',key=role+'/'+platform;
    if(!groups.has(key))groups.set(key,{role,platform,total:0,counts:{}});
    const group=groups.get(key);group.total++;group.counts[item.state]=(group.counts[item.state]||0)+1;
  }
  return [...groups.values()].sort((a,b)=>a.role.localeCompare(b.role)||a.platform.localeCompare(b.platform));
}
function renderAggregateStates(groups,mode,fleetKnown){
  const root=$('mosaic-groups');root.replaceChildren();
  const states=mode==='updates'?['updates','no_updates','active','reboot','stale','no_inventory','unknown','pending']:['p1','p2','p3','p4','review','partial','clear','stale','indexing','no_inventory','unavailable','unknown','pending'];
  const total=groups.reduce((n,g)=>n+g.total,0);
  $('mosaic-page').textContent=fleetKnown?total+' устройств в распределении':'Нет актуального списка устройств';
  if(!fleetKnown||!groups.length){root.append(el('p','muted',fleetKnown?'Нет устройств в выбранном охвате.':'Данные недоступны.'));return}
  for(const g of groups){
    const role=({ws:'Рабочие станции',servers:'Серверы',unknown:'Без роли'})[g.role],platform=({linux:'Linux',macos:'macOS',other:'Другие ОС'})[g.platform];
    const head=add(el('div','soc-aggregate-head'),el('strong','',role+' / '+platform),el('span','num',g.total+' устройств'),button('Список устройств',()=>setSection(g.role),'ghost'));
    const track=el('div','soc-spectrum'),legend=el('div','soc-aggregate-legend');
    for(const state of states){
      const n=g.counts[state]||0;if(!n)continue;
      const segment=el('span','soc-spectrum-segment soc-'+state);segment.style.flexGrow=String(n);segment.title=mosaicStates[state]+': '+n;segment.setAttribute('aria-hidden','true');track.append(segment);
      const label=add(el('span','soc-legend-item'),el('i','soc-swatch soc-'+state),el('span','',mosaicStates[state]+': '+n));legend.append(label);
    }
    root.append(add(el('section','soc-aggregate-group'),head,track,legend));
  }
}

async function refreshMosaic(background=false){
  if(!token||mainSection!=='overview'||(background&&mosaicRequest))return;
  stopMosaic();const req=new AbortController();mosaicRequest=req;const e=epoch;
  if(!mosaicPayload)renderMosaic();
  try{
    const scope=scopeFromUi();const data=await api('/dashboard'+scopeQuery(scope),'GET',undefined,req.signal);
    if(!sameScope(data.scope,scope)||!sameScope(scope,scopeFromUi()))return;
    if(mosaicRequest!==req||e!==epoch||mainSection!=='overview')return;
    mosaicPayload=data;mosaicError='';renderMosaic();
  }catch(err){
    if(mosaicRequest!==req||e!==epoch||err.name==='AbortError')return;
    mosaicPayload=null;mosaicError=err.message;renderMosaic();
  }finally{if(mosaicRequest===req)mosaicRequest=null}
}
for(const id of ['mosaic-mode','mosaic-priority','mosaic-signal'])$(id).addEventListener('change',()=>{renderMosaic(true)});
function changeSocScope(){
  stopMosaic();stopSocAnalytics();mosaicPayload=null;mosaicError='';mosaicRenderKey='';socAnalyticsAt=0;
  $('soc-sla').replaceChildren();$('soc-sla-top').replaceChildren();$('soc-sla-status').textContent='Ожидание оценки выбранного охвата';
  renderMosaic(true);void refreshMosaic();void refreshSocAnalytics();
}
for(const id of Object.values(socScopeControls))$(id).addEventListener('change',changeSocScope);
$('soc-scope-reset').addEventListener('click',()=>{for(const id of Object.values(socScopeControls))$(id).value='';$('mosaic-priority').value='';$('mosaic-signal').value='';changeSocScope()});
function renderSocDistributions(approved,summary,fleetKnown){
  const grid=el('div','soc-distribution-grid');
  function block(title,rows,total,known){
    const panel=el('section','soc-distribution-block');panel.append(el('h4','',title));
    for(const [label,n,kind] of rows){
      const bar=el('div','soc-distribution-track');const fill=el('div','soc-distribution-fill '+kind);fill.style.width=(known&&total>0?Math.min(100,n/total*100):0)+'%';bar.append(fill);
      panel.append(add(el('div','soc-distribution-row'),el('span','',label),bar,el('strong','num',known?n:'—')));
    }grid.append(panel)
  }
  block('Роли · устройств',[['Рабочие станции',approved.filter(d=>d.classification?.role==='workstation').length,'soc-dist-neutral'],['Серверы',approved.filter(d=>d.classification?.role==='server').length,'soc-dist-neutral'],['Без роли',approved.filter(d=>!['workstation','server'].includes(d.classification?.role)).length,'soc-dist-unknown']],approved.length,fleetKnown);
  block('ОС · устройств',[['Linux',approved.filter(d=>d.platform==='linux').length,'soc-dist-neutral'],['macOS',approved.filter(d=>d.platform==='macos').length,'soc-dist-neutral'],['Другие',approved.filter(d=>!['linux','macos'].includes(d.platform)).length,'soc-dist-unknown']],approved.length,fleetKnown);
  const levels=summary?.severity_pairs;
  block('Критичность · подтверждённые пары',[['Critical',levels?.critical,'soc-dist-critical'],['High',levels?.high,'soc-dist-high'],['Medium',levels?.medium,'soc-dist-medium'],['Low',levels?.low,'soc-dist-low'],['Не определена',levels?.unknown,'soc-dist-unknown']],summary?.confirmed_pairs||0,!!levels);
  const root=$('soc-distributions');root.replaceChildren(grid,el('p','muted',summary?'Оценено '+summary.evaluated_devices+' из '+approved.length+' устройств · потенциальные пары: '+(summary.review_pairs??'—'):'Нет текущей оценки для выбранного охвата. Критичность — максимальная подтверждённая важность пары, не P1–P4.'));
}



const socActions={
'device.enroll':'Регистрация устройства','device.auto_enroll':'Автоматическая регистрация','device.approve':'Регистрация одобрена','device.revoke':'Регистрация отозвана','device.revoke_compromised':'Скомпрометированный токен заблокирован','device.restore':'Регистрация восстановлена','device.hostname.changed':'Имя устройства изменено','device.role.change':'Роль изменена','device.role.detected':'Роль определена',
'dashboard.offline':'Потеря связи','dashboard.online':'Связь восстановлена','dashboard.reboot_required':'Требуется перезагрузка','dashboard.reboot_cleared':'Признак перезагрузки снят','dashboard.cve.observed':'Впервые обнаружены подтверждённые CVE','dashboard.policy.no_longer_matched':'CVE перестали совпадать в текущей политике',
'job.create':'Задание создано','job.result':'Результат сканирования','job.cancel':'Задание отменено','patch.approve':'Обновление одобрено','patch.extend':'Поручение расширено','patch.defer':'Ответ сотрудника','patch.claim':'Установка начата','patch.result':'Результат обновления','patch.cancel':'Обновление отменено','patch.apple.verified':'Обновление Apple подтверждено','patch.store.verified':'Версия App Store проверена',
'release.approve':'Обновление агента назначено','release.report':'Результат обновления агента','release.verified':'Версия агента подтверждена','release.version_mismatch':'Несовпадение версии агента','release.cancel':'Обновление агента отменено',
'managed.remove.queue':'Удаление агента назначено','managed.remove.claim':'Удаление начато','managed.remove.cancel':'Удаление отменено','managed.remove.review':'Удаление требует проверки','managed.remove.core_report':'Основные компоненты удалены','managed.remove.cleanup_report':'Удаление подтверждено'
};
const socStatuses={scanned:'Сканирование завершено',completed:'Команда завершена',declined:'Отказ',defer:'Отложено',later:'Отложено',refuse:'Отказ',deferred:'Отложено',ignored:'Без ответа'};
let socEventRequest=null,socEventPaused=false,socEventBefore=null,socEventNext=null,socEventKey='',socPriorityKey='';
function stopSocEvents(){socEventRequest?.abort();socEventRequest=null}
function resetSocEvents(){stopSocEvents();socEventPaused=false;socEventBefore=null;socEventNext=null;socEventKey='';socPriorityKey='';$('soc-events').replaceChildren();$('soc-event-status').textContent='Ожидание событий';$('soc-event-category').value='';$('soc-event-pause').textContent='Пауза';$('soc-event-pause').setAttribute('aria-pressed','false');$('soc-event-more').disabled=true;$('soc-priorities').replaceChildren();$('soc-top-devices').replaceChildren()}
function socRanked(fleet,payload,t){
  if(!payload||!t)return [];
  return mosaicModel(fleet,payload,'risk','','',t).filter(x=>x.d.approval==='approved'&&x.risk?.counts&&x.d.inventory_at&&t-x.d.inventory_at<=86400)
    .sort((a,b)=>(['p1','p2','p3','p4','unknown'].indexOf(a.state)+5)%5-(['p1','p2','p3','p4','unknown'].indexOf(b.state)+5)%5||Number(b.risk.counts.kev)-Number(a.risk.counts.kev)||Number(b.risk.counts.confirmed)-Number(a.risk.counts.confirmed));
}
function renderSocPriorities(fleet,payload,t){
  const ranked=socRanked(fleet,payload,t),root=$('soc-priorities'),top=$('soc-top-devices');
  const specs=[['P1','p1',x=>x.state==='p1'],['P2','p2',x=>x.state==='p2'],['KEV','p1',x=>x.risk.counts.kev>0],['Эксплойт + EPSS','p2',x=>x.risk.counts.exploit_epss>0]];
  const valid=scopeCoherent(fleet,payload,t)&&ranked.length>0;
  const key=JSON.stringify([!!valid,ranked.map(x=>[x.d.id,x.d.hostname,x.d.label,x.state,x.risk.counts])]);
  if(key===socPriorityKey)return;socPriorityKey=key;
  const grid=el('div','soc-priority-grid');
  for(const [name,kind,predicate] of specs){const block=el('div','soc-cell soc-'+kind);block.append(el('strong','',valid?ranked.filter(predicate).length:'—'),el('small','',name+' · устройств'));grid.append(block)}
  root.replaceChildren(grid);
  const high=valid?ranked.filter(x=>['p1','p2'].includes(x.state)).slice(0,8):[];
  top.replaceChildren(...high.map(x=>add(el('div','soc-top-row'),button(x.d.hostname||x.d.label,()=>mosaicOpen(x.d,'risk')),el('span','',x.state.toUpperCase()+' · '+x.risk.counts.confirmed+' CVE'))));
  if(!high.length)top.append(el('p','muted',valid?'Нет устройств P1/P2 в текущей оценке':'Оценка недоступна или обновляется'));
}
function socEventTarget(event){
  const d=devices.find(x=>x.id===event.device_id);
  if(!d)return null;
  const section=event.category==='risk'?'vulnerabilities':event.category==='updates'?'jobs':event.category==='agent'?'agent':'inventory';
  return {d,section};
}
function renderSocEvents(data){
  const rows=data.events||[],key=JSON.stringify([rows,data.next_before,socEventBefore]);
  socEventNext=data.next_before??null;
  $('soc-event-more').disabled=socEventNext===null;
  if(key===socEventKey)return;
  socEventKey=key;
  const root=$('soc-events');root.className='soc-event-list';root.replaceChildren();
  for(const ev of rows){
    const t=el('time','',time(ev.ts)),body=el('div'),status=labels[ev.data?.status]||socStatuses[ev.data?.status]||'';
    body.append(el('strong','',socActions[ev.action]||'Событие'),el('small','',ev.label||ev.device_id));
    if(status)body.append(el('small','',status));
    if(['dashboard.cve.observed','dashboard.policy.no_longer_matched'].includes(ev.action))body.append(el('small','',String(ev.data?.count??'—')+' CVE'+(ev.data?.examples?.length?' · '+ev.data.examples.join(', '):'')));
    const target=socEventTarget(ev);
    if(target)body.append(button('Открыть устройство',()=>{setSection(roleSection(target.d),false);tab=target.section;void select(target.d.id,false)}));
    root.append(add(el('article','soc-event'),t,body));
  }
  if(!rows.length)root.append(el('p','muted','Нет зарегистрированных событий в выбранном охвате.'));
}
async function refreshSocEvents(background=false){
  if(!token||mainSection!=='overview'||(background&&(socEventPaused||socEventBefore!==null||socEventRequest)))return;
  stopSocEvents();const req=new AbortController(),e=epoch;socEventRequest=req;
  const q=new URLSearchParams({category:$('soc-event-category').value,limit:'30'});
  if(socEventBefore!==null)q.set('before',String(socEventBefore));
  try{
    const data=await api('/dashboard/events?'+q,'GET',undefined,req.signal);
    if(req!==socEventRequest||e!==epoch||mainSection!=='overview')return;
    renderSocEvents(data);
    $('soc-event-status').textContent=(socEventPaused?'Пауза · ':socEventBefore!==null?'История · ':'Обновлено · ')+time(data.server_time);
  }catch(err){if(req===socEventRequest&&e===epoch&&err.name!=='AbortError')$('soc-event-status').textContent='Не удалось получить события: '+err.message}
  finally{if(req===socEventRequest)socEventRequest=null}
}
$('soc-event-category').addEventListener('change',()=>{socEventBefore=null;socEventNext=null;$('soc-event-more').disabled=true;socEventKey='';$('soc-events').replaceChildren();void refreshSocEvents()});
$('soc-event-pause').addEventListener('click',()=>{socEventPaused=!socEventPaused;$('soc-event-pause').textContent=socEventPaused?'Продолжить':'Пауза';$('soc-event-pause').setAttribute('aria-pressed',String(socEventPaused));if(socEventPaused){stopSocEvents();$('soc-event-status').textContent='Пауза'}else void refreshSocEvents()});
$('soc-event-more').addEventListener('click',()=>{if(socEventNext!==null){socEventBefore=socEventNext;socEventNext=null;$('soc-event-more').disabled=true;void refreshSocEvents()}});
$('soc-event-latest').addEventListener('click',()=>{socEventBefore=null;socEventNext=null;$('soc-event-more').disabled=true;void refreshSocEvents()});

let socAnalyticsRequest=null,socAnalyticsAt=0,socAppKey='';
function stopSocAnalytics(){socAnalyticsRequest?.abort();socAnalyticsRequest=null}
function resetSocAnalytics(){stopSocAnalytics();socAnalyticsAt=0;socAppKey='';for(const id of ['soc-sla','soc-sla-top','soc-apps','soc-sources'])$(id).replaceChildren();$('soc-sla-status').textContent='Оценка недоступна';$('soc-source-status').textContent='Статусы недоступны';$('soc-app-status').textContent='Оценка недоступна'}
function socApplications(fleet,payload,t){
  if(!payload?.applications||!scopeCoherent(fleet,payload,t))return null;
  return payload.applications;
}
function renderSocApplications(fleet,payload,t){
  const data=socApplications(fleet,payload,t),key=JSON.stringify([data,payload?.summary?.evaluated_devices,payload?.summary?.approved_devices]);
  if(key===socAppKey)return;socAppKey=key;
  const root=$('soc-apps');root.replaceChildren();
  $('soc-app-status').textContent=data?'Компонентов: '+data.total_components+' · топ 12 · оценено '+(payload?.summary?.evaluated_devices??'—')+' / '+(payload?.summary?.approved_devices??'—'):'Оценка обновляется или недоступна';
  if(!data)return;
  if(!data.items.length){root.append(el('p','muted','Нет совпадений в текущей оценке.'));return}
  const table=el('table','soc-app-table'),head=el('thead'),tr=el('tr'),body=el('tbody');
  for(const label of ['Компонент','Подтв. устройства / пары','Потенц. устройства / пары'])tr.append(el('th','',label));
  head.append(tr);table.append(head,body);
  for(const a of data.items){
    const row=el('tr'),name=add(el('td'),el('strong','',a.name),el('small','',a.vendor||'Источник не указан'));
    if(a.confirmed_pairs)name.append(priorityPill(a.priority));
    row.append(name,el('td','num',a.confirmed_devices+' / '+a.confirmed_pairs),el('td','num',a.review_devices+' / '+a.review_pairs));body.append(row);
  }
  root.append(table,el('p','muted','Пары считаются отдельно для каждого компонента; суммы не равны числу уникальных CVE.'));
}
function renderSocSla(data){
  const root=$('soc-sla'),top=$('soc-sla-top');root.replaceChildren();top.replaceChildren();
  const grid=el('div','soc-sla-kpis');
  for(const [label,n,kind] of [['Просрочено · пары',data.overdue_pairs,'p1'],['В сроке · пары',Math.max(0,data.open_pairs-data.overdue_pairs-data.no_deadline_pairs),'clear'],['Без срока · пары',data.no_deadline_pairs,'unknown']]){
    const cell=el('div','soc-cell soc-'+kind);cell.append(el('strong','',data.evaluated_members?n:'—'),el('small','',label));grid.append(cell)
  }
  root.append(grid);
  $('soc-sla-status').textContent='В политиках: '+data.policy_members+' / '+data.approved_devices+' · оценено: '+data.evaluated_members+' · без актуальной оценки: '+data.unassessed_members+' · '+time(data.server_time);
  if(data.historical_unassessed_pairs)root.append(el('p','warning','Последние известные пары без актуальной оценки: '+data.historical_unassessed_pairs));
  root.append(el('p','muted','Сроки настроенных групп; автоматическое одобрение не требуется. Не охватывает устройства вне действующей оценки политик.'));
  for(const row of data.top_overdue||[]){
    const d=devices.find(x=>x.id===row.device_id&&!x.revoked);
    const block=el('div','soc-top-row');
    block.append(d?button(d.hostname||d.label,()=>mosaicOpen(d,'risk')):el('strong','',row.label),add(el('div'),el('strong','',row.overdue_pairs+' пар'),el('small','muted',row.group+' · '+time(row.oldest_deadline))));
    top.append(block);
  }
  if(!data.top_overdue?.length)top.append(el('p','muted',data.evaluated_members?'Нет просроченных записей в текущей оценке':'Нет актуальных оценок SLA'));
}
function socSourceState(x){
  const a=x.activity||{},m=x.metadata||{};
  if(!x.enabled)return {label:'Отключена синхронизация',kind:'unknown'};
  if(a.phase==='error')return {label:'Ошибка синхронизации',kind:'p1'};
  if(x.queued||['queued','downloading','importing'].includes(a.phase))return {label:sourcePhases[x.queued?'queued':a.phase]||'Синхронизация',kind:'active'};
  if(x.id==='nvd:annual'){
    return x.total>0&&x.loaded===x.total&&x.indexed===x.total?{label:'Архивы загружены и индексированы',kind:'clear'}:{label:'Неполное покрытие архивов',kind:'partial'};
  }
  if(x.fresh===true)return {label:'Актуально',kind:'clear'};
  if(m.checked_at)return {label:'Устарело',kind:'stale'};
  return {label:'Нет подтверждённой загрузки',kind:'unknown'};
}
function renderSocSources(data){
  const root=$('soc-sources'),grid=el('div','soc-source-grid');
  for(const x of data.items||[]){
    const st=socSourceState(x),m=x.metadata||{};
    const note=x.id==='nvd:annual'?(x.loaded??0)+' / '+(x.total??'—')+' загружено · '+(x.indexed??0)+' индексировано':time(m.checked_at)+(m.source_date?' · дата данных '+m.source_date:'');
    grid.append(add(el('div','soc-source-row'),add(el('div'),el('strong','',sourceNames[x.id]||x.id),el('small','',note)),pill(st.label,st.kind==='p1'?'bad':st.kind==='clear'?'ok':'warning')));
  }
  root.replaceChildren(grid);$('soc-source-status').textContent='Проверено: '+time(data.server_time)+' · подробности и настройки в разделе «Источники данных»';
}
async function refreshSocAnalytics(background=false){
  if(!token||mainSection!=='overview'||socAnalyticsRequest||(background&&Date.now()-socAnalyticsAt<60000))return;
  const req=new AbortController(),e=epoch;socAnalyticsRequest=req;
  const valid=()=>req===socAnalyticsRequest&&e===epoch&&mainSection==='overview';
  const scope=scopeFromUi();const requests=[['/dashboard/sla'+scopeQuery(scope),data=>{if(sameScope(data.scope,scope)&&sameScope(scope,scopeFromUi()))renderSocSla(data)},'soc-sla-status',['soc-sla','soc-sla-top']],['/sources',renderSocSources,'soc-source-status',['soc-sources']]];
  try{
    await Promise.all(requests.map(async ([path,render,status,clear])=>{
      try{const data=await api(path,'GET',undefined,req.signal);if(valid())render(data)}
      catch(err){if(valid()&&err.name!=='AbortError'){for(const id of clear)$(id).replaceChildren();$(status).textContent='Данные недоступны: '+err.message}}
    }));
    if(valid())socAnalyticsAt=Date.now();
  }finally{if(req===socAnalyticsRequest)socAnalyticsRequest=null}
}
$('soc-policy-link').addEventListener('click',()=>setSection('policies'));
$('soc-source-link').addEventListener('click',()=>setSection('sources'));

let socHistoryRequest=null,socHistoryAt=0,socHistoryKey='';
// The pulse and the detailed history have independent periods. Insert the
// second allow-listed control without changing the stable server template.
const historyDetailPeriod=el('select');historyDetailPeriod.id='soc-history-detail-period';
for(const [value,label] of [['24h','24 часа'],['7d','7 дней'],['30d','30 дней'],['90d','90 дней']]){const option=el('option','',label);option.value=value;historyDetailPeriod.append(option)}
historyDetailPeriod.value='7d';
const historyPeriodLabel=el('label','widget-setting-label','Период ');historyPeriodLabel.append(historyDetailPeriod);
$('soc-history').closest('.soc-panel')?.querySelector('.soc-controls')?.replaceChildren(historyPeriodLabel);
function stopSocHistory(){socHistoryRequest?.abort();socHistoryRequest=null}
function resetSocHistory(){stopSocHistory();socHistoryAt=0;socHistoryKey='';$('soc-history').replaceChildren();$('soc-history-status').textContent='История недоступна';resetPulse('История недоступна')}
function historyNumber(v){return typeof v==='number'&&Number.isFinite(v)&&v>=0?v:null}
function historySla(r){
  const s=r.sla;
  if(!s||!(s.evaluated_members>0))return null;
  const total=historyNumber(s.open_pairs),unknown=historyNumber(s.no_deadline_pairs),overdue=historyNumber(s.overdue_pairs);
  if(total===null||unknown===null||overdue===null||total<=unknown||overdue>total-unknown)return null;
  return Math.round((total-unknown-overdue)/(total-unknown)*1000)/10;
}
function historyReports(r){
  const good=historyNumber(r.events?.successful_reports),bad=historyNumber(r.events?.failed_reports);
  return good!==null&&bad!==null&&good+bad>0?Math.round(good/(good+bad)*1000)/10:null;
}
function historySeries(rows){
  const field=(group,name)=>r=>historyNumber(r[group]?.[name]);
  return [
    {title:'Подтверждённая экспозиция',note:'Пары устройство–CVE и уникальные CVE; изменение охвата влияет на динамику.',series:[['Пары устройство–CVE',field('risk','confirmed_pairs')],['Уникальные CVE',field('risk','unique_confirmed_cves')]]},
    {title:'Охват оценки',note:'Оценённые устройства, неполное покрытие и отсутствие текущих данных.',series:[['Оценено',field('risk','evaluated_devices')],['Неполное покрытие',field('risk','partial_devices')],['Без оценки',field('risk','unassessed_devices')]]},
    {title:'Обнаружение и прекращение совпадений',note:'Новые пары по первому наблюдению; прекращение совпадений только в текущих политиках Ubuntu APT.',series:[['Впервые обнаружено',field('events','first_observed_pairs')],['Не совпадают в политике',field('events','policy_no_longer_matched_pairs')]],events:true},
    {title:'Результаты обновлений',note:'События отчётов, не количество уникальных заданий.',series:[['Успешно',field('events','successful_reports')],['Ошибка',field('events','failed_reports')],['Проверка',field('events','review_reports')],['Перезагрузка',field('events','reboot_reports')],['Прочие',field('events','other_reports')]],events:true},
    {title:'Успешность завершённых отчётов, %',note:'Успешные / (успешные + ошибки); проверки, ожидания перезагрузки и прочие отдельно.',series:[['Успешность',historyReports]],percent:true},
    {title:'Соблюдение SLA, %',note:'Только текущие пары с заданным сроком. Без оценённых пар с дедлайном — нет значения.',series:[['В пределах срока',historySla]],percent:true}
  ].map(c=>({...c,series:c.series.map(([label,fn])=>({label,values:rows.map(fn)}))}));
}
function historyLabel(ts,step){
  const d=new Date(ts*1000),iso=d.toISOString();
  return step===3600?iso.slice(5,10)+' '+iso.slice(11,16):iso.slice(5,10);
}
function historySvg(tag,attrs={},text){
  const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
  for(const [k,v] of Object.entries(attrs))node.setAttribute(k,String(v));
  if(text!==undefined)node.textContent=String(text);return node;
}
function historySegments(values){
  const out=[];let current=[];
  values.forEach((v,i)=>{if(v===null){if(current.length)out.push(current);current=[]}else current.push([i,v])});
  if(current.length)out.push(current);return out;
}
// The pulse uses the same bounded historical response as the detailed charts.
// All lines are split at missing observations, including pre-severity snapshots.
const pulseLevels=[['critical','Critical'],['high','High'],['medium','Medium'],['low','Low'],['unknown','Не определена']];
function pulseModel(rows,mode){
  const total=r=>historyNumber(r.risk?.confirmed_pairs);
  function severity(r){
    const values=pulseLevels.map(([key])=>historyNumber(r.risk?.severity_pairs?.[key]));
    return values.every(v=>v!==null)&&total(r)!==null&&values.reduce((a,b)=>a+b,0)===total(r)?values:null;
  }
  const last=[...rows].reverse().find(r=>r.observed_at!=null),first=rows.find(r=>r.observed_at!=null&&total(r)!==null);
  const lastTotal=last?total(last):null;
  const delta=lastTotal!==null&&first&&first.observed_at!==last.observed_at?lastTotal-total(first):null;
  const series=mode==='severity'?pulseLevels.map(([key,label],i)=>({key,label,values:rows.map(r=>severity(r)?.[i]??null)})):[{key:'total',label:'Подтверждённые пары',values:rows.map(total)}];
  return {last,first,lastTotal,delta,series,severity:rows.map(severity)};
}
let pulseData=null,pulseRenderKey='';
function resetPulse(message){
  pulseData=null;pulseRenderKey='';
  $('pulse-total').textContent='—';$('pulse-delta').textContent='Нет наблюдений';$('pulse-coverage').textContent=message;
  $('pulse-chart').replaceChildren(el('p','muted pulse-empty',message));$('pulse-table').replaceChildren();
}
function renderPulse(data){
  pulseData=data;
  const rows=data.items||[],mode=$('pulse-mode').value,model=pulseModel(rows,mode);
  const key=JSON.stringify([mode,data.period,data.bucket_seconds,rows.map(r=>[r.from,r.observed_at,r.risk?.confirmed_pairs,r.risk?.severity_pairs,r.risk?.evaluated_devices,r.risk?.approved_devices,r.risk?.partial_devices])]);
  if(key===pulseRenderKey)return;pulseRenderKey=key;
  $('pulse-total').textContent=model.lastTotal===null?'—':model.lastTotal.toLocaleString('ru-RU');
  $('pulse-delta').textContent=model.delta===null?'Нет двух наблюдений с оценкой':'Δ '+(model.delta>0?'+':'')+model.delta.toLocaleString('ru-RU')+' между '+historyLabel(model.first.from,data.bucket_seconds)+' и '+historyLabel(model.last.from,data.bucket_seconds);
  const r=model.last?.risk;
  $('pulse-coverage').textContent=r?'Оценено '+r.evaluated_devices+' / '+r.approved_devices+' · неполных '+r.partial_devices+' · снимок '+new Date(model.last.observed_at*1000).toISOString().slice(0,16).replace('T',' ')+' UTC':'Нет сохранённого снимка';
  const root=$('pulse-chart'),all=model.series.flatMap(s=>s.values.filter(v=>v!==null));
  if(!all.length)root.replaceChildren(el('p','muted pulse-empty',mode==='severity'?'Нет сохранённых наблюдений по критичности в этом периоде.':'Нет сохранённых наблюдений в этом периоде.'));
  else{
    const W=800,H=255,L=58,R=22,T=18,B=36;
    const max=Math.max(1,...all),step=Math.max(1,Math.ceil(max/4)),upper=step*4;
    const x=i=>L+(W-L-R)*i/Math.max(1,rows.length-1),y=v=>T+(H-T-B)*(1-v/upper);
    const svg=historySvg('svg',{viewBox:'0 0 '+W+' '+H,class:'pulse-svg',role:'img','aria-label':'История подтверждённых пар устройство–CVE, UTC. Точные значения в таблице.'});
    for(let i=0;i<=4;i++){const v=step*i,yy=y(v);svg.append(historySvg('line',{x1:L,x2:W-R,y1:yy,y2:yy,class:'pulse-axis'}),historySvg('text',{x:L-8,y:yy+4,'text-anchor':'end',class:'pulse-axis-label'},v))}
    for(const i of [...new Set([0,Math.floor((rows.length-1)/2),rows.length-1])])svg.append(historySvg('text',{x:x(i),y:H-11,'text-anchor':i===0?'start':i===rows.length-1?'end':'middle',class:'pulse-axis-label'},historyLabel(rows[i].from,data.bucket_seconds)));
    const legend=el('div','pulse-legend');
    for(const s of model.series){
      const cls='pulse-line pulse-'+s.key,layer=historySvg('g',{class:cls});
      legend.append(el('span','pulse-'+s.key,s.label));
      for(const segment of historySegments(s.values)){
        if(segment.length>1){
          const d=segment.map(([i,v],j)=>(j?'L':'M')+x(i)+' '+y(v)).join(' ');
          if(mode==='total'){
            const a=segment[0][0],b=segment[segment.length-1][0];
            layer.append(historySvg('path',{d:d+' L'+x(b)+' '+y(0)+' L'+x(a)+' '+y(0)+' Z',class:'pulse-fill',fill:'currentColor'}));
          }
          layer.append(historySvg('path',{d,class:'pulse-stroke',fill:'none',stroke:'currentColor'}));
        }
        for(const [i,v] of segment){
          const dot=historySvg('circle',{cx:x(i),cy:y(v),r:mode==='total'?3:2.4,fill:'currentColor',class:'pulse-point'});
          dot.append(historySvg('title',{},historyLabel(rows[i].from,data.bucket_seconds)+' UTC · '+s.label+': '+v));layer.append(dot);
        }
      }svg.append(layer);
    }
    const plot=add(el('div','pulse-plot'),svg);root.replaceChildren(plot,legend);
  }
  const table=el('table'),head=el('thead'),body=el('tbody'),h=el('tr');
  for(const name of ['Период UTC','Пары',...pulseLevels.map(x=>x[1]),'Оценено / всего'])h.append(el('th','',name));
  head.append(h);table.append(head,body);
  rows.forEach((row,i)=>{
    const tr=el('tr');tr.append(el('td','',historyLabel(row.from,data.bucket_seconds)),el('td','num',historyNumber(row.risk?.confirmed_pairs)??'—'));
    for(let j=0;j<pulseLevels.length;j++)tr.append(el('td','num',model.severity[i]?.[j]??'—'));
    tr.append(el('td','num',row.risk?row.risk.evaluated_devices+' / '+row.risk.approved_devices:'—'));body.append(tr);
  });$('pulse-table').replaceChildren(table);
}
function renderHistoryChart(spec,rows,step){
  const box=el('section','soc-history-chart');box.append(el('h4','',spec.title),el('p','muted',spec.note));
  const all=spec.series.flatMap(s=>s.values.filter(v=>v!==null));
  if(!all.length){box.append(el('p','muted','Нет наблюдений в выбранном периоде.'));return box}
  const max=spec.percent?100:Math.max(1,...all),W=440,H=162,left=43,right=12,top=10,bottom=32;
  const x=i=>left+(W-left-right)*(rows.length===1?.5:i/Math.max(1,rows.length-1));
  const y=v=>top+(H-top-bottom)*(1-v/max);
  const svg=historySvg('svg',{viewBox:'0 0 '+W+' '+H,class:'soc-history-svg',role:'img','aria-label':spec.title+'; точные значения в таблице'});
  for(let i=0;i<=4;i++){
    const v=max*i/4,yy=y(v);
    svg.append(historySvg('line',{x1:left,x2:W-right,y1:yy,y2:yy,class:'soc-history-axis'}),historySvg('text',{x:left-5,y:yy+3,'text-anchor':'end',class:'soc-history-text'},String(Math.round(v*10)/10)));
  }
  for(const i of [...new Set([0,Math.floor((rows.length-1)/2),rows.length-1])])svg.append(historySvg('text',{x:x(i),y:H-11,'text-anchor':i===0?'start':i===rows.length-1?'end':'middle',class:'soc-history-text'},historyLabel(rows[i].from,step)));
  const legend=el('div','soc-history-legend');
  spec.series.forEach((s,j)=>{
    const klass='soc-history-s'+j;legend.append(el('span',klass,s.label));
    if(spec.events){
      const width=Math.max(1,Math.min(7,(W-left-right)/Math.max(1,rows.length)/spec.series.length*.8));
      for(let i=0;i<s.values.length;i++){
        const v=s.values[i];if(v===null)continue;
        const xx=x(i)+(j-(spec.series.length-1)/2)*width;
        const rect=historySvg('rect',{x:xx-width/2,y:y(v),width:width*.9,height:Math.max(1,y(0)-y(v)),class:'soc-history-mark '+klass});
        rect.append(historySvg('title',{},historyLabel(rows[i].from,step)+' · '+s.label+': '+v));svg.append(rect);
      }
    }else{
      for(const segment of historySegments(s.values)){
        if(segment.length>1)svg.append(historySvg('polyline',{points:segment.map(([i,v])=>x(i)+','+y(v)).join(' '),class:'soc-history-line '+klass,stroke:'currentColor'}));
        for(const [i,v] of segment){const dot=historySvg('circle',{cx:x(i),cy:y(v),r:2,class:'soc-history-mark '+klass});dot.append(historySvg('title',{},historyLabel(rows[i].from,step)+' · '+s.label+': '+v));svg.append(dot)}
      }
    }
  });
  box.append(svg,legend);return box;
}
function renderSocHistory(data){
  const rows=data.items||[],key=JSON.stringify([data.period,rows]);
  $('soc-history-status').textContent='Последняя выборка: '+time(data.server_time)+' · часовых снимков: '+rows.reduce((n,r)=>n+(r.observed_hours??(r.observed_at!=null?1:0)),0)+' / '+rows.reduce((n,r)=>n+(r.expected_hours??1),0)+' · UTC';
  if(key===socHistoryKey)return;socHistoryKey=key;
  const root=$('soc-history'),grid=el('div','soc-history-grid'),series=historySeries(rows);
  // Exposure has moved to the central pulse. Retain the five remaining charts and exact history.
  for(const c of series.slice(1))grid.append(renderHistoryChart(c,rows,data.bucket_seconds));
  const details=el('details','disclosure'),table=el('table'),head=el('thead'),body=el('tbody'),tr=el('tr');
  const columns=[['Пары CVE',r=>historyNumber(r.risk?.confirmed_pairs)],['Уникальные CVE',r=>historyNumber(r.risk?.unique_confirmed_cves)],['Оценено / всего',r=>r.risk?r.risk.evaluated_devices+' / '+r.risk.approved_devices:null],['Неполное покрытие',r=>historyNumber(r.risk?.partial_devices)],['Впервые',r=>historyNumber(r.events?.first_observed_pairs)],['Не совпадают',r=>historyNumber(r.events?.policy_no_longer_matched_pairs)],['Успешно',r=>historyNumber(r.events?.successful_reports)],['Ошибка',r=>historyNumber(r.events?.failed_reports)],['Проверка',r=>historyNumber(r.events?.review_reports)],['Перезагрузка',r=>historyNumber(r.events?.reboot_reports)],['Прочие',r=>historyNumber(r.events?.other_reports)],['Успешность, %',historyReports],['SLA, %',historySla],['Оценено SLA / в политиках',r=>r.sla?r.sla.evaluated_members+' / '+r.sla.policy_members:null]];
  for(const label of ['Период UTC','Снимок UTC','Часов наблюдений',...columns.map(x=>x[0])])tr.append(el('th','',label));
  head.append(tr);table.append(head,body);
  for(const r of rows){const row=el('tr');row.append(el('td','',historyLabel(r.from,data.bucket_seconds)),el('td','',r.observed_at?new Date(r.observed_at*1000).toISOString().slice(0,16).replace('T',' '):'—'),el('td','num',(r.observed_hours??0)+' / '+(r.expected_hours??'—')));for(const [,fn] of columns)row.append(el('td','num',fn(r)??'—'));body.append(row)}
  details.append(el('summary','','Точные значения и охват'),add(el('div','soc-history-table'),table));root.replaceChildren(grid,details);
}
async function refreshSocHistory(background=false){
  if(!token||mainSection!=='overview'||(background&&(socHistoryRequest||Date.now()-socHistoryAt<60000)))return;
  stopSocHistory();const req=new AbortController(),e=epoch,pulsePeriod=$('soc-history-period').value,detailPeriod=$('soc-history-detail-period').value;socHistoryRequest=req;
  try{
    const pulse=api('/dashboard/history?period='+encodeURIComponent(pulsePeriod),'GET',undefined,req.signal);
    const detail=pulsePeriod===detailPeriod?pulse:api('/dashboard/history?period='+encodeURIComponent(detailPeriod),'GET',undefined,req.signal);
    const [pulseData,detailData]=await Promise.all([pulse,detail]);
    if(req!==socHistoryRequest||e!==epoch||mainSection!=='overview')return;
    renderPulse(pulseData);renderSocHistory(detailData);socHistoryAt=Date.now();
  }catch(err){if(req===socHistoryRequest&&e===epoch&&err.name!=='AbortError'){$('soc-history').replaceChildren();socHistoryKey='';$('soc-history-status').textContent='История недоступна: '+err.message;resetPulse('История недоступна: '+err.message)}}
  finally{if(req===socHistoryRequest)socHistoryRequest=null}
}
function changeHistoryPeriod(pulse){socHistoryAt=0;if(!pulse){socHistoryKey='';$('soc-history').replaceChildren();$('soc-history-status').textContent='Загрузка периода'}else resetPulse('Загрузка периода');void refreshSocHistory()}
$('soc-history-period').addEventListener('change',()=>changeHistoryPeriod(true));
$('soc-history-detail-period').addEventListener('change',()=>changeHistoryPeriod(false));

// Theme preference contains no operational or account data.
const THEME_KEY='infraskop.theme.v1',themeMedia=window.matchMedia('(prefers-color-scheme: dark)');
function readTheme(){try{const v=localStorage.getItem(THEME_KEY);return ['system','light','dark'].includes(v)?v:'system'}catch{return 'system'}}
function applyTheme(choice){if(!['system','light','dark'].includes(choice))choice='system';document.documentElement.dataset.theme=choice==='system'?(themeMedia.matches?'dark':'light'):choice;$('theme-choice').value=choice}
applyTheme(readTheme());$('theme-choice').addEventListener('change',()=>{const v=$('theme-choice').value;applyTheme(v);try{localStorage.setItem(THEME_KEY,v)}catch{}});themeMedia.addEventListener('change',()=>{if($('theme-choice').value==='system')applyTheme('system')});

// Purely decorative motion preference, independent of login and security data.
const MOTION_KEY='infraskop.motion.v1';
function readMotion(){try{return localStorage.getItem(MOTION_KEY)!=='off'}catch{return true}}
function applyMotion(enabled){document.documentElement.dataset.motion=enabled?'on':'off';$('motion-toggle').setAttribute('aria-pressed',String(enabled));$('motion-toggle').textContent=enabled?'Анимация: вкл.':'Анимация: выкл.'}
applyMotion(readMotion());$('motion-toggle').addEventListener('click',()=>{const enabled=document.documentElement.dataset.motion!=='on';applyMotion(enabled);try{localStorage.setItem(MOTION_KEY,enabled?'on':'off')}catch{}});
function syncMotionVisibility(){document.documentElement.dataset.pageHidden=String(document.hidden)}
document.addEventListener('visibilitychange',syncMotionVisibility);syncMotionVisibility();
$('pulse-mode').addEventListener('change',()=>{if(pulseData)renderPulse(pulseData)});
$('pulse-registry').addEventListener('click',()=>setSection('cve'));
const fullscreenButton=$('soc-fullscreen'),fullscreenView=$('overview-view');
function syncFullscreen(){const on=document.fullscreenElement===fullscreenView;fullscreenButton.setAttribute('aria-pressed',String(on));fullscreenButton.textContent=on?'Выйти из полноэкранного':'На весь экран'}
fullscreenButton.disabled=!document.fullscreenEnabled||typeof fullscreenView.requestFullscreen!=='function';
fullscreenButton.addEventListener('click',async()=>{try{if(document.fullscreenElement===fullscreenView)await document.exitFullscreen();else await fullscreenView.requestFullscreen()}catch(err){error(err)}});
document.addEventListener('fullscreenchange',syncFullscreen);syncFullscreen();


// Versioned local dashboard preferences. Only fixed widget identifiers, sizes
// and visibility are persisted; neither credentials nor operational data.
function initDashboardLayout(){
  const root=$('overview-view'),key='infraskop.dashboard.layout.v1';
  const catalog=[
    ['kpi','Показатели', '#mosaic-kpis','full'],
    ['pulse','Пульс инфраструктуры','#risk-pulse','full',true],
    ['coverage','Покрытие и критичность','.soc-distribution','full'],
    ['states','Состояние инфраструктуры','[aria-label="Распределение состояний"]','full'],
    ['priority','Оперативные приоритеты','[aria-label="Приоритеты"]','half'],
    ['events','Лента событий','[aria-label="Лента событий"]','half'],
    ['sla','Сроки устранения · SLA','[aria-label="SLA"]','third'],
    ['apps','Затронутое ПО','[aria-label="Приложения и пакеты"]','third'],
    ['sources','Источники данных','.soc-source-panel','third'],
    ['history','Динамика безопасности','.soc-history-panel','full']
  ];
  // Only existing typed controls can be stored. A profile can neither add an
  // endpoint nor supply arbitrary query parameters, script or SQL.
  const settingCatalog={
    pulse:[['period','Период','soc-history-period',['24h','7d','30d','90d']],['metric','Слои','pulse-mode',['total','severity']]],
    states:[['metric','Режим','mosaic-mode',['risk','updates']],['priority','Приоритет','mosaic-priority',['','p1','p2','p3','p4','unknown']],['signal','Сигнал','mosaic-signal',['','kev','exploit_epss']]],
    events:[['category','Тип','soc-event-category',['','risk','connection','device','updates','agent']]],
    history:[['period','Период','soc-history-detail-period',['24h','7d','30d','90d']]]
  };
  const settingDefaults={pulse:{period:'7d',metric:'total'},states:{metric:'risk',priority:'',signal:''},events:{category:''},history:{period:'7d'}};
  const sizes=['full','half','third'];
  function defaultSettings(id){return {...(settingDefaults[id]||{})}}
  const defaults=()=>catalog.map(([id,,,size])=>({id,size,hidden:false,settings:defaultSettings(id)}));
  function normalizeSettings(id,raw){const out={};for(const [key,,,allowed] of settingCatalog[id]||[]){const value=raw?.[key];out[key]=allowed.includes(value)?value:defaultSettings(id)[key]}return out}
  function normalize(raw){
    const baseline=defaults(),known=new Map(baseline.map(x=>[x.id,x]));
    if(![1,2].includes(raw?.version)||!Array.isArray(raw.widgets)||raw.widgets.length>64)return baseline;
    const out=[],seen=new Set();
    for(const entry of raw.widgets){
      if(!entry||!known.has(entry.id)||seen.has(entry.id))continue;
      const base=known.get(entry.id);seen.add(entry.id);
      out.push({id:base.id,size:sizes.includes(entry.size)?entry.size:base.size,hidden:entry.id!=='pulse'&&entry.hidden===true,settings:normalizeSettings(entry.id,entry.settings)});
    }
    return out.concat(baseline.filter(x=>!seen.has(x.id)));
  }
  function load(){try{return normalize(JSON.parse(localStorage.getItem(key)))}catch{return defaults()}}
  // Keep the historic standard layout key intact. Custom profiles contain
  // only bounded names and the same fixed widget layout, never data or tokens.
  const profileKey='infraskop.dashboard.profiles.v1',standardId='standard',maxProfiles=12;
  function cleanName(value){return typeof value==='string'?value.trim().replace(/[\u0000-\u001f\u007f]/g,'').slice(0,60).trim():''}
  function readProfiles(){
    const fallback={version:2,defaultId:standardId,profiles:[]};
    try{
      const raw=JSON.parse(localStorage.getItem(profileKey));
      if(![1,2].includes(raw?.version)||!Array.isArray(raw.profiles)||raw.profiles.length>maxProfiles)return fallback;
      const seen=new Set(),profiles=[];
      for(const p of raw.profiles){
        if(!p||typeof p.id!=='string'||!/^p-[a-z0-9-]{1,64}$/.test(p.id)||seen.has(p.id)||!cleanName(p.name))continue;
        seen.add(p.id);profiles.push({id:p.id,name:cleanName(p.name),widgets:normalize({version:1,widgets:p.widgets})});
      }
      return {version:2,defaultId:seen.has(raw.defaultId)?raw.defaultId:standardId,profiles};
    }catch{return fallback}
  }
  let store=readProfiles(),activeId=store.defaultId,standardSaved=load();
  function activeLayout(){return activeId===standardId?standardSaved:store.profiles.find(p=>p.id===activeId)?.widgets||defaults()}
  let saved=activeLayout(),draft=null,dragged=null;
  const widgets=new Map(),rows=[...root.querySelectorAll('.soc-operational')];
  const grid=el('div','layout-grid');grid.id='layout-grid';grid.hidden=true;
  const first=$('mosaic-kpis');first.before(grid);
  const status=$('layout-status'),editor=$('layout-editor'),configure=$('layout-configure');
  const profileSelect=$('layout-profile'),profileName=$('layout-profile-name');
  const profileActions=['layout-profile-new','layout-profile-copy','layout-profile-rename','layout-profile-delete','layout-profile-default'];
  function announce(s){status.textContent=s}
  function persistProfiles(next){
    try{next={...next,version:2};localStorage.setItem(profileKey,JSON.stringify(next));store=next;return true}
    catch{announce('Не удалось сохранить дашборды в браузере. Изменения не применены.');return false}
  }
  function syncProfiles(){
    profileSelect.replaceChildren();
    for(const p of [{id:standardId,name:'Штатный обзор'},...store.profiles]){
      const opt=el('option','',p.name+(p.id===store.defaultId?' · стартовый':''));opt.value=p.id;profileSelect.append(opt)
    }
    profileSelect.value=activeId;profileSelect.disabled=!!draft;profileName.disabled=!!draft;
    for(const id of profileActions)$(id).disabled=!!draft;
    $('layout-profile-new').disabled=!!draft||store.profiles.length>=maxProfiles;
    $('layout-profile-copy').disabled=$('layout-profile-new').disabled;
    $('layout-profile-rename').disabled=!!draft||activeId===standardId;
    $('layout-profile-delete').disabled=!!draft||activeId===standardId;
    $('layout-profile-default').disabled=!!draft||activeId===store.defaultId;
  }
  function activate(id){
    if(draft||id!==standardId&&!store.profiles.some(p=>p.id===id))return;
    activeId=id;saved=activeLayout();profileName.value='';apply();applySettings(saved,true);
  }
  function makeProfile(copy){
    if(draft||store.profiles.length>=maxProfiles)return;
    const name=cleanName(profileName.value);
    if(!name){announce('Введите название дашборда.');profileName.focus();return}
    const id='p-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2);
    if(store.profiles.some(p=>p.id===id)){announce('Повторите создание.');return}
    // An empty custom board starts with the shared pulse/period controls only.
    const widgets=(copy?saved:defaults().map(w=>({...w,hidden:w.id!=='pulse'}))).map(w=>({...w,settings:{...w.settings}}));
    if(persistProfiles({...store,profiles:[...store.profiles,{id,name,widgets}]})){activate(id);announce('Дашборд создан. Добавьте нужные блоки в режиме настройки.')}
  }
  profileSelect.addEventListener('change',()=>activate(profileSelect.value));
  $('layout-profile-new').addEventListener('click',()=>makeProfile(false));
  $('layout-profile-copy').addEventListener('click',()=>makeProfile(true));
  $('layout-profile-rename').addEventListener('click',()=>{
    if(draft||activeId===standardId)return;
    const name=cleanName(profileName.value);if(!name){announce('Введите новое название.');profileName.focus();return}
    if(persistProfiles({...store,profiles:store.profiles.map(p=>p.id===activeId?{...p,name}:p)})){profileName.value='';syncProfiles();announce('Название сохранено.')}
  });
  $('layout-profile-delete').addEventListener('click',()=>{
    if(draft||activeId===standardId||!confirm('Удалить выбранный локальный дашборд? Данные инфраструктуры не изменятся.'))return;
    const next={...store,defaultId:store.defaultId===activeId?standardId:store.defaultId,profiles:store.profiles.filter(p=>p.id!==activeId)};
    if(persistProfiles(next)){activate(standardId);announce('Дашборд удалён.')}
  });
  $('layout-profile-default').addEventListener('click',()=>{
    if(!draft&&persistProfiles({...store,defaultId:activeId})){syncProfiles();announce('Стартовый дашборд сохранён в этом браузере.')}
  });
  function move(id,to){
    if(!draft)return;
    const from=draft.findIndex(x=>x.id===id);
    if(from<0||to<0||to>=draft.length||from===to)return;
    const [item]=draft.splice(from,1);draft.splice(to,0,item);apply();
    announce(widgets.get(id).label+' · позиция '+(to+1)+' из '+draft.length);
  }
  for(const [id,label,selector,,required] of catalog){
    const node=root.querySelector(selector);
    if(!node)throw Error('Missing dashboard widget '+id);
    const anchor=document.createComment('layout:'+id);node.before(anchor);
    const wrap=el('div','layout-widget');wrap.dataset.widget=id;
    const tools=el('div','layout-tools');tools.hidden=true;
    const handle=button('⠿ '+label,()=>{},'ghost layout-handle');
    handle.draggable=true;handle.setAttribute('aria-label','Перетащить '+label);
    handle.title='Перетащите блок мышью или используйте стрелки';
    handle.addEventListener('dragstart',e=>{if(!draft){e.preventDefault();return}dragged=id;e.dataTransfer.setData('text/plain',id);e.dataTransfer.effectAllowed='move'});
    handle.addEventListener('dragend',()=>{dragged=null;for(const w of widgets.values())w.wrap.classList.remove('layout-target')});
    wrap.addEventListener('dragover',e=>{if(draft&&dragged&&dragged!==id){e.preventDefault();e.dataTransfer.dropEffect='move';wrap.classList.add('layout-target')}});
    wrap.addEventListener('dragleave',e=>{if(!wrap.contains(e.relatedTarget))wrap.classList.remove('layout-target')});
    wrap.addEventListener('drop',e=>{wrap.classList.remove('layout-target');if(!draft||!dragged)return;e.preventDefault();const source=dragged;dragged=null;move(source,draft.findIndex(x=>x.id===id))});
    const up=button('↑',()=>{move(id,draft.findIndex(x=>x.id===id)-1);(up.disabled?down:up).focus()}),
      down=button('↓',()=>{move(id,draft.findIndex(x=>x.id===id)+1);(down.disabled?up:down).focus()});
    up.setAttribute('aria-label','Выше: '+label);down.setAttribute('aria-label','Ниже: '+label);
    const size=el('select');size.setAttribute('aria-label','Ширина: '+label);
    for(const [value,name] of [['full','На всю ширину'],['half','Половина'],['third','Треть']]){const opt=el('option','',name);opt.value=value;size.append(opt)}
    size.addEventListener('change',()=>{if(draft){draft.find(x=>x.id===id).size=size.value;apply();size.focus()}});
    const visibility=button('Скрыть',()=>{if(draft&&!required){const x=draft.find(x=>x.id===id);x.hidden=!x.hidden;apply();visibility.focus()}});
    visibility.disabled=!!required;visibility.title=required?'Пульс содержит общие настройки периода и полноэкранного режима':'';
    tools.append(handle,up,down,size,visibility);
    const settings=el('div','layout-widget-settings');
    for(const [setting,label,control,allowed] of settingCatalog[id]||[]){
      const select=el('select');select.dataset.setting=setting;select.setAttribute('aria-label',label+': '+catalog.find(x=>x[0]===id)[1]);
      for(const option of $(control).options){if(allowed.includes(option.value)){const copy=el('option','',option.textContent);copy.value=option.value;select.append(copy)}}
      select.addEventListener('change',()=>{if(draft){draft.find(x=>x.id===id).settings[setting]=select.value;announce(label+' сохранён в черновике виджета «'+catalog.find(x=>x[0]===id)[1]+'».')}});
      const field=el('label','',label+' ');field.append(select);settings.append(field);
    }
    if(settings.childElementCount)tools.append(settings);wrap.append(tools);
    widgets.set(id,{label,node,anchor,wrap,tools,up,down,size,visibility,settings});
  }
  function applySettings(layout,refresh){
    for(const item of layout)for(const [setting,,control,allowed] of settingCatalog[item.id]||[]){const value=item.settings?.[setting];if(allowed.includes(value))$(control).value=value}
    if(token){renderMosaic(true);if(pulseData)renderPulse(pulseData)}
    if(refresh&&token&&mainSection==='overview'){socEventBefore=null;socEventNext=null;socEventKey='';void refreshSocEvents();socHistoryAt=0;void refreshSocHistory()}
  }
  function apply(){
    const layout=draft||saved,editing=!!draft,standard=activeId===standardId&&!editing&&JSON.stringify(saved)===JSON.stringify(defaults());
    syncProfiles();editor.hidden=!editing;configure.hidden=editing;configure.setAttribute('aria-expanded',String(editing));
    grid.hidden=standard;
    for(const row of rows){row.classList.add('layout-original');row.hidden=!standard}
    if(standard){
      for(const w of widgets.values()){w.anchor.after(w.node);w.node.hidden=false;w.tools.hidden=true;w.wrap.hidden=true}
      return;
    }
    for(const [i,item] of layout.entries()){
      const w=widgets.get(item.id);
      w.wrap.dataset.size=item.size;w.wrap.dataset.suppressed=String(item.hidden);
      w.wrap.hidden=!editing&&item.hidden;w.node.hidden=item.hidden;
      w.tools.hidden=!editing;w.up.disabled=i===0;w.down.disabled=i===layout.length-1;
      w.size.value=item.size;w.visibility.textContent=item.hidden?'Вернуть':'Скрыть';
      for(const [setting,,,allowed] of settingCatalog[item.id]||[]){const select=w.settings.querySelector('[data-setting="'+setting+'"]');if(select&&allowed.includes(item.settings?.[setting]))select.value=item.settings[setting]}
      if(w.node.parentNode!==w.wrap)w.wrap.append(w.node);
      // Avoid moving a focused block unless its position actually changes.
      if(grid.children[i]!==w.wrap)grid.insertBefore(w.wrap,grid.children[i]||null);
    }
  }
  configure.addEventListener('click',()=>{draft=saved.map(x=>({...x,settings:{...x.settings}}));apply();announce('Режим настройки. Изменения ещё не сохранены.');$('layout-save').focus()});
  $('layout-save').addEventListener('click',()=>{
    if(!draft)return;
    if(activeId===standardId){
      try{localStorage.setItem(key,JSON.stringify({version:2,widgets:draft}))}
      catch{announce('Не удалось сохранить раскладку в браузере. Изменения остаются в редакторе.');return}
      standardSaved=draft;
    }else if(!persistProfiles({...store,profiles:store.profiles.map(p=>p.id===activeId?{...p,widgets:draft}:p)}))return;
    saved=activeLayout();draft=null;dragged=null;apply();applySettings(saved,true);announce('Раскладка и настройки виджетов сохранены в этом профиле браузера.');configure.focus();
  });
  function cancel(){if(!draft)return;draft=null;dragged=null;apply();applySettings(saved,false);announce('Несохранённые изменения отменены.')}
  $('layout-cancel').addEventListener('click',()=>{cancel();configure.focus()});
  $('layout-reset').addEventListener('click',()=>{if(draft){draft=(activeId===standardId?defaults():defaults().map(w=>({...w,hidden:w.id!=='pulse'}))).map(w=>({...w,settings:{...w.settings}}));apply();announce('Исходный макет выбран. Нажмите «Сохранить» для применения.')}});
  $('logout').addEventListener('click',()=>{cancel();activate(store.defaultId);announce('')});
  applySettings(saved,false);apply();
}
initDashboardLayout();

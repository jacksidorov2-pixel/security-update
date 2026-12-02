# Интеграция с существующими workflow n8n

Существующие раздельные Linux/macOS уведомления и принимающий workflow Mattermost не меняются. На пилоте после получения Lansweeper-данных добавляется отдельная ветка формирования JSON. Устройство связывается по **явно назначенному device_id** из портала; автоматическое сопоставление по имени пока не включено (коллизия имён/переименование опасны). Сохраните соответствие asset ID Lansweeper → device_id в отдельной таблице n8n; операции над исходным Lansweeper остаются read-only.

Code node (после успешной проверки LS, после JOIN с таблицей соответствия):

```js
const r = $json;
if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(r.device_id ?? '')) throw new Error('device mapping required');
if (!Array.isArray(r.softwareGroups)) throw new Error('missing vulnerability data');
const n=v=>{ const x=Number(v); if(!Number.isSafeInteger(x)||x<0) throw new Error('invalid vulnerability count'); return x; };
const ts=Date.parse(r.lansweeperObservedAt ?? '');
if(!Number.isFinite(ts)) throw new Error('use actual LS observation timestamp');
return {json:{device_id:r.device_id,critical:r.softwareGroups.reduce((s,g)=>s+n(g.criticalCount??0),0),high:r.softwareGroups.reduce((s,g)=>s+n(g.highCount??0),0),vulnerable_software:r.softwareGroups.filter(g=>n(g.vulnerabilityCount??0)>0).length,observed_at:Math.floor(ts/1000)}};
```

HTTP Request node: `POST https://<корпоративный-портал>/api/v1/ingest/findings`, JSON body `={{ $json }}`. Header Auth credential `Authorization: Bearer <ISEC_INGEST_TOKEN>`; токен хранить в n8n Credentials. Не отключать проверку сертификата. Не импортировать пустой результат ошибочного/незавершённого запроса как нулевые уязвимости. Передавать фактическое время наблюдения LS, а не время повторной загрузки данных. Эта интеграция не назначает обновления автоматически.

Пока Mattermost остаётся каналом уведомлений и прежний скрипт сообщает туда результат. Агент получает отдельную очередь локально подтверждаемых задач. В следующем этапе можно связать назначение задачи с уведомлением сотруднику через n8n (с индивидуальным device_id), затем добавить отдельное подтверждение/уведомление в GUI агента.

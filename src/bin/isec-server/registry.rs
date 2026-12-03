//! Materialized, revision-aware fleet CVE index. Rebuilds off the request path.
use super::*;
use axum::extract::Query;
use isec_update_center::patch::{self,Plan,Update,PatchSource};
use std::{cmp::Ordering,time::SystemTime};
#[derive(Clone,PartialEq,Eq)]struct FeedStamp{modified:SystemTime,size:u64}
fn stamp(s:&App)->Option<FeedStamp>{let m=std::fs::metadata(&s.vulnerability_cache).ok()?;Some(FeedStamp{modified:m.modified().ok()?,size:m.len()})}
#[derive(Clone)]struct DeviceMeta{id:String,label:String,revision:i64,inventory_at:Option<i64>}
fn active_devices(c:&Connection)->Result<Vec<DeviceMeta>,ApiError>{
    let mut q=c.prepare("SELECT id,label,inventory_revision,inventory_at FROM devices WHERE revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved' ORDER BY label,id")?;
    let rows=q.query_map([],|r|Ok(DeviceMeta{id:r.get(0)?,label:r.get(1)?,revision:r.get(2)?,inventory_at:r.get(3)?}))?.collect::<Result<Vec<_>,_>>()?;Ok(rows)
}
struct Entry{revision:i64,status:String,os:String,counts:Value,findings:BTreeMap<String,Vec<Value>>,fixes:BTreeMap<String,Vec<Update>>}
#[derive(Clone,Default)]struct Snapshot{feed:Option<FeedStamp>,built_at:Option<i64>,entries:BTreeMap<String,Arc<Entry>>}
#[derive(Default)]pub(super) struct RegistryState{cache:Mutex<Snapshot>,pub(super) wake:tokio::sync::Notify}
pub(super) type Registry=Arc<RegistryState>;
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    let mut q=c.prepare("PRAGMA table_info(devices)")?;let names=q.query_map([],|r|r.get::<_,String>(1))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    if !names.iter().any(|n|n=="inventory_revision"){c.execute("ALTER TABLE devices ADD COLUMN inventory_revision INTEGER NOT NULL DEFAULT 0",[])?;}
    Ok(())
}
fn snapshot(s:&App)->Snapshot{s.registry.cache.lock().map(|c|c.clone()).unwrap_or_default()}
fn matching<'a>(snap:&'a Snapshot,meta:&DeviceMeta,feed:&Option<FeedStamp>)->Option<&'a Entry>{
    if &snap.feed!=feed{return None}snap.entries.get(&meta.id).filter(|e|e.revision==meta.revision).map(Arc::as_ref)
}
fn calculate(s:&App,meta:&DeviceMeta,inv:Option<Inventory>)->Entry{
    let assessment=vulnerability::assess_full(&s.vulnerability_cache,inv.as_ref());
    let status=assessment["status"].as_str().unwrap_or("feed_unavailable").to_owned();
    let os=inv.as_ref().map(|i|i.os_version.clone()).unwrap_or_default();
    let mut findings:BTreeMap<String,Vec<Value>>=BTreeMap::new();let mut fixes:BTreeMap<String,Vec<Update>>=BTreeMap::new();
    let candidates=inv.as_ref().map(patch::available_plan).unwrap_or(Plan{updates:vec![]});
    let apt:BTreeMap<_,_>=candidates.updates.iter().filter(|u|u.source==PatchSource::Apt).map(|u|(u.name.as_str(),u)).collect();
    if let Some(items)=assessment["items"].as_array(){for finding in items{
        let Some(cve)=finding["cve"].as_str()else{continue};findings.entry(cve.to_owned()).or_default().push(finding.clone());
        // Only a vendor-published fix for the exact release, with a known
        // comparable binary/source version and an actually offered candidate.
        if status!="ok"{continue}
        let (Some(fixed),Some(source_version),Some(bins))=(finding["fixed_source_version"].as_str(),finding["source_version"].as_str(),finding["binaries"].as_array())else{continue};
        for name in bins.iter().filter_map(Value::as_str){if let Some(u)=apt.get(name){
            if patch::debian_cmp(&u.installed,source_version)==Some(Ordering::Equal)&&matches!(patch::debian_cmp(&u.target,fixed),Some(Ordering::Equal|Ordering::Greater)){
                let list=fixes.entry(cve.to_owned()).or_default();if !list.iter().any(|v|v.name==u.name){list.push((**u).clone());}
            }
        }}
    }}
    let counts=json!({"status":status,"total":assessment["cve_count"],"critical":assessment["critical"],"high":assessment["high"],"fetched_at":assessment["fetched_at"]});
    Entry{revision:meta.revision,status,os,counts,findings,fixes}
}
fn rebuild(s:&App)->Result<(),ApiError>{
    let feed=stamp(s);let old=snapshot(s);let devices={let c=db(s)?;active_devices(&c)?};let mut entries=BTreeMap::new();
    for meta in devices{
        if old.feed==feed{if let Some(e)=old.entries.get(&meta.id){if e.revision==meta.revision&&e.status!="feed_unavailable"{
            // Recompute periodically to transition feed freshness accurately.
            if old.built_at.is_some_and(|t|now().saturating_sub(t)<300){entries.insert(meta.id,e.clone());continue}
        }}}
        let raw:Option<(Option<String>,i64)>={let c=db(s)?;c.query_row("SELECT inventory_json,inventory_revision FROM devices WHERE id=?1 AND revoked=0",[&meta.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?};
        let Some((raw,revision))=raw else{continue};if revision!=meta.revision{continue}
        let inv=raw.and_then(|v|serde_json::from_str::<Inventory>(&v).ok());let entry=Arc::new(calculate(s,&meta,inv));entries.insert(meta.id,entry);
    }
    if stamp(s)==feed{if let Ok(mut c)=s.registry.cache.lock(){let built_at=if old.feed==feed{old.built_at.filter(|t|now().saturating_sub(*t)<300).or(Some(now()))}else{Some(now())};*c=Snapshot{feed,built_at,entries};}}
    Ok(())
}
pub(super) async fn maintain(s:App){loop{
    let copy=s.clone();let result=tokio::task::spawn_blocking(move||rebuild(&copy)).await;if !matches!(result,Ok(Ok(()))){eprintln!("fleet CVE index rebuild failed")}
    tokio::select!{_=tokio::time::sleep(std::time::Duration::from_secs(15))=>{},_=s.registry.wake.notified()=>{}}
}}
fn assessed(e:&Entry)->bool{matches!(e.status.as_str(),"ok"|"stale")}
fn meta_from_row(r:&Value)->Option<DeviceMeta>{Some(DeviceMeta{id:r["id"].as_str()?.to_owned(),label:r["label"].as_str()?.to_owned(),revision:r["inventory_revision"].as_i64()?,inventory_at:r["inventory_at"].as_i64()})}
pub(super) fn decorate(s:&App,rows:&mut[Value])->Value{
    let snap=snapshot(s);let feed=stamp(s);let mut unique=BTreeSet::new();let(mut evaluated,mut affected,mut total)=(0,0,0);
    for r in rows{if r["revoked"]==true||r["approval"]!="approved"{r["cve"]=json!({"status":"not_applicable"});continue}total+=1;
        let Some(meta)=meta_from_row(r)else{continue};
        if let Some(e)=matching(&snap,&meta,&feed){r["cve"]=e.counts.clone();if assessed(e){evaluated+=1;if !e.findings.is_empty(){affected+=1}unique.extend(e.findings.keys().cloned());}}
        else{r["cve"]=json!({"status":if meta.inventory_at.is_none(){"no_inventory"}else{"indexing"}})}
    }
    json!({"devices":total,"evaluated":evaluated,"affected":affected,"unique_cves":unique.len(),"indexed_at":snap.built_at})
}
#[derive(Default)]struct Summary{priority:String,devices:usize,fixable:usize,updates:usize}
fn rank(s:&str)->usize{match s{"critical"=>4,"high"=>3,"medium"=>2,"low"=>1,_=>0}}
fn strongest(items:&[Value])->String{items.iter().filter_map(|x|x["priority"].as_str()).max_by_key(|s|rank(s)).unwrap_or("unknown").to_owned()}
#[derive(Deserialize)]pub(super) struct Filter{#[serde(default)]q:String,#[serde(default)]priority:String,#[serde(default)]offset:usize,#[serde(default="page_size")]limit:usize}
fn page_size()->usize{100}
fn current(s:&App)->Result<(Snapshot,Option<FeedStamp>,Vec<DeviceMeta>),ApiError>{let devices={let c=db(s)?;active_devices(&c)?};Ok((snapshot(s),stamp(s),devices))}
pub(super) async fn list(State(s):State<App>,h:HeaderMap,Query(f):Query<Filter>)->Api{
    admin(&s,&h)?;let (snap,feed,devices)=current(&s)?;let mut map=BTreeMap::<String,Summary>::new();let(mut evaluated,mut affected,mut indexing,mut stale)=(0,0,0,0);
    for m in &devices{let Some(e)=matching(&snap,m,&feed)else{if m.inventory_at.is_some(){indexing+=1}continue};if !assessed(e){continue}evaluated+=1;if e.status=="stale"{stale+=1}if !e.findings.is_empty(){affected+=1}
        for (cve,items) in &e.findings{let x=map.entry(cve.clone()).or_default();let p=strongest(items);if rank(&p)>=rank(&x.priority){x.priority=p}x.devices+=1;
            if let Some(v)=e.fixes.get(cve).filter(|v|!v.is_empty()){x.fixable+=1;x.updates+=v.len();}
        }
    }
    let all=map.len();let q=f.q.to_ascii_lowercase();let mut rows:Vec<_>=map.into_iter().filter(|(id,x)|id.to_ascii_lowercase().contains(&q)&&(f.priority.is_empty()||x.priority==f.priority)).collect();
    rows.sort_by(|(ai,a),(bi,b)|rank(&b.priority).cmp(&rank(&a.priority)).then(b.devices.cmp(&a.devices)).then(ai.cmp(bi)));
    let total=rows.len();let rows:Vec<_>=rows.into_iter().skip(f.offset).take(f.limit.clamp(1,200)).map(|(cve,x)|json!({"cve":cve,"priority":x.priority,"device_count":x.devices,"fixable_devices":x.fixable,"update_count":x.updates})).collect();
    Ok(Json(json!({"items":rows,"total":total,"unique_cves":all,"devices":devices.len(),"evaluated":evaluated,"affected":affected,"indexing":indexing,"stale":stale,"indexed_at":snap.built_at,"scope":"Ubuntu standard APT exact source versions"})))
}
pub(super) async fn detail(State(s):State<App>,h:HeaderMap,Path(cve):Path<String>)->Api{
    admin(&s,&h)?;let(snap,feed,devices)=current(&s)?;let mut rows=Vec::new();let mut fixable=0;let mut priority=String::new();
    for m in &devices{let Some(e)=matching(&snap,m,&feed)else{continue};let Some(items)=e.findings.get(&cve)else{continue};let p=strongest(items);if rank(&p)>=rank(&priority){priority=p}let fixes=e.fixes.get(&cve).cloned().unwrap_or_default();if !fixes.is_empty(){fixable+=1}rows.push(json!({"device_id":m.id,"label":m.label,"os":e.os,"status":e.status,"findings":items,"updates":fixes,"inventory_at":m.inventory_at}));}
    if rows.is_empty(){return Err(missing())}Ok(Json(json!({"cve":cve,"priority":priority,"device_count":rows.len(),"fixable_devices":fixable,"devices":rows})))
}
fn outcome(s:&App,m:&DeviceMeta,plan:Option<Plan>,revision:Option<i64>)->Value{
    let v=patch_api::approve_target(s,&m.id,plan,revision,true).unwrap_or_else(|e|json!({"status":"skipped","reason":e.1}));json!({"device_id":m.id,"label":m.label,"result":v})
}
fn bulk_summary(rows:Vec<Value>)->Value{let count=|status:&str|rows.iter().filter(|r|r["result"]["status"]==status).count();json!({"created":count("awaiting_user"),"extended":count("extended"),"already_approved":count("already_approved"),"skipped":count("skipped"),"devices":rows})}
fn bulk_cves(s:&App,cve:Option<&str>)->Result<Value,ApiError>{
    let(snap,feed,devices)=current(s)?;let mut rows=Vec::new();let mut unassessed=0;
    for m in &devices{let Some(e)=matching(&snap,m,&feed)else{unassessed+=1;continue};if e.status!="ok"{unassessed+=1;}if e.findings.is_empty()||cve.is_some_and(|id|!e.findings.contains_key(id)){continue}
        let mut updates=BTreeMap::new();for(id,list)in &e.fixes{if cve.is_some_and(|v|v!=id){continue}for u in list{updates.insert((u.source,u.name.clone()),u.clone());}}
        if updates.is_empty(){rows.push(json!({"device_id":m.id,"label":m.label,"result":{"status":"skipped","reason":"no proven available fixed version for this inventory and current feed"}}));continue}
        if stamp(s)!=feed{rows.push(json!({"device_id":m.id,"label":m.label,"result":{"status":"skipped","reason":"vulnerability feed changed; refresh registry"}}));continue}
        rows.push(outcome(s,m,Some(Plan{updates:updates.into_values().collect()}),Some(m.revision)));
    }
    if rows.is_empty(){return Err(conflict("no current affected devices; wait for index refresh"))}let mut result=bulk_summary(rows);result["unassessed"]=json!(unassessed);Ok(result)
}
pub(super) async fn approve_cve(State(s):State<App>,h:HeaderMap,Path(cve):Path<String>)->Api{admin(&s,&h)?;Ok(Json(tokio::task::spawn_blocking(move||bulk_cves(&s,Some(&cve))).await.map_err(|_|bad("bulk approval failed"))??))}
pub(super) async fn approve_all_cves(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;Ok(Json(tokio::task::spawn_blocking(move||bulk_cves(&s,None)).await.map_err(|_|bad("bulk approval failed"))??))}
pub(super) async fn approve_all_updates(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;Ok(Json(tokio::task::spawn_blocking(move||->Result<Value,ApiError>{let devices={let c=db(&s)?;active_devices(&c)?};Ok(bulk_summary(devices.iter().map(|m|outcome(&s,m,None,None)).collect()))}).await.map_err(|_|bad("bulk approval failed"))??))}

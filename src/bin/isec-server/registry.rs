//! Materialized, revision-aware fleet CVE index. Rebuilds off the request path.
use super::*;
use axum::extract::Query;
use isec_update_center::patch::{self,Plan,Update,PatchSource};
use std::{cmp::Ordering,time::SystemTime};
#[derive(Clone,PartialEq,Eq)]struct FileStamp{modified:SystemTime,size:u64}
#[derive(Clone,Default,PartialEq,Eq)]pub(super) struct FeedStamp{canonical:Option<FileStamp>,debian:Option<FileStamp>,rhel:Option<FileStamp>,rpm:Option<FileStamp>,apple:Option<FileStamp>,nvd_app:Option<i64>}
fn file_stamp(path:&std::path::Path)->Option<FileStamp>{let m=std::fs::metadata(path).ok()?;Some(FileStamp{modified:m.modified().ok()?,size:m.len()})}
pub(super) fn stamp(s:&App)->Option<FeedStamp>{let canonical=file_stamp(&s.vulnerability_cache);let debian=file_stamp(&s.debian_cache);let rhel=file_stamp(&s.rhel_cache);let rpm=file_stamp(&s.rpm_cache);let apple=file_stamp(&s.apple_cache);let nvd_app=risk::app_generation(&s.risk.path);if nvd_app.is_none()&&apple.is_none()&&canonical.is_none()&&debian.is_none()&&rhel.is_none()&&rpm.is_none(){None}else{Some(FeedStamp{canonical,debian,rhel,rpm,apple,nvd_app})}}
// A change to NVD must not invalidate Ubuntu/Debian vendor assessments or
// their policy evidence. Only each platform's actual inputs are relevant.
fn scoped(feed:&Option<FeedStamp>,vendor:&str)->Option<FeedStamp>{
    let Some(f)=feed else{return None};let mut k=FeedStamp::default();
    match vendor{"apple"=>{k.apple=f.apple.clone();k.nvd_app=f.nvd_app},"fedora"=>{k.rpm=f.rpm.clone();k.nvd_app=f.nvd_app},"canonical"=>k.canonical=f.canonical.clone(),"debian"=>k.debian=f.debian.clone(),"rhel"=>{k.rhel=f.rhel.clone();k.rpm=f.rpm.clone()},"rocky"|"almalinux"=>k.rpm=f.rpm.clone(),_=>return feed.clone()}
    (k!=FeedStamp::default()).then_some(k)
}
#[derive(Clone,PartialEq,Eq)]struct DeviceMeta{id:String,label:String,revision:i64,inventory_at:Option<i64>,workstation:bool}
fn active_devices(c:&Connection)->Result<Vec<DeviceMeta>,ApiError>{
    let mut q=c.prepare("SELECT id,label,inventory_revision,inventory_at,COALESCE((SELECT COALESCE(override_role,json_extract(automatic_json,'$.role')) FROM device_roles WHERE device_id=devices.id),'unknown')='workstation' FROM devices WHERE revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved' ORDER BY label,id")?;
    let rows=q.query_map([],|r|Ok(DeviceMeta{id:r.get(0)?,label:r.get(1)?,revision:r.get(2)?,inventory_at:r.get(3)?,workstation:r.get(4)?}))?.collect::<Result<Vec<_>,_>>()?;Ok(rows)
}
#[derive(Clone)]struct CatalogItem{source:String,name:String,target:String,installed:Option<String>,candidate:Option<Update>}
#[derive(Clone)]struct Entry{revision:i64,inventory_digest:Option<[u8;32]>,feed:Option<FeedStamp>,calculated_at:i64,assessment:Value,status:String,vendor:String,os:String,os_group:String,updates:Vec<CatalogItem>,counts:Value,findings:BTreeMap<String,Vec<Value>>,fixes:BTreeMap<String,Vec<Update>>}
#[derive(Clone,Default)]struct Snapshot{built_at:Option<i64>,generation:u64,entries:BTreeMap<String,Arc<Entry>>}
#[derive(Default)]pub(super) struct RegistryState{cache:Mutex<Snapshot>,list_cache:Mutex<Option<Arc<ListAggregate>>>,pub(super) wake:tokio::sync::Notify}
pub(super) type Registry=Arc<RegistryState>;
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    let mut q=c.prepare("PRAGMA table_info(devices)")?;let names=q.query_map([],|r|r.get::<_,String>(1))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    if !names.iter().any(|n|n=="inventory_revision"){c.execute("ALTER TABLE devices ADD COLUMN inventory_revision INTEGER NOT NULL DEFAULT 0",[])?;}
    Ok(())
}
fn snapshot(s:&App)->Snapshot{s.registry.cache.lock().map(|c|c.clone()).unwrap_or_default()}
fn matching<'a>(snap:&'a Snapshot,meta:&DeviceMeta,feed:&Option<FeedStamp>)->Option<&'a Entry>{
    display_entry(snap,meta).filter(|e|e.feed==scoped(feed,&e.vendor))
}
fn display_entry<'a>(snap:&'a Snapshot,meta:&DeviceMeta)->Option<&'a Entry>{
    snap.entries.get(&meta.id).filter(|e|e.revision==meta.revision).map(Arc::as_ref)
}
pub(super) fn cached_assessment(s:&App,id:&str,revision:i64,inventory_digest:Option<[u8;32]>)->Option<Value>{
    let entry=s.registry.cache.lock().ok()?.entries.get(id)?.clone();
    if (entry.revision!=revision&&(inventory_digest.is_none()||entry.inventory_digest!=inventory_digest))||entry.feed!=scoped(&stamp(s),&entry.vendor)||now().saturating_sub(entry.calculated_at)>=300||entry.status=="feed_unavailable"{return None}
    Some(entry.assessment.clone())
}
// Notices are informational, independent of the approved installation plan.
fn direct_app_notices(i:&Inventory,assessment:&Value)->Vec<patch::ManualAppNotice>{
    use isec_update_center::inventory::macos_apps::{Origin,Scope};
    if i.platform!=Platform::Macos{return vec![]}
    let mut identities=BTreeMap::<(&str,&str),usize>::new();
    for a in &i.mac_apps{if let Some(v)=a.observed_version(){*identities.entry((&a.name,v)).or_default()+=1;}}
    let direct:BTreeSet<_>=i.mac_apps.iter().filter(|a|a.scope!=Scope::System&&matches!(a.origin,Origin::Unattributed|Origin::ConflictingEvidence)
        &&a.homebrew_receipt.is_none()&&!a.store_receipt
        &&!a.microsoft_update.as_ref().is_some_and(|o|o.native_ready&&a.microsoft_signature_verified))
        .filter_map(|a|a.observed_version().map(|v|(a.name.as_str(),v)))
        .filter(|key|identities.get(key)==Some(&1)).collect();
    let mut grouped=BTreeMap::<(&str,&str),(BTreeSet<String>,bool)>::new();
    if let Some(items)=assessment["items"].as_array(){for f in items{
        if !app_cve::is_review(f){continue}
        let (Some(name),Some(version),Some(cve))=(f["source_package"].as_str(),f["source_version"].as_str(),f["cve"].as_str())else{continue};
        if !direct.contains(&(name,version))||!cve.starts_with("CVE-")||cve.len()>32||!cve.bytes().all(|c|c.is_ascii_uppercase()||c.is_ascii_digit()||c==b'-'){continue}
        let row=grouped.entry((name,version)).or_default();row.0.insert(cve.to_owned());row.1|=app_cve::is_review(f);
    }}
    grouped.into_iter().map(|((name,version),(ids,review))|patch::ManualAppNotice{name:name.to_owned(),version:version.to_owned(),cves:ids.into_iter().collect(),review}).collect()
}
pub(super) fn manual_app_notices(s:&App,id:&str,revision:i64,raw:&str)->Option<Vec<patch::ManualAppNotice>>{
    let i=serde_json::from_str::<Inventory>(raw).ok()?;
    if i.platform!=Platform::Macos{return Some(vec![])}
    // Reuse the current revision only. On a cold cache the caller may obtain
    // a single-device assessment using the shared view cache.
    let assessment=cached_assessment(s,id,revision,Some(digest(raw)))?;
    manual_app_notices_from_assessment(&i,&assessment)
}
pub(super) fn manual_app_notices_from_assessment(i:&Inventory,a:&Value)->Option<Vec<patch::ManualAppNotice>>{
    if !matches!(a["status"].as_str(),Some("ok"|"stale"|"partial"))||a["supplemental"]["status"]=="feed_unavailable"||a["supplemental"]["status"]=="index_pending"{return None}
    Some(direct_app_notices(i,a))
}
fn calculate(s:&App,meta:&DeviceMeta,inv:Option<Inventory>,feed:&Option<FeedStamp>,inventory_digest:Option<[u8;32]>)->Entry{
    let assessment=vendor_assessment(s,inv.as_ref(),true);
    let vendor=assessment["vendor"].as_str().unwrap_or("").to_owned();
    let status=assessment["status"].as_str().unwrap_or("feed_unavailable").to_owned();
    let os=inv.as_ref().map(|i|i.os_version.clone()).unwrap_or_default();
    let mut findings:BTreeMap<String,Vec<Value>>=BTreeMap::new();let mut fixes:BTreeMap<String,Vec<Update>>=BTreeMap::new();
    let candidates=inv.as_ref().map(patch::available_plan).unwrap_or(Plan{updates:vec![]});
    // Available updates are indexed independently of CVE coverage. For
    // unsupported sources, show the observation but never make it actionable.
    let os_group=inv.as_ref().map(|i|format!("{} · {}",i.platform.as_str(),i.os_version)).unwrap_or_default();
    let mut updates=Vec::new();
    if let Some(i)=inv.as_ref(){
        let exact:BTreeMap<_,_>=candidates.updates.iter().map(|u|((u.source.as_str(),u.name.as_str(),u.target.as_str()),u)).collect();
        let expanded=isec_update_center::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,22));
        let store=if expanded{isec_update_center::inventory::macos_apps::manual_candidates(i)}else{vec![]};
        let mau=if expanded{isec_update_center::inventory::mau::native_candidates(i)}else{vec![]};
        let separate:BTreeMap<_,_>=store.iter().map(|u|((isec_update_center::inventory::macos_apps::STORE_REVIEW,u.name.as_str(),u.target.as_str()),u))
            .chain(mau.iter().map(|u|((isec_update_center::inventory::mau::SOURCE,u.name.as_str(),u.target.as_str()),u))).collect();
        let mut installed=BTreeMap::new();for p in &i.packages{installed.entry((p.source.as_str(),p.name.as_str())).and_modify(|v|*v=None).or_insert(Some(p.version.as_str()));}
        let mut seen=BTreeSet::new();
        for a in &i.available{
            if !seen.insert((&a.source,&a.name,&a.target)){continue}
            updates.push(CatalogItem{source:a.source.clone(),name:a.name.clone(),target:a.target.clone(),installed:(if a.source==isec_update_center::inventory::macos_apps::STORE_REVIEW{isec_update_center::inventory::macos_apps::installed_review(i,&a.name)}else if a.source==isec_update_center::inventory::mau::SOURCE{isec_update_center::inventory::mau::installed_review(i,&a.name)}else{let source=if a.source==isec_update_center::inventory::homebrew::REVIEW{isec_update_center::inventory::homebrew::FORMULA}else{a.source.as_str()};installed.get(&(source,a.name.as_str())).copied().flatten()}).map(str::to_owned),candidate:exact.get(&(a.source.as_str(),a.name.as_str(),a.target.as_str())).or_else(||separate.get(&(a.source.as_str(),a.name.as_str(),a.target.as_str()))).map(|u|(**u).clone())});
        }
    }
    let apt:BTreeMap<_,_>=candidates.updates.iter().filter(|u|u.source==PatchSource::Apt).map(|u|(u.name.as_str(),u)).collect();
    let rpm:BTreeMap<_,_>=candidates.updates.iter().filter(|u|u.source==PatchSource::Rpm).map(|u|(u.name.as_str(),u)).collect();
    if let Some(items)=assessment["items"].as_array(){for finding in items{
        let Some(cve)=finding["cve"].as_str()else{continue};findings.entry(cve.to_owned()).or_default().push(finding.clone());
        if app_cve::is_review(finding){continue}
        // Only a vendor-published fix for the exact release, with a known
        // comparable binary/source version and an actually offered candidate.
        if status=="partial"&&matches!(vendor.as_str(),"fedora"|"rhel"|"rocky"|"almalinux"){
            if let (Some(i),Some(bins))=(inv.as_ref(),finding["binaries"].as_array()){
                for name in bins.iter().filter_map(Value::as_str){
                    if let Some(u)=rpm.get(name){
                        if let Some(pinned)=crate::vendor_evidence::rpm_fix(i,u,finding){
                            let list=fixes.entry(cve.to_owned()).or_default();
                            if !list.iter().any(|v|v.name==u.name&&v.source==u.source){list.push(pinned);}
                        }
                    }
                }
            }
        }
        if status!="ok"||!matches!(vendor.as_str(),"canonical"|"debian"){continue}
        let (Some(fixed),Some(source_version),Some(bins))=(finding["fixed_source_version"].as_str(),finding["source_version"].as_str(),finding["binaries"].as_array())else{continue};
        for name in bins.iter().filter_map(Value::as_str){if let Some(u)=apt.get(name){
            let proven=if vendor=="canonical"{
                patch::debian_cmp(&u.installed,source_version)==Some(Ordering::Equal)&&matches!(patch::debian_cmp(&u.target,fixed),Some(Ordering::Equal|Ordering::Greater))
            }else{
                inv.as_ref().is_some_and(|i|crate::vendor_evidence::debian_suite(i).is_some_and(|suite|{
                    // Candidate must come exclusively from the locally trusted
                    // Debian suite, have the same source name, and a source
                    // version at or above the vendor fix. No policy auto-run.
                    crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,7,4))
                    && finding["state"]=="affected_version"
                    && i.sources.iter().any(|s|s.source=="apt_origin"&&s.state=="ok")
                    && {
                        let mut evidence=i.apt_evidence.iter().filter(|e|e.name==u.name&&e.installed==u.installed&&e.target==u.target);
                        evidence.next().is_some_and(|e|crate::vendor_evidence::valid_apt(e)
                            &&crate::vendor_evidence::suite_matches(suite,&e.suite)&&finding["source_package"].as_str()==Some(e.source_package.as_str())
                            &&matches!(patch::debian_cmp(&e.source_version,fixed),Some(Ordering::Equal|Ordering::Greater)))
                            && evidence.next().is_none()
                    }
                }))
            };
            if proven{
                let list=fixes.entry(cve.to_owned()).or_default();if !list.iter().any(|v|v.name==u.name){list.push((**u).clone());}
            }
        }}
    }}
    let counts=json!({"status":status,"total":assessment["cve_count"],"critical":assessment["critical"],"high":assessment["high"],"fetched_at":assessment["fetched_at"],"review_cves":assessment["review_cves"],"investigating_cves":assessment["investigating_cves"],"review_total":assessment["review_total"]});
    Entry{revision:meta.revision,inventory_digest,feed:scoped(feed,&vendor),calculated_at:now(),assessment,status,vendor,os,os_group,updates,counts,findings,fixes}
}
fn rebuild(s:&App)->Result<(),ApiError>{
    let feed=stamp(s);let old=snapshot(s);let devices={let c=db(s)?;active_devices(&c)?};
    let active=devices.iter().map(|m|m.id.clone()).collect::<BTreeSet<_>>();
    for meta in devices{
        if matching(&old,&meta,&feed).is_some_and(|e|now().saturating_sub(e.calculated_at)<if e.status=="feed_unavailable"{30}else{300}){continue}
        let raw:Option<(Option<String>,i64)>={let c=db(s)?;c.query_row("SELECT inventory_json,inventory_revision FROM devices WHERE id=?1 AND revoked=0",[&meta.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?};
        let Some((raw,revision))=raw else{continue};if revision!=meta.revision{continue}
        let inventory_digest=raw.as_deref().map(digest);
        // Keep the monotonic revision for claims and Store reconciliation,
        // but do not repeat expensive CVE queries for byte-identical snapshots.
        // Feed stamp and the original evaluation age still invalidate reuse.
        let reusable=old.entries.get(&meta.id).filter(|e|inventory_digest.is_some()&&e.inventory_digest==inventory_digest
            &&e.feed==scoped(&feed,&e.vendor)&&e.status!="feed_unavailable"&&now().saturating_sub(e.calculated_at)<300);
        let entry=if let Some(previous)=reusable{
            let mut entry=(**previous).clone();entry.revision=meta.revision;Arc::new(entry)
        }else{
            let inv=raw.and_then(|v|serde_json::from_str::<Inventory>(&v).ok());Arc::new(calculate(s,&meta,inv,&feed,inventory_digest))
        };
        // Record first observations only from current, usable assessments.
        if matches!(entry.status.as_str(),"ok"|"partial")&&entry.feed==scoped(&stamp(s),&entry.vendor){
            let ids=entry.findings.iter().filter(|(_,items)|items.iter().any(mosaic_confirmed)).map(|(id,_)|id.clone()).collect::<BTreeSet<_>>();
            if let Err(_)=dashboard_events::observe_cves(s,&meta.id,meta.revision,&ids){eprintln!("dashboard CVE observation failed")}
        }
        // Publish each completed device, never discard an entire fleet pass
        // merely because another feed arrived. A stale input stamp is visible
        // to readers but strict matching still gates all actions.
        if let Ok(mut cache)=s.registry.cache.lock(){cache.entries.insert(meta.id,entry);cache.built_at=Some(now());cache.generation=cache.generation.wrapping_add(1);}
    }
    if let Ok(mut cache)=s.registry.cache.lock(){let before=cache.entries.len();cache.entries.retain(|id,_|active.contains(id));if before!=cache.entries.len(){cache.generation=cache.generation.wrapping_add(1);}}
    Ok(())
}
pub(super) async fn maintain(s:App){loop{
    let copy=s.clone();let result=tokio::task::spawn_blocking(move||rebuild(&copy)).await;if !matches!(result,Ok(Ok(()))){eprintln!("fleet CVE index rebuild failed")}
    tokio::select!{_=tokio::time::sleep(std::time::Duration::from_secs(3))=>{},_=s.registry.wake.notified()=>{}}
}}
fn assessed(e:&Entry)->bool{matches!(e.status.as_str(),"ok"|"stale"|"partial")}
fn meta_from_row(r:&Value)->Option<DeviceMeta>{Some(DeviceMeta{id:r["id"].as_str()?.to_owned(),label:r["label"].as_str()?.to_owned(),revision:r["inventory_revision"].as_i64()?,inventory_at:r["inventory_at"].as_i64(),workstation:r["classification"]["role"]=="workstation"})}
pub(super) fn decorate(s:&App,rows:&mut[Value])->Value{
    let snap=snapshot(s);let feed=stamp(s);let mut unique=BTreeSet::new();let(mut evaluated,mut affected,mut total,mut refreshing)=(0,0,0,0);
    for r in rows{if r["revoked"]==true||r["approval"]!="approved"{r["cve"]=json!({"status":"not_applicable"});continue}total+=1;
        let Some(meta)=meta_from_row(r)else{continue};
        if let Some(e)=display_entry(&snap,&meta){r["cve"]=e.counts.clone();if matching(&snap,&meta,&feed).is_none(){r["cve"]["refreshing"]=json!(true);refreshing+=1;}if assessed(e){evaluated+=1;if !e.findings.is_empty(){affected+=1}unique.extend(e.findings.keys().cloned());}}
        else{r["cve"]=json!({"status":if meta.inventory_at.is_none(){"no_inventory"}else{"indexing"}})}
    }
    json!({"devices":total,"evaluated":evaluated,"affected":affected,"unique_cves":unique.len(),"unique_vulnerabilities":unique.len(),"refreshing":refreshing,"indexed_at":snap.built_at})
}
#[derive(Default)]struct Summary{priority:String,devices:usize,fixable:usize,updates:usize,review_devices:usize}
fn rank(s:&str)->usize{match s{"critical"=>4,"high"=>3,"medium"=>2,"low"=>1,_=>0}}
fn strongest(items:&[Value])->String{items.iter().filter_map(|x|x["priority"].as_str()).max_by_key(|s|rank(s)).unwrap_or("unknown").to_owned()}
#[derive(Deserialize)]pub(super) struct Filter{#[serde(default)]q:String,#[serde(default)]source:String,#[serde(default)]priority:String,#[serde(default)]risk:String,#[serde(default)]kev:bool,#[serde(default)]exploit:String,#[serde(default)]exploit_epss:bool,min_cvss:Option<f64>,min_epss:Option<f64>,#[serde(default)]sort:String,#[serde(default)]offset:usize,#[serde(default="page_size")]limit:usize}
fn page_size()->usize{100}
fn current(s:&App)->Result<(Snapshot,Option<FeedStamp>,Vec<DeviceMeta>),ApiError>{let devices={let c=db(s)?;active_devices(&c)?};Ok((snapshot(s),stamp(s),devices))}
pub(super) async fn list(State(s):State<App>,h:HeaderMap,Query(f):Query<Filter>)->Api{
    admin(&s,&h)?;
    if !matches!(f.source.as_str(),""|"cve")||!matches!(f.exploit.as_str(),""|"present"|"review"|"not_found"|"unknown")||!matches!(f.risk.as_str(),""|"p1"|"p2"|"p3"|"p4"|"unknown")||!matches!(f.sort.as_str(),""|"risk"|"devices"|"cvss"|"epss")||f.min_cvss.is_some_and(|x|!x.is_finite()||!(0.0..=10.0).contains(&x))||f.min_epss.is_some_and(|x|!x.is_finite()||!(0.0..=1.0).contains(&x)){return Err(bad("invalid risk filters"))}
    Ok(Json(tokio::task::spawn_blocking(move||list_impl(&s,f)).await.map_err(|_|bad("CVE list unavailable"))??))
}
// Cache the filter-independent display index, not executable update plans.
// The current device list/revisions, feed generation, risk DB and short TTL
// jointly invalidate it. No full fleet walk or risk JSON reconstruction on
// repeated filtering, paging or ordinary UI refreshes.
const LIST_CACHE_MAX:usize=50_000;
const LIST_CACHE_TTL:std::time::Duration=std::time::Duration::from_secs(20);
#[derive(PartialEq,Eq)]struct ListKey{generation:u64,devices:Vec<DeviceMeta>,feed:Option<FeedStamp>,risk:Option<risk::DisplayStamp>}
struct ListAggregate{mosaic:BTreeMap<String,Value>,key:ListKey,at:std::time::Instant,rows:Vec<(String,Summary,Value)>,evaluated:usize,affected:usize,indexing:usize,stale:usize,indexed_at:Option<i64>,risk_summary:Value}
fn list_key(s:&App,snap:&Snapshot,feed:Option<FeedStamp>,devices:Vec<DeviceMeta>)->ListKey{
    ListKey{generation:snap.generation,devices,feed,risk:risk::display_stamp(&s.risk.path)}
}
fn list_aggregate(s:&App,snap:&Snapshot,key:ListKey)->Arc<ListAggregate>{
    if let Ok(cache)=s.registry.list_cache.lock(){if let Some(a)=cache.as_ref().filter(|a|a.key==key&&a.at.elapsed()<LIST_CACHE_TTL){return a.clone()}}
    let at=std::time::Instant::now();
    let (aggregate,complete)=build_list_aggregate(s,snap,key,at);
    let aggregate=Arc::new(aggregate);
    if complete&&aggregate.rows.len()<=LIST_CACHE_MAX&&aggregate.key.risk==risk::display_stamp(&s.risk.path){
        if let Ok(mut cache)=s.registry.list_cache.lock(){*cache=Some(aggregate.clone());}
    }
    aggregate
}
fn build_list_aggregate(s:&App,snap:&Snapshot,key:ListKey,at:std::time::Instant)->(ListAggregate,bool){
    let devices=&key.devices;let feed=&key.feed;let mut map=BTreeMap::<String,Summary>::new();let(mut evaluated,mut affected,mut indexing,mut stale)=(0,0,0,0);
    for m in devices{let Some(e)=display_entry(snap,m)else{if m.inventory_at.is_some(){indexing+=1}continue};let current=matching(snap,m,feed).is_some();if !current{indexing+=1}if !assessed(e){continue}evaluated+=1;if e.status=="stale"||!current{stale+=1}if !e.findings.is_empty(){affected+=1}
        for (cve,items) in &e.findings{let x=map.entry(cve.clone()).or_default();let p=strongest(items);if rank(&p)>=rank(&x.priority){x.priority=p}x.devices+=1;
            if items.iter().all(|v|matches!(v["evidence"].as_str(),Some("redhat_vex"|"central_rpm_updateinfo"|"apple_security_advisory"|"nvd_applicability_review"|"nvd_cna_affected_review"|"kaspersky_advisory_review"))){x.review_devices+=1;}
            if let Some(v)=e.fixes.get(cve).filter(|v|current&&m.workstation&&!v.is_empty()){x.fixable+=1;x.updates+=v.len();}
        }
    }
    let ids:BTreeSet<_>=map.keys().cloned().collect();let infos=risk::display_lookup(&s.risk.path,&ids);
    let complete=infos.len()==ids.len();
    let mut urgent=0;let mut kev_count=0;let mut cvss_scored=0;let mut epss_scored=0;let mut public_exploits=0;let mut exploit_epss=0;
    // Reuse the exact risk input batch for every device. Memoize CVE/severity
    // combinations; do not elevate a local finding using fleet-wide severity.
    let mut memo=BTreeMap::<(String,String),Value>::new();
    let mut mosaic=BTreeMap::new();
    for m in devices{
        if let Some(e)=display_entry(snap,m).filter(|e|assessed(e)){
            let counts=mosaic_counts(&e.findings,|id,p|memo.entry((id.to_owned(),p.to_owned())).or_insert_with(||risk::describe(infos.get(id),p,s.risk.exploit_epss_threshold)).clone());
            mosaic.insert(m.id.clone(),counts);
        }
    }
    let rows=map.into_iter().map(|(id,x)|{
        let r=risk::describe(infos.get(&id),&x.priority,s.risk.exploit_epss_threshold);
        if r["priority"]=="p1"{urgent+=1}if r["kev"]==true{kev_count+=1}if !r["cvss"].is_null(){cvss_scored+=1}if !r["epss"].is_null(){epss_scored+=1}if r["public_exploit"]["status"]=="present"{public_exploits+=1}if r["public_exploit"]["combined"]==true{exploit_epss+=1}
        (id,x,r)
    }).collect();
    (ListAggregate{mosaic,key,at,rows,evaluated,affected,indexing,stale,indexed_at:snap.built_at,risk_summary:json!({"urgent":urgent,"kev":kev_count,"cvss_scored":cvss_scored,"epss_scored":epss_scored,"public_exploits":public_exploits,"exploit_epss":exploit_epss})},complete)
}
// Only version-confirmed vendor findings and the existing local repository
// advisory evidence enter the confirmed mosaic. All other evidence is review.
fn confirmed_severity(items:&[Value])->Option<&str>{items.iter().filter(|v|mosaic_confirmed(v)).map(|v|v["priority"].as_str().unwrap_or("unknown")).max_by_key(|p|rank(p))}
fn mosaic_counts(findings:&BTreeMap<String,Vec<Value>>,mut describe:impl FnMut(&str,&str)->Value)->Value{
    let mut confirmed=0;let mut review=0;let mut severity_pairs=[0usize;5];let mut priority="unknown".to_owned();let mut kev=0;let mut exploit_epss=0;
    for (id,items) in findings{
        let Some(severity)=confirmed_severity(items)else{review+=1;continue};
        confirmed+=1;severity_pairs[rank(severity)]+=1;
        let r=describe(id,severity);
        let p=r["priority"].as_str().unwrap_or("unknown");
        if risk::priority_rank(p)>risk::priority_rank(&priority){priority=p.to_owned()}
        if r["kev"]==true{kev+=1}
        if r["public_exploit"]["combined"]==true{exploit_epss+=1}
    }
    json!({"confirmed":confirmed,"review":review,"priority":priority,"kev":kev,"exploit_epss":exploit_epss,"severity_pairs":{"critical":severity_pairs[4],"high":severity_pairs[3],"medium":severity_pairs[2],"low":severity_pairs[1],"unknown":severity_pairs[0]}})
}
const MOSAIC_MAX_AGE:i64=24*3600;
const DASHBOARD_INDEX_MAX_AGE:i64=600;
fn dashboard_entry_current(e:&Entry,t:i64)->bool{matches!(e.status.as_str(),"ok"|"partial")&&t.saturating_sub(e.calculated_at)<=DASHBOARD_INDEX_MAX_AGE}
pub(super) async fn dashboard(State(s):State<App>,h:HeaderMap,Query(scope):Query<dashboard_scope::Scope>)->Api{
    admin(&s,&h)?;scope.validate()?;
    Ok(Json(tokio::task::spawn_blocking(move||dashboard_impl(&s,&scope)).await.map_err(|_|bad("Dashboard unavailable"))??))
}
#[derive(Default)]
struct ApplicationRisk{confirmed_pairs:usize,review_pairs:usize,confirmed_devices:usize,review_devices:usize,priority:String}
fn accumulate_applications(apps:&mut BTreeMap<(String,String),ApplicationRisk>,entry:&Entry){
    // Per-device, per-component, per-CVE deduplication. Vendor and package
    // namespace are retained; a potential match never becomes confirmed.
    let mut local=BTreeMap::<(String,String),BTreeMap<String,(bool,String)>>::new();
    for (id,items) in &entry.findings{
        for v in items{
            let Some(name)=v["source_package"].as_str().filter(|n|!n.is_empty())else{continue};
            let vendor=v["vendor"].as_str().filter(|v|!v.is_empty()).unwrap_or(&entry.vendor);
            let confirmed=mosaic_confirmed(v);
            let priority=v["priority"].as_str().unwrap_or("unknown");
            let slot=local.entry((vendor.to_owned(),name.to_owned())).or_default().entry(id.clone()).or_insert((false,"unknown".into()));
            if confirmed{if !slot.0||rank(priority)>rank(&slot.1){slot.1=priority.to_owned()}slot.0=true;}
        }
    }
    for (key,findings) in local{
        let row=apps.entry(key).or_default();
        let confirmed=findings.values().filter(|(yes,_)|*yes).count();
        let review=findings.len()-confirmed;
        row.confirmed_pairs+=confirmed;row.review_pairs+=review;
        if confirmed>0{row.confirmed_devices+=1}if review>0{row.review_devices+=1}
        for (yes,p) in findings.values(){if *yes&&rank(p)>rank(&row.priority){row.priority=p.clone()}}
    }
}
fn application_summary(apps:BTreeMap<(String,String),ApplicationRisk>)->Value{
    let total=apps.len();
    let mut rows=apps.into_iter().collect::<Vec<_>>();
    rows.sort_by(|a,b|b.1.confirmed_devices.cmp(&a.1.confirmed_devices).then(b.1.confirmed_pairs.cmp(&a.1.confirmed_pairs)).then(b.1.review_devices.cmp(&a.1.review_devices)).then(b.1.review_pairs.cmp(&a.1.review_pairs)).then(a.0.cmp(&b.0)));
    json!({"total_components":total,"items":rows.into_iter().take(12).map(|((vendor,name),r)|json!({"vendor":vendor,"name":name,"confirmed_pairs":r.confirmed_pairs,"review_pairs":r.review_pairs,"confirmed_devices":r.confirmed_devices,"review_devices":r.review_devices,"priority":if r.priority.is_empty(){"unknown"}else{&r.priority}})).collect::<Vec<_>>()})
}
// Lightweight history sampler: no risk enrichment, app ranking or UI request.
pub(super) fn dashboard_history_summary(s:&App)->Result<Value,ApiError>{
    let(snap,feed,devices)=current(s)?;
    let t=now();let approved=devices.len();let mut evaluated=0usize;let mut partial=0usize;let mut affected=0usize;let mut pairs=0usize;let mut unique=BTreeSet::new();let mut severity=[0usize;5];
    for m in &devices{
        if !m.inventory_at.is_some_and(|ts|t.saturating_sub(ts)<=MOSAIC_MAX_AGE){continue}
        let Some(e)=matching(&snap,m,&feed)else{continue};
        if !dashboard_entry_current(e,t){continue}
        evaluated+=1;
        if e.status=="partial"||e.assessment["supplemental"].is_object(){partial+=1}
        let mut count=0usize;
        for(id,items)in &e.findings{
            if let Some(level)=confirmed_severity(items){
                count+=1;unique.insert(id);severity[rank(level)]+=1;
            }
        }
        if count>0{affected+=1;pairs+=count;}
    }
    Ok(json!({"approved_devices":approved,"evaluated_devices":evaluated,"partial_devices":partial,"unassessed_devices":approved-evaluated,"affected_devices":if evaluated>0{Some(affected)}else{None},"confirmed_pairs":if evaluated>0{Some(pairs)}else{None},"unique_confirmed_cves":if evaluated>0{Some(unique.len())}else{None},"severity_pairs":if evaluated>0{json!({"critical":severity[4],"high":severity[3],"medium":severity[2],"low":severity[1],"unknown":severity[0]})}else{Value::Null},"observed_at":t}))
}
fn dashboard_impl(s:&App,scope:&dashboard_scope::Scope)->Result<Value,ApiError>{
    // Read scope and device revisions together. Keep the existing shared
    // risk cache independent of the selected view.
    let(devices,selected)={let mut c=db(s)?;let tx=c.transaction()?;let result=(active_devices(&tx)?,scope.ids(&tx)?);tx.commit()?;result};
    dashboard_for_devices(s,scope,devices,selected,now())
}
// Shared calculation for legacy per-device API and compact overview. The
// caller obtains membership and inventory metadata in the same DB snapshot.
fn dashboard_for_devices(s:&App,scope:&dashboard_scope::Scope,devices:Vec<DeviceMeta>,selected:BTreeSet<String>,t:i64)->Result<Value,ApiError>{
    let snap=snapshot(s);let feed=stamp(s);
    let aggregate=list_aggregate(s,&snap,list_key(s,&snap,feed,devices));
    let mut rows=Vec::with_capacity(selected.len());
    let mut confirmed_unique=BTreeSet::new();let mut apps=BTreeMap::new();
    let mut pairs=0usize;let mut review=0u64;let mut affected=0usize;let mut incomplete=0usize;let mut evaluated=0usize;let mut partial_devices=0usize;
    let levels=["critical","high","medium","low","unknown"];let mut severity=[0u64;5];
    for m in aggregate.key.devices.iter().filter(|m|selected.contains(&m.id)){
        let entry=display_entry(&snap,m);
        let current=matching(&snap,m,&aggregate.key.feed).is_some();
        let old=m.inventory_at.is_some_and(|ts|t.saturating_sub(ts)>MOSAIC_MAX_AGE);
        let status=if m.inventory_at.is_none(){"no_inventory"}else if old{"stale"}else if entry.is_none(){"indexing"}else if !current||entry.is_some_and(|e|e.status=="stale"||t.saturating_sub(e.calculated_at)>DASHBOARD_INDEX_MAX_AGE){"stale"}else if entry.is_some_and(|e|dashboard_entry_current(e,t)){"current"}else{"unavailable"};
        let partial=entry.is_some_and(|e|e.status=="partial"||e.assessment["supplemental"].is_object());
        let mut counts=aggregate.mosaic.get(&m.id).cloned().unwrap_or(Value::Null);
        let state=if status!="current"{counts=Value::Null;status}else{
            evaluated+=1;if partial{partial_devices+=1}
            if let Some(e)=entry{accumulate_applications(&mut apps,e);}
            let n=counts["confirmed"].as_u64().unwrap_or(0) as usize;
            review+=counts["review"].as_u64().unwrap_or(0);
            for (i,p) in levels.iter().enumerate(){severity[i]+=counts["severity_pairs"][*p].as_u64().unwrap_or(0)}
            if n>0{
                affected+=1;pairs+=n;
                if let Some(e)=entry{for(id,items)in &e.findings{if items.iter().any(mosaic_confirmed){confirmed_unique.insert(id.clone());}}}
                counts["priority"].as_str().unwrap_or("unknown")
            }else if counts["review"].as_u64().unwrap_or(0)>0{"review"}else if partial{"partial"}else{"clear"}
        };
        if status!="current"||partial{incomplete+=1}
        rows.push(json!({"id":m.id,"revision":m.revision,"inventory_at":m.inventory_at,"state":state,"partial":status=="current"&&partial,"counts":counts}));
    }
    let known=evaluated>0;
    let severity_pairs=if known{json!({"critical":severity[0],"high":severity[1],"medium":severity[2],"low":severity[3],"unknown":severity[4]})}else{Value::Null};
    Ok(json!({"scope":scope,"devices":rows,"summary":{"approved_devices":selected.len(),"evaluated_devices":evaluated,"partial_devices":partial_devices,"affected_devices":known.then_some(affected),"confirmed_pairs":known.then_some(pairs),"unique_confirmed_cves":known.then_some(confirmed_unique.len()),"review_pairs":known.then_some(review),"severity_pairs":severity_pairs,"incomplete_devices":incomplete},"indexed_at":aggregate.indexed_at,"inventory_max_age_seconds":MOSAIC_MAX_AGE,"applications":if known{application_summary(apps)}else{Value::Null},"server_time":t}))
}
// Compact overview reads only the lightweight inventory summary and metadata.
// No full inventory, enrollment JSON, CVE list or per-device risk row is sent.
#[derive(Default,Deserialize)]
#[serde(default,deny_unknown_fields)]
pub(super) struct OverviewFilter{role:String,platform:String,environment:String,group:String,mode:String,priority:String,signal:String}
impl OverviewFilter{
    fn scope(&self)->dashboard_scope::Scope{dashboard_scope::Scope{role:self.role.clone(),platform:self.platform.clone(),environment:self.environment.clone(),group:self.group.clone()}}
    fn validate(&self)->Result<(),ApiError>{
        self.scope().validate()?;
        if !matches!(self.mode.as_str(),""|"risk"|"updates")||!matches!(self.priority.as_str(),""|"p1"|"p2"|"p3"|"p4"|"unknown")||!matches!(self.signal.as_str(),""|"kev"|"exploit_epss"){return Err(bad("invalid overview display filter"))}Ok(())
    }
    fn mode(&self)->&str{if self.mode=="updates"{"updates"}else{"risk"}}
}
#[derive(Clone)]
struct OverviewDevice{id:String,label:String,platform:String,role:String,approved:bool,inventory_at:Option<i64>,last_seen:Option<i64>,available:Option<u64>,active:bool,reboot:Option<bool>}
fn overview_devices(c:&Connection,scope:&dashboard_scope::Scope)->Result<Vec<OverviewDevice>,ApiError>{
    let mut q=c.prepare("SELECT d.id,COALESCE(json_extract(v.summary_json,'$.hostname'),d.label),d.platform,COALESCE(r.override_role,json_extract(r.automatic_json,'$.role'),'unknown'),COALESCE(e.state,'approved')='approved',d.inventory_at,d.last_seen,json_extract(v.summary_json,'$.available_count'),
        (EXISTS(SELECT 1 FROM jobs WHERE device_id=d.id AND status IN ('queued','leased','running','awaiting_user')) OR EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=d.id AND status IN ('awaiting_user','awaiting_operator','running','awaiting_store','reboot_required'))),
        json_extract(v.summary_json,'$.reboot_required')
        FROM devices d LEFT JOIN device_roles r ON r.device_id=d.id LEFT JOIN enrollments e ON e.device_id=d.id LEFT JOIN device_inventory_summary v ON v.device_id=d.id LEFT JOIN policy_members m ON m.device_id=d.id LEFT JOIN policy_groups g ON g.id=m.group_id AND g.archived=0
        WHERE d.revoked=0 AND (?1='' OR COALESCE(r.override_role,json_extract(r.automatic_json,'$.role'),'unknown')=?1) AND (?2='' OR d.platform=?2) AND (?3='' OR COALESCE(r.environment,'')=?3) AND (?4='' OR (?4='none' AND g.id IS NULL) OR g.id=?4) ORDER BY d.id")?;
    let rows=q.query_map(params![scope.role,scope.platform,scope.environment,scope.group],|r|Ok(OverviewDevice{id:r.get(0)?,label:r.get(1)?,platform:r.get(2)?,role:r.get(3)?,approved:r.get(4)?,inventory_at:r.get(5)?,last_seen:r.get(6)?,available:r.get(7)?,active:r.get(8)?,reboot:r.get(9)?}))?.collect::<Result<Vec<_>,_>>()?;
    Ok(rows)
}
const OVERVIEW_OPTIONS_MAX:usize=200;
fn overview_options(c:&Connection)->Result<Value,ApiError>{
    let mut q=c.prepare("SELECT DISTINCT r.environment FROM device_roles r JOIN devices d ON d.id=r.device_id WHERE d.revoked=0 AND r.environment IS NOT NULL AND r.environment<>'' ORDER BY r.environment LIMIT ?1")?;
    let mut env=q.query_map([(OVERVIEW_OPTIONS_MAX+1) as i64],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    let mut q=c.prepare("SELECT DISTINCT g.id,g.name FROM policy_groups g JOIN policy_members m ON m.group_id=g.id JOIN devices d ON d.id=m.device_id WHERE d.revoked=0 AND g.archived=0 ORDER BY g.name,g.id LIMIT ?1")?;
    let mut groups=q.query_map([(OVERVIEW_OPTIONS_MAX+1) as i64],|r|Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?})))?.collect::<Result<Vec<_>,_>>()?;
    let truncated=env.len()>OVERVIEW_OPTIONS_MAX||groups.len()>OVERVIEW_OPTIONS_MAX;env.truncate(OVERVIEW_OPTIONS_MAX);groups.truncate(OVERVIEW_OPTIONS_MAX);
    Ok(json!({"environments":env,"groups":groups,"truncated":truncated}))
}
fn compact_overview(devices:&[OverviewDevice],mut board:Value,f:&OverviewFilter,options:Value,t:i64)->Value{
    let rows=board.get_mut("devices").and_then(|v|v.as_array_mut()).map(std::mem::take).unwrap_or_default();
    let evidence:BTreeMap<&str,&Value>=rows.iter().filter_map(|r|Some((r["id"].as_str()?,r))).collect();
    let(mut approved,mut online,mut stale,mut missing,mut update_known,mut update_devices,mut active)=(0usize,0usize,0usize,0usize,0usize,0usize,0usize);
    let mut roles=BTreeMap::<&str,usize>::new();let mut platforms=BTreeMap::<&str,usize>::new();
    let mut groups=BTreeMap::<(&str,&str),BTreeMap<&str,usize>>::new();
    let mut priorities=[0usize;4];let mut top=Vec::<(u8,u64,u64,Value)>::new();
    for d in devices{
        let role=match d.role.as_str(){"workstation"=>"ws","server"=>"servers",_=>"unknown"};
        let platform=match d.platform.as_str(){"linux"=>"linux","macos"=>"macos",_=>"other"};
        let fresh=d.inventory_at.is_some_and(|ts|t.saturating_sub(ts)<=MOSAIC_MAX_AGE);
        let row=evidence.get(d.id.as_str()).copied().filter(|r|d.approved);
        let counts=row.map(|r|&r["counts"]).filter(|v|v.is_object());
        let risk_state=row.and_then(|r|r["state"].as_str()).unwrap_or("indexing");
        let risk_state=match risk_state{"p1"=>"p1","p2"=>"p2","p3"=>"p3","p4"=>"p4","review"=>"review","partial"=>"partial","clear"=>"clear","stale"=>"stale","indexing"=>"indexing","no_inventory"=>"no_inventory","unavailable"=>"unavailable",_=>"unknown"};
        if d.approved{
            approved+=1;*roles.entry(role).or_default()+=1;*platforms.entry(platform).or_default()+=1;
            if d.last_seen.is_some_and(|ts|t.saturating_sub(ts)<=360){online+=1}
            if d.inventory_at.is_none(){missing+=1}else if !fresh{stale+=1}
            if fresh{if let Some(n)=d.available{update_known+=1;if n>0{update_devices+=1}}}
            if d.active{active+=1}
            if let Some(c)=counts{
                let kev=c["kev"].as_u64().unwrap_or(0);let n=c["confirmed"].as_u64().unwrap_or(0);
                if risk_state=="p1"{priorities[0]+=1}if risk_state=="p2"{priorities[1]+=1}if kev>0{priorities[2]+=1}if c["exploit_epss"].as_u64().unwrap_or(0)>0{priorities[3]+=1}
                if matches!(risk_state,"p1"|"p2"){
                    top.push((if risk_state=="p1"{1}else{2},kev,n,json!({"id":d.id,"label":d.label,"role":d.role,"state":risk_state,"confirmed":n})));
                }
            }
        }
        let included=(f.signal.is_empty()||counts.and_then(|c|c[&f.signal].as_u64()).unwrap_or(0)>0)&&(f.priority.is_empty()||counts.is_some_and(|c|c["priority"]==f.priority.as_str()&&c["confirmed"].as_u64().unwrap_or(0)>0));
        if !included{continue}
        let state=if !d.approved{"pending"}else if d.inventory_at.is_none(){"no_inventory"}else if !fresh{"stale"}else if f.mode()=="updates"{if d.reboot==Some(true){"reboot"}else if d.active{"active"}else{match d.available{None=>"unknown",Some(0)=>"no_updates",Some(_)=>"updates"}}}else{risk_state};
        *groups.entry((role,platform)).or_default().entry(state).or_default()+=1;
    }
    top.sort_by(|a,b|a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(b.2.cmp(&a.2)).then(a.3["label"].as_str().cmp(&b.3["label"].as_str())).then(a.3["id"].as_str().cmp(&b.3["id"].as_str())));
    let evaluated=board["summary"]["evaluated_devices"].as_u64().unwrap_or(0)>0;
    let group_rows:Vec<_>=groups.into_iter().map(|((role,platform),counts)|json!({"role":role,"platform":platform,"total":counts.values().sum::<usize>(),"counts":counts})).collect();
    board.as_object_mut().expect("board object").remove("devices");
    board["fleet"]=json!({"approved":approved,"pending":devices.len().saturating_sub(approved),"online":online,"stale":stale,"missing":missing,"update_known":update_known,"update_devices":update_devices,"active":active,"roles":roles,"platforms":platforms});
    board["distribution"]=json!({"mode":f.mode(),"priority":f.priority,"signal":f.signal,"groups":group_rows});
    board["priorities"]=if evaluated{json!({"p1":priorities[0],"p2":priorities[1],"kev":priorities[2],"exploit_epss":priorities[3]})}else{Value::Null};
    board["top_risk"]=json!(top.into_iter().take(8).map(|x|x.3).collect::<Vec<_>>());
    board["options"]=options;
    board
}
fn overview_impl(s:&App,f:&OverviewFilter)->Result<Value,ApiError>{
    let scope=f.scope();let t=now();
    let (meta,devices,options)={let mut c=db(s)?;let tx=c.transaction()?;let result=(active_devices(&tx)?,overview_devices(&tx,&scope)?,overview_options(&tx)?);tx.commit()?;result};
    let selected=devices.iter().filter(|d|d.approved).map(|d|d.id.clone()).collect::<BTreeSet<_>>();
    let board=dashboard_for_devices(s,&scope,meta,selected,t)?;
    Ok(compact_overview(&devices,board,f,options,t))
}
pub(super) async fn overview(State(s):State<App>,h:HeaderMap,Query(f):Query<OverviewFilter>)->Api{
    admin(&s,&h)?;f.validate()?;
    Ok(Json(tokio::task::spawn_blocking(move||overview_impl(&s,&f)).await.map_err(|_|bad("Dashboard overview unavailable"))??))
}
fn mosaic_confirmed(v:&Value)->bool{
    matches!(v["state"].as_str(),Some("affected_version"|"repository_advisory"))&&!app_cve::is_review(v)&&!matches!(v["evidence"].as_str(),Some("redhat_vex"|"central_rpm_updateinfo"|"apple_security_advisory"))
}

fn list_impl(s:&App,f:Filter)->Result<Value,ApiError>{
    let(snap,feed,devices)=current(s)?;
    let aggregate=list_aggregate(s,&snap,list_key(s,&snap,feed,devices));
    let q=f.q.to_ascii_lowercase();
    let score=|r:&Value,k:&str|r[k]["score"].as_f64().unwrap_or(-1.0);
    let mut rows:Vec<_>=aggregate.rows.iter().filter(|(id,x,r)|
        id.to_ascii_lowercase().contains(&q)&&(f.priority.is_empty()||x.priority==f.priority)&&(f.risk.is_empty()||r["priority"]==f.risk.as_str())&&(!f.kev||r["kev"]==true)&&(f.exploit.is_empty()||r["public_exploit"]["status"]==f.exploit.as_str())&&(!f.exploit_epss||r["public_exploit"]["combined"]==true)&&f.min_cvss.is_none_or(|v|score(r,"cvss")>=v)&&f.min_epss.is_none_or(|v|r["epss_status"]=="fresh"&&score(r,"epss")>=v)
    ).collect();
    rows.sort_by(|(ai,a,ar),(bi,b,br)|{
        let rr=risk::priority_rank(br["priority"].as_str().unwrap_or("")).cmp(&risk::priority_rank(ar["priority"].as_str().unwrap_or("")));
        let primary=match f.sort.as_str(){"devices"=>b.devices.cmp(&a.devices),"cvss"=>score(br,"cvss").total_cmp(&score(ar,"cvss")),"epss"=>score(br,"epss").total_cmp(&score(ar,"epss")),_=>rr};
        primary.then(rr).then(b.devices.cmp(&a.devices)).then(rank(&b.priority).cmp(&rank(&a.priority))).then(ai.cmp(bi))
    });
    let total=rows.len();let rows:Vec<_>=rows.into_iter().skip(f.offset).take(f.limit.clamp(1,200)).map(|(cve,x,r)|json!({"cve":cve,"priority":x.priority,"device_count":x.devices,"review_devices":x.review_devices,"fixable_devices":x.fixable,"update_count":x.updates,"risk":r})).collect();
    Ok(json!({"items":rows,"total":total,"unique_cves":aggregate.rows.len(),"unique_vulnerabilities":aggregate.rows.len(),"devices":aggregate.key.devices.len(),"evaluated":aggregate.evaluated,"affected":aggregate.affected,"indexing":aggregate.indexing,"stale":aggregate.stale,"indexed_at":aggregate.indexed_at,"risk_summary":aggregate.risk_summary,"scope":"Ubuntu/Debian APT, RPM local vendor advisories, RHEL VEX and Apple macOS/Safari and NVD application potential matches (partial coverage)"}))
}

pub(super) async fn detail(State(s):State<App>,h:HeaderMap,Path(cve):Path<String>)->Api{
    admin(&s,&h)?;let(snap,feed,devices)=current(&s)?;let mut rows=Vec::new();let mut fixable=0;let mut review_devices=0;let mut priority=String::new();
    for m in &devices{let Some(e)=display_entry(&snap,m)else{continue};let current=matching(&snap,m,&feed).is_some();let Some(items)=e.findings.get(&cve)else{continue};if items.iter().all(|v|matches!(v["evidence"].as_str(),Some("redhat_vex"|"central_rpm_updateinfo"|"apple_security_advisory"|"nvd_applicability_review"|"nvd_cna_affected_review"|"kaspersky_advisory_review"))){review_devices+=1;}let p=strongest(items);if rank(&p)>=rank(&priority){priority=p}let fixes=if current&&m.workstation{e.fixes.get(&cve).cloned().unwrap_or_default()}else{vec![]};if !fixes.is_empty(){fixable+=1}rows.push(json!({"device_id":m.id,"label":m.label,"os":e.os,"status":if current{e.status.as_str()}else{"stale"},"refreshing":!current,"findings":items,"updates":fixes,"inventory_at":m.inventory_at}));}
    if rows.is_empty(){return Err(missing())}
    let path=s.risk.path.clone();let id=cve.clone();let vendor=priority.clone();let threshold=s.risk.exploit_epss_threshold;
    let r=tokio::task::spawn_blocking(move||{let infos=risk::display_lookup(&path,&BTreeSet::from([id.clone()]));risk::describe(infos.get(&id),&vendor,threshold)}).await.map_err(|_|bad("risk enrichment unavailable"))?;
    Ok(Json(json!({"cve":cve,"priority":priority,"device_count":rows.len(),"review_devices":review_devices,"fixable_devices":fixable,"devices":rows,"risk":r})))
}
fn outcome(s:&App,m:&DeviceMeta,plan:Option<Plan>,revision:Option<i64>)->Value{
    let v=patch_api::approve_target(s,&m.id,plan,revision,true).unwrap_or_else(|e|json!({"status":"skipped","reason":e.1}));json!({"device_id":m.id,"label":m.label,"result":v})
}
fn bulk_summary(rows:Vec<Value>)->Value{let count=|status:&str|rows.iter().filter(|r|r["result"]["status"]==status).count();json!({"created":count("awaiting_user"),"extended":count("extended"),"already_approved":count("already_approved"),"skipped":count("skipped"),"devices":rows})}
fn bulk_cves(s:&App,cve:Option<&str>)->Result<Value,ApiError>{
    let(snap,feed,devices)=current(s)?;let mut rows=Vec::new();let mut unassessed=0;
    for m in &devices{let Some(e)=matching(&snap,m,&feed)else{unassessed+=1;continue};if e.status!="ok"{unassessed+=1;}if e.findings.is_empty()||cve.is_some_and(|id|!e.findings.contains_key(id)){continue}
        let mut updates=BTreeMap::new();let mut conflicts=BTreeSet::new();
        for(id,list)in &e.fixes{if cve.is_some_and(|v|v!=id){continue}for u in list{
            let key=(u.source,u.name.clone());if updates.get(&key).is_some_and(|old|old!=u){conflicts.insert(key.clone());}
            updates.insert(key,u.clone());
        }}
        for key in conflicts{updates.remove(&key);}
        if updates.is_empty(){rows.push(json!({"device_id":m.id,"label":m.label,"result":{"status":"skipped","reason":"no proven available fixed version for this inventory and current feed"}}));continue}
        if e.feed!=scoped(&stamp(s),&e.vendor){rows.push(json!({"device_id":m.id,"label":m.label,"result":{"status":"skipped","reason":"vulnerability feed changed; refresh registry"}}));continue}
        rows.push(outcome(s,m,Some(Plan{updates:updates.into_values().collect()}),Some(m.revision)));
    }
    if rows.is_empty(){return Err(conflict("no current affected devices; wait for index refresh"))}let mut result=bulk_summary(rows);result["unassessed"]=json!(unassessed);Ok(result)
}
pub(super) async fn approve_cve(State(s):State<App>,h:HeaderMap,Path(cve):Path<String>)->Api{admin(&s,&h)?;Ok(Json(tokio::task::spawn_blocking(move||bulk_cves(&s,Some(&cve))).await.map_err(|_|bad("bulk approval failed"))??))}
pub(super) async fn approve_all_cves(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;Ok(Json(tokio::task::spawn_blocking(move||bulk_cves(&s,None)).await.map_err(|_|bad("bulk approval failed"))??))}
pub(super) async fn approve_all_updates(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;Ok(Json(tokio::task::spawn_blocking(move||->Result<Value,ApiError>{let devices={let c=db(&s)?;active_devices(&c)?};Ok(bulk_summary(devices.iter().map(|m|outcome(&s,m,None,None)).collect()))}).await.map_err(|_|bad("bulk approval failed"))??))}

// Fleet patch catalog: group by observed OS, source, package and exact target.
// Only lightweight cached rows are returned, never full inventory/CVE payloads.
fn update_entry<'a>(snap:&'a Snapshot,m:&DeviceMeta)->Option<&'a Entry>{
    snap.entries.get(&m.id).filter(|e|e.revision==m.revision&&!e.os_group.is_empty()).map(Arc::as_ref)
}
fn fresh(m:&DeviceMeta)->bool{m.inventory_at.is_some_and(|t|now().saturating_sub(t)<=patch::MAX_INVENTORY_AGE)}
#[derive(Deserialize)]pub(super) struct UpdateFilter{#[serde(default)]os:String,#[serde(default)]q:String,#[serde(default)]offset:usize,#[serde(default="page_size")]limit:usize}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct UpdateKey{os:String,source:String,name:String,target:String}
impl UpdateKey{
    fn valid(&self)->bool{valid_text(&self.os,300)&&valid_text(&self.source,64)&&valid_text(&self.name,255)&&valid_text(&self.target,255)}
    fn matches(&self,e:&Entry,u:&CatalogItem)->bool{e.os_group==self.os&&u.source==self.source&&u.name==self.name&&u.target==self.target}
}
pub(super) async fn updates(State(s):State<App>,h:HeaderMap,Query(f):Query<UpdateFilter>)->Api{
    admin(&s,&h)?;
    let result=tokio::task::spawn_blocking(move||->Result<Value,ApiError>{
        let devices={let c=db(&s)?;active_devices(&c)?};let snap=snapshot(&s);
        let mut map=BTreeMap::<(String,String,String,String),(usize,usize)>::new();
        let mut groups=BTreeMap::<String,(usize,usize,usize)>::new();
        let mut indexing=0;
        for m in &devices{
            let Some(e)=update_entry(&snap,m)else{if m.inventory_at.is_some(){indexing+=1}continue};
            let g=groups.entry(e.os_group.clone()).or_default();g.0+=1;
            for u in &e.updates{
                let eligible=m.workstation&&fresh(m)&&u.candidate.is_some();g.1+=1;if eligible&&u.candidate.as_ref().is_some_and(|p|!matches!(p.source,PatchSource::AppStoreManual|PatchSource::MicrosoftOffice)){g.2+=1}
                let row=map.entry((e.os_group.clone(),u.source.clone(),u.name.clone(),u.target.clone())).or_default();row.0+=1;if eligible{row.1+=1}
            }
        }
        let q=f.q.to_ascii_lowercase();
        let rows:Vec<_>=map.into_iter().filter(|((os,source,name,target),_)|(f.os.is_empty()||os==&f.os)&&(q.is_empty()||[source,name,target].iter().any(|v|v.to_ascii_lowercase().contains(&q)))).collect();
        let total=rows.len();let items:Vec<_>=rows.into_iter().skip(f.offset).take(f.limit.clamp(1,200)).map(|((os,source,name,target),(devices,eligible))|json!({"os":os,"source":source,"name":name,"target":target,"device_count":devices,"eligible_devices":eligible})).collect();
        let groups:Vec<_>=groups.into_iter().map(|(os,(devices,updates,eligible))|json!({"os":os,"device_count":devices,"update_count":updates,"eligible_count":eligible})).collect();
        Ok(json!({"groups":groups,"items":items,"total":total,"indexing":indexing,"devices":devices.len(),"indexed_at":snap.built_at}))
    }).await.map_err(|_|bad("update catalog failed"))??;
    Ok(Json(result))
}
pub(super) async fn update_detail(State(s):State<App>,h:HeaderMap,Query(k):Query<UpdateKey>)->Api{
    admin(&s,&h)?;if !k.valid(){return Err(bad("invalid update key"))}
    let devices={let c=db(&s)?;active_devices(&c)?};let snap=snapshot(&s);let mut rows=Vec::new();
    for m in &devices{let Some(e)=update_entry(&snap,m)else{continue};for u in &e.updates{if k.matches(e,u){
        let mode=u.candidate.as_ref().map(|p|if p.source==PatchSource::AppStoreManual{"manual"}else if p.source==PatchSource::MicrosoftOffice{"separate_native"}else{"native"}).unwrap_or("review");
        let reason=if !m.workstation{"confirm workstation role; server updates require separate workflow"}else if !fresh(m){"inventory stale; scan first"}else if mode=="review"{"exact native plan or verified identity unavailable; use local vendor mechanism"}else{""};
        rows.push(json!({"device_id":m.id,"label":m.label,"installed":u.installed,"target":u.target,"inventory_at":m.inventory_at,"eligible":m.workstation&&fresh(m)&&u.candidate.is_some(),"mode":mode,"reason":reason}));
    }}}
    if rows.is_empty(){return Err(missing())}Ok(Json(json!({"devices":rows})))
}
fn bulk_updates(s:&App,os:&str,key:Option<&UpdateKey>)->Result<Value,ApiError>{
    let devices={let c=db(s)?;active_devices(&c)?};let snap=snapshot(s);let mut rows=Vec::new();
    for m in &devices{let Some(e)=update_entry(&snap,m)else{continue};
        if e.os_group!=os{continue}
        let matching:Vec<_>=e.updates.iter().filter(|u|key.is_none_or(|k|k.matches(e,u))).collect();
        if matching.is_empty(){continue}
        let separate=|u:&Update|matches!(u.source,PatchSource::AppStoreManual|PatchSource::MicrosoftOffice);
        let updates:Vec<_>=matching.iter().filter_map(|u|u.candidate.clone()).filter(|u|key.is_some()||!separate(u)).collect();
        if updates.is_empty()||!fresh(m){rows.push(json!({"device_id":m.id,"label":m.label,"result":{"status":"skipped","reason":if !fresh(m){"inventory stale; scan first"}else if key.is_none()&&matching.iter().any(|u|u.candidate.as_ref().is_some_and(separate)){"Store/MAU: approve exact application in catalog separately"}else{"exact supported candidate unavailable"}}}));continue}
        // A fleet click on a single Store/MAU offer creates an independent
        // locally consented assignment per device, never merges it into a
        // general install plan or a policy. Existing active jobs still gate it.
        if updates.len()==1&&separate(&updates[0]){
            let result=patch_api::approve_target(s,&m.id,Some(Plan{updates}),Some(m.revision),false).unwrap_or_else(|e|json!({"status":"skipped","reason":e.1}));
            rows.push(json!({"device_id":m.id,"label":m.label,"result":result}));
        }else{rows.push(outcome(s,m,Some(Plan{updates}),Some(m.revision)));}
    }
    if rows.is_empty(){return Err(conflict("no current matching updates; refresh catalog"))}
    Ok(bulk_summary(rows))
}
pub(super) async fn approve_update(State(s):State<App>,h:HeaderMap,Json(k):Json<UpdateKey>)->Api{
    admin(&s,&h)?;if !k.valid(){return Err(bad("invalid update key"))}
    Ok(Json(tokio::task::spawn_blocking(move||bulk_updates(&s,&k.os,Some(&k))).await.map_err(|_|bad("bulk approval failed"))??))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct OsGroup{os:String}
pub(super) async fn approve_os(State(s):State<App>,h:HeaderMap,Json(g):Json<OsGroup>)->Api{
    admin(&s,&h)?;if !valid_text(&g.os,300){return Err(bad("invalid OS group"))}
    Ok(Json(tokio::task::spawn_blocking(move||bulk_updates(&s,&g.os,None)).await.map_err(|_|bad("bulk approval failed"))??))
}

// Restricted policy input: only revision-matched, complete, fresh assessments
// and their vendor-proven exact update candidates. No guessed version matches.
pub(super) struct PolicyFinding{pub cve:String,pub priority:String,pub sources:Vec<String>,pub fixes:Vec<Update>}
pub(super) struct PolicyDevice{pub id:String,pub revision:i64,pub status:String,pub feed_key:Option<String>,pub findings:Vec<PolicyFinding>}
fn policy_stamp_key(f:&FeedStamp)->Option<String>{
    let f=f.canonical.as_ref()?;
    let t=f.modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(format!("{}:{}:{}",t.as_secs(),t.subsec_nanos(),f.size))
}
pub(super) fn policy_feed_key(s:&App)->Option<String>{stamp(s).as_ref().and_then(policy_stamp_key)}
pub(super) fn policy_devices(s:&App,ids:&BTreeSet<String>)->Result<Vec<PolicyDevice>,ApiError>{
    let(snap,feed,devices)=current(s)?;let feed_key=feed.as_ref().and_then(policy_stamp_key);
    let mut result=Vec::new();
    for m in devices.into_iter().filter(|m|ids.contains(&m.id)){
        let mut row=PolicyDevice{id:m.id.clone(),revision:m.revision,status:"indexing".into(),feed_key:feed_key.clone(),findings:vec![]};
        if !fresh(&m){row.status=if m.inventory_at.is_none(){"no_inventory"}else{"old_inventory"}.into();}
        else if let Some(e)=matching(&snap,&m,&feed){
            row.status=if matches!(e.vendor.as_str(),"debian"|"fedora"|"rhel"|"rocky"|"almalinux"){"unsupported".into()}else{e.status.clone()};
            if e.vendor=="canonical"&&e.status=="ok"&&e.counts["fetched_at"].as_i64().is_some_and(|t|now().saturating_sub(t)<=48*3600)&&feed_key.is_some(){
                row.findings=e.findings.iter().map(|(cve,items)|PolicyFinding{cve:cve.clone(),priority:{let p=strongest(items);if matches!(p.as_str(),"critical"|"high"|"medium"|"low"){p}else{"unknown".into()}},sources:items.iter().filter_map(|v|v["source_package"].as_str().map(str::to_owned)).collect(),fixes:e.fixes.get(cve).cloned().unwrap_or_default()}).collect();
            }else if row.status=="ok"{row.status="stale".into();}
        }
        result.push(row);
    }
    Ok(result)
}

#[cfg(test)]
mod mosaic_tests{
    use super::*;
    #[test]
    fn confirmed_deduplicated_and_review_separate(){
        let f=BTreeMap::from([
          ("CVE-2026-1".to_owned(),vec![json!({"state":"affected_version","priority":"high"}),json!({"state":"affected_version","priority":"medium"}),json!({"state":"reported_needs_review","priority":"critical"})]),
          ("CVE-2026-2".to_owned(),vec![json!({"state":"vendor_investigating","priority":"critical"})]),
          ("CVE-2026-3".to_owned(),vec![json!({"state":"affected_version","evidence":"nvd_applicability_review","priority":"critical"})])
        ]);
        let result=mosaic_counts(&f,|id,p|{assert_eq!(id,"CVE-2026-1");assert_eq!(p,"high");json!({"priority":"p2","kev":true,"public_exploit":{"combined":false}})});
        assert_eq!(result,json!({"confirmed":1,"review":2,"priority":"p2","kev":1,"exploit_epss":0,"severity_pairs":{"critical":0,"high":1,"medium":0,"low":0,"unknown":0}}));
    }
    #[test]
    fn application_counts_keep_evidence_and_vendor_separate(){
        let f=|vendor:&str,state:&str,priority:&str|json!({"vendor":vendor,"source_package":"demo","state":state,"priority":priority});
        let entry=Entry{revision:1,inventory_digest:None,feed:None,calculated_at:now(),assessment:json!({}),status:"ok".into(),vendor:"canonical".into(),os:String::new(),os_group:String::new(),updates:vec![],counts:json!({}),findings:BTreeMap::from([
            ("CVE-2025-1000".into(),vec![f("canonical","affected_version","high"),f("canonical","affected_version","high"),f("canonical","reported_needs_review","critical"),f("nvd","reported_needs_review","critical")]),
            ("CVE-2025-1001".into(),vec![f("canonical","reported_needs_review","critical")])
        ]),fixes:BTreeMap::new()};
        let mut apps=BTreeMap::new();accumulate_applications(&mut apps,&entry);accumulate_applications(&mut apps,&entry);
        let out=application_summary(apps);assert_eq!(out["total_components"],2);
        assert_eq!(out["items"][0],json!({"vendor":"canonical","name":"demo","confirmed_pairs":2,"review_pairs":2,"confirmed_devices":2,"review_devices":2,"priority":"high"}));
        assert_eq!(out["items"][1],json!({"vendor":"nvd","name":"demo","confirmed_pairs":0,"review_pairs":2,"confirmed_devices":0,"review_devices":2,"priority":"unknown"}));
    }
    #[test]
    fn historical_severity_uses_confirmed_max_only(){
        let items=vec![json!({"state":"affected_version","priority":"medium"}),json!({"state":"affected_version","priority":"high"}),json!({"state":"reported_needs_review","priority":"critical"})];
        assert_eq!(confirmed_severity(&items),Some("high"));
        assert_eq!(confirmed_severity(&items[2..]),None);
        assert_eq!(confirmed_severity(&[json!({"state":"affected_version"})]),Some("unknown"));
    }
    #[test]
    fn no_finding_is_not_an_invented_priority(){
        let result=mosaic_counts(&BTreeMap::new(),|_,_|panic!("no findings"));
        assert_eq!(result["priority"],"unknown");
        assert_eq!(result["confirmed"],0);
    }
}

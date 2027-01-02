//! Lightweight tab-specific operator queries; CVE matching only on demand.
use super::*;
use std::{collections::VecDeque,time::{Instant,Duration}};
#[derive(Clone,PartialEq,Eq)]pub(super) struct CacheKey{inventory:[u8;32],feed:registry::FeedStamp,enriched:bool,risk:Option<risk::DisplayStamp>}
pub(super) type AssessmentCache=Arc<Mutex<VecDeque<(CacheKey,Instant,Value)>>>;
const CACHE_MAX:usize=32;
fn assessment_key(s:&App,raw:&str,enriched:bool)->Option<CacheKey>{
    Some(CacheKey{inventory:digest(raw),feed:registry::stamp(s)?,enriched,risk:enriched.then(||risk::display_stamp(&s.risk.path)).flatten()})
}
fn cached(s:&App,key:&CacheKey)->Option<Value>{
    s.assessment_cache.lock().ok()?.iter().find(|(old,at,_)|old==key&&at.elapsed()<Duration::from_secs(300)).map(|(_,_,v)|v.clone())
}
fn remember(s:&App,key:Option<CacheKey>,value:&Value){
    if !matches!(value.get("status").and_then(Value::as_str),Some("ok"|"stale"|"partial"|"release_not_covered")){return}
    if let (Some(k),Ok(mut c))=(key,s.assessment_cache.lock()){
        c.retain(|(old,_,_)|old!=&k);c.push_front((k,Instant::now(),value.clone()));c.truncate(CACHE_MAX);
    }
}
pub(super) async fn assess(s:&App,raw:Option<String>)->Value{
    let key=raw.as_ref().and_then(|r|assessment_key(s,r,false));
    if let Some(value)=key.as_ref().and_then(|k|cached(s,k)){return value}
    let copy=s.clone();
    let value=tokio::task::spawn_blocking(move||{let inv=raw.and_then(|r|serde_json::from_str::<Inventory>(&r).ok());vendor_assessment(&copy,inv.as_ref(),true)}).await.unwrap_or_else(|_|json!({"status":"feed_unavailable","items":[]}));
    remember(s,key,&value);
    value
}
async fn assessed_view(s:&App,id:&str,revision:i64,raw:Option<String>)->Result<Value,ApiError>{
    let key=raw.as_ref().and_then(|r|assessment_key(s,r,true));
    if let Some(value)=key.as_ref().and_then(|k|cached(s,k)){return Ok(value)}
    let copy=s.clone();let device=id.to_owned();let inventory_digest=raw.as_deref().map(digest);
    let cached_base=tokio::task::spawn_blocking(move||registry::cached_assessment(&copy,&device,revision,inventory_digest)).await.ok().flatten();
    let mut assessment=match cached_base{Some(a)=>a,None=>assess(s,raw).await};let path=s.risk.path.clone();let threshold=s.risk.exploit_epss_threshold;
    let assessment=tokio::task::spawn_blocking(move||{risk::enrich_assessment(&path,&mut assessment,threshold);assessment}).await.map_err(|_|bad("risk enrichment unavailable"))?;
    remember(s,key,&assessment);Ok(assessment)
}
fn inventory_raw(c:&Connection,id:&str)->Result<Option<String>,ApiError>{
    c.query_row("SELECT inventory_json FROM devices WHERE id=?1",[id],|r|r.get(0)).optional()?.ok_or_else(missing)
}
// Read-only catalogue diagnostics. Never synthesize a patch from an advisory.
fn apple_catalog_state(i:&Inventory,eligible:&[isec_update_center::patch::Update])->Value{
    use isec_update_center::{inventory::apple,patch::{self,PatchSource}};
    let source=|name:&str|i.sources.iter().find(|s|s.source==name).map(|s|s.state.as_str());
    let state=match source("apple_updates"){Some("ok")=>"ok",None=>"missing",_=>"unavailable"};
    let products:Vec<Value>=["macOS","Safari",apple::CLT].iter().map(|&name|{
        let installed=i.packages.iter().filter(|p|p.source=="apple"&&p.name==name).collect::<Vec<_>>();
        let current=if installed.len()==1&&apple::installed_valid(name,&installed[0].version){Some(installed[0].version.as_str())}else{None};
        let exact:Vec<_>=i.available.iter().filter(|p|p.source=="apple"&&p.name==name).map(|p|p.target.as_str()).collect();
        let candidates:Vec<_>=eligible.iter().filter(|u|u.source==PatchSource::Apple&&u.name==name).map(|u|u.target.as_str()).collect();
        let reason=if state!="ok"{"catalog_unavailable"}else if current.is_none(){"installed_unknown"}else if !candidates.is_empty(){"candidate"}else if !exact.is_empty(){"blocked"}else if i.available.iter().any(|p|p.source=="apple_catalog"&&apple::review_product(&p.name)==Some(name)){"review_only_catalog"}else{"not_offered"};
        json!({"product":name,"installed":current,"status":reason,"exact_targets":exact,"candidate_targets":candidates})
    }).collect();
    let clt_status=i.sources.iter().find(|s|s.source=="apple_clt").map(|s|s.detail.as_str());
    json!({"catalog_status":state,"native_ready":patch::supported_source(i,PatchSource::Apple),"products":products,
        "agent_version":i.agent_version,"clt_status":clt_status,
        "unattributed_review_count":i.available.iter().filter(|p|p.source=="apple_catalog"&&apple::review_product(&p.name).is_none()).count(),
        "review_only_count":i.available.iter().filter(|p|p.source=="apple_catalog").count(),
        "major_offer_count":i.available.iter().filter(|p|p.source==apple::MAJOR_REVIEW).count()})
}
fn apple_fix_offer(i:&Inventory,eligible:&[isec_update_center::patch::Update],finding:&Value)->Option<Value>{
    use isec_update_center::{inventory::apple,patch::PatchSource};
    if finding["evidence"]!="apple_security_advisory"{return None}
    let name=finding["source_package"].as_str()?;
    let fixed=apple::version_parts(finding["fixed_source_version"].as_str()?)?;
    let observed=finding["source_version"].as_str()?;
    let matching=|target:&str|->bool{
        let version=if name=="macOS"{let Some((v,_))=apple::os_parts(target)else{return false};v}else if name=="Safari"{target}else{return false};
        apple::version_parts(version).is_some_and(|v|v>=fixed&&(name!="macOS"||v[0]==fixed[0]))
    };
    let catalogue_ok=i.sources.iter().any(|s|s.source=="apple_updates"&&s.state=="ok");
    let candidate=eligible.iter().find(|u|u.source==PatchSource::Apple&&u.name==name&&u.installed==observed&&matching(&u.target));
    let exact=i.available.iter().any(|u|u.source=="apple"&&u.name==name&&matching(&u.target));
    let state=if !catalogue_ok{"catalog_unavailable"}else if candidate.is_some(){"candidate"}else if exact{"blocked"}else if i.available.iter().any(|p|p.source=="apple_catalog"&&apple::review_product(&p.name)==Some(name)){"review_only_catalog"}else{"not_offered"};
    Some(json!({"status":state,"target":candidate.map(|u|&u.target)}))
}
pub(super) async fn section(State(s):State<App>,h:HeaderMap,Path((id,section)):Path<(String,String)>)->Api{
    admin(&s,&h)?;
    if section=="vulnerabilities"{
        let (revision, raw, inventory_at) = {
            let c = db(&s)?;
            c.query_row(
                "SELECT inventory_revision,
                        CASE WHEN restore_pending_inventory=1 THEN NULL ELSE inventory_json END,
                        CASE WHEN restore_pending_inventory=1 THEN NULL ELSE inventory_at END
                 FROM devices WHERE id=?1",
                [&id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<i64>>(2)?)),
            ).optional()?.ok_or_else(missing)?
        };
        // Only Apple findings need catalogue linkage; keep the Linux hot path unchanged.
        let mut assessment=assessed_view(&s,&id,revision,raw).await?;
        if assessment["vendor"]=="apple"&&assessment["items"].as_array().is_some_and(|items|items.iter().any(|f|f["evidence"]=="apple_security_advisory")){
            let (current_revision,raw,workstation)={let c=db(&s)?;let (rev,raw)=c.query_row("SELECT inventory_revision,CASE WHEN restore_pending_inventory=1 THEN NULL ELSE inventory_json END FROM devices WHERE id=?1",[&id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?))).optional()?.ok_or_else(missing)?;(rev,raw,roles::workstation(&c,&id)?)};
            if current_revision==revision{
                assessment=tokio::task::spawn_blocking(move||{
                    if let Some(i)=raw.and_then(|r|serde_json::from_str::<Inventory>(&r).ok()).filter(|i|i.platform==Platform::Macos){
                        let eligible=if workstation{isec_update_center::patch::available_plan(&i).updates}else{vec![]};
                        if let Some(items)=assessment["items"].as_array_mut(){for f in items{if let Some(offer)=apple_fix_offer(&i,&eligible,f){f["apple_fix_offer"]=offer;}}}
                    }
                    assessment
                }).await.map_err(|_|bad("Apple catalogue diagnostics unavailable"))?;
            }
        }
        // Identical payloads can share an assessment across devices or revisions.
        // Attach this device's receipt time only after reading the shared cache.
        assessment["inventory_at"] = json!(inventory_at);
        return Ok(Json(json!({"assessment":assessment,"feed_sync":assessment_sync(&s,&assessment)})))
    }
    if matches!(section.as_str(),"inventory"|"updates"){
        let (raw,workstation,retry)={let c=db(&s)?;(if section=="updates"{c.query_row("SELECT CASE WHEN restore_pending_inventory=1 THEN NULL ELSE inventory_json END FROM devices WHERE id=?1",[&id],|r|r.get::<_,Option<String>>(0)).optional()?.ok_or_else(missing)?}else{inventory_raw(&c,&id)?},roles::workstation(&c,&id)?,if section=="updates"{apple_retry::status(&c,&id)?}else{None})};
        let value=tokio::task::spawn_blocking(move||{
            let mut inv=raw.and_then(|r|serde_json::from_str::<Inventory>(&r).ok());
            let eligible=if section=="updates"&&workstation{inv.as_ref().map(|i|isec_update_center::patch::available_plan(i).updates).unwrap_or_default()}else{vec![]};
            let major=if section=="updates"&&workstation{inv.as_ref().map(isec_update_center::inventory::apple::major_candidates).unwrap_or_default()}else{vec![]};
            let mau=if section=="updates"&&workstation{inv.as_ref().map(isec_update_center::inventory::mau::native_candidates).unwrap_or_default()}else{vec![]};
            let store=if section=="updates"&&workstation{inv.as_ref().map(isec_update_center::inventory::macos_apps::manual_candidates).unwrap_or_default()}else{vec![]};
            let mut apple_diagnostics=if section=="updates"{inv.as_ref().filter(|i|i.platform==Platform::Macos).map(|i|apple_catalog_state(i,&eligible))}else{None};if let (Some(d),Some(r))=(apple_diagnostics.as_mut(),retry){d["retry"]=r}
            let macos_catalog:Vec<Value>=if section=="updates"{inv.as_ref().map(|i|{
                let offered:BTreeSet<_>=eligible.iter().chain(store.iter()).chain(mau.iter()).map(|p|p.name.as_str()).collect();
                i.mac_apps.iter().filter(|a|!a.store_key().is_some_and(|k|offered.contains(k.as_str()))
                    &&!a.microsoft_update.as_ref().is_some_and(|o|offered.contains(o.app_id.as_str()))
                    &&!a.homebrew_receipt.as_ref().is_some_and(|r|offered.contains(r.key.as_str())))
                    .map(|a|json!({"name":a.name,"bundle_id":a.bundle_id,"installed":a.observed_version(),"origin":a.origin,"store_state":a.store_catalog.as_ref().map(|o|&o.state),"scope":a.scope,"relative_path":a.relative_path})).collect()
            }).unwrap_or_default()}else{vec![]};
            if let Some(i)=inv.as_mut(){i.apt_evidence.clear();i.rpm_advisories.clear();i.rpm_candidate_evidence.clear();if section=="inventory"{i.available.clear();i.rpm_candidate_origins.clear()}else{
                let allowed=isec_update_center::vendor_evidence::rpm_repos(i);
                let offered:BTreeSet<_>=i.available.iter().filter(|p|p.source=="rpm").map(|p|(p.name.as_str(),p.target.as_str())).collect();
                i.rpm_candidate_origins.retain(|e|allowed.contains(&e.repo)&&offered.contains(&(e.name.as_str(),e.target.as_str())));
                let names: BTreeSet<_>=i.available.iter().map(|p|(if p.source==isec_update_center::inventory::homebrew::REVIEW{isec_update_center::inventory::homebrew::FORMULA}else{p.source.as_str()},p.name.as_str())).collect();
                i.packages.retain(|p|names.contains(&(p.source.as_str(),p.name.as_str())));
                let store_keys:BTreeSet<_>=i.available.iter().filter(|p|p.source==isec_update_center::inventory::macos_apps::STORE_REVIEW).map(|p|p.name.as_str()).collect();
                let mau_keys:BTreeSet<_>=i.available.iter().filter(|p|p.source==isec_update_center::inventory::mau::SOURCE).map(|p|p.name.as_str()).collect();
                i.mac_apps.retain(|a|a.store_key().is_some_and(|key|store_keys.contains(key.as_str()))||a.microsoft_update.as_ref().is_some_and(|o|mau_keys.contains(o.app_id.as_str())));
            }}
            if section=="updates"{json!({"inventory":inv,"eligible_updates":eligible,"app_store_updates":store,"microsoft_office_updates":mau,"macos_major_updates":major,"macos_catalog":macos_catalog,"apple_update_diagnostics":apple_diagnostics})}else{json!({"inventory":inv})}
        }).await.map_err(|_|bad("inventory view failed"))?;
        return Ok(Json(value))
    }
    let c=db(&s)?;
    let exists:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",[&id],|r|r.get(0))?;
    if !exists{return Err(missing())}expire(&c)?;
    match section.as_str(){
        "jobs"=>{
            let mut q=c.prepare(&format!("SELECT {JOB_COLS} FROM jobs WHERE device_id=?1 ORDER BY created_at DESC LIMIT 100"))?;
            let jobs=q.query_map([&id],job_row)?.collect::<Result<Vec<_>,_>>()?;
            Ok(Json(json!({"jobs":jobs,"patches":patch_api::list(&c,&id)?})))
        },
        "agent"=>Ok(Json(json!({"agent_releases":release_api::list(&c,&id)?,"release_catalog":release_api::catalog(&s,&c,&id)?}))),
        "changes"=>{
            let mut q=c.prepare("SELECT ts,details FROM changes WHERE device_id=?1 ORDER BY id DESC LIMIT 30")?;
            let rows=q.query_map([&id],|r|Ok(json!({"ts":r.get::<_,i64>(0)?,"details":parse_value(Some(r.get(1)?))})))?.collect::<Result<Vec<_>,_>>()?;
            Ok(Json(json!({"changes":rows})))
        },_=>Err(missing())
    }
}

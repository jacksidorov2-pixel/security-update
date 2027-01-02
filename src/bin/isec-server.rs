use axum::{Router, Json, extract::{State,Path,DefaultBodyLimit}, http::{HeaderMap,StatusCode,header,HeaderValue,Request}, middleware::{self,Next}, response::{IntoResponse,Response,Html}, routing::{get,post}};
use isec_update_center::{Inventory,Platform,JobKind,NewJob,Lease,JobResult,Outcome,now,valid_text,valid_inventory,valid_device_identifier,EnrollmentRequest,vulnerability,debian,rhel_vex,rpm_feed,apple_advisory,vendor_evidence,release};
use rusqlite::{Connection,params,OptionalExtension};
use serde::Deserialize;
use serde_json::{json,Value};
use sha2::{Sha256,Digest};
use subtle::ConstantTimeEq;
use std::{sync::{Arc,Mutex,MutexGuard},collections::{BTreeMap,BTreeSet},net::SocketAddr};
use uuid::Uuid;
#[path="isec-server/patch_api.rs"] mod patch_api;
#[path="isec-server/server_plans.rs"] mod server_plans;
#[path="isec-server/release_api.rs"] mod release_api;
#[path="isec-server/removal_api.rs"] mod removal_api;
#[path="isec-server/headless_removal.rs"] mod headless_removal;
#[path="isec-server/managed_removal.rs"] mod managed_removal;
#[path="isec-server/registration.rs"] mod registration;
#[path="isec-server/device_lifecycle.rs"] mod device_lifecycle;
#[path="isec-server/install_api.rs"] mod install_api;
#[path="isec-server/view_api.rs"] mod view_api;
#[path="isec-server/registry.rs"] mod registry;
#[path="isec-server/dashboard_events.rs"] mod dashboard_events;
#[path="isec-server/dashboard_history.rs"] mod dashboard_history;
#[path="isec-server/dashboard_scope.rs"] mod dashboard_scope;
#[path="isec-server/policy.rs"] mod policy;
#[path="isec-server/risk.rs"] mod risk;
#[path="isec-server/app_cve.rs"] mod app_cve;
#[path="isec-server/sources.rs"] mod sources;
#[path="isec-server/roles.rs"] mod roles;
#[path="isec-server/apple_retry.rs"] mod apple_retry;
#[path="isec-server/mattermost.rs"] mod mattermost;
#[path="isec-server/audit_webhook.rs"] mod audit_webhook;
#[path="isec-server/integration_api.rs"] mod integration_api;

#[derive(Clone)]struct App{db:Arc<Mutex<Connection>>,admin:[u8;32],vulnerability_cache:std::path::PathBuf,feed_sync:vulnerability::SyncState,debian_cache:std::path::PathBuf,debian_sync:vulnerability::SyncState,rhel_cache:std::path::PathBuf,rhel_sync:vulnerability::SyncState,rpm_cache:std::path::PathBuf,rpm_sync:vulnerability::SyncState,apple_cache:std::path::PathBuf,apple_sync:vulnerability::SyncState,release_dir:std::path::PathBuf,install_cache:install_api::InstallCache,assessment_cache:view_api::AssessmentCache,registry:registry::Registry,risk:risk::StateHandle,integration_readers:integration_api::Readers,audit_slots:Vec<u8>}
fn vendor_assessment(s:&App,i:Option<&Inventory>,full:bool)->Value{
    let base=primary_assessment(s,i,full||i.is_some_and(|i|i.platform==Platform::Macos||i.distro_id.as_deref()==Some("fedora")));
    let mut result = match i {
        Some(inv) if inv.platform == Platform::Macos || inv.distro_id.as_deref() == Some("fedora") => {
            app_cve::merge(&s.risk.path, inv, base)
        }
        _ => base,
    };
    // Empty local DNF results cannot stand in for unavailable updateinfo.
    // Apply this after supplemental matching so positive evidence survives
    // and an empty NVD match cannot turn unknown coverage back into zero.
    if result["coverage"] == "available_advisories"
        && result["central_status"] == "feed_unavailable"
        && result["cve_count"].as_u64() == Some(0)
    {
        result["status"] = json!("feed_unavailable");
        for key in ["total", "cve_count", "critical", "high", "review_cves", "review_total"] {
            result[key] = Value::Null;
        }
    }
    // Timestamp the actual match, never a cache hit or a failed attempt.
    result["assessed_at"] = if i.is_some()
        && matches!(result["status"].as_str(), Some("ok" | "partial" | "stale"))
    {
        json!(now())
    } else {
        Value::Null
    };
    result
}
fn primary_assessment(s:&App,i:Option<&Inventory>,full:bool)->Value{
    if let Some(i)=i.filter(|i|i.platform==Platform::Macos){return apple_advisory::assess(&s.apple_cache,i,if full{usize::MAX}else{2000})}

    if let Some(i)=i.filter(|i|i.platform==Platform::Linux&&i.distro_id.as_deref()==Some("debian")){
        return debian::assess(&s.debian_cache,i,if full{usize::MAX}else{2000})
    }
    if let Some(i)=i.filter(|i|rhel_vex::major(i).is_some()){return rhel_vex::assess(&s.rhel_cache,i,if full{usize::MAX}else{2000})}
    if let Some(i)=i.filter(|i|i.platform==Platform::Linux&&matches!(i.distro_id.as_deref(),Some("fedora"|"rhel"|"rocky"|"almalinux"))){
        return if rpm_feed::scope(i).is_some(){rpm_feed::assess(&s.rpm_cache,i,if full{usize::MAX}else{2000})}else{vendor_evidence::rpm_assess(i,if full{usize::MAX}else{2000})}
    }
    let mut a=if full{vulnerability::assess_full(&s.vulnerability_cache,i)}else{vulnerability::assess(&s.vulnerability_cache,i)};
    if i.is_some_and(|i|i.platform==Platform::Linux&&i.distro_id.as_deref()==Some("ubuntu")){
        a["vendor"]=json!("canonical");
        if let Some(items)=a["items"].as_array_mut(){for x in items{x["vendor"]=json!("canonical");}}
    }
    a
}
fn assessment_sync(s:&App,a:&Value)->Value{match a["vendor"].as_str(){Some("canonical")=>s.feed_sync.status(),Some("debian")=>s.debian_sync.status(),Some("rhel")=>s.rhel_sync.status(),Some("fedora"|"rocky"|"almalinux")=>s.rpm_sync.status(),Some("apple")=>s.apple_sync.status(),_=>Value::Null}}
#[derive(Debug)]struct ApiError(StatusCode,&'static str);
type Api<T=Value>=Result<Json<T>,ApiError>;
impl IntoResponse for ApiError{fn into_response(self)->Response{(self.0,Json(json!({"error":self.1}))).into_response()}}
impl From<rusqlite::Error> for ApiError{fn from(_:rusqlite::Error)->Self{eprintln!("database operation failed");Self(StatusCode::INTERNAL_SERVER_ERROR,"database error")}}
fn bad(s:&'static str)->ApiError{ApiError(StatusCode::BAD_REQUEST,s)}
fn denied()->ApiError{ApiError(StatusCode::UNAUTHORIZED,"authentication required")}
fn missing()->ApiError{ApiError(StatusCode::NOT_FOUND,"not found")}
fn conflict(s:&'static str)->ApiError{ApiError(StatusCode::CONFLICT,s)}
fn digest(s:&str)->[u8;32]{Sha256::digest(s.as_bytes()).into()}
fn random_token()->String{format!("{}{}",Uuid::new_v4().simple(),Uuid::new_v4().simple())}
fn db(s:&App)->Result<MutexGuard<'_,Connection>,ApiError>{s.db.lock().map_err(|_|ApiError(StatusCode::INTERNAL_SERVER_ERROR,"database unavailable"))}
fn bearer(h:&HeaderMap)->Result<&str,ApiError>{h.get(header::AUTHORIZATION).and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer ")).filter(|v|v.len()>=32&&v.len()<=512).ok_or_else(denied)}
fn admin(s:&App,h:&HeaderMap)->Result<(),ApiError>{if bool::from(digest(bearer(h)?).ct_eq(&s.admin)){Ok(())}else{Err(denied())}}
fn device_auth_any(c:&Connection,id:&str,h:&HeaderMap)->Result<(String,String),ApiError>{
    if Uuid::parse_str(id).is_err(){return Err(denied())}
    let t=digest(bearer(h)?);
    let row:Option<(Vec<u8>,String,i64,String)>=c.query_row("SELECT token_hash,platform,revoked,COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved') FROM devices WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    if let Some((hash,platform,0,state))=row{if bool::from(t.as_slice().ct_eq(hash.as_slice())){return Ok((platform,state))}}Err(denied())
}
fn device_auth(c:&Connection,id:&str,h:&HeaderMap)->Result<String,ApiError>{
    let (platform,state)=device_auth_any(c,id,h)?;
    if state!="approved"{return Err(ApiError(StatusCode::FORBIDDEN,"device awaiting approval"))}
    Ok(platform)
}
fn audit(c:&Connection,actor:&str,action:&str,id:&str,detail:&str)->Result<(),ApiError>{c.execute("INSERT INTO audit (ts,actor,action,device_id,detail) VALUES (?1,?2,?3,?4,?5)",params![now(),actor,action,id,detail])?;Ok(())}
fn initialize(c:&Connection)->rusqlite::Result<()>{c.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,label TEXT NOT NULL,platform TEXT NOT NULL,token_hash BLOB NOT NULL,created_at INTEGER NOT NULL,last_seen INTEGER,inventory_at INTEGER,inventory_json TEXT,findings_json TEXT,revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enrollment_keys(id TEXT PRIMARY KEY,label TEXT NOT NULL,token_hash BLOB UNIQUE NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,max_uses INTEGER NOT NULL,uses INTEGER NOT NULL DEFAULT 0,auto_approve INTEGER NOT NULL DEFAULT 0,revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enrollments(device_id TEXT PRIMARY KEY REFERENCES devices(id),key_id TEXT NOT NULL REFERENCES enrollment_keys(id),state TEXT NOT NULL CHECK(state IN ('pending','approved')),metadata_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_identifiers(device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,kind TEXT NOT NULL,value TEXT NOT NULL,first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,PRIMARY KEY(device_id,kind,value));
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id),kind TEXT NOT NULL,status TEXT NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,lease_until INTEGER,nonce TEXT,message TEXT NOT NULL DEFAULT '',exit_code INTEGER);
CREATE INDEX IF NOT EXISTS jobs_device_status ON jobs(device_id,status,created_at);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id),ts INTEGER NOT NULL,details TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,device_id TEXT NOT NULL,detail TEXT NOT NULL);")?;patch_api::initialize(c)?;release_api::initialize(c)?;registry::initialize(c)?;initialize_device_projection(c)?;policy::initialize(c)?;roles::initialize(c)?;server_plans::initialize(c)?;removal_api::initialize(c)?;headless_removal::initialize(c)?;managed_removal::initialize(c)?;sources::initialize(c)?;dashboard_events::initialize(c)?;dashboard_history::initialize(c)?;registration::initialize(c)?;device_lifecycle::initialize(c)}
// Keep the device list independent of the size of the full inventory blob.
// Triggers also maintain the projection if a compatible older server writes
// inventory_json after a rollback. Full inventory remains authoritative.
fn inventory_projection(column:&str)->String{
    format!("CASE WHEN json_valid({column}) THEN json_object('hostname',json_extract({column},'$.hostname'),'os_version',json_extract({column},'$.os_version'),'agent_version',json_extract({column},'$.agent_version'),'arch',json_extract({column},'$.arch'),'package_count',CASE WHEN json_type({column},'$.packages')='array' THEN json_array_length({column},'$.packages') END,'available_count',CASE WHEN json_type({column},'$.available')='array' THEN json_array_length({column},'$.available') END,'reboot_required',json(CASE json_type({column},'$.reboot_required') WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' ELSE 'null' END)) ELSE '{{}}' END")
}
fn initialize_device_projection(c:&Connection)->rusqlite::Result<()>{
    // Keep the summary in a separate small row: updating it must not rewrite
    // the potentially large authoritative inventory blob a second time.
    c.execute_batch("CREATE TABLE IF NOT EXISTS device_inventory_summary(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, summary_json TEXT NOT NULL);")?;
    let projection=inventory_projection("NEW.inventory_json");
    c.execute_batch(&format!("CREATE TRIGGER IF NOT EXISTS device_inventory_summary_insert AFTER INSERT ON devices BEGIN INSERT INTO device_inventory_summary(device_id,summary_json) VALUES(NEW.id,{projection}) ON CONFLICT(device_id) DO UPDATE SET summary_json=excluded.summary_json; END;
        CREATE TRIGGER IF NOT EXISTS device_inventory_summary_update AFTER UPDATE OF inventory_json ON devices BEGIN INSERT INTO device_inventory_summary(device_id,summary_json) VALUES(NEW.id,{projection}) ON CONFLICT(device_id) DO UPDATE SET summary_json=excluded.summary_json; END;"))?;
    // Backfill only missing rows; old server versions still invoke the triggers.
    c.execute(&format!("INSERT INTO device_inventory_summary(device_id,summary_json) SELECT id,{} FROM devices WHERE NOT EXISTS(SELECT 1 FROM device_inventory_summary WHERE device_id=devices.id)",inventory_projection("inventory_json")),[])?;
    Ok(())
}
fn expire(c:&Connection)->Result<(),ApiError>{patch_api::expire(c)?;release_api::expire(c)?;removal_api::expire(c)?;headless_removal::expire(c)?;managed_removal::expire(c)?;let t=now();c.execute("UPDATE jobs SET status='manual_review',message='Lease expired during local update; verify the device before another attempt',updated_at=?1 WHERE status='running' AND lease_until<?1",[t])?;c.execute("UPDATE jobs SET status='expired',message='Task expired',updated_at=?1 WHERE status IN ('queued','leased','awaiting_user') AND expires_at<?1",[t])?;c.execute("UPDATE jobs SET status='queued',nonce=NULL,lease_until=NULL,updated_at=?1 WHERE status='leased' AND lease_until<?1 AND expires_at>=?1",[t])?;Ok(())}
fn parse_value(t:Option<String>)->Value{t.and_then(|v|serde_json::from_str(&v).ok()).unwrap_or(Value::Null)}
fn device_row(r:&rusqlite::Row<'_>)->rusqlite::Result<Value>{
    let last_seen:Option<i64>=r.get(4)?;let inventory=parse_value(r.get(6)?);let revoked=r.get::<_,i64>(8)?!=0;
    let approval:String=r.get(9)?;let enrollment=parse_value(r.get(10)?);let classification=roles::role_value(r.get(12)?,r.get(13)?,r.get(14)?,r.get(15)?);
    let restore_pending=r.get::<_,bool>(19)?;let has_inventory=!restore_pending;let package_count=if has_inventory{inventory.get("package_count").and_then(Value::as_u64)}else{None};let available=if has_inventory{inventory.get("available_count").and_then(Value::as_u64)}else{None};
    Ok(json!({"id":r.get::<_,String>(0)?,"label":r.get::<_,String>(1)?,"platform":r.get::<_,String>(2)?,"created_at":r.get::<_,i64>(3)?,"last_seen":last_seen,"inventory_at":r.get::<_,Option<i64>>(5)?,"inventory_revision":r.get::<_,i64>(11)?,"restore_pending_inventory":restore_pending,"revoked":revoked,"online":!revoked&&last_seen.is_some_and(|x|now().saturating_sub(x)<=360),"approval":approval,"enrollment":enrollment,"hostname":inventory.get("hostname").filter(|v|!v.is_null()).or_else(||enrollment.get("hostname")),"os_version":inventory.get("os_version").filter(|v|!v.is_null()).or_else(||enrollment.get("os_version")),"agent_version":inventory.get("agent_version").filter(|v|!v.is_null()).or_else(||enrollment.get("agent_version")),"package_count":package_count,"available_count":available,"reboot_required":if has_inventory{inventory.get("reboot_required")}else{None},"classification":classification,"arch":classification["automatic"]["arch"].as_str().or_else(||inventory["arch"].as_str()).or_else(||enrollment["arch"].as_str()),"active_jobs":r.get::<_,i64>(16)?,"policy_group_id":r.get::<_,Option<String>>(17)?,"policy_group_name":r.get::<_,Option<String>>(18)?,"archived_at":r.get::<_,Option<i64>>(20)?,"archived_reason":r.get::<_,Option<String>>(21)?}))
}
const DEVICE_COLS:&str="id,label,platform,created_at,last_seen,inventory_at,(SELECT summary_json FROM device_inventory_summary WHERE device_id=devices.id),NULL,revoked,COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved'),COALESCE((SELECT metadata_json FROM enrollments WHERE device_id=devices.id),(SELECT json_object('hardware_uuid',value,'hardware_uuid_kind',kind) FROM device_identifiers WHERE device_id=devices.id ORDER BY last_seen DESC LIMIT 1)),inventory_revision,(SELECT automatic_json FROM device_roles WHERE device_id=devices.id),(SELECT override_role FROM device_roles WHERE device_id=devices.id),(SELECT environment FROM device_roles WHERE device_id=devices.id),(SELECT revision FROM device_roles WHERE device_id=devices.id),((SELECT count(*) FROM jobs WHERE device_id=devices.id AND status IN ('queued','leased','running','awaiting_user'))+(SELECT count(*) FROM patch_assignments WHERE device_id=devices.id AND status IN ('awaiting_user','awaiting_operator','running','awaiting_store','reboot_required'))),(SELECT g.id FROM policy_members m JOIN policy_groups g ON g.id=m.group_id AND g.archived=0 WHERE m.device_id=devices.id),(SELECT g.name FROM policy_members m JOIN policy_groups g ON g.id=m.group_id AND g.archived=0 WHERE m.device_id=devices.id),restore_pending_inventory,archived_at,archived_reason";
fn job_row(r:&rusqlite::Row<'_>)->rusqlite::Result<Value>{Ok(json!({"id":r.get::<_,String>(0)?,"device_id":r.get::<_,String>(1)?,"kind":r.get::<_,String>(2)?,"status":r.get::<_,String>(3)?,"created_at":r.get::<_,i64>(4)?,"expires_at":r.get::<_,i64>(5)?,"updated_at":r.get::<_,i64>(6)?,"message":r.get::<_,String>(7)?,"exit_code":r.get::<_,Option<i32>>(8)?}))}
const JOB_COLS:&str="id,device_id,kind,status,created_at,expires_at,updated_at,message,exit_code";
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct NewDevice{label:String,platform:Platform}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
struct NewEnrollmentKey{label:String,ttl_minutes:u32,max_uses:u32,#[serde(default)]auto_approve:bool}
async fn create_enrollment_key(State(s):State<App>,h:HeaderMap,Json(k):Json<NewEnrollmentKey>)->Api{
    admin(&s,&h)?;
    if !valid_text(k.label.trim(),160)||!(5..=10080).contains(&k.ttl_minutes)||!(1..=500).contains(&k.max_uses){return Err(bad("invalid enrollment key parameters"))}
    let mut c=db(&s)?;let tx=c.transaction()?;let id=Uuid::new_v4().to_string();let secret=random_token();let t=now();let expires=t+60*i64::from(k.ttl_minutes);
    tx.execute("INSERT INTO enrollment_keys(id,label,token_hash,created_at,expires_at,max_uses,auto_approve) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![id,k.label.trim(),digest(&secret).as_slice(),t,expires,k.max_uses,k.auto_approve])?;
    audit(&tx,"admin","enrollment_key.create",&id,"Enrollment key issued")?;tx.commit()?;
    Ok(Json(json!({"id":id,"key":secret,"expires_at":expires,"max_uses":k.max_uses,"auto_approve":k.auto_approve})))
}
async fn list_enrollment_keys(State(s):State<App>,h:HeaderMap)->Api{
    admin(&s,&h)?;let c=db(&s)?;let mut q=c.prepare("SELECT id,label,created_at,expires_at,max_uses,uses,auto_approve,revoked FROM enrollment_keys ORDER BY created_at DESC LIMIT 500")?;
    let keys=q.query_map([],|r|Ok(json!({"id":r.get::<_,String>(0)?,"label":r.get::<_,String>(1)?,"created_at":r.get::<_,i64>(2)?,"expires_at":r.get::<_,i64>(3)?,"max_uses":r.get::<_,u32>(4)?,"uses":r.get::<_,u32>(5)?,"auto_approve":r.get::<_,bool>(6)?,"revoked":r.get::<_,bool>(7)?})))?.collect::<Result<Vec<_>,_>>()?;
    Ok(Json(json!({"keys":keys})))
}
async fn revoke_enrollment_key(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;
    if tx.execute("UPDATE enrollment_keys SET revoked=1 WHERE id=?1",[&id])?==0{return Err(missing())}
    audit(&tx,"admin","enrollment_key.revoke",&id,"New registrations blocked; enrolled devices unchanged")?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
async fn enroll(State(s):State<App>,h:HeaderMap,Json(r):Json<EnrollmentRequest>)->Api{
    let key=digest(bearer(&h)?);let token=digest(&r.token);
    if Uuid::parse_str(&r.device_id).is_err()||r.token.len()!=64||!r.token.bytes().all(|b|b.is_ascii_hexdigit())||token==key||token==s.admin||
        !valid_text(&r.hostname,253)||!valid_text(&r.os_version,200)||!valid_text(&r.arch,32)||!valid_text(&r.agent_version,40)||
        r.username.as_ref().is_some_and(|x|!valid_text(x,160))||!valid_device_identifier(r.platform,r.hardware_uuid.as_deref(),r.hardware_uuid_kind.as_deref()){return Err(bad("invalid enrollment request"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM deleted_devices WHERE device_id=?1 OR token_hash=?2) OR EXISTS(SELECT 1 FROM retired_device_credentials WHERE token_hash=?2)",params![r.device_id,token.as_slice()],|row|row.get::<_,bool>(0))?{
        return Err(conflict("deleted device identity cannot be reused"))
    }
    let existing:Option<(Vec<u8>,i64,Option<String>)>=tx.query_row("SELECT token_hash,revoked,(SELECT state FROM enrollments WHERE device_id=devices.id) FROM devices WHERE id=?1",[&r.device_id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
    if let Some((hash,revoked,state))=existing{
        if revoked==0&&bool::from(token.as_slice().ct_eq(hash.as_slice())){if let Some(state)=state{return Ok(Json(json!({"device_id":r.device_id,"approval":state})))}}
        return Err(conflict("device identity already exists"))
    }
    let k:Option<(String,bool)>=tx.query_row("SELECT id,auto_approve FROM enrollment_keys WHERE token_hash=?1 AND revoked=0 AND expires_at>?2 AND uses<max_uses",params![key.as_slice(),now()],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
    let (key_id,auto)=k.ok_or_else(denied)?;
    let duplicates:i64=tx.query_row("SELECT count(*) FROM devices WHERE token_hash=?1",[token.as_slice()],|row|row.get(0))?;
    if duplicates!=0{return Err(conflict("device identity already exists"))}
    let state=if auto{"approved"}else{"pending"};
    let meta=json!({"hostname":r.hostname,"os_version":r.os_version,"arch":r.arch,"agent_version":r.agent_version,"username":r.username,"hardware_uuid":r.hardware_uuid.clone(),"hardware_uuid_kind":r.hardware_uuid_kind.clone()});
    tx.execute("INSERT INTO devices(id,label,platform,token_hash,created_at,last_seen) VALUES(?1,?2,?3,?4,?5,?5)",params![r.device_id,r.hostname,r.platform.as_str(),token.as_slice(),now()])?;
    tx.execute("INSERT INTO enrollments(device_id,key_id,state,metadata_json) VALUES(?1,?2,?3,?4)",params![r.device_id,key_id,state,meta.to_string()])?;
    if let (Some(value),Some(kind))=(r.hardware_uuid.as_deref(),r.hardware_uuid_kind.as_deref().or_else(||(r.platform==Platform::Linux).then_some("platform_uuid_legacy")).or(Some("platform_uuid"))){tx.execute("INSERT INTO device_identifiers(device_id,kind,value,first_seen,last_seen) VALUES(?1,?2,?3,?4,?4)",params![r.device_id,kind,value,now()])?;}
    roles::observe(&tx,&r.device_id,r.platform.as_str(),None,Some(meta.to_string()))?;
    tx.execute("UPDATE enrollment_keys SET uses=uses+1 WHERE id=?1",[&key_id])?;
    audit(&tx,"agent","device.auto_enroll",&r.device_id,state)?;tx.commit()?;Ok(Json(json!({"device_id":r.device_id,"approval":state})))
}
async fn approve(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;
    if tx.execute("UPDATE enrollments SET state='approved' WHERE device_id=?1 AND state='pending' AND EXISTS(SELECT 1 FROM devices WHERE id=?1 AND revoked=0)",[&id])?==0{return Err(conflict("device cannot be approved"))}
    audit(&tx,"admin","device.approve",&id,"Enrollment approved")?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
async fn agent_status(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    let c=db(&s)?;let (_,state)=device_auth_any(&c,&id,&h)?;c.execute("UPDATE devices SET last_seen=?2 WHERE id=?1",params![id,now()])?;let has_inventory:bool=c.query_row("SELECT inventory_at IS NOT NULL FROM devices WHERE id=?1",[&id],|r|r.get(0))?;Ok(Json(json!({"approval":state,"has_inventory":has_inventory,"capabilities":{"generic_macos_store":true}})))
}
async fn create_device(State(s):State<App>,h:HeaderMap,Json(input):Json<NewDevice>)->Api{admin(&s,&h)?;if !valid_text(input.label.trim(),160){return Err(bad("invalid label"))}let mut c=db(&s)?;let tx=c.transaction()?;let id=Uuid::new_v4().to_string();let token=random_token();tx.execute("INSERT INTO devices(id,label,platform,token_hash,created_at) VALUES(?1,?2,?3,?4,?5)",params![id,input.label.trim(),input.platform.as_str(),digest(&token).as_slice(),now()])?;roles::observe(&tx,&id,input.platform.as_str(),None,None)?;audit(&tx,"admin","device.enroll",&id,"Individual device credentials issued")?;tx.commit()?;Ok(Json(json!({"device_id":id,"token":token,"platform":input.platform}))) }
// Serialize the owned rows directly. Wrapping them in json! would rebuild
// every nested Value in the fleet before Axum serializes the response.
#[derive(serde::Serialize)]
struct DeviceList {
    devices: Vec<Value>,
    pending_jobs: i64,
    server_time: i64,
    vulnerability_summary: Value,
}

async fn list_devices(State(s): State<App>, h: HeaderMap) -> Api<DeviceList> {
    admin(&s, &h)?;
    let response = tokio::task::spawn_blocking(move || list_devices_impl(&s))
        .await
        .map_err(|_| bad("device list unavailable"))??;
    Ok(Json(response))
}

fn list_devices_impl(s: &App) -> Result<DeviceList, ApiError> {
    let c = db(s)?;
    expire(&c)?;
    let mut q = c.prepare(&format!("SELECT {DEVICE_COLS} FROM devices ORDER BY revoked,label"))?;
    let mut rows = q.query_map([], device_row)?.collect::<Result<Vec<_>, _>>()?;
    let pending_jobs = c.query_row("SELECT (SELECT count(*) FROM jobs WHERE status IN ('queued','leased','awaiting_user','running'))+(SELECT count(*) FROM patch_assignments WHERE status IN ('awaiting_user','awaiting_operator','running','awaiting_store'))+(SELECT count(*) FROM agent_releases WHERE status IN ('queued','running','installed_pending_restart'))", [], |r| r.get(0))?;
    drop(q);
    drop(c);
    let vulnerability_summary = registry::decorate(s, &mut rows);
    Ok(DeviceList {
        devices: rows,
        pending_jobs,
        server_time: now(),
        vulnerability_summary,
    })
}
async fn device_detail(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{admin(&s,&h)?;let (d,inv,jobs,changes,patches,releases,release_catalog)={let c=db(&s)?;expire(&c)?;let d=c.query_row(&format!("SELECT {DEVICE_COLS} FROM devices WHERE id=?1"),[&id],device_row).optional()?.ok_or_else(missing)?;let inv:Option<String>=c.query_row("SELECT inventory_json FROM devices WHERE id=?1",[&id],|r|r.get(0))?;let mut q=c.prepare(&format!("SELECT {JOB_COLS} FROM jobs WHERE device_id=?1 ORDER BY created_at DESC LIMIT 100"))?;let jobs=q.query_map([&id],job_row)?.collect::<Result<Vec<_>,_>>()?;let mut q=c.prepare("SELECT ts,details FROM changes WHERE device_id=?1 ORDER BY id DESC LIMIT 30")?;let changes=q.query_map([&id],|r|Ok(json!({"ts":r.get::<_,i64>(0)?,"details":parse_value(Some(r.get(1)?))})))?.collect::<Result<Vec<_>,_>>()?;let patches=patch_api::list(&c,&id)?;let releases=release_api::list(&c,&id)?;let catalog=release_api::catalog(&s,&c,&id)?;(d,inv,jobs,changes,patches,releases,catalog)};let inventory=if d["restore_pending_inventory"]==true{None}else{inv.as_ref().and_then(|v|serde_json::from_str::<Inventory>(v).ok())};let copy=s.clone();let risk_path=s.risk.path.clone();let mut assessment=tokio::task::spawn_blocking(move||{let mut a=vendor_assessment(&copy,inventory.as_ref(),false);risk::enrich_assessment(&risk_path,&mut a,copy.risk.exploit_epss_threshold);a}).await.unwrap_or_else(|_|json!({"status":"feed_unavailable","items":[]}));
    assessment["inventory_at"] = if d["restore_pending_inventory"] == true {
        Value::Null
    } else {
        d["inventory_at"].clone()
    };
    Ok(Json(json!({"device":d,"inventory":parse_value(inv),"jobs":jobs,"changes":changes,"patches":patches,"assessment":assessment,"feed_sync":assessment_sync(&s,&assessment),"agent_releases":releases,"release_catalog":release_catalog}))) }
async fn revoke(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{admin(&s,&h)?;registration::revoke(&s,&id,false)}
async fn create_job(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(j):Json<NewJob>)->Api{admin(&s,&h)?;if j.kind!=JobKind::Scan{return Err(conflict("legacy updater retired; approve exact package versions instead"))}let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;let active:Option<i64>=tx.query_row("SELECT revoked FROM devices WHERE id=?1",[&id],|r|r.get(0)).optional()?;if active!=Some(0){return Err(missing())}let approval:String=tx.query_row("SELECT COALESCE((SELECT state FROM enrollments WHERE device_id=?1),'approved')",[&id],|r|r.get(0))?;if approval!="approved"{return Err(conflict("device awaiting approval"))}if headless_removal::active(&tx,&id)?||managed_removal::active(&tx,&id)?{return Err(conflict("Agent removal pending"))}let n:i64=tx.query_row("SELECT count(*) FROM jobs WHERE device_id=?1 AND kind=?2 AND status IN ('queued','leased','awaiting_user','running')",params![id,j.kind.as_str()],|r|r.get(0))?;if n>0{return Err(conflict("active task of this kind already exists"))}if j.kind==JobKind::RequestUpdate{let n:i64=tx.query_row("SELECT count(*) FROM jobs WHERE device_id=?1 AND kind='request_update' AND status='manual_review' AND message LIKE 'Lease expired%'",[&id],|r|r.get(0))?;if n>0{return Err(conflict("unresolved expired local update; review and close it first"))}}
let job=Uuid::new_v4().to_string();let t=now();let ttl=if j.kind==JobKind::Scan{3600}else{7*86400};tx.execute("INSERT INTO jobs(id,device_id,kind,status,created_at,expires_at,updated_at) VALUES(?1,?2,?3,'queued',?4,?5,?4)",params![job,id,j.kind.as_str(),t,t+ttl])?;audit(&tx,"admin","job.create",&id,j.kind.as_str())?;tx.commit()?;Ok(Json(json!({"id":job,"status":"queued"}))) }
async fn cancel_job(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;if tx.execute("UPDATE jobs SET status='cancelled',updated_at=?3,message='Closed by operator' WHERE id=?2 AND device_id=?1 AND (status IN ('queued','leased','awaiting_user') OR (status='manual_review' AND message LIKE 'Lease expired%'))",params![id,job,now()])?==0{return Err(conflict("job cannot be cancelled"))}audit(&tx,"admin","job.cancel",&id,&job)?;tx.commit()?;Ok(Json(json!({"ok":true}))) }
fn inventory_delta(old:&Inventory,new:&Inventory)->Value{
    // Never label missing packages as removed if either source was not verified.
    let ok: BTreeSet<_>=old.sources.iter().filter(|s|s.state=="ok").map(|s|s.source.as_str()).filter(|source|new.sources.iter().any(|s|s.source==*source&&s.state=="ok")).collect();
    if old.sources.iter().chain(new.sources.iter()).any(|s|s.source=="inventory_limit"){return json!({"total":0,"items":[],"incomplete":true})}
    fn set<'a>(i:&'a Inventory,ok:&BTreeSet<&str>)->BTreeMap<(&'a str,&'a str),BTreeSet<&'a str>>{let mut result=BTreeMap::new();for p in &i.packages{if ok.contains(p.source.as_str()){result.entry((p.source.as_str(),p.name.as_str())).or_insert_with(BTreeSet::new).insert(p.version.as_str());}}result}
    let a=set(old,&ok);let b=set(new,&ok);let keys:BTreeSet<_>=a.keys().chain(b.keys()).copied().collect();let mut items=vec![];let mut total=0;for (source,name) in keys{let before=a.get(&(source,name));let after=b.get(&(source,name));if before!=after{total+=1;if items.len()<500{items.push(json!({"source":source,"name":name,"before":before,"after":after}))}}}json!({"total":total,"items":items,"incomplete":false})
}
async fn submit_inventory(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(i):Json<Inventory>)->Api{
    if !valid_inventory(&i){return Err(bad("invalid inventory"))}let mut c=db(&s)?;let tx=c.transaction()?;let platform=device_auth(&tx,&id,&h)?;if platform!=i.platform.as_str(){return Err(bad("platform mismatch"))}
    let (old,label):(Option<String>,String)=tx.query_row("SELECT inventory_json,label FROM devices WHERE id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?)))?;if let Some(old)=old.and_then(|x|serde_json::from_str::<Inventory>(&x).ok()){if old.macos_major_policy!=i.macos_major_policy{
        audit(&tx,"agent","device.macos.major_policy",&id,&json!({"before":old.macos_major_policy,"after":i.macos_major_policy}).to_string())?;
    }let delta=inventory_delta(&old,&i);if delta.get("total").and_then(Value::as_u64).unwrap_or(0)>0{tx.execute("INSERT INTO changes(device_id,ts,details) VALUES(?1,?2,?3)",params![id,now(),delta.to_string()])?;tx.execute("DELETE FROM changes WHERE device_id=?1 AND id NOT IN (SELECT id FROM changes WHERE device_id=?1 ORDER BY id DESC LIMIT 100)",[&id])?;}}
    // Only authenticated, approved inventory can rename this registered ID.
    // The agent uses "unknown" when hostname retrieval fails; never replace
    // a known name with that placeholder or a blank value.
    let hostname=i.hostname.trim();
    let label=if !hostname.is_empty()&&!hostname.eq_ignore_ascii_case("unknown")&&hostname!=label{
        let change=json!({"before":label,"after":hostname});
        audit(&tx,"agent","device.hostname.changed",&id,&change.to_string())?;
        hostname.to_owned()
    }else{label};
    if let Some(value)=i.hardware_uuid.as_deref(){
        let kind=i.hardware_uuid_kind.as_deref().unwrap_or(if i.platform==Platform::Linux{"platform_uuid_legacy"}else{"platform_uuid"});
        let previous:Option<(String,String)>=tx.query_row("SELECT kind,value FROM device_identifiers WHERE device_id=?1 ORDER BY last_seen DESC LIMIT 1",[&id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let t=now();tx.execute("INSERT INTO device_identifiers(device_id,kind,value,first_seen,last_seen) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(device_id,kind,value) DO UPDATE SET last_seen=excluded.last_seen",params![id,kind,value,t])?;
        let raw:Option<String>=tx.query_row("SELECT metadata_json FROM enrollments WHERE device_id=?1",[&id],|r|r.get(0)).optional()?;
        if let Some(raw)=raw{let mut metadata:Value=serde_json::from_str(&raw).unwrap_or_else(|_|json!({}));metadata["hardware_uuid"]=json!(value);metadata["hardware_uuid_kind"]=json!(kind);tx.execute("UPDATE enrollments SET metadata_json=?2 WHERE device_id=?1",params![id,metadata.to_string()])?;}
        if previous.as_ref().is_some_and(|(before_kind,before)|before!=value||before_kind!=kind){
            let change=json!({"before":previous.as_ref().map(|x|&x.1),"before_kind":previous.as_ref().map(|x|&x.0),"after":value,"after_kind":kind});audit(&tx,"agent","device.uuid.changed",&id,&change.to_string())?;
        }
    }
    let serialized=serde_json::to_string(&i).map_err(|_|bad("invalid inventory"))?;tx.execute("UPDATE devices SET last_seen=?2,inventory_at=?2,inventory_json=?3,inventory_revision=inventory_revision+1,restore_pending_inventory=0,label=?4 WHERE id=?1",params![id,now(),serialized,label])?;let revision:i64=tx.query_row("SELECT inventory_revision FROM devices WHERE id=?1",[&id],|r|r.get(0))?;apple_retry::reconcile(&tx,&id,&i,revision)?;roles::observe(&tx,&id,i.platform.as_str(),Some(&i),None)?;server_plans::reconcile(&tx,&id)?;patch_api::reconcile_major_preference(&tx,&id,&i)?;patch_api::reconcile_apple(&tx,&id,&i)?;patch_api::reconcile_store(&tx,&id,&i)?;tx.commit()?;s.registry.wake.notify_one();Ok(Json(json!({"ok":true,"server_time":now()})))
}
async fn poll(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api<Option<Lease>>{let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;expire(&tx)?;tx.execute("UPDATE devices SET last_seen=?2 WHERE id=?1",params![id,now()])?;let row:Option<(String,String,i64)>=tx.query_row("SELECT id,kind,expires_at FROM jobs WHERE device_id=?1 AND kind='scan' AND status='queued' ORDER BY created_at,id LIMIT 1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;let lease=if let Some((job,kind,expires))=row{let nonce=random_token();let until=(now()+900).min(expires);tx.execute("UPDATE jobs SET status='leased',nonce=?2,lease_until=?3,updated_at=?4 WHERE id=?1",params![job,nonce,until,now()])?;Some(Lease{id:job,kind:if kind=="scan"{JobKind::Scan}else{JobKind::RequestUpdate},nonce,expires_at:until})}else{None};tx.commit()?;Ok(Json(lease)) }
async fn result(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(r):Json<JobResult>)->Api{
    if !valid_text(&r.message,500)||!valid_text(&r.nonce,128){return Err(bad("invalid result"))}let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;expire(&tx)?;let row:Option<(String,String,Option<String>,String,Option<i32>)>=tx.query_row("SELECT kind,status,nonce,message,exit_code FROM jobs WHERE device_id=?1 AND id=?2",params![id,job],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;let (kind,state,nonce,message,code)=row.ok_or_else(missing)?;if nonce.as_deref()!=Some(r.nonce.as_str()){return Err(conflict("task lease mismatch"))}let target=r.outcome.as_str();if state==target&&message==r.message&&code==r.exit_code{return Ok(Json(json!({"ok":true,"duplicate":true})))}
    let valid=match (kind.as_str(),state.as_str(),r.outcome){("scan","leased",Outcome::Scanned|Outcome::Failed)=>r.exit_code.is_none(),("request_update","leased",Outcome::AwaitingUser)=>r.exit_code.is_none(),("request_update","running",Outcome::Completed)=>r.exit_code==Some(0),("request_update","running",Outcome::ManualReview)=>r.exit_code==Some(4),("request_update","running",Outcome::Cancelled)=>matches!(r.exit_code,Some(2|3)),("request_update","running",Outcome::Failed)=>r.exit_code.is_some_and(|x|!matches!(x,0|2|3|4)),_=>false};if !valid{return Err(conflict("invalid task transition"))}tx.execute("UPDATE jobs SET status=?3,updated_at=?4,message=?5,exit_code=?6,lease_until=NULL WHERE device_id=?1 AND id=?2",params![id,job,target,now(),r.message,r.exit_code])?;tx.execute("UPDATE devices SET last_seen=?2 WHERE id=?1",params![id,now()])?;audit(&tx,"agent","job.result",&id,target)?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
async fn risk_status(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;let state=s.risk.clone();Ok(Json(tokio::task::spawn_blocking(move||state.status()).await.map_err(|_|bad("risk status unavailable"))?))}
async fn risk_refresh(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;if !s.risk.request(){return Err(conflict("risk sync disabled or queued"))}Ok(Json(json!({"queued":true})))}
async fn feed_status(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;Ok(Json(s.feed_sync.status()))}
async fn feed_refresh(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;if !s.feed_sync.request(){return Err(conflict("feed sync disabled or already running"))}Ok(Json(s.feed_sync.status()))}
async fn audit_log(State(s):State<App>,h:HeaderMap)->Api{admin(&s,&h)?;let c=db(&s)?;let mut q=c.prepare("SELECT ts,actor,action,device_id,detail FROM audit ORDER BY id DESC LIMIT 200")?;let rows=q.query_map([],|r|Ok(json!({"ts":r.get::<_,i64>(0)?,"actor":r.get::<_,String>(1)?,"action":r.get::<_,String>(2)?,"device_id":r.get::<_,String>(3)?,"detail":r.get::<_,String>(4)?})))?.collect::<Result<Vec<_>,_>>()?;Ok(Json(json!({"events":rows}))) }
async fn secure_headers(req:Request<axum::body::Body>,next:Next)->Response{let mut res=next.run(req).await;let h=res.headers_mut();for (k,v) in [("cache-control","no-store"),("x-content-type-options","nosniff"),("referrer-policy","no-referrer"),("x-frame-options","DENY"),("content-security-policy","default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")]{h.insert(axum::http::HeaderName::from_static(k),HeaderValue::from_static(v));}res}
// Separate native TLS sockets for enrolled agents and the operator portal.
fn agent_routes()->Router<App>{
    Router::new()
        .route("/install.sh",get(install_api::script))
        .route("/install/manifest/{arch}",get(install_api::manifest))
        .route("/install/manifest/{platform}/{arch}",get(install_api::target_manifest))
        .route("/install/binary/{sha}",get(install_api::binary))
        .route("/install/binary/{sha}/xz",get(install_api::compressed))
        .route("/api/v1/enroll",post(enroll).layer(DefaultBodyLimit::max(16*1024)))
        .route("/api/v1/rebind",post(registration::rebind).layer(DefaultBodyLimit::max(16*1024)))
        .route("/api/v1/agent/{id}/status",get(agent_status))
        .route("/api/v1/agent/{id}/inventory",post(submit_inventory))
        .route("/api/v1/agent/{id}/poll",post(poll))
        .route("/api/v1/agent/{id}/releases/pending",get(release_api::pending))
        .route("/api/v1/agent/{id}/releases/managed-poll",post(release_api::managed_poll))
        .route("/api/v1/agent/{id}/removal-preflight/poll",post(removal_api::poll))
        .route("/api/v1/agent/{id}/headless-removal/pending",get(headless_removal::pending))
        .route("/api/v1/agent/{id}/managed-removal/poll",post(managed_removal::poll))
        .route("/api/v1/agent/{id}/managed-removal/{job}/claim",post(managed_removal::claim))
        .route("/api/v1/agent/{id}/managed-removal/{job}/report",post(managed_removal::report))
        .route("/api/v1/agent/{id}/revoked-removal/claim",post(managed_removal::claim_revoked))
        .route("/api/v1/agent/{id}/headless-removal/{job}/claim",post(headless_removal::claim))
        .route("/api/v1/agent/{id}/headless-removal/{job}/report",post(headless_removal::report))
        .route("/api/v1/agent/{id}/removal-preflight/{job}/report",post(removal_api::report))
        .route("/api/v1/agent/{id}/releases/signing-key",get(release_api::signing_key))
        .route("/api/v1/agent/{id}/releases/{job}/claim",post(release_api::claim))
        .route("/api/v1/agent/{id}/releases/{job}/binary",get(release_api::download))
        .route("/api/v1/agent/{id}/releases/{job}/report",post(release_api::report))
        .route("/api/v1/agent/{id}/patches/pending",get(patch_api::pending))
        .route("/api/v1/agent/{id}/server-plans/pending",get(server_plans::pending))
        .route("/api/v1/agent/{id}/patches/{job}/defer",post(patch_api::defer))
        .route("/api/v1/agent/{id}/patches/{job}/delivery",post(patch_api::delivery))
        .route("/api/v1/agent/{id}/patches/{job}/claim",post(patch_api::claim))
        .route("/api/v1/agent/{id}/patches/{job}/report",post(patch_api::report))
        .route("/api/v1/agent/{id}/patches/{job}/store-opened",post(patch_api::store_opened))
        .route("/api/v1/agent/{id}/patches/{job}/propose",post(patch_api::propose))
        .route("/api/v1/agent/{id}/patches/{job}/resolve",post(patch_api::resolve))
        .route("/api/v1/agent/{id}/jobs/{job}/result",post(result))
}
fn finalize_routes(routes:Router<App>,s:App)->Router{
    routes.route("/healthz",get(||async{Json(json!({"status":"ok","protocol":isec_update_center::PROTOCOL,"version":isec_update_center::SERVER_VERSION}))}))
        .layer(DefaultBodyLimit::max(16*1024*1024)).layer(middleware::from_fn(secure_headers)).with_state(s)
}
fn public_router(s:App)->Router{finalize_routes(agent_routes(),s)}
fn portal_router(s:App)->Router{finalize_routes(operator_routes(),s)}
fn router(s:App)->Router{finalize_routes(agent_routes().merge(operator_routes()),s)}
fn operator_routes()->Router<App>{
    Router::new()
        .route("/",get(||async{Html(include_str!("../../web/index.html").replace("{{ISEC_VERSION}}",isec_update_center::SERVER_VERSION).replace("{{INFRASKOP_LOGO}}",include_str!("../../web/brand.svg")))}))
        .route("/app.js",get(||async{([(header::CONTENT_TYPE,"application/javascript; charset=utf-8")],include_str!("../../web/app.js"))}))
        .route("/style.css",get(||async{([(header::CONTENT_TYPE,"text/css; charset=utf-8")],include_str!("../../web/style.css"))}))
        .route("/brand-mark.svg",get(||async{([(header::CONTENT_TYPE,"image/svg+xml")],include_str!("../../web/brand-mark.svg"))}))
        .route("/api/v1/admin/enrollment-keys",get(list_enrollment_keys).post(create_enrollment_key))
        .route("/api/v1/admin/enrollment-keys/{id}/revoke",post(revoke_enrollment_key))
        .route("/api/v1/admin/devices/{id}/approve",post(approve))
        .route("/api/v1/admin/devices",get(list_devices).post(create_device))
        .route("/api/v1/admin/devices/delete",post(device_lifecycle::bulk_delete))
        .route("/api/v1/admin/devices/{id}",get(device_detail))
        .route("/api/v1/admin/devices/{id}/view/{section}",get(view_api::section))
        .route("/api/v1/admin/devices/{id}/revoke",post(revoke))
        .route("/api/v1/admin/devices/{id}/revoke-compromised",post(registration::revoke_compromised))
        .route("/api/v1/admin/devices/{id}/restore",post(registration::restore))
        .route("/api/v1/admin/devices/{id}/rebind-permits",post(registration::issue_rebind))
        .route("/api/v1/admin/devices/{id}/revoked-removal-permits",post(managed_removal::issue_revoked_permit))
        .route("/api/v1/admin/devices/{id}/archive",post(device_lifecycle::archive))
        .route("/api/v1/admin/devices/{id}/unarchive",post(device_lifecycle::unarchive))
        .route("/api/v1/admin/devices/{id}/delete",post(device_lifecycle::delete))
        .route("/api/v1/admin/devices/{id}/role",post(roles::change))
        .route("/api/v1/admin/devices/{id}/server-plans",get(server_plans::list).post(server_plans::create))
        .route("/api/v1/admin/devices/{id}/server-plans/{job}/cancel",post(server_plans::cancel))
        .route("/api/v1/admin/devices/{id}/jobs",post(create_job))
        .route("/api/v1/admin/devices/{id}/jobs/{job}/cancel",post(cancel_job))
        .route("/api/v1/admin/audit",get(audit_log))
        .route("/api/v1/admin/audit-subscriptions",get(audit_webhook::list))
        .route("/api/v1/admin/audit-subscriptions/{slot}",post(audit_webhook::set_paused))
        .route("/api/v1/admin/vulnerability-feed",get(feed_status).post(feed_refresh))
        .route("/api/v1/admin/risk-feeds",get(risk_status).post(risk_refresh))
        .route("/api/v1/admin/sources",get(sources::list))
        .route("/api/v1/admin/sources/{id}/settings",post(sources::settings))
        .route("/api/v1/admin/sources/{id}/refresh",post(sources::refresh))
        .route("/api/v1/admin/policies",get(policy::list).post(policy::save))
        .route("/api/v1/admin/policies/{id}/archive",post(policy::archive))
        .route("/api/v1/admin/policies/{id}/run",post(policy::run))
        .route("/api/v1/admin/policies/{id}/sla",get(policy::sla))
        .route("/api/v1/admin/agents",get(release_api::fleet))
        .route("/api/v1/admin/agents/releases",post(release_api::approve_bulk))
        .route("/api/v1/admin/agents/removal-preflight",post(removal_api::create))
        .route("/api/v1/admin/agents/managed-removal",post(managed_removal::create))
        .route("/api/v1/admin/devices/{id}/managed-removal/{job}/cancel",post(managed_removal::cancel))
        .route("/api/v1/admin/devices/{id}/headless-removal",post(headless_removal::create))
        .route("/api/v1/admin/devices/{id}/headless-removal/{job}/cancel",post(headless_removal::cancel))
        .route("/api/v1/admin/devices/{id}/removal-preflight/{job}/cancel",post(removal_api::cancel))
        .route("/api/v1/admin/devices/{id}/releases",post(release_api::approve))
        .route("/api/v1/admin/devices/{id}/releases/{job}/cancel",post(release_api::cancel))
        .route("/api/v1/admin/devices/{id}/patches",post(patch_api::approve_plan))
        .route("/api/v1/admin/devices/{id}/patches/all",post(patch_api::approve_all_device))
        .route("/api/v1/admin/devices/{id}/patches/microsoft",post(patch_api::approve_mau))
        .route("/api/v1/admin/devices/{id}/patches/store",post(patch_api::approve_store))
        .route("/api/v1/admin/devices/{id}/patches/bundle",post(patch_api::approve_bundle))
        .route("/api/v1/admin/devices/{id}/patches/major",post(patch_api::approve_major))
        .route("/api/v1/admin/updates",get(registry::updates))
        .route("/api/v1/admin/updates/detail",get(registry::update_detail))
        .route("/api/v1/admin/updates/approve",post(registry::approve_update))
        .route("/api/v1/admin/updates/approve-os",post(registry::approve_os))
        .route("/api/v1/admin/updates/approve-all",post(registry::approve_all_updates))
        .route("/api/v1/admin/vulnerabilities",get(registry::list))
        .route("/api/v1/admin/dashboard",get(registry::dashboard))
        .route("/api/v1/admin/dashboard/events",get(dashboard_events::events))
        .route("/api/v1/admin/dashboard/sla",get(policy::dashboard_sla))
        .route("/api/v1/admin/dashboard/history",get(dashboard_history::history))
        .route("/api/v1/admin/vulnerabilities/approve-all",post(registry::approve_all_cves))
        .route("/api/v1/admin/vulnerabilities/{cve}",get(registry::detail))
        .route("/api/v1/admin/vulnerabilities/{cve}/approve",post(registry::approve_cve))
        .route("/api/v1/admin/devices/{id}/patches/{job}/cancel",post(patch_api::cancel))
        .merge(integration_api::routes())
        .layer(tower_http::compression::CompressionLayer::new().gzip(true))
}
// Both TLS sockets reuse the same configured identity. Any partial or invalid
// configuration fails closed, before starting any listener.
type TlsListener=(std::net::TcpListener,axum_server::tls_rustls::RustlsConfig);
fn bind_tls(name:&str,addr:Option<std::ffi::OsString>,config:&axum_server::tls_rustls::RustlsConfig)->Result<Option<TlsListener>,Box<dyn std::error::Error>>{
    let Some(addr)=addr else{return Ok(None)};
    let addr:SocketAddr=addr.to_str().ok_or("invalid TLS listen address")?.parse()?;
    if addr.port()==0{return Err(format!("{name} requires a fixed port").into())}
    let listener=std::net::TcpListener::bind(addr).map_err(|e|format!("{name} {addr}: {e}"))?;
    listener.set_nonblocking(true)?;
    Ok(Some((listener,config.clone())))
}
async fn https_listeners()->Result<(Option<TlsListener>,Option<TlsListener>),Box<dyn std::error::Error>>{
    let agent=std::env::var_os("ISEC_HTTPS_LISTEN");
    let portal=std::env::var_os("ISEC_PORTAL_HTTPS_LISTEN");
    match (std::env::var_os("ISEC_TLS_CERT"),std::env::var_os("ISEC_TLS_KEY")) {
        (None,None) if agent.is_none()&&portal.is_none()=>Ok((None,None)),
        (Some(cert),Some(key)) if agent.is_some()||portal.is_some()=>{
            rustls::crypto::ring::default_provider().install_default().map_err(|_|"TLS crypto provider initialization failed")?;
            let config=axum_server::tls_rustls::RustlsConfig::from_pem_file(cert,key).await?;
            Ok((bind_tls("ISEC_HTTPS_LISTEN",agent,&config)?,bind_tls("ISEC_PORTAL_HTTPS_LISTEN",portal,&config)?))
        },
        _=>Err("configure ISEC_TLS_CERT, ISEC_TLS_KEY and at least one TLS listen address together".into())
    }
}
async fn serve_tls(listener:Option<TlsListener>,routes:Router,label:&str)->std::io::Result<()>{
    let Some((listener,config))=listener else{return Ok(())};
    let addr=listener.local_addr()?;
    let https=axum_server::from_tcp_rustls(listener,config)?;
    println!("ISEC {label} HTTPS on {addr} (TLS only)");
    https.serve(routes.into_make_service()).await
}
fn token_env(name:&str)->Result<[u8;32],String>{let t=std::env::var(name).map_err(|_|format!("{name} required"))?;if t.len()<32||t.len()>512||t.chars().any(|c|c.is_control()||c.is_whitespace()){return Err(format!("{name}: use a random 32+ character token"))}Ok(digest(&t))}
#[cfg(unix)]fn private_database(path:&str)->Result<(),Box<dyn std::error::Error>>{use std::os::unix::fs::{OpenOptionsExt,MetadataExt};use std::io::ErrorKind;match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path){Ok(_)=>{},Err(e) if e.kind()==ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())};let m=std::fs::symlink_metadata(path)?;if !m.is_file()||m.mode()&0o077!=0{return Err("database must be a regular file with permissions 0600 or stricter".into())}Ok(())}
#[cfg(not(unix))]fn private_database(_: &str)->Result<(),Box<dyn std::error::Error>>{Err("server is supported on Unix only".into())}
#[tokio::main]
async fn main()->Result<(),Box<dyn std::error::Error>>{
    let mut args=std::env::args().skip(1);
    if let Some(command)=args.next(){
        let path=std::env::var("ISEC_DB").unwrap_or_else(|_|"isec.db".into());
        let cache=vulnerability::cache_path(std::path::Path::new(&path));
        match command.as_str(){
            "--version"=>{println!("{}",isec_update_center::SERVER_VERSION);return Ok(())},
            "release-keygen"=>{let dir=args.next().ok_or("release-keygen DIRECTORY")?;if args.next().is_some(){return Err("unexpected arguments".into())}release::keygen(std::path::Path::new(&dir)).map_err(|e|e.to_string())?;return Ok(())},
            "sign-agent-target"=>{let a:Vec<_>=args.collect();if a.len()!=6{return Err("sign-agent-target KEY BINARY VERSION PLATFORM ARCH OUTPUT_DIR".into())}let platform=release::parse_platform(&a[3]).ok_or("unsupported platform")?;let m=release::sign_for(std::path::Path::new(&a[0]),std::path::Path::new(&a[1]),&a[2],platform,&a[4],std::path::Path::new(&a[5])).map_err(|e|e.to_string())?;println!("{}",serde_json::to_string_pretty(&m)?);return Ok(())},
            "sign-agent-release"=>{let a:Vec<_>=args.collect();if a.len()!=5{return Err("sign-agent-release KEY BINARY VERSION ARCH OUTPUT_DIR".into())}let m=release::sign(std::path::Path::new(&a[0]),std::path::Path::new(&a[1]),&a[2],&a[3],std::path::Path::new(&a[4])).map_err(|e|e.to_string())?;println!("{}",serde_json::to_string_pretty(&m)?);return Ok(())},
            "sync-osv"=>{if args.next().is_some(){return Err("unexpected arguments".into())}vulnerability::refresh(cache,&vulnerability::SyncState::new(true)).await.map_err(|e|e.to_string())?;return Ok(())},
            "sync-rhel-vex"=>{if args.next().is_some(){return Err("unexpected arguments".into())}rhel_vex::refresh(rhel_vex::cache_path(std::path::Path::new(&path)),&vulnerability::SyncState::new(true)).await.map_err(|e|e.to_string())?;return Ok(())},
            "import-rhel-vex"=>{let file=args.next().ok_or("archive required")?;let name=args.next().ok_or("snapshot name required")?;if args.next().is_some(){return Err("unexpected arguments".into())}rhel_vex::import_archive(std::path::Path::new(&file),&rhel_vex::cache_path(std::path::Path::new(&path)),&name).map_err(|e|e.to_string())?;return Ok(())},
            "sync-debian"=>{if args.next().is_some(){return Err("unexpected arguments".into())}debian::refresh(debian::cache_path(std::path::Path::new(&path)),&vulnerability::SyncState::new(true)).await.map_err(|e|e.to_string())?;return Ok(())},
            "import-debian"=>{let file=args.next().ok_or("JSON file required")?;if args.next().is_some(){return Err("unexpected arguments".into())}debian::import_json(std::path::Path::new(&file),&debian::cache_path(std::path::Path::new(&path))).map_err(|e|e.to_string())?;return Ok(())},
            "sync-apple"=>{if args.next().is_some(){return Err("unexpected arguments".into())}apple_advisory::refresh(apple_advisory::cache_path(std::path::Path::new(&path)),&vulnerability::SyncState::new(true)).await.map_err(|e|e.to_string())?;return Ok(())},
            "probe-apple"=>{if args.next().is_some(){return Err("unexpected arguments".into())}apple_advisory::probe().await.map_err(|e|e.to_string())?;return Ok(())},
            "import-apple"=>{let dir=args.next().ok_or("Apple fixture directory required")?;if args.next().is_some(){return Err("unexpected arguments".into())}apple_advisory::import_dir(std::path::Path::new(&dir),&apple_advisory::cache_path(std::path::Path::new(&path))).map_err(|e|e.to_string())?;return Ok(())},
            "sync-risk"=>{let key=args.next().ok_or("sync-risk kev|epss|exploitdb|nvd:modified|nvd:YEAR")?;if args.next().is_some(){return Err("unexpected arguments".into())}let n=risk::sync_now(risk::cache_path(std::path::Path::new(&path)),&key).await.map_err(|e|e.to_string())?;println!("Synchronized {n} records for {key}");return Ok(())},
            "import-risk"=>{let target=risk::cache_path(std::path::Path::new(&path));let a:Vec<_>=args.collect();
                let n=match a.as_slice(){[kind,file] if kind=="kev"=>risk::import_kev(&target,std::path::Path::new(file)),[kind,file] if kind=="epss"=>risk::import_epss(&target,std::path::Path::new(file)),[kind,file] if kind=="exploitdb"=>risk::import_exploitdb(&target,std::path::Path::new(file)),[kind,label,gz,meta] if kind=="nvd"=>risk::import_nvd(&target,label,std::path::Path::new(gz),std::path::Path::new(meta)),_=>return Err("import-risk kev|epss|exploitdb FILE; import-risk nvd YEAR|modified JSON.GZ META".into())}.map_err(|e|e.to_string())?;
                println!("Imported {n} risk records");return Ok(())},
            "import-osv"=>{let archive=args.next().ok_or("archive path required")?;if args.next().is_some(){return Err("unexpected arguments".into())}vulnerability::import_archive(std::path::Path::new(&archive),&cache).map_err(|e|e.to_string())?;return Ok(())},
            _=>return Err("unknown server command".into())
        }
    }
    let listen:SocketAddr=std::env::var("ISEC_LISTEN").unwrap_or_else(|_|"127.0.0.1:8080".into()).parse()?;
    if !listen.ip().is_loopback(){return Err("ISEC_LISTEN must be loopback; configure ISEC_HTTPS_LISTEN for agents".into())}
    let admin=token_env("ISEC_ADMIN_TOKEN")?;
    let integration_readers=integration_api::Readers::load(&admin)?;
    let (agent_tls,portal_tls)=https_listeners().await?;
    let audit_hooks=audit_webhook::configured(&admin,&integration_readers)?;
    let path=std::env::var("ISEC_DB").unwrap_or_else(|_|"isec.db".into());private_database(&path)?;
    let c=Connection::open(&path)?;initialize(&c)?;apple_retry::initialize(&c)?;
    let audit_slots:Vec<u8>=audit_hooks.iter().map(|(slot,_)|*slot).collect();
    audit_webhook::initialize(&c,&audit_slots)?;
    let vulnerability_cache=vulnerability::cache_path(std::path::Path::new(&path));
    let enabled=std::env::var("ISEC_VULN_SYNC").as_deref()!=Ok("0");
    let feed_sync=vulnerability::SyncState::new(enabled);
    let debian_cache=debian::cache_path(std::path::Path::new(&path));
    let debian_enabled=enabled&&std::env::var("ISEC_DEBIAN_SYNC").as_deref()!=Ok("0");
    let debian_sync=vulnerability::SyncState::new(debian_enabled);
    let rhel_cache=rhel_vex::cache_path(std::path::Path::new(&path));
    let rhel_enabled=enabled&&std::env::var("ISEC_RHEL_SYNC").as_deref()!=Ok("0");
    let rhel_sync=vulnerability::SyncState::new(rhel_enabled);
    let rpm_cache=rpm_feed::cache_path(std::path::Path::new(&path));
    let rpm_enabled=enabled&&std::env::var("ISEC_RPM_SYNC").as_deref()!=Ok("0");
    let rpm_sync=vulnerability::SyncState::new(rpm_enabled);
    let apple_cache=apple_advisory::cache_path(std::path::Path::new(&path));
    let apple_enabled=enabled&&std::env::var("ISEC_APPLE_SYNC").as_deref()!=Ok("0");
    let apple_sync=vulnerability::SyncState::new(apple_enabled);
    let risk_enabled=std::env::var("ISEC_RISK_SYNC").map(|v|v!="0").unwrap_or(enabled);
    let mut risk=risk::StateHandle::new(risk::cache_path(std::path::Path::new(&path)),risk_enabled);
    if let Ok(raw)=std::env::var("ISEC_EXPLOIT_EPSS_THRESHOLD"){
        risk.exploit_epss_threshold=raw.parse::<f64>()?;
        if !risk.exploit_epss_threshold.is_finite()||!(0.0..=1.0).contains(&risk.exploit_epss_threshold){return Err("ISEC_EXPLOIT_EPSS_THRESHOLD must be a probability 0..1".into())}
    }
    sources::apply(&c,&feed_sync,&debian_sync,&rhel_sync,&rpm_sync,&apple_sync,&risk)?;
    if risk_enabled{tokio::spawn(risk::maintain(risk.clone()));}
    let mattermost=mattermost::Client::from_env()?;
    let release_dir=std::env::var_os("ISEC_RELEASE_DIR").map(std::path::PathBuf::from).unwrap_or_else(||release::default_dir(std::path::Path::new(&path)));let s=App{db:Arc::new(Mutex::new(c)),admin,vulnerability_cache:vulnerability_cache.clone(),feed_sync:feed_sync.clone(),debian_cache:debian_cache.clone(),debian_sync:debian_sync.clone(),rhel_cache:rhel_cache.clone(),rhel_sync:rhel_sync.clone(),rpm_cache:rpm_cache.clone(),rpm_sync:rpm_sync.clone(),apple_cache:apple_cache.clone(),apple_sync:apple_sync.clone(),release_dir,install_cache:Default::default(),assessment_cache:Default::default(),registry:Default::default(),risk,integration_readers,audit_slots};
    if enabled{tokio::spawn(vulnerability::maintain(vulnerability_cache,feed_sync));}
    if debian_enabled{tokio::spawn(debian::maintain(debian_cache,debian_sync));}
    if rhel_enabled{let app=s.clone();tokio::spawn(rhel_vex::maintain(rhel_cache,rhel_sync,move||{
        // Only enrolled active RHEL inventories trigger the large first sync.
        db(&app).ok().and_then(|c|c.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE revoked=0 AND json_valid(inventory_json) AND json_extract(inventory_json,'$.distro_id')='rhel' AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved')",[],|r|r.get::<_,bool>(0)).ok()).unwrap_or(false)
    }));}
    if rpm_enabled{let app=s.clone();tokio::spawn(rpm_feed::maintain(rpm_cache,rpm_sync,move||{
        let Ok(c)=db(&app)else{return BTreeSet::new()};
        let Ok(mut q)=c.prepare("SELECT DISTINCT json_extract(inventory_json,'$.distro_id'),json_extract(inventory_json,'$.distro_version'),json_extract(inventory_json,'$.arch') FROM devices WHERE platform='linux' AND revoked=0 AND json_valid(inventory_json) AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved'")else{return BTreeSet::new()};
        let Ok(rows)=q.query_map([],|r|Ok((r.get::<_,Option<String>>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?)))else{return BTreeSet::new()};
        rows.filter_map(Result::ok).filter_map(|(vendor,release,arch)|rpm_feed::scope_parts(vendor.as_deref()?,release.as_deref()?,arch.as_deref()?)).collect()
    }));}
    if apple_enabled{let app=s.clone();tokio::spawn(apple_advisory::maintain(apple_cache,apple_sync,move||{
        db(&app).ok().and_then(|c|c.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE platform='macos' AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved')",[],|r|r.get::<_,bool>(0)).ok()).unwrap_or(false)
    }));}
    tokio::spawn(registry::maintain(s.clone()));
    tokio::spawn(dashboard_events::maintain(s.clone()));
    tokio::spawn(dashboard_history::maintain(s.clone()));
    tokio::spawn(policy::maintain(s.clone()));
    for (slot,hook) in audit_hooks{tokio::spawn(audit_webhook::maintain(s.clone(),slot,hook));}
    tokio::spawn(apple_retry::maintain(s.clone(),mattermost));
    let listener=tokio::net::TcpListener::bind(listen).await?;
    println!("ISEC Update Center http://{listen} (operator loopback only)");
    let local=router(s.clone());let agent=public_router(s.clone());let portal=portal_router(s);
    tokio::try_join!(
        async{axum::serve(listener,local).await},
        serve_tls(agent_tls,agent,"agent API; no operator routes"),
        serve_tls(portal_tls,portal,"operator portal; no agent routes")
    )?;
    Ok(())
}
#[cfg(test)]mod tests{use super::*;
#[test]fn device_projection_backfill_and_legacy_writes(){
    let c=Connection::open_in_memory().unwrap();
    c.execute_batch("CREATE TABLE devices(id TEXT PRIMARY KEY,label TEXT NOT NULL,platform TEXT NOT NULL,token_hash BLOB NOT NULL,created_at INTEGER NOT NULL,last_seen INTEGER,inventory_at INTEGER,inventory_json TEXT,findings_json TEXT,revoked INTEGER NOT NULL DEFAULT 0);").unwrap();
    let raw=json!({"hostname":"old","os_version":"27.2","agent_version":"0.8.24","packages":[{},{}],"available":[{}],"reboot_required":true}).to_string();
    c.execute("INSERT INTO devices(id,label,platform,token_hash,created_at,inventory_json) VALUES('d','test','macos',X'00',0,?1)",[&raw]).unwrap();
    initialize(&c).unwrap();
    let read=||c.query_row(&format!("SELECT {DEVICE_COLS} FROM devices WHERE id='d'"),[],device_row).unwrap();
    assert_eq!(read()["package_count"],2);assert_eq!(read()["available_count"],1);assert_eq!(read()["reboot_required"],true);assert_eq!(read()["hostname"],"old");
    let new=json!({"hostname":"new","os_version":"27.3","agent_version":"0.8.24","packages":[],"available":[],"reboot_required":false}).to_string();
    c.execute("UPDATE devices SET inventory_json=?1 WHERE id='d'",[&new]).unwrap();
    assert_eq!(read()["hostname"],"new");assert_eq!(read()["package_count"],0);assert_eq!(read()["reboot_required"],false);
    initialize(&c).unwrap();assert_eq!(read()["hostname"],"new");
    c.execute("UPDATE devices SET inventory_json='invalid' WHERE id='d'",[]).unwrap();assert!(read()["package_count"].is_null());
    c.execute("UPDATE devices SET inventory_json=NULL WHERE id='d'",[]).unwrap();assert!(read()["available_count"].is_null());
}
#[test]fn expiration_never_retries_running_update(){let c=Connection::open_in_memory().unwrap();initialize(&c).unwrap();c.execute("INSERT INTO devices(id,label,platform,token_hash,created_at) VALUES('d','test','linux',X'00',0)",[]).unwrap();for (id,status) in [("a","running"),("b","leased")]{c.execute("INSERT INTO jobs(id,device_id,kind,status,created_at,expires_at,updated_at,lease_until) VALUES(?1,'d','request_update',?2,0,?3,0,0)",params![id,status,now()+3600]).unwrap();}expire(&c).unwrap();let a:String=c.query_row("SELECT status FROM jobs WHERE id='a'",[],|r|r.get(0)).unwrap();let b:String=c.query_row("SELECT status FROM jobs WHERE id='b'",[],|r|r.get(0)).unwrap();assert_eq!(a,"manual_review");assert_eq!(b,"queued");}}

use super::*;
use isec_update_center::release::{self,Manifest,Assignment,Claim};
const ACTIVE:&str="('queued','running','installed_pending_restart')";
const QUEUE_TTL:i64=7*86400;
#[derive(Clone,Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManagedHeartbeat{version:String,arch:String,public_key:String,#[serde(default,skip_serializing_if="Option::is_none")] rollback:Option<String>,#[serde(default,skip_serializing_if="Option::is_none")] supervisor:Option<String>}
impl ManagedHeartbeat{
    fn valid(&self)->bool{release::version(&self.version).is_some_and(|v|v>=(0,4,2))&&matches!(self.arch.as_str(),"x86_64"|"aarch64")&&release::valid_public_key(&self.public_key)&&self.rollback.as_ref().is_none_or(|v|valid_text(v,160))&&self.supervisor.as_deref().is_none_or(|v|matches!(v,"configured"|"legacy"|"unknown"))}
    fn eligible(&self,m:&Manifest,platform:Platform)->bool{m.compatible(platform,&self.arch,&self.version)&&self.public_key==m.public_key}
}
fn managed(c:&Connection,id:&str)->Result<Option<(ManagedHeartbeat,i64)>,ApiError>{
    Ok(c.query_row("SELECT version,arch,public_key,last_seen,supervisor FROM managed_updaters WHERE device_id=?1",[id],|r|Ok((ManagedHeartbeat{version:r.get(0)?,arch:r.get(1)?,public_key:r.get(2)?,rollback:None,supervisor:r.get(4)?},r.get(3)?))).optional()?)
}

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS agent_releases(
        id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id),manifest TEXT NOT NULL,
        status TEXT NOT NULL,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,next_reminder INTEGER NOT NULL,
        nonce TEXT,lease_until INTEGER,message TEXT NOT NULL DEFAULT ''
    );CREATE INDEX IF NOT EXISTS agent_releases_device ON agent_releases(device_id,status);
    CREATE TABLE IF NOT EXISTS managed_updaters(device_id TEXT PRIMARY KEY REFERENCES devices(id),version TEXT NOT NULL,arch TEXT NOT NULL,public_key TEXT NOT NULL,last_seen INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS release_recent ON agent_releases(device_id,created_at DESC);
    UPDATE agent_releases SET status='cancelled',message='Legacy interactive release; approve again for managed updater' WHERE status='awaiting_user';")?;
    let mut q=c.prepare("PRAGMA table_info(managed_updaters)")?;
    let cols=q.query_map([],|r|r.get::<_,String>(1))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    if !cols.iter().any(|v|v=="supervisor"){c.execute("ALTER TABLE managed_updaters ADD COLUMN supervisor TEXT",[])?;}
    Ok(())
}
pub(super) fn expire(c:&Connection)->Result<(),ApiError>{
    c.execute("UPDATE agent_releases SET status='expired',message='Managed release assignment expired',updated_at=?1 WHERE status='queued' AND created_at<?2",params![now(),now()-QUEUE_TTL])?;
    c.execute("UPDATE agent_releases SET status='manual_review',message='Release lease expired; verify installed agent',updated_at=?1 WHERE status IN ('running','installed_pending_restart') AND lease_until<?1",[now()])?;Ok(())
}
pub(super) fn active(c:&Connection,id:&str)->Result<bool,ApiError>{
    expire(c)?;
    Ok(c.query_row(&format!("SELECT count(*) FROM agent_releases WHERE device_id=?1 AND (status IN {ACTIVE} OR status='manual_review')"),[id],|r|r.get::<_,i64>(0))?>0)
}
pub(super) fn cancel_device(c:&Connection,id:&str)->Result<(),ApiError>{
    c.execute("UPDATE agent_releases SET status='cancelled',message='Device revoked',updated_at=?2 WHERE device_id=?1 AND status='queued'",params![id,now()])?;Ok(())
}
pub(super) fn list(c:&Connection,id:&str)->Result<Vec<Value>,ApiError>{
    let mut q=c.prepare("SELECT id,manifest,status,created_at,updated_at,next_reminder,message FROM agent_releases WHERE device_id=?1 ORDER BY created_at DESC,rowid DESC LIMIT 50")?;
    let rows=q.query_map([id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"manifest":parse_value(Some(r.get(1)?)),"status":r.get::<_,String>(2)?,"created_at":r.get::<_,i64>(3)?,"updated_at":r.get::<_,i64>(4)?,"next_reminder":r.get::<_,i64>(5)?,"message":r.get::<_,String>(6)?})))?.collect::<Result<Vec<_>,_>>()?;
    Ok(rows)
}
fn decode(s:&str)->Result<Manifest,ApiError>{
    let m:Manifest=serde_json::from_str(s).map_err(|_|bad("invalid release manifest"))?;
    m.verify(&m.public_key).map_err(|_|bad("invalid release signature"))?;Ok(m)
}
pub(super) fn published_key(s:&App)->Result<String,ApiError>{
    let bytes=release::read_bounded(&s.release_dir.join("agent-release.pub"),256)
        .map_err(|_|conflict("operator has not published the agent signing public key"))?;
    let key=String::from_utf8(bytes).map_err(|_|conflict("invalid published signing public key"))?.trim().to_owned();
    if !release::valid_public_key(&key){return Err(conflict("invalid published signing public key"))}
    Ok(key)
}
/// Only authenticated, approved devices may bootstrap their signing trust over
/// an already trusted TLS origin. No private signing material is served.
pub(super) async fn signing_key(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    let c=db(&s)?;
    device_auth(&c,&id,&h)?;
    Ok(Json(json!({"public_key":published_key(&s)?})))
}
fn trusted_currents(s:&App)->Vec<Manifest>{
    let Ok(pin)=published_key(s)else{return vec![]};
    release::currents(&s.release_dir).into_iter().filter(|m|m.verify(&pin).is_ok()).collect()
}
fn target_for<'a>(manifests:&'a[Manifest],platform:&str,arch:Option<&str>)->Option<&'a Manifest>{
    let platform=release::parse_platform(platform)?;
    let arch=match (platform,arch){(_,Some(a))=>a,(Platform::Linux,None)=>"x86_64",_=>return None};
    manifests.iter().find(|m|m.platform==platform&&m.arch==arch)
}
pub(super) fn catalog(s:&App,c:&Connection,id:&str)->Result<Value,ApiError>{
    let managed=managed(c,id)?;
    let worker=managed.as_ref().map(|(h,t)|json!({"version":h.version,"arch":h.arch,"public_key":h.public_key,"supervisor":h.supervisor,"last_seen":t,"online":now().saturating_sub(*t)<=180}));
    let bootstrap_ready=published_key(s).is_ok();
    let preflight=super::removal_api::summary(c,id)?;let removal=super::headless_removal::summary(c,id)?;let managed_removal=super::managed_removal::summary(c,id)?;
    let (platform,arch):(String,Option<String>)=c.query_row("SELECT platform,json_extract(inventory_json,'$.arch') FROM devices WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let manifests=trusted_currents(s);
    let Some(m)=target_for(&manifests,&platform,managed.as_ref().map(|(h,_)|h.arch.as_str()).or(arch.as_deref()))else{return Ok(json!({"status":"not_published","managed_updater":worker,"bootstrap_ready":bootstrap_ready,"removal_preflight":preflight,"managed_removal":managed_removal,"headless_removal":removal}))};
    let reason=approval_block(c,id,m)?;
    Ok(json!({"status":"published","manifest":m,"eligible":reason.is_none(),"reason":reason,"managed_updater":worker,"bootstrap_ready":bootstrap_ready,"removal_preflight":preflight,"managed_removal":managed_removal,"headless_removal":removal}))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Approve{sha256:String}
/// Shared gate for both individual and fleet assignments, inside a transaction.
/// A signed current manifest and binary are verified before entering the DB.
fn approval_block(c:&Connection,id:&str,m:&Manifest)->Result<Option<&'static str>,ApiError>{
    if super::headless_removal::active(c,id)?||super::managed_removal::active(c,id)?{return Ok(Some("removal_pending"))}
    let platform:Option<String>=c.query_row("SELECT platform FROM devices WHERE id=?1 AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved'",[id],|r|r.get(0)).optional()?;
    let Some(platform)=platform.as_deref().and_then(release::parse_platform)else{return Ok(Some("device_not_approved_linux"))};
    if platform!=m.platform{return Ok(Some("incompatible"))}
    let Some((h,ts))=managed(c,id)? else{return Ok(Some("updater_missing"))};
    if platform==Platform::Macos&&(h.supervisor.as_deref()!=Some("configured")||!release::version(&h.version).is_some_and(|v|v>=release::minimum(platform))){return Ok(Some("updater_missing"))}
    if now().saturating_sub(ts)>QUEUE_TTL{return Ok(Some("heartbeat_stale"))}
    if h.arch!=m.arch||h.public_key!=m.public_key||m.platform!=platform{return Ok(Some("incompatible"))}
    if release::version(&h.version).zip(release::version(&m.version)).is_some_and(|(a,b)|a>=b){return Ok(Some("already_current"))}
    if !h.eligible(m,platform){return Ok(Some("incompatible"))}
    let active:i64=c.query_row(&format!("SELECT count(*) FROM agent_releases WHERE device_id=?1 AND (status IN {ACTIVE} OR status='manual_review')"),[id],|r|r.get(0))?;
    if active>0{return Ok(Some("release_active"))}
    let patches:i64=c.query_row("SELECT count(*) FROM patch_assignments WHERE device_id=?1 AND (status IN ('awaiting_user','awaiting_operator','running','awaiting_store') OR (status='reboot_required' AND ?2) OR (status='manual_review' AND (message LIKE 'Lease expired%' OR message LIKE 'MAU review required:%')))",params![id,platform==Platform::Macos],|r|r.get(0))?;
    if patches>0{return Ok(Some("patch_active"))}
    Ok(None)
}
fn reason_text(code:&str)->&'static str{match code{
    "device_not_approved_linux"=>"managed updater requires an approved device",
    "updater_missing"=>"install the managed agent updater first",
    "heartbeat_stale"=>"managed updater heartbeat too old",
    "already_current"=>"agent is already at or above the published version",
    "incompatible"=>"agent version, architecture or pinned release key incompatible",
    "removal_pending"=>"agent removal is pending",
    "release_active"=>"another agent release assignment active",
    "patch_active"=>"close active package update before upgrading agent",
    _=>"agent release not eligible"
}}
async fn checked_manifest(s:&App,sha:&str)->Result<Manifest,ApiError>{
    let dir=s.release_dir.clone();let sha=sha.to_owned();let pin=published_key(s)?;
    tokio::task::spawn_blocking(move||{
        let m=release::currents(&dir).into_iter().find(|m|m.sha256==sha).ok_or_else(||conflict("published release changed"))?;
        m.verify(&pin).map_err(|_|conflict("untrusted published release"))?;
        release::binary(&dir,&m).map_err(|_|conflict("published binary missing or corrupt"))?;
        Ok(m)
    }).await.map_err(|_|bad("release verification failed"))?
}
fn enqueue(c:&Connection,id:&str,m:&Manifest)->Result<String,ApiError>{
    let job=Uuid::new_v4().to_string();let t=now();
    c.execute("INSERT INTO agent_releases(id,device_id,manifest,status,created_at,updated_at,next_reminder) VALUES(?1,?2,?3,'queued',?4,?4,?4)",params![job,id,serde_json::to_string(m).map_err(|_|bad("release serialization"))?,t])?;
    audit(c,"admin","release.approve",id,&m.version)?;Ok(job)
}
pub(super) async fn approve(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(r):Json<Approve>)->Api{
    admin(&s,&h)?;let m=checked_manifest(&s,&r.sha256).await?;
    let mut c=db(&s)?;let tx=c.transaction()?;super::expire(&tx)?;
    if let Some(reason)=approval_block(&tx,&id,&m)?{return Err(conflict(reason_text(reason)))}
    let job=enqueue(&tx,&id,&m)?;tx.commit()?;Ok(Json(json!({"id":job,"status":"queued"})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct BulkApprove{sha256:String,device_ids:Vec<String>}
pub(super) async fn approve_bulk(State(s):State<App>,h:HeaderMap,Json(r):Json<BulkApprove>)->Api{
    admin(&s,&h)?;
    if r.device_ids.is_empty()||r.device_ids.len()>5000||r.device_ids.iter().any(|id|Uuid::parse_str(id).is_err()){return Err(bad("select between 1 and 5000 valid device IDs"))}
    let m=checked_manifest(&s,&r.sha256).await?;
    let ids:BTreeSet<_>=r.device_ids.into_iter().collect();let mut c=db(&s)?;let tx=c.transaction()?;super::expire(&tx)?;
    let mut results=Vec::new();let mut created=0;
    for id in ids{
        let label=tx.query_row("SELECT label FROM devices WHERE id=?1",[&id],|r|r.get::<_,String>(0)).optional()?.unwrap_or_else(||id.clone());
        let result=if let Some(reason)=approval_block(&tx,&id,&m)?{json!({"status":"skipped","reason":reason})}else{
            let job=enqueue(&tx,&id,&m)?;created+=1;json!({"status":"queued","id":job})
        };
        results.push(json!({"device_id":id,"label":label,"result":result}));
    }
    tx.commit()?;Ok(Json(json!({"version":m.version,"created":created,"skipped":results.len()-created,"devices":results})))
}
/// Fleet view deliberately excludes package lists and tokens. Last inventory
/// is distinct from the root module heartbeat (which also updates last_seen).
pub(super) async fn fleet(State(s):State<App>,h:HeaderMap)->Api{
    admin(&s,&h)?;
    let manifests=trusted_currents(&s);
    let m=target_for(&manifests,"linux",Some("x86_64"));
    let c=db(&s)?;super::expire(&c)?;
    let mut q=c.prepare("SELECT id,label,platform,revoked,COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved'),inventory_at,json_extract(inventory_json,'$.agent_version'),json_extract(inventory_json,'$.os_version'),json_extract(inventory_json,'$.reboot_required'),json_extract(inventory_json,'$.arch') FROM devices WHERE archived_at IS NULL ORDER BY revoked,label,id")?;
    let mut rows=q.query([])?;let mut devices=Vec::new();
    while let Some(r)=rows.next()?{
        let id:String=r.get(0)?;let revoked=r.get::<_,i64>(3)?!=0;
        let managed=managed(&c,&id)?;
        let worker=managed.as_ref().map(|(h,t)|json!({"version":h.version,"arch":h.arch,"supervisor":h.supervisor,"last_seen":t,"online":!revoked&&now().saturating_sub(*t)<=180}));
        let last_release=c.query_row("SELECT id,json_extract(manifest,'$.version'),status,message,updated_at FROM agent_releases WHERE device_id=?1 ORDER BY created_at DESC,rowid DESC LIMIT 1",[&id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"version":r.get::<_,String>(1)?,"status":r.get::<_,String>(2)?,"message":r.get::<_,String>(3)?,"updated_at":r.get::<_,i64>(4)?}))).optional()?;
        let last_error=c.query_row("SELECT kind,status,message,updated_at FROM (SELECT 'agent' kind,status,message,updated_at FROM agent_releases WHERE device_id=?1 AND status IN ('failed','manual_review','expired') UNION ALL SELECT 'packages',status,message,updated_at FROM patch_assignments WHERE device_id=?1 AND status IN ('failed','manual_review') UNION ALL SELECT 'scan',status,message,updated_at FROM jobs WHERE device_id=?1 AND status IN ('failed','manual_review','expired')) ORDER BY updated_at DESC LIMIT 1",[&id],|r|Ok(json!({"kind":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"message":r.get::<_,String>(2)?,"updated_at":r.get::<_,i64>(3)?}))).optional()?;
        let platform:String=r.get(2)?;let arch:Option<String>=r.get(9)?;
        let target=target_for(&manifests,&platform,managed.as_ref().map(|(h,_)|h.arch.as_str()).or(arch.as_deref()));
        let block=match target{Some(m)=>approval_block(&c,&id,m)?,None=>Some("not_published")};
        let preflight=super::removal_api::summary(&c,&id)?;let removal=super::headless_removal::summary(&c,&id)?;let managed_removal=super::managed_removal::summary(&c,&id)?;
        devices.push(json!({"managed_removal":managed_removal,"headless_removal":removal,"removal_preflight":preflight,"id":id,"label":r.get::<_,String>(1)?,"platform":r.get::<_,String>(2)?,"revoked":revoked,"approval":r.get::<_,String>(4)?,"inventory_at":r.get::<_,Option<i64>>(5)?,"agent_version":r.get::<_,Option<String>>(6)?,"os_version":r.get::<_,Option<String>>(7)?,"reboot_required":r.get::<_,Option<i64>>(8)?.map(|v|v!=0),"managed_updater":worker,"latest_release":last_release,"last_error":last_error,"eligible":block.is_none(),"reason":block,"target_manifest":target}));
    }
    Ok(Json(json!({"manifest":m,"manifests":manifests,"bootstrap_ready":published_key(&s).is_ok(),"devices":devices})))
}
pub(super) async fn cancel(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;
    if tx.execute("UPDATE agent_releases SET status='cancelled',updated_at=?3,message='Closed by operator' WHERE device_id=?1 AND id=?2 AND status IN ('queued','manual_review','installed_pending_restart')",params![id,job,now()])?!=1{return Err(conflict("agent release cannot be cancelled"))}
    audit(&tx,"admin","release.cancel",&id,&job)?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
/// Old 0.4.1 desktop agents never receive managed jobs.
pub(super) async fn pending(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api<Option<Assignment>>{
    let c=db(&s)?;device_auth(&c,&id,&h)?;Ok(Json(None))
}
pub(super) async fn managed_poll(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(r):Json<ManagedHeartbeat>)->Api<Option<Assignment>>{
    if !r.valid(){return Err(bad("invalid managed updater heartbeat"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    let platform=release::parse_platform(&device_auth(&tx,&id,&h)?).ok_or_else(||bad("unsupported managed platform"))?;
    if platform==Platform::Macos&&(!release::version(&r.version).is_some_and(|v|v>=release::minimum(platform))||r.supervisor.as_deref()!=Some("configured")){return Err(bad("managed macOS updater requires 0.8.1+"))}
    expire(&tx)?;
    tx.execute("INSERT INTO managed_updaters(device_id,version,arch,public_key,last_seen,supervisor) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(device_id) DO UPDATE SET version=excluded.version,arch=excluded.arch,public_key=excluded.public_key,last_seen=excluded.last_seen,supervisor=excluded.supervisor",params![id,r.version,r.arch,r.public_key,now(),r.supervisor])?;
    tx.execute("UPDATE devices SET last_seen=?2 WHERE id=?1",params![id,now()])?;
    observe_version(&tx,&id,&r.version,platform,&r.arch,Some(&r.public_key),"Confirmed by new managed updater heartbeat")?;
    let pending_restart:Vec<(String,String)>={let mut q=tx.prepare("SELECT id,manifest FROM agent_releases WHERE device_id=?1 AND (status='installed_pending_restart' OR (status='running' AND ?2))")?;
        let rows=q.query_map(params![id,r.rollback.is_some()],|row|Ok((row.get(0)?,row.get(1)?)))?.collect::<Result<Vec<_>,_>>()?;rows};
    for (job,raw) in pending_restart{
        let m=decode(&raw)?;
        if m.version!=r.version{
            tx.execute("UPDATE agent_releases SET status='failed',message=?3,updated_at=?4 WHERE id=?1 AND device_id=?2 AND status IN ('installed_pending_restart','running')",params![job,id,format!("Expected agent {}, actual managed updater {}; {}",m.version,r.version,r.rollback.as_deref().unwrap_or("verify or restore previous binary")),now()])?;
            audit(&tx,"agent","release.version_mismatch",&id,&m.version)?;
        }
    }

    if r.rollback.is_some(){tx.commit()?;return Ok(Json(None))}
    let row:Option<(String,String,i64)>=tx.query_row("SELECT id,manifest,next_reminder FROM agent_releases WHERE device_id=?1 AND status='queued' ORDER BY created_at LIMIT 1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let pending=match row{Some((job,raw,next_reminder))=>{
        let m=decode(&raw)?;
        if r.eligible(&m,platform)&&release::identity_required(&m.version){Some(Assignment{id:job,manifest:m,next_reminder})}else{
            tx.execute("UPDATE agent_releases SET status='failed',message='Managed updater version, architecture, key or release identity incompatible',updated_at=?2 WHERE id=?1",params![job,now()])?;None
        }
    },None=>None};tx.commit()?;Ok(Json(pending))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct ClaimRelease{sha256:String}
pub(super) async fn claim(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(r):Json<ClaimRelease>)->Api<Claim>{
    let mut c=db(&s)?;let tx=c.transaction()?;let platform=release::parse_platform(&device_auth(&tx,&id,&h)?).ok_or_else(||bad("unsupported managed platform"))?;expire(&tx)?;
    if super::headless_removal::active(&tx,&id)?||super::managed_removal::active(&tx,&id)?{return Err(conflict("Headless removal pending"))}
    let raw:Option<String>=tx.query_row("SELECT manifest FROM agent_releases WHERE device_id=?1 AND id=?2 AND status='queued'",params![id,job],|r|r.get(0)).optional()?;
    let m=decode(&raw.ok_or_else(||conflict("release no longer pending"))?)?;
    if m.sha256!=r.sha256||!release::identity_required(&m.version){return Err(conflict("release digest or identity incompatible"))}
    if !managed(&tx,&id)?.is_some_and(|(h,t)|now().saturating_sub(t)<=180&&h.eligible(&m,platform)){return Err(conflict("managed updater not ready"))}
    let nonce=random_token();let t=now();
    if tx.execute("UPDATE agent_releases SET status='running',nonce=?3,lease_until=?4,updated_at=?5,message='Managed system updater downloading signed agent' WHERE device_id=?1 AND id=?2 AND status='queued'",params![id,job,nonce,t+3600,t])?!=1{return Err(conflict("release no longer pending"))}
    audit(&tx,"agent","release.claim",&id,&job)?;tx.commit()?;Ok(Json(Claim{id:job,manifest:m,nonce}))
}
pub(super) async fn download(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Result<Response,ApiError>{
    let m={let c=db(&s)?;device_auth(&c,&id,&h)?;expire(&c)?;
        let raw:Option<String>=c.query_row("SELECT manifest FROM agent_releases WHERE device_id=?1 AND id=?2 AND status='running'",params![id,job],|r|r.get(0)).optional()?;
        decode(&raw.ok_or_else(missing)?)?};
    let dir=s.release_dir.clone();
    let bytes=tokio::task::spawn_blocking(move||release::binary(&dir,&m)).await.map_err(|_|bad("release read failed"))?.map_err(|_|missing())?;
    Ok(([(header::CONTENT_TYPE,"application/octet-stream")],bytes).into_response())
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Report{nonce:String,installed:bool,message:String}
pub(super) async fn report(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(r):Json<Report>)->Api{
    if !valid_text(&r.nonce,128)||!valid_text(&r.message,500){return Err(bad("invalid release report"))}
    let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;
    let row:Option<(String,Option<String>)>=tx.query_row("SELECT status,nonce FROM agent_releases WHERE device_id=?1 AND id=?2",params![id,job],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (state,nonce)=row.ok_or_else(missing)?;
    if nonce.as_deref()!=Some(r.nonce.as_str()){return Err(conflict("release nonce mismatch"))}
    if state=="succeeded"||state=="installed_pending_restart"&&r.installed||state=="failed"&&!r.installed{return Ok(Json(json!({"status":state,"duplicate":true})))}
    if state!="running"{return Err(conflict("release not running"))}
    let status=if r.installed{"installed_pending_restart"}else{"failed"};
    tx.execute("UPDATE agent_releases SET status=?3,updated_at=?4,message=?5 WHERE device_id=?1 AND id=?2",params![id,job,status,now(),r.message])?;
    audit(&tx,"agent","release.report",&id,status)?;tx.commit()?;Ok(Json(json!({"status":status})))
}
/// Confirm only a subsequent actual managed updater heartbeat.
fn observe_version(c:&Connection,id:&str,version:&str,platform:Platform,arch:&str,key:Option<&str>,message:&str)->Result<(),ApiError>{
    let rows:Vec<(String,String)>={let mut q=c.prepare("SELECT id,manifest FROM agent_releases WHERE device_id=?1 AND status IN ('running','installed_pending_restart','manual_review')")?;let rows=q.query_map([id],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<Result<Vec<_>,_>>()?;rows};
    for (job,raw) in rows{
        let m=decode(&raw)?;
        if m.version==version&&m.platform==platform&&m.arch==arch&&key==Some(m.public_key.as_str()){
            c.execute("UPDATE agent_releases SET status='succeeded',updated_at=?3,message=?4 WHERE device_id=?1 AND id=?2",params![id,job,now(),message])?;
            audit(c,"agent","release.verified",id,&m.version)?;
        }
    }
    Ok(())
}

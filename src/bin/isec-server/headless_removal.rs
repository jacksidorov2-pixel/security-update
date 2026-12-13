//! Explicit console permit for a locally confirmed headless removal.
//! This is not an unattended remote command. No arbitrary path or executable
//! is accepted; receipt authentication is limited to a single removal report.
use super::*;
const TTL:i64=86400;
const CLAIM_TTL:i64=3600;
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS headless_removals(
       id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id),
       status TEXT NOT NULL CHECK(status IN ('awaiting_local','running','manual_review','core_removed','cancelled','expired')),
       preflight_id TEXT NOT NULL,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,
       receipt_hash BLOB,claim_until INTEGER);
       CREATE UNIQUE INDEX IF NOT EXISTS headless_removal_one ON headless_removals(device_id)
       WHERE status IN ('awaiting_local','running','manual_review');
       CREATE INDEX IF NOT EXISTS headless_removal_history ON headless_removals(device_id,created_at DESC);")
}
pub(super) fn expire(c:&Connection)->Result<(),ApiError>{
    c.execute("UPDATE headless_removals SET status='expired',updated_at=?1 WHERE status='awaiting_local' AND expires_at<=?1",[now()])?;
    c.execute("UPDATE headless_removals SET status='manual_review',updated_at=?1 WHERE status='running' AND claim_until<=?1",[now()])?;
    Ok(())
}
pub(super) fn active(c:&Connection,id:&str)->Result<bool,ApiError>{
    expire(c)?;
    Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM headless_removals WHERE device_id=?1 AND status IN ('awaiting_local','running','manual_review'))",[id],|r|r.get(0))?)
}
pub(super) fn cancel_device(c:&Connection,id:&str)->Result<(),ApiError>{
    c.execute("UPDATE headless_removals SET status='cancelled',updated_at=?2 WHERE device_id=?1 AND status='awaiting_local'",params![id,now()])?;
    c.execute("UPDATE headless_removals SET status='manual_review',updated_at=?2 WHERE device_id=?1 AND status='running'",params![id,now()])?;
    Ok(())
}
fn eligible(c:&Connection,id:&str)->Result<Option<String>,ApiError>{
    if super::managed_removal::has_worker(c,id)?{return Ok(None)}
    let role=roles::read(c,id)?;
    if role["automatic"]["headless_inventory_only"]!=true{return Ok(None)}
    let row:Option<(String,i64)>=c.query_row("SELECT m.version,r.observed_at FROM managed_updaters m JOIN removal_capabilities r ON r.device_id=m.device_id AND r.version=m.version JOIN devices d ON d.id=m.device_id WHERE d.id=?1 AND d.platform='linux' AND d.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved')='approved'",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if !row.is_some_and(|(v,t)|release::version(&v).is_some_and(|v|v>=(0,8,31))&&t<=now()&&now()-t<=TTL){return Ok(None)}
    let p=removal_api::summary(c,id)?;
    let j=&p["latest"];
    if j["status"]!="checked"||j["result"]["layout"]!="headless"||j["result"]["protected_install"]!=true||j["result"]["system_service_present"]!=true||j["result"]["updater_timer_present"]!=true||!j["updated_at"].as_i64().is_some_and(|t|t<=now()&&now()-t<=TTL){return Ok(None)}
    Ok(j["id"].as_str().map(str::to_owned))
}
fn busy(c:&Connection,id:&str)->Result<bool,ApiError>{
    if release_api::active(c,id)?{return Ok(true)}
    Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=?1 AND status IN ('awaiting_user','awaiting_operator','running','awaiting_store','manual_review','reboot_required')) OR EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND status IN ('queued','leased','awaiting_user','running','manual_review')) OR EXISTS(SELECT 1 FROM server_review_plans WHERE device_id=?1 AND status='awaiting_review')",[id],|r|r.get(0))?)
}
pub(super) fn summary(c:&Connection,id:&str)->Result<Value,ApiError>{
    expire(c)?;
    let j=c.query_row("SELECT id,status,created_at,updated_at,expires_at FROM headless_removals WHERE device_id=?1 ORDER BY created_at DESC,rowid DESC LIMIT 1",[id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"created_at":r.get::<_,i64>(2)?,"updated_at":r.get::<_,i64>(3)?,"expires_at":r.get::<_,i64>(4)?}))).optional()?;
    Ok(json!({"eligible":eligible(c,id)?.is_some()&&!active(c,id)?&&!super::managed_removal::active(c,id)?&&!busy(c,id)?,"latest":j,"local_confirmation_required":true}))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct Permit{preflight_id:String,confirmation:String}
pub(super) async fn create(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<Permit>)->Api{
    admin(&s,&h)?;
    if input.confirmation!="REMOVE_HEADLESS"{return Err(bad("Explicit removal confirmation required"))}
    let mut c=db(&s)?;let tx=c.transaction()?;super::expire(&tx)?;server_plans::reconcile(&tx,&id)?;
    if active(&tx,&id)?||super::managed_removal::active(&tx,&id)?||busy(&tx,&id)?{return Err(conflict("Active assignment or removal; resolve it first"))}
    let p=eligible(&tx,&id)?.ok_or_else(||conflict("Headless 0.8.31+ with recent successful preflight required"))?;
    if p!=input.preflight_id{return Err(conflict("Preflight changed; refresh device"))}
    let job=Uuid::new_v4().to_string();let t=now();
    tx.execute("INSERT INTO headless_removals(id,device_id,status,preflight_id,created_at,updated_at,expires_at) VALUES(?1,?2,'awaiting_local',?3,?4,?4,?5)",params![job,id,p,t,t+TTL])?;
    audit(&tx,"admin","headless.remove.permit",&id,&job)?;
    tx.commit()?;Ok(Json(json!({"id":job,"status":"awaiting_local","local_confirmation_required":true})))
}
pub(super) async fn cancel(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;
    if tx.execute("UPDATE headless_removals SET status='cancelled',updated_at=?3 WHERE id=?2 AND device_id=?1 AND status='awaiting_local'",params![id,job,now()])?!=1{return Err(conflict("Only unclaimed permits can be cancelled"))}
    audit(&tx,"admin","headless.remove.cancel",&id,&job)?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
pub(super) async fn pending(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    let c=db(&s)?;if device_auth(&c,&id,&h)?!="linux"{return Err(conflict("Linux only"))}expire(&c)?;
    let value=c.query_row("SELECT id,expires_at FROM headless_removals WHERE device_id=?1 AND status='awaiting_local'",[&id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"expires_at":r.get::<_,i64>(1)?,"kind":"remove_headless_local_v1"}))).optional()?;
    Ok(Json(value.unwrap_or(Value::Null)))
}
fn valid_receipt(v:&str)->bool{v.len()==64&&v.bytes().all(|c|c.is_ascii_hexdigit()&&!c.is_ascii_uppercase())}
fn matches_hash(hash:&[u8],receipt:&str)->bool{bool::from(hash.ct_eq(digest(receipt).as_slice()))}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct Claim{receipt:String}
pub(super) async fn claim(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(input):Json<Claim>)->Api{
    if !valid_receipt(&input.receipt){return Err(bad("Invalid receipt"))}
    let mut c=db(&s)?;let tx=c.transaction()?;if device_auth(&tx,&id,&h)?!="linux"{return Err(conflict("Linux only"))}
    super::expire(&tx)?;
    let row:Option<(String,String,Option<Vec<u8>>)>=tx.query_row("SELECT status,preflight_id,receipt_hash FROM headless_removals WHERE device_id=?1 AND id=?2",params![id,job],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let (status,p,hash)=row.ok_or_else(missing)?;
    if matches!(status.as_str(),"running"|"manual_review")&&hash.as_deref().is_some_and(|v|matches_hash(v,&input.receipt)){
        tx.commit()?;return Ok(Json(json!({"id":job,"claimed":true})))
    }
    if status!="awaiting_local"||eligible(&tx,&id)?.as_deref()!=Some(p.as_str())||busy(&tx,&id)?{return Err(conflict("Permit invalid or device state changed"))}
    let t=now();
    if tx.execute("UPDATE headless_removals SET status='running',receipt_hash=?3,claim_until=?4,updated_at=?5 WHERE id=?2 AND device_id=?1 AND status='awaiting_local'",params![id,job,digest(&input.receipt).as_slice(),t+CLAIM_TTL,t])?!=1{return Err(conflict("Permit no longer pending"))}
    audit(&tx,"agent","headless.remove.claim",&id,&job)?;
    tx.commit()?;Ok(Json(json!({"id":job,"claimed":true})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct Receipt{receipt:String,core_removed:bool}
pub(super) async fn report(State(s):State<App>,Path((id,job)):Path<(String,String)>,Json(input):Json<Receipt>)->Api{
    // A single scoped receipt works even if the response to the first
    // successful report was lost and the regular token has been revoked.
    if !valid_receipt(&input.receipt)||!input.core_removed||Uuid::parse_str(&id).is_err()||Uuid::parse_str(&job).is_err(){return Err(denied())}
    let mut c=db(&s)?;let tx=c.transaction()?;
    let row:Option<(String,Option<Vec<u8>>)>=tx.query_row("SELECT status,receipt_hash FROM headless_removals WHERE device_id=?1 AND id=?2",params![id,job],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (status,hash)=row.ok_or_else(denied)?;
    if !hash.as_deref().is_some_and(|v|matches_hash(v,&input.receipt)){return Err(denied())}
    if status=="core_removed"{tx.commit()?;return Ok(Json(json!({"ok":true,"status":"core_removed"})))}
    if !matches!(status.as_str(),"running"|"manual_review"){return Err(conflict("No claimed removal"))}
    tx.execute("UPDATE headless_removals SET status='core_removed',updated_at=?3 WHERE device_id=?1 AND id=?2",params![id,job,now()])?;
    tx.execute("UPDATE devices SET revoked=1 WHERE id=?1",[&id])?;
    tx.execute("UPDATE jobs SET status='cancelled',message='Headless agent removed',updated_at=?2 WHERE device_id=?1 AND status IN ('queued','leased','awaiting_user')",params![id,now()])?;
    patch_api::cancel_device(&tx,&id)?;release_api::cancel_device(&tx,&id)?;server_plans::cancel_device(&tx,&id)?;removal_api::cancel_device(&tx,&id)?;
    audit(&tx,"agent","headless.remove.core_report",&id,&job)?;
    tx.commit()?;Ok(Json(json!({"ok":true,"status":"core_removed"})))
}

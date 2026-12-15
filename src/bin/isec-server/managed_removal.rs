//! Fixed, capability-gated fleet removal. No arbitrary executable or arguments.
use super::*;
const TTL:i64=7*86400;
const LEASE:i64=3600;
const REVOKED_MIN:(u32,u32,u32)=(0,8,34);
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS managed_removal_workers(
 device_id TEXT PRIMARY KEY REFERENCES devices(id),version TEXT NOT NULL,layout TEXT NOT NULL,observed_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS managed_removals(
 id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id),layout TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('queued','running','manual_review','core_removed','removed','cancelled','expired')),
 created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,claim_until INTEGER,receipt_hash BLOB);
 CREATE UNIQUE INDEX IF NOT EXISTS managed_removal_active ON managed_removals(device_id) WHERE status IN ('queued','running','manual_review');
 CREATE INDEX IF NOT EXISTS managed_removal_history ON managed_removals(device_id,created_at DESC);
 CREATE TABLE IF NOT EXISTS revoked_removal_permits(
 id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 job_id TEXT NOT NULL UNIQUE REFERENCES managed_removals(id) ON DELETE CASCADE,
 token_hash BLOB UNIQUE NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,
 used_at INTEGER,revoked_at INTEGER,reason TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS revoked_removal_permits_device ON revoked_removal_permits(device_id,created_at DESC);")
}
pub(super) fn expire(c:&Connection)->Result<(),ApiError>{
 c.execute("UPDATE managed_removals SET status='expired',updated_at=?1 WHERE status='queued' AND expires_at<=?1",[now()])?;
 c.execute("UPDATE managed_removals SET status='manual_review',updated_at=?1 WHERE status='running' AND claim_until<=?1",[now()])?;Ok(())
}
pub(super) fn active(c:&Connection,id:&str)->Result<bool,ApiError>{
 expire(c)?;Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM managed_removals WHERE device_id=?1 AND status IN ('queued','running','manual_review'))",[id],|r|r.get(0))?)
}
pub(super) fn cancel_device(c:&Connection,id:&str)->Result<(),ApiError>{
 c.execute("UPDATE managed_removals SET status='cancelled',updated_at=?2 WHERE device_id=?1 AND status='queued'",params![id,now()])?;
 c.execute("UPDATE managed_removals SET status='manual_review',updated_at=?2 WHERE device_id=?1 AND status='running'",params![id,now()])?;
 c.execute("UPDATE revoked_removal_permits SET revoked_at=?2 WHERE device_id=?1 AND used_at IS NULL AND revoked_at IS NULL",params![id,now()])?;Ok(())
}
fn layout_matches(platform:&str,layout:&str)->bool{matches!((platform,layout),("linux","headless"|"desktop")|("macos","macos"))}
fn supported(v:&str)->bool{release::version(v).is_some_and(|v|v>=(0,8,32))}
fn revoked_supported(v:&str)->bool{release::version(v).is_some_and(|v|v>=REVOKED_MIN)}
fn capable(c:&Connection,id:&str)->Result<Option<String>,ApiError>{
 let row:Option<(String,String,String,i64)>=c.query_row("SELECT w.version,w.layout,d.platform,w.observed_at FROM managed_removal_workers w JOIN devices d ON d.id=w.device_id WHERE d.id=?1 AND d.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved')='approved'",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
 Ok(row.filter(|(v,l,p,t)|supported(v)&&layout_matches(p,l)&&*t<=now()&&now()-*t<=TTL).map(|(_,l,_,_)|l))
}
pub(super) fn has_worker(c:&Connection,id:&str)->Result<bool,ApiError>{
 Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM managed_removal_workers WHERE device_id=?1)",[id],|r|r.get(0))?)
}
fn busy(c:&Connection,id:&str)->Result<bool,ApiError>{
 // No new assignment may be created after a removal is queued. Existing
 // active/uncertain work must be resolved before an operator can queue removal.
 if release_api::active(c,id)?{return Ok(true)}
 Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=?1 AND status IN ('awaiting_user','awaiting_operator','running','awaiting_store','manual_review','reboot_required')) OR EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND status IN ('queued','leased','awaiting_user','running','manual_review')) OR EXISTS(SELECT 1 FROM server_review_plans WHERE device_id=?1 AND status='awaiting_review')",[id],|r|r.get(0))?)
}
pub(super) fn summary(c:&Connection,id:&str)->Result<Value,ApiError>{
 let layout=capable(c,id)?;
 let active=active(c,id)?;
 let j=c.query_row("SELECT id,status,layout,created_at,updated_at,expires_at FROM managed_removals WHERE device_id=?1 ORDER BY created_at DESC,rowid DESC LIMIT 1",[id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"layout":r.get::<_,String>(2)?,"created_at":r.get::<_,i64>(3)?,"updated_at":r.get::<_,i64>(4)?,"expires_at":r.get::<_,i64>(5)?}))).optional()?;
 Ok(json!({"supported":layout.is_some(),"layout":layout,"eligible":layout.is_some()&&!active&&!headless_removal::active(c,id)?&&!busy(c,id)?,"latest":j}))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Request{device_ids:Vec<String>,confirmation:String}
pub(super) async fn create(State(s):State<App>,h:HeaderMap,Json(input):Json<Request>)->Api{
 admin(&s,&h)?;
 if input.confirmation!="REMOVE_MANAGED_AGENTS"||input.device_ids.is_empty()||input.device_ids.len()>500||input.device_ids.iter().any(|id|Uuid::parse_str(id).is_err()){return Err(bad("Explicit confirmation and 1-500 exact device IDs required"))}
 let mut c=db(&s)?;let tx=c.transaction()?;super::expire(&tx)?;
 let mut created=0;let mut results=Vec::new();
 for id in input.device_ids.into_iter().collect::<BTreeSet<_>>(){
  let Some(layout)=capable(&tx,&id)? else{results.push(json!({"device_id":id,"status":"unsupported"}));continue};
  if active(&tx,&id)?||headless_removal::active(&tx,&id)?{results.push(json!({"device_id":id,"status":"already_pending"}));continue}
  server_plans::reconcile(&tx,&id)?;
  if busy(&tx,&id)?{results.push(json!({"device_id":id,"status":"busy"}));continue}
  let job=Uuid::new_v4().to_string();let t=now();
  tx.execute("INSERT INTO managed_removals(id,device_id,layout,status,created_at,updated_at,expires_at) VALUES(?1,?2,?3,'queued',?4,?4,?5)",params![job,id,layout,t,t+TTL])?;
  audit(&tx,"admin","managed.remove.queue",&id,&json!({"id":job,"layout":layout}).to_string())?;
  created+=1;results.push(json!({"device_id":id,"status":"queued","id":job}));
 }
 tx.commit()?;Ok(Json(json!({"created":created,"results":results})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct RevokedPermitRequest{confirmation:String,reason:String,ttl_minutes:u32}
pub(super) async fn issue_revoked_permit(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<RevokedPermitRequest>)->Api{
 admin(&s,&h)?;let reason=input.reason.trim();
 if input.confirmation!=id||!valid_text(reason,500)||!(5..=60).contains(&input.ttl_minutes){return Err(bad("Exact device ID, reason and TTL from 5 to 60 minutes required"))}
 let mut c=db(&s)?;let tx=c.transaction()?;super::expire(&tx)?;
 let row:Option<(bool,String,Option<String>,Option<String>)>=tx.query_row("SELECT d.revoked,d.platform,w.version,w.layout FROM devices d LEFT JOIN managed_removal_workers w ON w.device_id=d.id WHERE d.id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
 let (revoked,platform,_version,layout)=row.ok_or_else(missing)?;
 if !revoked{return Err(conflict("Registration must remain revoked for this removal channel"))}
 let Some(layout)=layout else{return Err(conflict("No trusted managed-removal worker record; use the documented local uninstall path"))};
 if !layout_matches(&platform,&layout){return Err(conflict("Stored managed-removal layout is invalid"))}
 let t=now();
 tx.execute("UPDATE revoked_removal_permits SET revoked_at=?2 WHERE device_id=?1 AND used_at IS NULL AND revoked_at IS NULL",params![id,t])?;
 tx.execute("UPDATE managed_removals SET status='cancelled',updated_at=?2 WHERE device_id=?1 AND status='queued'",params![id,t])?;
 if active(&tx,&id)?||headless_removal::active(&tx,&id)?||busy(&tx,&id)?{return Err(conflict("Unresolved device operation; review before revoked removal"))}
 let job=Uuid::new_v4().to_string();let permit_id=Uuid::new_v4().to_string();let secret=random_token();let expires=t+i64::from(input.ttl_minutes)*60;
 tx.execute("INSERT INTO managed_removals(id,device_id,layout,status,created_at,updated_at,expires_at) VALUES(?1,?2,?3,'queued',?4,?4,?5)",params![job,id,layout,t,expires])?;
 tx.execute("INSERT INTO revoked_removal_permits(id,device_id,job_id,token_hash,created_at,expires_at,reason) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![permit_id,id,job,digest(&secret).as_slice(),t,expires,reason])?;
 audit(&tx,"admin","managed.remove.revoked_permit",&id,&json!({"permit_id":permit_id,"job_id":job,"expires_at":expires,"reason":reason}).to_string())?;tx.commit()?;
 Ok(Json(json!({"device_id":id,"permit":secret,"expires_at":expires,"agent_minimum":"0.8.34","job_id":job})))
}
pub(super) async fn cancel(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
 admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;
 if tx.execute("UPDATE managed_removals SET status='cancelled',updated_at=?3 WHERE device_id=?1 AND id=?2 AND status='queued'",params![id,job,now()])?!=1{return Err(conflict("Only queued removal may be cancelled"))}
 audit(&tx,"admin","managed.remove.cancel",&id,&job)?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Poll{version:String,layout:String}
pub(super) async fn poll(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<Poll>)->Api{
 let mut c=db(&s)?;let tx=c.transaction()?;let platform=device_auth(&tx,&id,&h)?;
 if !supported(&input.version)||!layout_matches(&platform,&input.layout){return Err(bad("Unsupported managed removal worker"))}
 expire(&tx)?;
 tx.execute("INSERT INTO managed_removal_workers(device_id,version,layout,observed_at) VALUES(?1,?2,?3,?4) ON CONFLICT(device_id) DO UPDATE SET version=excluded.version,layout=excluded.layout,observed_at=excluded.observed_at",params![id,input.version,input.layout,now()])?;
 let value=if busy(&tx,&id)?{Value::Null}else{tx.query_row("SELECT id,expires_at FROM managed_removals WHERE device_id=?1 AND layout=?2 AND status='queued'",params![id,input.layout],|r|Ok(json!({"id":r.get::<_,String>(0)?,"expires_at":r.get::<_,i64>(1)?,"kind":"managed_remove_v1"}))).optional()?.unwrap_or(Value::Null)};
 tx.commit()?;Ok(Json(value))
}
fn valid_receipt(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn matches_hash(h:&[u8],v:&str)->bool{bool::from(h.ct_eq(digest(v).as_slice()))}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Claim{receipt:String,layout:String}
pub(super) async fn claim(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(input):Json<Claim>)->Api{
 if !valid_receipt(&input.receipt){return Err(bad("Invalid receipt"))}
 let mut c=db(&s)?;let tx=c.transaction()?;let platform=device_auth(&tx,&id,&h)?;
 if !layout_matches(&platform,&input.layout){return Err(conflict("Layout mismatch"))}
 super::expire(&tx)?;
 let row:Option<(String,String,Option<Vec<u8>>)>=tx.query_row("SELECT status,layout,receipt_hash FROM managed_removals WHERE device_id=?1 AND id=?2",params![id,job],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
 let (status,layout,hash)=row.ok_or_else(missing)?;
 if layout!=input.layout{return Err(conflict("Layout changed"))}
 if matches!(status.as_str(),"cancelled"|"expired")&&hash.is_none(){tx.commit()?;return Ok(Json(json!({"id":job,"status":status,"claimed":false})))}
 if matches!(status.as_str(),"running"|"manual_review")&&hash.as_deref().is_some_and(|v|matches_hash(v,&input.receipt)){tx.commit()?;return Ok(Json(json!({"id":job,"claimed":true})))}
 if status!="queued"||capable(&tx,&id)?.as_deref()!=Some(layout.as_str())||busy(&tx,&id)?||headless_removal::active(&tx,&id)?{return Err(conflict("Removal no longer eligible"))}
 let t=now();
 if tx.execute("UPDATE managed_removals SET status='running',receipt_hash=?3,claim_until=?4,updated_at=?5 WHERE device_id=?1 AND id=?2 AND status='queued'",params![id,job,digest(&input.receipt).as_slice(),t+LEASE,t])?!=1{return Err(conflict("Removal not queued"))}
 audit(&tx,"agent","managed.remove.claim",&id,&job)?;tx.commit()?;Ok(Json(json!({"id":job,"claimed":true})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct RevokedClaim{permit:String,receipt:String,layout:String,version:String}
pub(super) async fn claim_revoked(State(s):State<App>,Path(id):Path<String>,Json(input):Json<RevokedClaim>)->Api{
 if Uuid::parse_str(&id).is_err()||!valid_receipt(&input.receipt)||!valid_text(&input.permit,512)||!revoked_supported(&input.version){return Err(denied())}
 let permit_hash=digest(&input.permit);let mut c=db(&s)?;let tx=c.transaction()?;super::expire(&tx)?;
 let row:Option<(String,String,i64,Option<i64>,Option<i64>,String,bool,String,Option<Vec<u8>>)>=tx.query_row(
  "SELECT p.job_id,p.id,p.expires_at,p.used_at,p.revoked_at,m.layout,d.revoked,d.platform,m.receipt_hash FROM revoked_removal_permits p JOIN managed_removals m ON m.id=p.job_id JOIN devices d ON d.id=p.device_id WHERE p.device_id=?1 AND p.token_hash=?2",
  params![id,permit_hash.as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).optional()?;
 let (job,permit_id,expires,used,revoked_at,layout,device_revoked,platform,receipt_hash)=row.ok_or_else(denied)?;
 if used.is_some(){
  if receipt_hash.as_deref().is_some_and(|v|matches_hash(v,&input.receipt)){tx.commit()?;return Ok(Json(json!({"id":job,"claimed":true,"kind":"managed_remove_v1","duplicate":true})))}
  return Err(conflict("Revoked removal permit already used"))
 }
 if revoked_at.is_some()||expires<=now(){return Err(denied())}
 if !device_revoked{return Err(conflict("Registration is no longer revoked"))}
 if layout!=input.layout||!layout_matches(&platform,&input.layout){return Err(conflict("Layout mismatch"))}
 let t=now();
 if tx.execute("UPDATE managed_removals SET status='running',receipt_hash=?3,claim_until=?4,updated_at=?5 WHERE device_id=?1 AND id=?2 AND status='queued'",params![id,job,digest(&input.receipt).as_slice(),t+LEASE,t])?!=1{return Err(conflict("Removal not queued"))}
 if tx.execute("UPDATE revoked_removal_permits SET used_at=?2 WHERE id=?1 AND used_at IS NULL",params![permit_id,t])?!=1{return Err(conflict("Permit already used"))}
 audit(&tx,"agent","managed.remove.revoked_claim",&id,&json!({"job_id":job,"version":input.version,"layout":layout}).to_string())?;tx.commit()?;
 Ok(Json(json!({"id":job,"claimed":true,"kind":"managed_remove_v1"})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Report{receipt:String,core_removed:bool,#[serde(default)]cleanup_complete:bool}
pub(super) async fn report(State(s):State<App>,Path((id,job)):Path<(String,String)>,Json(input):Json<Report>)->Api{
 if !valid_receipt(&input.receipt)||Uuid::parse_str(&id).is_err()||Uuid::parse_str(&job).is_err(){return Err(denied())}
 let mut c=db(&s)?;let tx=c.transaction()?;
 let row:Option<(String,Option<Vec<u8>>)>=tx.query_row("SELECT status,receipt_hash FROM managed_removals WHERE device_id=?1 AND id=?2",params![id,job],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
 let (status,hash)=row.ok_or_else(denied)?;
 if !hash.as_deref().is_some_and(|v|matches_hash(v,&input.receipt)){return Err(denied())}
 if input.cleanup_complete{
  if !input.core_removed||!matches!(status.as_str(),"core_removed"|"removed"){return Err(conflict("Core removal must be acknowledged first"))}
  if status=="core_removed"{
   tx.execute("UPDATE managed_removals SET status='removed',updated_at=?3 WHERE device_id=?1 AND id=?2",params![id,job,now()])?;
   audit(&tx,"agent","managed.remove.cleanup_report",&id,&job)?;
  }
  tx.commit()?;return Ok(Json(json!({"ok":true,"status":"removed"})))
 }
 if matches!(status.as_str(),"core_removed"|"removed")&&input.core_removed{tx.commit()?;return Ok(Json(json!({"ok":true,"status":status})))}
 if !matches!(status.as_str(),"running"|"manual_review"){return Err(conflict("No claimed removal"))}
 if !input.core_removed{
  if status=="manual_review"{tx.commit()?;return Ok(Json(json!({"ok":true,"status":"manual_review"})))}
  tx.execute("UPDATE managed_removals SET status='manual_review',updated_at=?3 WHERE device_id=?1 AND id=?2",params![id,job,now()])?;
  audit(&tx,"agent","managed.remove.review",&id,&job)?;tx.commit()?;return Ok(Json(json!({"ok":true,"status":"manual_review"})))
 }
 tx.execute("UPDATE managed_removals SET status='core_removed',updated_at=?3 WHERE device_id=?1 AND id=?2",params![id,job,now()])?;
 tx.execute("UPDATE devices SET revoked=1 WHERE id=?1",[&id])?;
 patch_api::cancel_device(&tx,&id)?;release_api::cancel_device(&tx,&id)?;server_plans::cancel_device(&tx,&id)?;removal_api::cancel_device(&tx,&id)?;headless_removal::cancel_device(&tx,&id)?;
 audit(&tx,"agent","managed.remove.core_report",&id,&job)?;tx.commit()?;Ok(Json(json!({"ok":true,"status":"core_removed"})))
}

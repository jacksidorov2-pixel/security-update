use super::*;
use isec_update_center::release::{self,Manifest,Assignment,Claim};
const ACTIVE:&str="('awaiting_user','running','installed_pending_restart')";
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS agent_releases(
        id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id),manifest TEXT NOT NULL,
        status TEXT NOT NULL,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,next_reminder INTEGER NOT NULL,
        nonce TEXT,lease_until INTEGER,message TEXT NOT NULL DEFAULT ''
    );CREATE INDEX IF NOT EXISTS agent_releases_device ON agent_releases(device_id,status);")
}
pub(super) fn expire(c:&Connection)->Result<(),ApiError>{
    c.execute("UPDATE agent_releases SET status='manual_review',message='Release lease expired; verify installed agent',updated_at=?1 WHERE status IN ('running','installed_pending_restart') AND lease_until<?1",[now()])?;Ok(())
}
pub(super) fn active(c:&Connection,id:&str)->Result<bool,ApiError>{
    expire(c)?;
    Ok(c.query_row(&format!("SELECT count(*) FROM agent_releases WHERE device_id=?1 AND (status IN {ACTIVE} OR status='manual_review')"),[id],|r|r.get::<_,i64>(0))?>0)
}
pub(super) fn cancel_device(c:&Connection,id:&str)->Result<(),ApiError>{
    c.execute("UPDATE agent_releases SET status='cancelled',message='Device revoked',updated_at=?2 WHERE device_id=?1 AND status='awaiting_user'",params![id,now()])?;Ok(())
}
pub(super) fn list(c:&Connection,id:&str)->Result<Vec<Value>,ApiError>{
    let mut q=c.prepare("SELECT id,manifest,status,created_at,updated_at,next_reminder,message FROM agent_releases WHERE device_id=?1 ORDER BY created_at DESC LIMIT 50")?;
    let rows=q.query_map([id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"manifest":parse_value(Some(r.get(1)?)),"status":r.get::<_,String>(2)?,"created_at":r.get::<_,i64>(3)?,"updated_at":r.get::<_,i64>(4)?,"next_reminder":r.get::<_,i64>(5)?,"message":r.get::<_,String>(6)?})))?.collect::<Result<Vec<_>,_>>()?;
    Ok(rows)
}
fn decode(s:&str)->Result<Manifest,ApiError>{
    let m:Manifest=serde_json::from_str(s).map_err(|_|bad("invalid release manifest"))?;
    m.verify(&m.public_key).map_err(|_|bad("invalid release signature"))?;Ok(m)
}
pub(super) fn catalog(s:&App,i:Option<&Inventory>)->Value{
    let Ok(m)=release::current(&s.release_dir)else{return json!({"status":"not_published"})};
    let eligible=i.is_some_and(|i|m.compatible(i.platform,&i.arch,&i.agent_version)&&i.agent_release_key.as_deref()==Some(m.public_key.as_str()));
    json!({"status":"published","manifest":m,"eligible":eligible})
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Approve{sha256:String}
pub(super) async fn approve(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(r):Json<Approve>)->Api{
    admin(&s,&h)?;
    let m=release::current(&s.release_dir).map_err(|_|conflict("no signed agent release published"))?;
    if m.sha256!=r.sha256{return Err(conflict("published release changed"))}
    release::binary(&s.release_dir,&m).map_err(|_|conflict("published binary missing or corrupt"))?;
    let mut c=db(&s)?;let tx=c.transaction()?;super::expire(&tx)?;
    let row:Option<(Option<String>,Option<i64>)>=tx.query_row("SELECT inventory_json,inventory_at FROM devices WHERE id=?1 AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved'",[&id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (raw,ts)=row.ok_or_else(missing)?;
    if !ts.is_some_and(|t|now().saturating_sub(t)<=86400){return Err(conflict("scan the device first"))}
    let i:Inventory=raw.and_then(|r|serde_json::from_str(&r).ok()).ok_or_else(||conflict("inventory missing"))?;
    if !m.compatible(i.platform,&i.arch,&i.agent_version)||i.agent_release_key.as_deref()!=Some(m.public_key.as_str()){return Err(conflict("agent version, architecture or pinned release key incompatible"))}
    if active(&tx,&id)?{return Err(conflict("another agent release assignment active"))}
    let patches:i64=tx.query_row("SELECT count(*) FROM patch_assignments WHERE device_id=?1 AND (status IN ('awaiting_user','running') OR (status='manual_review' AND message LIKE 'Lease expired%'))",[&id],|r|r.get(0))?;
    if patches>0{return Err(conflict("close active package update before upgrading agent"))}
    let job=Uuid::new_v4().to_string();let t=now();
    tx.execute("INSERT INTO agent_releases(id,device_id,manifest,status,created_at,updated_at,next_reminder) VALUES(?1,?2,?3,'awaiting_user',?4,?4,?4)",params![job,id,serde_json::to_string(&m).map_err(|_|bad("release serialization"))?,t])?;
    audit(&tx,"admin","release.approve",&id,&m.version)?;tx.commit()?;Ok(Json(json!({"id":job,"status":"awaiting_user"})))
}
pub(super) async fn cancel(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;
    if tx.execute("UPDATE agent_releases SET status='cancelled',updated_at=?3,message='Closed by operator' WHERE device_id=?1 AND id=?2 AND status IN ('awaiting_user','manual_review')",params![id,job,now()])?!=1{return Err(conflict("agent release cannot be cancelled"))}
    audit(&tx,"admin","release.cancel",&id,&job)?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
pub(super) async fn pending(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api<Option<Assignment>>{
    let c=db(&s)?;device_auth(&c,&id,&h)?;expire(&c)?;
    let row:Option<(String,String,i64)>=c.query_row("SELECT id,manifest,next_reminder FROM agent_releases WHERE device_id=?1 AND status='awaiting_user' ORDER BY created_at LIMIT 1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    Ok(Json(match row{Some((id,raw,next_reminder))=>Some(Assignment{id,manifest:decode(&raw)?,next_reminder}),None=>None}))
}
pub(super) async fn defer(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
    let c=db(&s)?;device_auth(&c,&id,&h)?;let t=now();
    if c.execute("UPDATE agent_releases SET next_reminder=?3,updated_at=?4,message='Deferred by employee' WHERE device_id=?1 AND id=?2 AND status='awaiting_user' AND next_reminder<=?4",params![id,job,t+14400,t])?!=1{return Err(conflict("release reminder not due"))}
    Ok(Json(json!({"next_reminder":t+14400})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Consent{sha256:String,consent:bool,network_confirmed:bool}
pub(super) async fn claim(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(r):Json<Consent>)->Api<Claim>{
    if !r.consent||!r.network_confirmed{return Err(bad("local consent and network confirmation required"))}
    let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;
    let raw:Option<String>=tx.query_row("SELECT manifest FROM agent_releases WHERE device_id=?1 AND id=?2 AND status='awaiting_user'",params![id,job],|r|r.get(0)).optional()?;
    let m=decode(&raw.ok_or_else(||conflict("release no longer pending"))?)?;
    if m.sha256!=r.sha256{return Err(conflict("release digest changed"))}
    let nonce=random_token();let t=now();
    if tx.execute("UPDATE agent_releases SET status='running',nonce=?3,lease_until=?4,updated_at=?5,message='Local consent; downloading signed agent' WHERE device_id=?1 AND id=?2 AND status='awaiting_user'",params![id,job,nonce,t+3600,t])?!=1{return Err(conflict("release no longer pending"))}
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
/// A successful report alone is not proof: wait for inventory from the
/// restarted agent, with its exact new version and pinned release key.
pub(super) fn observe(c:&Connection,id:&str,i:&Inventory)->Result<(),ApiError>{
    let rows:Vec<(String,String)>={let mut q=c.prepare("SELECT id,manifest FROM agent_releases WHERE device_id=?1 AND status IN ('running','installed_pending_restart','manual_review')")?;let rows=q.query_map([id],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<Result<Vec<_>,_>>()?;rows};
    for (job,raw) in rows{
        let m=decode(&raw)?;
        if m.version==i.agent_version&&m.platform==i.platform&&m.arch==i.arch&&i.agent_release_key.as_deref()==Some(m.public_key.as_str()){
            c.execute("UPDATE agent_releases SET status='succeeded',updated_at=?3,message='Confirmed by inventory from restarted agent' WHERE device_id=?1 AND id=?2",params![id,job,now()])?;
            audit(c,"agent","release.verified",id,&m.version)?;
        }
    }
    Ok(())
}

//! Read-only removal readiness. No uninstall, claim-to-delete, or arbitrary
//! command interface exists. A preflight result is not authorization to remove.
use super::*;
const TTL:i64=7*86400;
const LEASE:i64=300;
const MAX_BATCH:usize=500;

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS removal_capabilities(
        device_id TEXT PRIMARY KEY REFERENCES devices(id), version TEXT NOT NULL, observed_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS removal_preflights(
        id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id),
        status TEXT NOT NULL CHECK(status IN ('queued','running','checked','blocked','cancelled','expired')),
        created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,
        nonce TEXT,lease_until INTEGER,result_json TEXT);
        CREATE UNIQUE INDEX IF NOT EXISTS removal_one_active ON removal_preflights(device_id) WHERE status IN ('queued','running');
        CREATE INDEX IF NOT EXISTS removal_history ON removal_preflights(device_id,created_at DESC);")
}
fn supported_version(v:&str)->bool{
    isec_update_center::release::version(v).is_some_and(|v|v>=(0,8,30))
}
pub(super) fn expire(c:&Connection)->Result<(),ApiError>{
    // Read-only checks may be retried after a lost response. No deletion exists.
    c.execute("UPDATE removal_preflights SET status='expired',nonce=NULL,lease_until=NULL,updated_at=?1 WHERE status IN ('queued','running') AND expires_at<=?1",[now()])?;
    c.execute("UPDATE removal_preflights SET status='queued',nonce=NULL,lease_until=NULL,updated_at=?1 WHERE status='running' AND lease_until<=?1 AND expires_at>?1",[now()])?;
    Ok(())
}
pub(super) fn cancel_device(c:&Connection,id:&str)->Result<(),ApiError>{
    let n=c.execute("UPDATE removal_preflights SET status='cancelled',nonce=NULL,lease_until=NULL,updated_at=?2 WHERE device_id=?1 AND status IN ('queued','running')",params![id,now()])?;
    if n>0{audit(c,"admin","removal.preflight.cancel",id,"Device access revoked; no deinstallation performed")?;}
    Ok(())
}
fn capability(c:&Connection,id:&str)->Result<bool,ApiError>{
    let row:Option<(String,i64)>=c.query_row("SELECT r.version,r.observed_at FROM removal_capabilities r JOIN managed_updaters m ON m.device_id=r.device_id AND m.version=r.version JOIN devices d ON d.id=r.device_id WHERE d.id=?1 AND d.platform='linux' AND d.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved')='approved'",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    Ok(row.is_some_and(|(v,t)|supported_version(&v)&&t<=now()&&now()-t<=TTL))
}
fn latest(c:&Connection,id:&str)->Result<Value,ApiError>{
    Ok(c.query_row("SELECT id,status,created_at,updated_at,expires_at,result_json FROM removal_preflights WHERE device_id=?1 ORDER BY created_at DESC,rowid DESC LIMIT 1",[id],|r|Ok(json!({
        "id":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"created_at":r.get::<_,i64>(2)?,"updated_at":r.get::<_,i64>(3)?,"expires_at":r.get::<_,i64>(4)?,"result":parse_value(r.get(5)?)
    }))).optional()?.unwrap_or(Value::Null))
}
pub(super) fn summary(c:&Connection,id:&str)->Result<Value,ApiError>{
    Ok(json!({"execution_enabled":false,"supported":capability(c,id)?,"latest":latest(c,id)?}))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Request{device_ids:Vec<String>}
pub(super) async fn create(State(s):State<App>,h:HeaderMap,Json(input):Json<Request>)->Api{
    admin(&s,&h)?;
    if input.device_ids.is_empty()||input.device_ids.len()>MAX_BATCH||input.device_ids.iter().any(|id|Uuid::parse_str(id).is_err()){return Err(bad("Choose 1-500 valid device IDs"))}
    let ids:BTreeSet<_>=input.device_ids.into_iter().collect();
    let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;
    let mut results=Vec::new();let mut created=0;
    for id in ids{
        if super::headless_removal::active(&tx,&id)?||super::managed_removal::active(&tx,&id)?{results.push(json!({"device_id":id,"status":"already_pending"}));continue}
        if !capability(&tx,&id)?{results.push(json!({"device_id":id,"status":"unsupported"}));continue}
        let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM removal_preflights WHERE device_id=?1 AND status IN ('queued','running'))",[&id],|r|r.get(0))?;
        if active{results.push(json!({"device_id":id,"status":"already_pending"}));continue}
        let job=Uuid::new_v4().to_string();let t=now();
        tx.execute("INSERT INTO removal_preflights(id,device_id,status,created_at,updated_at,expires_at) VALUES(?1,?2,'queued',?3,?3,?4)",params![job,id,t,t+TTL])?;
        audit(&tx,"admin","removal.preflight.create",&id,&job)?;
        created+=1;results.push(json!({"device_id":id,"status":"queued","id":job}));
    }
    tx.commit()?;Ok(Json(json!({"created":created,"results":results,"execution_enabled":false})))
}
pub(super) async fn cancel(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;
    if tx.execute("UPDATE removal_preflights SET status='cancelled',updated_at=?3 WHERE device_id=?1 AND id=?2 AND status='queued'",params![id,job,now()])?!=1{return Err(conflict("Only queued preflight checks can be cancelled"))}
    audit(&tx,"admin","removal.preflight.cancel",&id,&job)?;
    tx.commit()?;Ok(Json(json!({"ok":true})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Poll{version:String}
pub(super) async fn poll(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<Poll>)->Api{
    if !supported_version(&input.version){return Err(bad("Unsupported removal preflight version"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    if device_auth(&tx,&id,&h)?!="linux"{return Err(conflict("Linux preflight only"))}
    let matched:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM managed_updaters WHERE device_id=?1 AND version=?2 AND last_seen>=?3)",params![id,input.version,now()-180],|r|r.get(0))?;
    if !matched{return Err(conflict("Fresh matching managed updater heartbeat required"))}
    expire(&tx)?;
    tx.execute("INSERT INTO removal_capabilities(device_id,version,observed_at) VALUES(?1,?2,?3) ON CONFLICT(device_id) DO UPDATE SET version=excluded.version,observed_at=excluded.observed_at",params![id,input.version,now()])?;
    let row:Option<(String,i64)>=tx.query_row("SELECT id,expires_at FROM removal_preflights WHERE device_id=?1 AND status='queued'",[&id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let value=if let Some((job,expiry))=row{
        let nonce=random_token();let until=(now()+LEASE).min(expiry);
        tx.execute("UPDATE removal_preflights SET status='running',nonce=?2,lease_until=?3,updated_at=?4 WHERE id=?1",params![job,nonce,until,now()])?;
        json!({"id":job,"nonce":nonce,"kind":"removal_preflight_v1","expires_at":until})
    }else{Value::Null};
    tx.commit()?;Ok(Json(value))
}
#[derive(Deserialize,serde::Serialize)]#[serde(deny_unknown_fields)]
pub(super) struct Checks{layout:String,protected_install:bool,system_service_present:bool,updater_timer_present:bool}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Report{nonce:String,checks:Checks}
pub(super) async fn report(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(input):Json<Report>)->Api{
    if !matches!(input.checks.layout.as_str(),"headless"|"desktop"|"unknown")||input.nonce.len()!=64||!input.nonce.bytes().all(|c|c.is_ascii_hexdigit()){return Err(bad("Invalid preflight report"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    if device_auth(&tx,&id,&h)?!="linux"{return Err(conflict("Linux preflight only"))}
    expire(&tx)?;
    let result=serde_json::to_string(&input.checks).map_err(|_|bad("Invalid checks"))?;
    let status=if input.checks.layout!="unknown"&&input.checks.protected_install&&input.checks.updater_timer_present&&(input.checks.layout!="headless"||input.checks.system_service_present){"checked"}else{"blocked"};
    if tx.execute("UPDATE removal_preflights SET status=?4,result_json=?5,updated_at=?6,nonce=NULL,lease_until=NULL WHERE device_id=?1 AND id=?2 AND nonce=?3 AND status='running' AND lease_until>?6",params![id,job,input.nonce,status,result,now()])?!=1{return Err(conflict("Preflight lease invalid or expired"))}
    audit(&tx,"agent","removal.preflight.report",&id,&json!({"id":job,"status":status,"execution_enabled":false}).to_string())?;
    tx.commit()?;Ok(Json(json!({"ok":true,"execution_enabled":false})))
}

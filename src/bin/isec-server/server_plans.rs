//! Separate, deliberately non-executable server maintenance review queue.
//! A review plan is never a workstation assignment or an installation lease.
use super::*;
use isec_update_center::patch::{self,Plan,PatchSource};

const TTL:i64=86400;
const MAX_REVIEW_PACKAGES:usize=1000;
const MODE:&str="headless_inventory_only";

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS server_review_plans(
        id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
        plan TEXT NOT NULL, inventory_revision INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('awaiting_review','cancelled','stale','expired')),
        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL, message TEXT NOT NULL DEFAULT '');
        CREATE UNIQUE INDEX IF NOT EXISTS server_review_one_active ON server_review_plans(device_id) WHERE status='awaiting_review';
        CREATE INDEX IF NOT EXISTS server_review_history ON server_review_plans(device_id,created_at DESC);")
}

fn eligible(c:&Connection,id:&str)->Result<Option<(Inventory,i64)>,ApiError>{
    let role=roles::read(c,id)?;
    if role["role"]!="server"||role["automatic"]["headless_inventory_only"]!=true{return Ok(None)}
    let row:Option<(Option<String>,Option<i64>,i64)>=c.query_row(
        "SELECT inventory_json,inventory_at,inventory_revision FROM devices WHERE id=?1 AND platform='linux' AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved'",
        [id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((raw,ts,rev))=row else{return Ok(None)};
    let t=now();
    if !ts.is_some_and(|v|v<=t&&t.saturating_sub(v)<=patch::MAX_INVENTORY_AGE){return Ok(None)}
    let Some(inv)=raw.and_then(|v|serde_json::from_str::<Inventory>(&v).ok())else{return Ok(None)};
    if inv.platform!=Platform::Linux||!release::version(&inv.agent_version).is_some_and(|v|v>=(0,8,29))
        ||!inv.sources.iter().any(|s|s.source=="agent_mode"&&s.state=="ok"&&s.detail==MODE)
        ||inv.sources.iter().any(|s|s.source=="inventory_limit"){return Ok(None)}
    Ok(Some((inv,rev)))
}
fn native_plan(plan:&Plan)->bool{
    patch::valid_plan(plan)&&plan.updates.len()<=MAX_REVIEW_PACKAGES
        &&plan.updates.first().is_some_and(|first|matches!(first.source,PatchSource::Apt|PatchSource::Rpm)
            &&plan.updates.iter().all(|u|u.source==first.source&&!u.installed.is_empty()&&u.rpm_pin.is_none()&&u.cask_pin.is_none()))
}
fn candidates(inv:&Inventory)->Plan{
    let mut plan=patch::available_plan(inv);
    plan.updates.retain(|u|matches!(u.source,PatchSource::Apt|PatchSource::Rpm));
    plan
}
fn exact(plan:&Plan,inv:&Inventory)->bool{
    native_plan(plan)&&patch::matches_inventory(plan,inv)
}
type Active=(String,String,i64);
fn active(c:&Connection,id:&str)->Result<Option<Active>,ApiError>{
    Ok(c.query_row("SELECT id,plan,expires_at FROM server_review_plans WHERE device_id=?1 AND status='awaiting_review'",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?)
}
fn close(c:&Connection,id:&str,job:&str,status:&str,message:&str,actor:&str)->Result<bool,ApiError>{
    let n=c.execute("UPDATE server_review_plans SET status=?3,message=?4,updated_at=?5 WHERE device_id=?1 AND id=?2 AND status='awaiting_review'",params![id,job,status,message,now()])?;
    if n==1{audit(c,actor,"server.plan.close",id,&json!({"id":job,"status":status,"reason":message}).to_string())?;}
    Ok(n==1)
}
// Called in the same DB transaction as inventory/role changes or reads.
// New snapshots may preserve a review plan only if every exact offer remains.
pub(super) fn reconcile(c:&Connection,id:&str)->Result<(),ApiError>{
    let Some((job,raw,expiry))=active(c,id)? else{return Ok(())};
    if expiry<=now(){close(c,id,&job,"expired","Review deadline passed","server")?;return Ok(())}
    let valid=if let Some((inv,_))=eligible(c,id)?{
        serde_json::from_str::<Plan>(&raw).ok().is_some_and(|p|exact(&p,&inv))
    }else{false};
    if !valid{close(c,id,&job,"stale","Role, mode, inventory or exact offers changed; create a new plan","server")?;}
    Ok(())
}
pub(super) fn cancel_device(c:&Connection,id:&str)->Result<(),ApiError>{
    if let Some((job,_,_))=active(c,id)?{close(c,id,&job,"cancelled","Device revoked","admin")?;}
    Ok(())
}
fn current(c:&Connection,id:&str)->Result<Value,ApiError>{
    let row=c.query_row("SELECT id,plan,inventory_revision,created_at,expires_at FROM server_review_plans WHERE device_id=?1 AND status='awaiting_review'",[id],|r|Ok(json!({
        "id":r.get::<_,String>(0)?,"plan":parse_value(Some(r.get(1)?)),
        "inventory_revision":r.get::<_,i64>(2)?,"created_at":r.get::<_,i64>(3)?,"expires_at":r.get::<_,i64>(4)?,
        "status":"awaiting_review","execution_enabled":false
    }))).optional()?;
    Ok(row.unwrap_or(Value::Null))
}
pub(super) async fn list(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    admin(&s,&h)?;
    let mut c=db(&s)?;let tx=c.transaction()?;
    let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",[&id],|r|r.get(0))?;
    if !exists{return Err(missing())}
    reconcile(&tx,&id)?;
    let snapshot=eligible(&tx,&id)?;
    let history={
        let mut q=tx.prepare("SELECT id,status,created_at,expires_at,updated_at,message,json_array_length(plan,'$.updates') FROM server_review_plans WHERE device_id=?1 ORDER BY created_at DESC,id DESC LIMIT 20")?;
        let rows=q.query_map([&id],|r|Ok(json!({
            "id":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"created_at":r.get::<_,i64>(2)?,
            "expires_at":r.get::<_,i64>(3)?,"updated_at":r.get::<_,i64>(4)?,"message":r.get::<_,String>(5)?,
            "packages":r.get::<_,i64>(6)?
        })))?.collect::<Result<Vec<_>,_>>()?;
        rows
    };
    let value=json!({"execution_enabled":false,"eligible":snapshot.is_some(),"max_packages":MAX_REVIEW_PACKAGES,
        "inventory_revision":snapshot.as_ref().map(|(_,rev)|*rev),
        "candidates":snapshot.as_ref().map(|(inv,_)|candidates(inv).updates).unwrap_or_default(),
        "current":current(&tx,&id)?,"history":history});
    tx.commit()?;Ok(Json(value))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct Create{inventory_revision:i64,plan:Plan}
pub(super) async fn create(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<Create>)->Api{
    admin(&s,&h)?;
    if !native_plan(&input.plan){return Err(bad("Choose 1-1000 exact installed APT or RPM packages from one native manager; no dependencies or mixed managers"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    reconcile(&tx,&id)?;
    let (inv,rev)=eligible(&tx,&id)?.ok_or_else(||conflict("Approved Linux server with headless agent 0.8.29+ and fresh inventory required"))?;
    if input.inventory_revision!=rev{return Err(conflict("Inventory changed; refresh candidates"))}
    if !exact(&input.plan,&inv){return Err(conflict("Plan does not match the current exact native offers"))}
    if active(&tx,&id)?.is_some(){return Err(conflict("A server review plan already exists; cancel it first"))}
    if super::headless_removal::active(&tx,&id)?||super::managed_removal::active(&tx,&id)?{return Err(conflict("Headless removal pending"))}
    if release_api::active(&tx,&id)?{return Err(conflict("Agent upgrade is active; finish it first"))}
    let blocked:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=?1 AND status IN ('running','awaiting_operator','awaiting_store','manual_review')) OR EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND kind='request_update' AND status IN ('running','leased','manual_review'))",[&id],|r|r.get(0))?;
    if blocked{return Err(conflict("Unresolved earlier update transaction; review it first"))}
    let job=Uuid::new_v4().to_string();let t=now();
    let raw=serde_json::to_string(&input.plan).map_err(|_|bad("Invalid plan"))?;
    tx.execute("INSERT INTO server_review_plans(id,device_id,plan,inventory_revision,status,created_at,expires_at,updated_at) VALUES(?1,?2,?3,?4,'awaiting_review',?5,?6,?5)",params![job,id,raw,rev,t,t+TTL])?;
    audit(&tx,"admin","server.plan.create",&id,&json!({"id":job,"inventory_revision":rev,"packages":input.plan.updates.len(),"execution_enabled":false}).to_string())?;
    let result=current(&tx,&id)?;
    tx.commit()?;Ok(Json(result))
}
pub(super) async fn cancel(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
    admin(&s,&h)?;
    let mut c=db(&s)?;let tx=c.transaction()?;
    if !close(&tx,&id,&job,"cancelled","Closed by operator","admin")?{return Err(conflict("No matching active server review plan"))}
    tx.commit()?;Ok(Json(json!({"ok":true})))
}
pub(super) async fn pending(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    let mut c=db(&s)?;let tx=c.transaction()?;
    if device_auth(&tx,&id,&h)?!="linux"{return Err(conflict("Linux server review only"))}
    reconcile(&tx,&id)?;
    let value=if eligible(&tx,&id)?.is_some(){current(&tx,&id)?}else{Value::Null};
    tx.commit()?;Ok(Json(value))
}

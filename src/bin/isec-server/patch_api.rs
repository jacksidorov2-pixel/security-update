use super::*;
use isec_update_center::patch::{self, Plan, Assignment, Claim, Report};
const RUNNING_LEASE:i64=24*3600;

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS patch_assignments(
        id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
        plan TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL, next_reminder INTEGER NOT NULL,
        reminders INTEGER NOT NULL DEFAULT 0, nonce TEXT, lease_until INTEGER,
        report TEXT, message TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS patch_device_status ON patch_assignments(device_id,status,created_at);
    UPDATE jobs SET status='cancelled', message='Legacy script task retired in 0.4.0'
        WHERE kind='request_update' AND status IN ('queued','leased','awaiting_user');")?;
    let mut q=c.prepare("PRAGMA table_info(patch_assignments)")?;
    let columns=q.query_map([],|r|r.get::<_,String>(1))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    for (name,sql) in [("received_at","ALTER TABLE patch_assignments ADD COLUMN received_at INTEGER"),("delivery_at","ALTER TABLE patch_assignments ADD COLUMN delivery_at INTEGER"),("delivery_state","ALTER TABLE patch_assignments ADD COLUMN delivery_state TEXT"),("proposal","ALTER TABLE patch_assignments ADD COLUMN proposal TEXT"),("store_revision","ALTER TABLE patch_assignments ADD COLUMN store_revision INTEGER")]{if !columns.iter().any(|c|c==name){c.execute(sql,[])?;}}
    // A previous 0.4.8/0.4.9 proposal has not started installation. Requeue
    // the original scope so the employee consents again under the new policy.
    c.execute("UPDATE patch_assignments SET status='awaiting_user',proposal=NULL,nonce=NULL,lease_until=NULL,next_reminder=?1,updated_at=?1,received_at=NULL,delivery_at=NULL,delivery_state=NULL,message='Dependency approval retired; waiting for employee consent' WHERE status='awaiting_operator'",[now()])?;
    c.execute("UPDATE patch_assignments SET status='cancelled',updated_at=?1,message='Direct macOS app assignments retired; advisory notices only' WHERE status IN ('awaiting_user','awaiting_operator','awaiting_store') AND json_valid(plan) AND EXISTS (SELECT 1 FROM json_each(plan,'$.updates') WHERE json_extract(value,'$.source')='macos_bundle_manual')",[now()])?;
    Ok(())
}
pub(super) fn expire(c:&Connection)->Result<(),ApiError>{
    c.execute("UPDATE patch_assignments SET status='manual_review',message='Manual application verification window expired; approved version not confirmed',updated_at=?1,lease_until=NULL WHERE status='awaiting_store' AND lease_until<?1",[now()])?;
    c.execute("UPDATE patch_assignments SET status='manual_review',message='Lease expired: verify device before retry',updated_at=?1 WHERE status='running' AND lease_until<?1",[now()])?;
    Ok(())
}
/// Complete staged Apple jobs only after authenticated inventory observes
/// every exact target (including OS build). Retain the successful native
/// exit code and record the separate later verification in the audit.
pub(super) fn reconcile_apple(c:&Connection,id:&str,i:&Inventory)->Result<(),ApiError>{
    if i.platform!=Platform::Macos||!release::version(&i.agent_version).is_some_and(|v|v>=(0,8,0)){return Ok(())}
    let mut q=c.prepare("SELECT id,plan,report FROM patch_assignments WHERE device_id=?1 AND status='reboot_required' AND report IS NOT NULL")?;
    let rows=q.query_map([id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?.collect::<Result<Vec<_>,_>>()?;
    drop(q);
    for (job,raw,report) in rows{
        let Ok(plan)=serde_json::from_str::<Plan>(&raw)else{continue};
        if !patch::valid_plan(&plan)||!plan.updates.iter().any(|u|u.source==patch::PatchSource::Apple)||!patch::plan_verified(&plan,i){continue}
        let Ok(mut r)=serde_json::from_str::<Report>(&report)else{continue};
        if r.exit_code!=Some(0)||patch::report_status(&plan,&r)!=Some("reboot_required"){continue}
        let packages=patch::results(&plan,Some(i));
        if !packages.iter().all(|p|p.after.as_ref()==Some(&p.target)){continue}
        r.packages=packages;r.inventory_verified=true;r.reboot_required=Some(false);
        r.message="Approved Apple target versions verified in later inventory".into();
        if patch::report_status(&plan,&r)!=Some("succeeded"){continue}
        c.execute("UPDATE patch_assignments SET status='succeeded',updated_at=?3,report=?4,message=?5 WHERE device_id=?1 AND id=?2 AND status='reboot_required'",params![id,job,now(),serde_json::to_string(&r).map_err(|_|bad("invalid Apple report"))?,r.message])?;
        audit(c,"agent","patch.apple.verified",id,&job)?;
    }
    Ok(())
}
/// A handoff is not an installer success. Only a subsequent authenticated,
/// complete snapshot of the same unique Apple-signed bundle can complete it.
pub(super) fn reconcile_store(c:&Connection,id:&str,i:&Inventory)->Result<(),ApiError>{
    if i.platform!=Platform::Macos{return Ok(())}
    expire(c)?;
    let mut q=c.prepare("SELECT id,plan,nonce,store_revision FROM patch_assignments WHERE device_id=?1 AND status='awaiting_store' AND lease_until>=?2 AND delivery_state='store_opened'")?;
    let rows=q.query_map(params![id,now()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<i64>>(3)?)))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    let rev:i64=c.query_row("SELECT inventory_revision FROM devices WHERE id=?1",[id],|r|r.get(0))?;
    for (job,raw,nonce,baseline) in rows{
        let (Some(nonce),Some(baseline))=(nonce,baseline)else{continue};
        let Ok(plan)=decode_plan(&raw)else{continue};
        if !patch::is_handoff_plan(&plan)||rev<=baseline{continue}
        let u=&plan.updates[0];
        let v=if patch::is_bundle_plan(&plan){isec_update_center::inventory::macos_apps::bundle_handoff_installed(i,&u.name)}else{isec_update_center::inventory::macos_apps::manual_installed(i,&u.name)};
        let Some(v)=v else{continue};
        if v==u.installed{continue}
        let (status,message)=if patch::is_bundle_plan(&plan){if v==u.target{("succeeded","Approved manual bundle version observed in later inventory; no agent installation")}else{("manual_review","Bundle version differs from approved manual target")}}else if v==u.target{
            ("succeeded","Approved App Store bundle version observed after manual handoff; installation was not executed by the agent")
        }else{
            ("manual_review","App Store bundle version changed but differs from the approved exact version")
        };
        let report=Report{nonce,exit_code:None,message:message.into(),reboot_required:None,inventory_verified:true,packages:patch::results(&plan,Some(i))};
        c.execute("UPDATE patch_assignments SET status=?3,updated_at=?4,lease_until=NULL,report=?5,message=?6 WHERE device_id=?1 AND id=?2 AND status='awaiting_store'",params![id,job,status,now(),serde_json::to_string(&report).map_err(|_|bad("invalid Store report"))?,message])?;
        audit(c,"agent","patch.store.verified",id,&format!("{job}: {status}"))?;
    }
    Ok(())
}
/// Revoke only unclaimed major plans when the employee's scoped choice
/// no longer authorizes them. Never pretend to cancel a running native upgrade.
pub(super) fn reconcile_major_preference(c:&Connection,id:&str,i:&Inventory)->Result<(),ApiError>{
    if i.platform!=Platform::Macos{return Ok(())}
    let mut q=c.prepare("SELECT id,plan FROM patch_assignments WHERE device_id=?1 AND status='awaiting_user'")?;
    let rows=q.query_map([id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    for (job,raw) in rows{
        let Ok(plan)=decode_plan(&raw)else{continue};
        if !patch::is_major_plan(&plan){continue}
        let allowed=isec_update_center::inventory::apple::allows_major(i)&&isec_update_center::inventory::apple::current_major(i)==isec_update_center::inventory::apple::major(&plan.updates[0].installed);
        if allowed{continue}
        c.execute("UPDATE patch_assignments SET status='cancelled',updated_at=?3,message='macOS major upgrade blocked: current employee compatibility answer missing or changed' WHERE device_id=?1 AND id=?2 AND status='awaiting_user'",params![id,job,now()])?;
        audit(c,"agent","patch.major.blocked",id,&job)?;
    }
    Ok(())
}
pub(super) fn cancel_device(c:&Connection,id:&str)->Result<(),ApiError>{
    c.execute("UPDATE patch_assignments SET status='cancelled',message='Device revoked',updated_at=?2 WHERE device_id=?1 AND status IN ('awaiting_user','awaiting_operator','awaiting_store')",params![id,now()])?;Ok(())
}
pub(super) fn list(c:&Connection,id:&str)->Result<Vec<Value>,ApiError>{
    let mut q=c.prepare("SELECT id,plan,status,created_at,updated_at,next_reminder,reminders,report,message,received_at,delivery_at,delivery_state,proposal,(SELECT group_name FROM policy_jobs WHERE assignment_id=patch_assignments.id) FROM patch_assignments WHERE device_id=?1 ORDER BY created_at DESC LIMIT 100")?;
    let rows=q.query_map([id],|r|Ok(json!({
        "id":r.get::<_,String>(0)?,"plan":parse_value(Some(r.get(1)?)),"status":r.get::<_,String>(2)?,
        "created_at":r.get::<_,i64>(3)?,"updated_at":r.get::<_,i64>(4)?,"next_reminder":r.get::<_,i64>(5)?,
        "reminders":r.get::<_,u32>(6)?,"report":parse_value(r.get(7)?),"message":r.get::<_,String>(8)?,"received_at":r.get::<_,Option<i64>>(9)?,"delivery_at":r.get::<_,Option<i64>>(10)?,"delivery_state":r.get::<_,Option<String>>(11)?,"proposal":parse_value(r.get(12)?),"policy_group":r.get::<_,Option<String>>(13)?
    })))?.collect::<Result<Vec<_>,_>>()?;
    Ok(rows)
}
fn decode_plan(raw:&str)->Result<Plan,ApiError>{
    let p:Plan=serde_json::from_str(raw).map_err(|_|bad("invalid stored plan"))?;
    if !patch::valid_plan(&p){return Err(bad("invalid stored plan"))}
    Ok(p)
}
fn latest(c:&Connection,id:&str)->Result<(Inventory,i64),ApiError>{
    let row:Option<(Option<String>,Option<i64>,i64)>=c.query_row("SELECT inventory_json,inventory_at,inventory_revision FROM devices WHERE id=?1 AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved'",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let (raw,ts,rev)=row.ok_or_else(missing)?;
    if !ts.is_some_and(|t|now().saturating_sub(t)<=patch::MAX_INVENTORY_AGE){return Err(conflict("inventory missing or older than 24 hours; scan first"))}
    let inv=raw.and_then(|r|serde_json::from_str(&r).ok()).ok_or_else(||conflict("inventory missing or invalid"))?;
    Ok((inv,rev))
}
fn verify_plan(plan:&Plan,inv:&Inventory)->Result<(),ApiError>{
    if !patch::valid_plan(plan){return Err(bad("invalid, empty or oversized exact package update plan"))}
    if plan.updates.iter().any(|u|!patch::compatible_update_name(inv,u.source,&u.name)){return Err(bad("installed agent does not support this exact update; upgrade the agent or use its native manual mechanism"))}
    if plan.updates.len()>100&&!release::version(&inv.agent_version).is_some_and(|v|v>=(0,4,7)){return Err(conflict("agent 0.4.7 or newer required for more than 100 packages"))}
    if !patch::matches_inventory(plan,inv){return Err(conflict("updates are not in the latest supported platform inventory"))}
    Ok(())
}
// All approval paths own the same validation and transaction. Bulk operations
// may extend an unclaimed plan but never replace a running or consented one.
pub(super) fn approve_target(s:&App,id:&str,plan:Option<Plan>,expected_revision:Option<i64>,merge:bool)->Result<Value,ApiError>{
    let mut c=db(s)?;let tx=c.transaction()?;
    let result=approve_in(&tx,id,plan,expected_revision,merge,"admin")?;tx.commit()?;Ok(result)
}
/// The policy engine shares the exact plan validation, conflicts and insert,
/// but owns the outer transaction to atomically record its provenance.
pub(super) fn approve_in(tx:&Connection,id:&str,plan:Option<Plan>,expected_revision:Option<i64>,merge:bool,actor:&str)->Result<Value,ApiError>{
    expire(tx)?;
    let (inv,rev)=latest(tx,id)?;
    roles::require_workstation(tx,id)?;
    if super::managed_removal::active(tx,id)?{return Err(conflict("Agent removal pending"))}
    if actor=="policy"&&!release::version(&inv.agent_version).is_some_and(|v|v>=(0,4,10)){return Err(conflict("automatic policy requires agent 0.4.10 or newer"))}
    if expected_revision.is_some_and(|expected|expected!=rev){return Err(conflict("inventory changed; refresh the vulnerability registry"))}
    let plan=plan.unwrap_or_else(||patch::available_plan(&inv));
    if plan.updates.is_empty(){return Err(conflict("no eligible exact update candidates"))}
    if patch::is_bundle_plan(&plan){return Err(bad("Direct macOS applications are advisory-only"))}
    verify_plan(&plan,&inv)?;
    if patch::has_major_update(&plan)&&(merge||actor!="admin"){return Err(conflict("macOS major upgrades require separate individual approval"))}
    if patch::is_mau_plan(&plan)&&(merge||actor!="admin"){return Err(conflict("Office requires separate single-device approval"))}
    if patch::is_handoff_plan(&plan)&&(merge||actor!="admin"){return Err(conflict("App Store requires separate single-device approval"))}
    if super::release_api::active(&tx,id)?{return Err(conflict("agent upgrade is active; finish or close it first"))}
    if inv.platform==Platform::Macos&&tx.query_row("SELECT count(*) FROM patch_assignments WHERE device_id=?1 AND status='reboot_required'",[id],|r|r.get::<_,i64>(0))?!=0{return Err(conflict("Apple update awaits restart/verification; finish or close the record first"))}
    let blocked:i64=tx.query_row("SELECT count(*) FROM patch_assignments WHERE device_id=?1 AND (status IN ('running','awaiting_operator','awaiting_store') OR (status='manual_review' AND (message LIKE 'Lease expired%' OR message LIKE 'MAU review required:%')))",[id],|r|r.get(0))?;
    let legacy:i64=tx.query_row("SELECT count(*) FROM jobs WHERE device_id=?1 AND kind='request_update' AND (status='running' OR (status='manual_review' AND message LIKE 'Lease expired%'))",[id],|r|r.get(0))?;
    if blocked+legacy>0{return Err(conflict("another update assignment is active or unresolved"))}
    let pending:Option<(String,String)>=tx.query_row("SELECT id,plan FROM patch_assignments WHERE device_id=?1 AND status='awaiting_user' ORDER BY created_at,id LIMIT 1",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if let Some((job,raw))=pending{
        if !merge{return Err(conflict("another update assignment is active or unresolved"))}
        if super::policy::is_policy_job(tx,&job)?{return Err(conflict("policy assignment pending; close it before changing scope manually"))}
        let old=decode_plan(&raw)?;if patch::is_major_plan(&old)||patch::is_mau_plan(&old)||patch::is_handoff_plan(&old){return Err(conflict("separate macOS assignment cannot be merged with other updates"))}let mut combined:BTreeMap<_,_>=old.updates.iter().cloned().map(|u|((u.source,u.name.clone()),u)).collect();
        let count=combined.len();for mut u in plan.updates{
            let key=(u.source,u.name.clone());
            if let Some(v)=combined.get(&key){
                if v.installed!=u.installed||v.target!=u.target||v.cask_pin!=u.cask_pin{return Err(conflict("pending assignment contains a different exact version; review first"))}
                match (&v.rpm_pin,&u.rpm_pin){
                    (Some(a),Some(b)) if a!=b=>return Err(conflict("pending assignment pins a different RPM repository; review first")),
                    (Some(a),None)=>u.rpm_pin=Some(a.clone()),
                    _=>{}
                }
            }
            combined.insert(key,u);
        }
        let next=Plan{updates:combined.into_values().collect()};verify_plan(&next,&inv)?;
        if patch::same_plan(&old,&next){return Ok(json!({"id":job,"status":"already_approved","packages":count}))}
        // Claim compares the entire plan, so a previously displayed prompt
        // cannot authorize new packages. Preserve a future reminder deadline.
        tx.execute("UPDATE patch_assignments SET plan=?3,updated_at=?4,received_at=NULL,delivery_at=NULL,delivery_state=NULL,message='Plan extended; new local consent required' WHERE id=?1 AND device_id=?2 AND status='awaiting_user'",params![job,id,serde_json::to_string(&next).map_err(|_|bad("invalid plan"))?,now()])?;
        audit(tx,actor,"patch.extend",id,&job)?;
        return Ok(json!({"id":job,"status":"extended","packages":next.updates.len()}))
    }
    let job=Uuid::new_v4().to_string();let t=now();
    tx.execute("INSERT INTO patch_assignments(id,device_id,plan,status,created_at,updated_at,next_reminder) VALUES(?1,?2,?3,'awaiting_user',?4,?4,?4)",params![job,id,serde_json::to_string(&plan).map_err(|_|bad("invalid plan"))?,t])?;
    audit(tx,actor,"patch.approve",id,&job)?;
    Ok(json!({"id":job,"status":"awaiting_user","packages":plan.updates.len()}))
}
pub(super) async fn approve_plan(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(plan):Json<Plan>)->Api{
    admin(&s,&h)?;
    if plan.updates.iter().any(|u|u.source==patch::PatchSource::MacosBundleManual){return Err(bad("use separate manual bundle approval"))}
    if plan.updates.iter().any(|u|u.source==patch::PatchSource::AppStoreManual){return Err(bad("use separate App Store approval"))}
    if plan.updates.iter().any(|u|u.source==patch::PatchSource::MicrosoftOffice){return Err(bad("use separate Microsoft Office approval"))}
    if patch::has_major_update(&plan){return Err(bad("use separate macOS major upgrade approval"))}
    Ok(Json(approve_target(&s,&id,Some(plan),None,false)?))
}
pub(super) async fn approve_mau(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(plan):Json<Plan>)->Api{
    admin(&s,&h)?;
    if !patch::is_mau_plan(&plan)||!patch::valid_plan(&plan){return Err(bad("exact single supported Microsoft Office application required"))}
    Ok(Json(approve_target(&s,&id,Some(plan),None,false)?))
}
pub(super) async fn approve_store(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(plan):Json<Plan>)->Api{
    admin(&s,&h)?;
    if !patch::is_store_plan(&plan)||!patch::valid_plan(&plan){return Err(bad("one supported App Store application required"))}
    Ok(Json(approve_target(&s,&id,Some(plan),None,false)?))
}
pub(super) async fn approve_bundle(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(plan):Json<Plan>)->Api{
    admin(&s,&h)?;
    let _=(id,plan);Err(bad("Direct macOS applications are advisory-only"))
}
pub(super) async fn approve_major(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(plan):Json<Plan>)->Api{
    admin(&s,&h)?;
    if !patch::is_major_plan(&plan)||!patch::valid_plan(&plan){return Err(bad("exact single macOS major upgrade required"))}
    Ok(Json(approve_target(&s,&id,Some(plan),None,false)?))
}
pub(super) async fn approve_all_device(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    admin(&s,&h)?;Ok(Json(approve_target(&s,&id,None,None,true)?))
}
pub(super) async fn cancel(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;expire(&tx)?;
    if tx.execute("UPDATE patch_assignments SET status='cancelled',updated_at=?3,message=CASE WHEN status='reboot_required' THEN 'Closed by operator; staged Apple update is not cancelled' WHEN status='awaiting_store' THEN 'App Store monitoring closed by operator; local update is not cancelled' WHEN status='manual_review' AND message LIKE 'MAU review required:%' THEN 'Office review closed by operator; native update is not cancelled' ELSE 'Closed by operator' END WHERE device_id=?1 AND id=?2 AND (status IN ('awaiting_user','awaiting_operator','awaiting_store') OR (status='manual_review' AND (message LIKE 'Lease expired%' OR message LIKE 'MAU review required:%')) OR (status='reboot_required' AND EXISTS (SELECT 1 FROM devices WHERE devices.id=?1 AND platform='macos')))",params![id,job,now()])?!=1{return Err(conflict("assignment cannot be cancelled"))}
    audit(&tx,"admin","patch.cancel",&id,&job)?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
pub(super) async fn pending(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api<Option<Assignment>>{
    let (row,inventory)={let c=db(&s)?;let platform=device_auth(&c,&id,&h)?;expire(&c)?;
        if !roles::workstation(&c,&id)?{return Ok(Json(None))}
        let row:Option<(String,String,i64,u32)>=c.query_row("SELECT id,plan,next_reminder,reminders FROM patch_assignments WHERE device_id=?1 AND status='awaiting_user' ORDER BY created_at,id LIMIT 1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        let inventory=if row.is_some()&&platform=="macos"{c.query_row("SELECT inventory_revision,inventory_json FROM devices WHERE id=?1",[&id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?))).optional()?}else{None};
        (row,inventory)
    };
    let Some((job,raw,next_reminder,reminders))=row else{return Ok(Json(None))};
    let plan=decode_plan(&raw)?;if patch::is_bundle_plan(&plan){return Ok(Json(None))}
    let (manual_apps,manual_apps_pending)=if let Some((revision,Some(raw)))=inventory.filter(|(_,raw)|raw.as_deref().and_then(|v|serde_json::from_str::<Inventory>(v).ok()).is_some_and(|i|release::version(&i.agent_version).is_some_and(|v|v>=(0,8,24)))){
        let copy=s.clone();let device=id.clone();let snapshot=raw.clone();
        let cached=tokio::task::spawn_blocking(move||registry::manual_app_notices(&copy,&device,revision,&snapshot)).await.ok().flatten();
        let notices=match cached{Some(v)=>Some(v),None=>{
            let assessment=view_api::assess(&s,Some(raw.clone())).await;
            serde_json::from_str::<Inventory>(&raw).ok().and_then(|i|registry::manual_app_notices_from_assessment(&i,&assessment))
        }};
        let pending=notices.is_none();(notices.unwrap_or_default(),pending)
    }else{(vec![],false)};
    Ok(Json(Some(Assignment{id:job,plan,next_reminder,reminders,manual_apps,manual_apps_pending})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Delivery{pub state:String}
pub(super) async fn delivery(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(d):Json<Delivery>)->Api{
    if !matches!(d.state.as_str(),"received"|"missing_zenity"|"missing_pkexec"|"waiting_session"|"presenting"|"dialog_error"|"consent_waiting_scan"|"waiting_terminal"){return Err(bad("invalid delivery state"))}
    let c=db(&s)?;let platform=device_auth(&c,&id,&h)?;
    if d.state=="waiting_terminal"&&platform!="macos"{return Err(bad("Terminal handoff is macOS only"))}
    let t=now();
    if c.execute("UPDATE patch_assignments SET received_at=COALESCE(received_at,?3),delivery_at=?3,delivery_state=?4,next_reminder=CASE WHEN ?4='waiting_terminal' AND next_reminder<=?3 THEN ?5 ELSE next_reminder END WHERE device_id=?1 AND id=?2 AND status='awaiting_user'",params![id,job,t,d.state,t+patch::REMINDER_SECONDS])?!=1{return Err(conflict("assignment no longer pending"))}
    Ok(Json(json!({"ok":true})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Defer{pub choice:String}
pub(super) async fn defer(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(d):Json<Defer>)->Api{
    if !matches!(d.choice.as_str(),"deferred"|"ignored"){return Err(bad("invalid local choice"))}
    let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;
    let t=now();
    if tx.execute("UPDATE patch_assignments SET next_reminder=?3,reminders=reminders+1,updated_at=?4,message=?5,received_at=COALESCE(received_at,?4),delivery_at=?4,delivery_state='deferred' WHERE device_id=?1 AND id=?2 AND status='awaiting_user' AND next_reminder<=?4",params![id,job,t+patch::REMINDER_SECONDS,t,d.choice])?!=1{return Err(conflict("reminder not due or assignment no longer pending"))}
    audit(&tx,"agent","patch.defer",&id,&format!("{job}: {}",d.choice))?;tx.commit()?;
    Ok(Json(json!({"next_reminder":t+patch::REMINDER_SECONDS})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Consent{pub network_confirmed:bool,pub consent:bool,pub plan:Plan}
pub(super) async fn claim(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(input):Json<Consent>)->Api<Claim>{
    if !input.network_confirmed||!input.consent{return Err(bad("local consent and network confirmation required"))}
    let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;expire(&tx)?;
    roles::require_workstation(&tx,&id)?;
    if super::managed_removal::active(&tx,&id)?{return Err(conflict("Agent removal pending"))}
    let raw:Option<String>=tx.query_row("SELECT plan FROM patch_assignments WHERE id=?1 AND device_id=?2 AND status='awaiting_user'",params![job,id],|r|r.get(0)).optional()?;
    let plan=decode_plan(&raw.ok_or_else(||conflict("assignment no longer pending"))?)?;
    if patch::is_bundle_plan(&plan){return Err(conflict("Direct macOS applications are advisory-only"))}
    if plan!=input.plan{return Err(conflict("approved plan changed"))}
    if patch::is_major_plan(&plan){let (inv,_)=latest(&tx,&id)?;verify_plan(&plan,&inv)?;}
    let store_revision=if patch::is_handoff_plan(&plan)||patch::is_mau_plan(&plan){
        let (inv,rev)=latest(&tx,&id)?;verify_plan(&plan,&inv)?;Some(rev)
    }else{None};
    let nonce=random_token();let t=now();
    if tx.execute("UPDATE patch_assignments SET store_revision=?6,status='running',nonce=?3,lease_until=?4,updated_at=?5,received_at=COALESCE(received_at,?5),delivery_at=?5,delivery_state='consented',message='Local consent; VPN or office network confirmed' WHERE device_id=?1 AND id=?2 AND status='awaiting_user'",params![id,job,nonce,t+RUNNING_LEASE,t,store_revision])?!=1{return Err(conflict("assignment no longer pending"))}
    audit(&tx,"agent","patch.claim",&id,&job)?;tx.commit()?;
    Ok(Json(Claim{id:job,plan,nonce}))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct StoreOpened{nonce:String}
pub(super) async fn store_opened(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(input):Json<StoreOpened>)->Api{
    if !valid_text(&input.nonce,128){return Err(bad("invalid App Store handoff"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    if device_auth(&tx,&id,&h)?!="macos"{return Err(bad("App Store handoff is macOS only"))}
    expire(&tx)?;
    let row:Option<(String,String,Option<String>,Option<i64>,Option<String>)>=tx.query_row("SELECT plan,status,nonce,store_revision,delivery_state FROM patch_assignments WHERE device_id=?1 AND id=?2",params![id,job],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let (raw,state,nonce,baseline,delivery)=row.ok_or_else(missing)?;
    let plan=decode_plan(&raw)?;
    if !patch::is_handoff_plan(&plan)||nonce.as_deref()!=Some(input.nonce.as_str()){return Err(conflict("App Store lease mismatch"))}
    if delivery.as_deref()==Some("store_opened"){tx.commit()?;return Ok(Json(json!({"status":state,"duplicate":true})))}
    if state!="running"{return Err(conflict("App Store handoff is not running"))}
    let (inv,rev)=latest(&tx,&id)?;
    if !baseline.is_some_and(|b|rev>b)||!patch::matches_inventory(&plan,&inv){return Err(conflict("fresh post-consent App Store inventory required"))}
    let message=if patch::is_bundle_plan(&plan){"Manual vendor update accepted with local consent; waiting for independently observed exact bundle version"}else{"App Store opened with local consent; waiting for independently observed exact bundle version"};
    let report=Report{nonce:input.nonce,exit_code:None,message:message.into(),reboot_required:None,inventory_verified:true,packages:patch::results(&plan,Some(&inv))};
    let t=now();
    tx.execute("UPDATE patch_assignments SET status='awaiting_store',updated_at=?3,lease_until=?4,store_revision=?5,delivery_state='store_opened',delivery_at=?3,report=?6,message=?7 WHERE id=?1 AND device_id=?2 AND status='running'",params![job,id,t,t+RUNNING_LEASE,rev,serde_json::to_string(&report).map_err(|_|bad("invalid App Store report"))?,message])?;
    audit(&tx,"agent","patch.store.opened",&id,&job)?;tx.commit()?;
    Ok(Json(json!({"status":"awaiting_store","verification_until":t+RUNNING_LEASE})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Proposal{nonce:String,plan:Plan}
fn verify_extension(c:&Connection,id:&str,old:&Plan,new:&Plan)->Result<(),ApiError>{
    if patch::is_mau_plan(old)||patch::is_mau_plan(new){return Err(bad("Microsoft Office cannot expand dependencies"))}
    if !patch::extends_plan(old,new){return Err(bad("proposal must preserve each previously approved version and add only typed dependencies from the original package manager"))}
    let(inv,_)=latest(c,id)?;
    if !release::version(&inv.agent_version).is_some_and(|v|v>=(0,4,8)){return Err(conflict("agent 0.4.8 or newer is required for dependency proposals"))}
    if new.updates.iter().any(|u|u.source==patch::PatchSource::Rpm&&!old.updates.contains(u))&&!release::version(&inv.agent_version).is_some_and(|v|v>=(0,7,1)){return Err(conflict("agent 0.7.1 or newer is required for RPM dependency proposals"))}
    if new.updates.iter().any(|u|u.source.is_flatpak()&&!old.updates.contains(u))&&!release::version(&inv.agent_version).is_some_and(|v|v>=(0,7,2)){return Err(conflict("agent 0.7.2 or newer is required for Flatpak dependency proposals"))}
    if !patch::matches_installed(new,&inv){return Err(conflict("installed package state differs from dependency proposal; scan and approve again"))}
    Ok(())
}
// The new agent records dependencies under the SAME lease after employee
// consent. Legacy agents used propose and expect to stop; give them a new
// employee prompt with the expanded plan, not an operator approval.
pub(super) async fn resolve(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(input):Json<Proposal>)->Api{
    let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;expire(&tx)?;
    let row:Option<(String,String,Option<String>,Option<String>)>=tx.query_row("SELECT plan,status,nonce,proposal FROM patch_assignments WHERE id=?1 AND device_id=?2",params![job,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let(raw,state,nonce,previous)=row.ok_or_else(missing)?;
    if nonce.as_deref()!=Some(input.nonce.as_str())||state!="running"{return Err(conflict("assignment lease mismatch"))}
    if let Some(previous)=previous{
        if decode_plan(&previous)?!=input.plan{return Err(conflict("resolved plan already recorded"))}
        return Ok(Json(json!({"status":"running"})))
    }
    let old=decode_plan(&raw)?;verify_extension(&tx,&id,&old,&input.plan)?;
    super::policy::check_dependencies(&tx,&id,&job,&input.plan)?;
    let extra=input.plan.updates.len()-old.updates.len();
    tx.execute("UPDATE patch_assignments SET proposal=?3,updated_at=?4,message=?5 WHERE id=?1 AND device_id=?2",params![job,id,serde_json::to_string(&input.plan).map_err(|_|bad("invalid resolved plan"))?,now(),format!("Employee consent includes {extra} required package dependencies")])?;
    audit(&tx,"agent","patch.dependencies",&id,&format!("{job}: {extra} additional packages"))?;tx.commit()?;
    Ok(Json(json!({"status":"running","additional":extra})))
}
pub(super) async fn propose(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(input):Json<Proposal>)->Api{
    let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;expire(&tx)?;
    let row:Option<(String,String,Option<String>)>=tx.query_row("SELECT plan,status,nonce FROM patch_assignments WHERE id=?1 AND device_id=?2",params![job,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let(raw,state,nonce)=row.ok_or_else(missing)?;
    roles::require_workstation(&tx,&id)?;
    // Legacy duplicate proposal after a committed response.
    if state=="awaiting_user"&&nonce.as_deref()==Some(input.nonce.as_str())&&decode_plan(&raw)?==input.plan{return Ok(Json(json!({"status":"awaiting_user"})))}
    if state!="running"||nonce.as_deref()!=Some(input.nonce.as_str()){return Err(conflict("assignment lease mismatch"))}
    let old=decode_plan(&raw)?;verify_extension(&tx,&id,&old,&input.plan)?;
    if input.plan.updates.iter().any(|u|(u.source==patch::PatchSource::Rpm||u.source.is_flatpak())&&!old.updates.contains(u)){return Err(bad("RPM/Flatpak dependency expansion requires the consented resolve endpoint"))}
    super::policy::check_dependencies(&tx,&id,&job,&input.plan)?;
    let extra=input.plan.updates.len()-old.updates.len();
    tx.execute("UPDATE patch_assignments SET plan=?3,proposal=NULL,status='awaiting_user',lease_until=NULL,next_reminder=?4,updated_at=?4,received_at=NULL,delivery_at=NULL,delivery_state=NULL,message=?5 WHERE id=?1 AND device_id=?2",params![job,id,serde_json::to_string(&input.plan).map_err(|_|bad("invalid resolved plan"))?,now(),format!("Legacy agent: {extra} required package dependencies; waiting for employee consent")])?;
    audit(&tx,"agent","patch.dependencies_legacy",&id,&format!("{job}: {extra} additional packages"))?;tx.commit()?;
    Ok(Json(json!({"status":"awaiting_user","additional":extra})))
}
pub(super) async fn report(State(s):State<App>,h:HeaderMap,Path((id,job)):Path<(String,String)>,Json(r):Json<Report>)->Api{
    if !valid_text(&r.nonce,128)||!valid_text(&r.message,500)||r.packages.len()>patch::MAX_PLAN{return Err(bad("invalid report"))}
    let mut c=db(&s)?;let tx=c.transaction()?;device_auth(&tx,&id,&h)?;expire(&tx)?;
    let row:Option<(String,String,Option<String>,Option<String>,Option<String>,Option<i64>)>=tx.query_row("SELECT plan,status,nonce,report,proposal,store_revision FROM patch_assignments WHERE id=?1 AND device_id=?2",params![job,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
    let (raw,state,nonce,old,resolved,baseline)=row.ok_or_else(missing)?;
    if nonce.as_deref()!=Some(r.nonce.as_str()){return Err(conflict("assignment nonce mismatch"))}
    let stored=serde_json::to_string(&r).map_err(|_|bad("invalid report"))?;
    if state!="running"{
        if old.as_deref()==Some(stored.as_str()){return Ok(Json(json!({"ok":true,"duplicate":true,"status":state})))}
        return Err(conflict("assignment is not running"))
    }
    let initial=decode_plan(&raw)?;
    let plan=resolved.as_deref().map(decode_plan).transpose()?.unwrap_or_else(||initial.clone());
    // If the response to resolve was lost, no installation may have started.
    // Accept an original-scope failure report only if no exit code was returned.
    let mut status=patch::report_status(&plan,&r).or_else(||if r.exit_code.is_none(){patch::report_status(&initial,&r).filter(|v|*v=="manual_review")}else{None}).ok_or_else(||bad("report does not match recorded transaction"))?;
    // Office completion requires a newer authenticated inventory, not just
    // the agent's reported exit code or package-result string.
    let mut message=r.message.clone();
    if patch::is_mau_plan(&initial){
        if status=="succeeded"&&!latest(&tx,&id).ok().is_some_and(|(i,rev)|baseline.is_some_and(|b|rev>b)&&patch::plan_verified(&plan,&i)&&patch::results(&plan,Some(&i))==r.packages){
            status="manual_review";
        }
        if status=="manual_review"{message="MAU review required: verify actual Office build and native updater state before closing/retrying".into();}
    }
    tx.execute("UPDATE patch_assignments SET status=?3,updated_at=?4,lease_until=NULL,report=?5,message=?6 WHERE id=?1 AND device_id=?2",params![job,id,status,now(),stored,message])?;
    audit(&tx,"agent","patch.result",&id,&format!("{job}: {status}"))?;tx.commit()?;
    Ok(Json(json!({"ok":true,"status":status})))
}

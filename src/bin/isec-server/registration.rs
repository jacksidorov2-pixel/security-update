//! Explicit restoration of an existing, uncompromised registration.
//! Never reactivate an agent after a claimed/confirmed removal or unresolved work.
use super::*;

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    let mut q=c.prepare("PRAGMA table_info(devices)")?;
    let names=q.query_map([],|r|r.get::<_,String>(1))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    if !names.iter().any(|name|name=="restore_pending_inventory"){
        c.execute("ALTER TABLE devices ADD COLUMN restore_pending_inventory INTEGER NOT NULL DEFAULT 0",[])?;
    }
    c.execute_batch("CREATE TABLE IF NOT EXISTS device_credential_blocks(
        device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
        blocked_at INTEGER NOT NULL);")
}

pub(super) fn revoke(s:&App,id:&str,compromised:bool)->Api{
    let mut c=db(s)?;let tx=c.transaction()?;
    if tx.execute("UPDATE devices SET revoked=1 WHERE id=?1",[id])?==0{return Err(missing())}
    // An ordinary repeat revoke must never remove a compromise block.
    if compromised{
        tx.execute("INSERT OR IGNORE INTO device_credential_blocks(device_id,blocked_at) VALUES(?1,?2)",params![id,now()])?;
    }
    tx.execute("UPDATE jobs SET status='cancelled',message='Device revoked',updated_at=?2 WHERE device_id=?1 AND status IN ('queued','leased','awaiting_user')",params![id,now()])?;
    patch_api::cancel_device(&tx,id)?;release_api::cancel_device(&tx,id)?;
    server_plans::cancel_device(&tx,id)?;removal_api::cancel_device(&tx,id)?;
    headless_removal::cancel_device(&tx,id)?;managed_removal::cancel_device(&tx,id)?;
    audit(&tx,"admin",if compromised{"device.revoke_compromised"}else{"device.revoke"},id,
        if compromised{"Credentials permanently blocked for restoration; running local work is not interrupted"}else{"Credentials revoked; running local work is not interrupted"})?;
    tx.commit()?;drop(c);s.registry.wake.notify_one();Ok(Json(json!({"ok":true})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct Confirm{confirmation:String,credentials_safe:bool}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct BlockConfirm{confirmation:String}

pub(super) async fn revoke_compromised(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<BlockConfirm>)->Api{
    admin(&s,&h)?;
    if input.confirmation!=id{return Err(bad("Exact device ID confirmation required"))}
    revoke(&s,&id,true)
}

pub(super) async fn restore(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<Confirm>)->Api{
    admin(&s,&h)?;
    if input.confirmation!=id||!input.credentials_safe{return Err(bad("Exact device ID and uncompromised credentials confirmation required"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    let old:Option<(bool,Option<i64>,Option<i64>,String)>=tx.query_row(
        "SELECT revoked,last_seen,inventory_at,COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved') FROM devices WHERE id=?1",
        [&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let (revoked,last_seen,inventory_at,approval)=old.ok_or_else(missing)?;
    if !revoked{return Err(conflict("Registration is not revoked"))}
    if tx.query_row("SELECT archived_at IS NOT NULL FROM devices WHERE id=?1",[&id],|r|r.get::<_,bool>(0))?{
        return Err(conflict("Return the device from archive before restoring registration"))
    }
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM device_credential_blocks WHERE device_id=?1)",[&id],|r|r.get::<_,bool>(0))?{
        return Err(conflict("Compromised credentials cannot be restored; secure rebind required"))
    }
    super::expire(&tx)?;
    // Claimed removals are never undone by restoring ordinary authorization.
    // Include terminal receipts, even if a subsequent manual revoke was made.
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM managed_removals WHERE device_id=?1 AND status NOT IN ('cancelled','expired')) OR EXISTS(SELECT 1 FROM headless_removals WHERE device_id=?1 AND status NOT IN ('cancelled','expired'))",[&id],|r|r.get::<_,bool>(0))?{
        return Err(conflict("Agent removal started or completed; verify device and securely rebind instead"))
    }
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND status IN ('queued','leased','awaiting_user','running','manual_review')) OR EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=?1 AND status IN ('awaiting_user','awaiting_operator','awaiting_store','running','manual_review','reboot_required')) OR EXISTS(SELECT 1 FROM agent_releases WHERE device_id=?1 AND status IN ('queued','running','installed_pending_restart','manual_review')) OR EXISTS(SELECT 1 FROM server_review_plans WHERE device_id=?1 AND status='awaiting_review') OR EXISTS(SELECT 1 FROM removal_preflights WHERE device_id=?1 AND status IN ('queued','running'))",[&id],|r|r.get::<_,bool>(0))?{
        return Err(conflict("Unresolved device operation; review before restoration"))
    }
    // Preserve identity, approval, role, group, raw historical inventory and
    // all assignments. Invalidate current evidence and worker liveness.
    tx.execute("UPDATE devices SET revoked=0,last_seen=NULL,inventory_at=NULL,restore_pending_inventory=1,inventory_revision=inventory_revision+1 WHERE id=?1 AND revoked=1",[&id])?;
    tx.execute("UPDATE managed_updaters SET last_seen=0 WHERE device_id=?1",[&id])?;
    tx.execute("UPDATE managed_removal_workers SET observed_at=0 WHERE device_id=?1",[&id])?;
    tx.execute("UPDATE removal_capabilities SET observed_at=0 WHERE device_id=?1",[&id])?;
    // A prior successful preflight cannot authorize removal after a new
    // connection. Retain the report for history but mark it no longer valid.
    tx.execute("UPDATE removal_preflights SET status='expired' WHERE device_id=?1 AND status='checked'",[&id])?;
    audit(&tx,"admin","device.restore",&id,&json!({
        "credentials_safe_confirmed":true,"previous_last_seen":last_seen,"previous_inventory_at":inventory_at,"approval":approval
    }).to_string())?;
    tx.commit()?;drop(c);s.registry.wake.notify_one();
    Ok(Json(json!({"ok":true,"device_id":id,"approval":approval,"online":false,"awaiting_inventory":true})))
}

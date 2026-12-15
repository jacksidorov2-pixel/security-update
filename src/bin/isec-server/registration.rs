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
        blocked_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS retired_device_credentials(
        token_hash BLOB PRIMARY KEY,
        device_id TEXT NOT NULL,
        retired_at INTEGER NOT NULL,
        reason TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS device_rebind_permits(
        id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        token_hash BLOB UNIQUE NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        revoked_at INTEGER,
        replacement_hash BLOB,
        reason TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS device_rebind_permits_device ON device_rebind_permits(device_id,created_at);")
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
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct RebindPermitInput{confirmation:String,reason:String,ttl_minutes:u32}

fn rebind_ready(c:&Connection,id:&str)->Result<(),ApiError>{
    super::expire(c)?;
    if c.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND status IN ('queued','leased','awaiting_user','running','manual_review')) OR EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=?1 AND status IN ('awaiting_user','awaiting_operator','awaiting_store','running','manual_review','reboot_required')) OR EXISTS(SELECT 1 FROM agent_releases WHERE device_id=?1 AND status IN ('queued','running','installed_pending_restart','manual_review')) OR EXISTS(SELECT 1 FROM server_review_plans WHERE device_id=?1 AND status='awaiting_review') OR EXISTS(SELECT 1 FROM removal_preflights WHERE device_id=?1 AND status IN ('queued','running')) OR EXISTS(SELECT 1 FROM managed_removals WHERE device_id=?1 AND status IN ('queued','claimed','core_removed')) OR EXISTS(SELECT 1 FROM headless_removals WHERE device_id=?1 AND status IN ('queued','claimed'))",[id],|r|r.get::<_,bool>(0))?{
        return Err(conflict("Unresolved device operation; review before secure rebind"))
    }
    Ok(())
}

pub(super) async fn issue_rebind(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<RebindPermitInput>)->Api{
    admin(&s,&h)?;
    let reason=input.reason.trim();
    if input.confirmation!=id||!valid_text(reason,500)||!(5..=60).contains(&input.ttl_minutes){return Err(bad("Exact device ID, reason and TTL from 5 to 60 minutes required"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    let row:Option<(bool,Option<i64>)>=tx.query_row("SELECT revoked,archived_at FROM devices WHERE id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (revoked,archived)=row.ok_or_else(missing)?;
    if !revoked{return Err(conflict("Revoke the registration before secure rebind"))}
    if archived.is_some(){return Err(conflict("Return the device from archive before secure rebind"))}
    rebind_ready(&tx,&id)?;
    let t=now();let secret=random_token();let permit=Uuid::new_v4().to_string();let expires=t+i64::from(input.ttl_minutes)*60;
    tx.execute("UPDATE device_rebind_permits SET revoked_at=?2 WHERE device_id=?1 AND used_at IS NULL AND revoked_at IS NULL",params![id,t])?;
    tx.execute("INSERT INTO device_rebind_permits(id,device_id,token_hash,created_at,expires_at,reason) VALUES(?1,?2,?3,?4,?5,?6)",params![permit,id,digest(&secret).as_slice(),t,expires,reason])?;
    audit(&tx,"admin","device.rebind_permit",&id,&json!({"permit_id":permit,"expires_at":expires,"reason":reason}).to_string())?;
    tx.commit()?;
    Ok(Json(json!({"device_id":id,"permit":secret,"expires_at":expires,"agent_minimum":"0.8.33"})))
}

pub(super) async fn rebind(State(s):State<App>,h:HeaderMap,Json(r):Json<EnrollmentRequest>)->Api{
    let permit_hash=digest(bearer(&h)?);let replacement=digest(&r.token);
    if Uuid::parse_str(&r.device_id).is_err()||r.token.len()!=64||!r.token.bytes().all(|b|b.is_ascii_hexdigit())||replacement==permit_hash||replacement==s.admin||
        !valid_text(&r.hostname,253)||!valid_text(&r.os_version,200)||!valid_text(&r.arch,32)||!valid_text(&r.agent_version,40)||
        r.username.as_ref().is_some_and(|x|!valid_text(x,160))||!valid_device_identifier(r.platform,r.hardware_uuid.as_deref(),r.hardware_uuid_kind.as_deref()){return Err(bad("invalid secure rebind request"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    let row:Option<(String,i64,Option<i64>,Option<i64>,Option<Vec<u8>>,String,bool,Option<i64>,Vec<u8>,String,String)>=tx.query_row(
        "SELECT p.id,p.expires_at,p.used_at,p.revoked_at,p.replacement_hash,d.platform,d.revoked,d.archived_at,d.token_hash,COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved'),p.reason FROM device_rebind_permits p JOIN devices d ON d.id=p.device_id WHERE p.device_id=?1 AND p.token_hash=?2",
        params![r.device_id,permit_hash.as_slice()],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?,x.get(6)?,x.get(7)?,x.get(8)?,x.get(9)?,x.get(10)?))).optional()?;
    let (permit,expires,used,permit_revoked,used_hash,platform,revoked,archived,old_hash,approval,reason)=row.ok_or_else(denied)?;
    if used.is_some(){
        if used_hash.as_deref()==Some(replacement.as_slice())&&old_hash.as_slice()==replacement.as_slice()&&!revoked{return Ok(Json(json!({"device_id":r.device_id,"approval":approval,"duplicate":true})))}
        return Err(conflict("Secure rebind permit already used"))
    }
    if permit_revoked.is_some()||expires<=now(){return Err(denied())}
    if !revoked{return Err(conflict("Registration is not revoked"))}
    if archived.is_some(){return Err(conflict("Return the device from archive before secure rebind"))}
    if platform!=r.platform.as_str(){return Err(conflict("Platform does not match the existing device record"))}
    if old_hash.as_slice()==replacement.as_slice(){return Err(conflict("Replacement credentials must differ from retired credentials"))}
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE token_hash=?1) OR EXISTS(SELECT 1 FROM deleted_devices WHERE token_hash=?1) OR EXISTS(SELECT 1 FROM retired_device_credentials WHERE token_hash=?1)",[replacement.as_slice()],|x|x.get::<_,bool>(0))?{return Err(conflict("Replacement credential already exists"))}
    rebind_ready(&tx,&r.device_id)?;
    let metadata=json!({"hostname":r.hostname,"os_version":r.os_version,"arch":r.arch,"agent_version":r.agent_version,"username":r.username,"hardware_uuid":r.hardware_uuid.clone(),"hardware_uuid_kind":r.hardware_uuid_kind.clone()});
    tx.execute("INSERT OR IGNORE INTO retired_device_credentials(token_hash,device_id,retired_at,reason) VALUES(?1,?2,?3,'secure_rebind')",params![old_hash,r.device_id,now()])?;
    tx.execute("UPDATE devices SET token_hash=?2,revoked=0,last_seen=NULL,inventory_at=NULL,restore_pending_inventory=1,inventory_revision=inventory_revision+1 WHERE id=?1 AND revoked=1",params![r.device_id,replacement.as_slice()])?;
    tx.execute("UPDATE enrollments SET metadata_json=?2 WHERE device_id=?1",params![r.device_id,metadata.to_string()])?;
    if let Some(value)=r.hardware_uuid.as_deref(){let kind=r.hardware_uuid_kind.as_deref().unwrap_or(if r.platform==Platform::Linux{"platform_uuid_legacy"}else{"platform_uuid"});tx.execute("INSERT INTO device_identifiers(device_id,kind,value,first_seen,last_seen) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(device_id,kind,value) DO UPDATE SET last_seen=excluded.last_seen",params![r.device_id,kind,value,now()])?;}
    tx.execute("DELETE FROM device_credential_blocks WHERE device_id=?1",[&r.device_id])?;
    tx.execute("UPDATE managed_updaters SET last_seen=0 WHERE device_id=?1",[&r.device_id])?;
    tx.execute("UPDATE managed_removal_workers SET observed_at=0 WHERE device_id=?1",[&r.device_id])?;
    tx.execute("UPDATE removal_capabilities SET observed_at=0 WHERE device_id=?1",[&r.device_id])?;
    tx.execute("UPDATE removal_preflights SET status='expired' WHERE device_id=?1 AND status='checked'",[&r.device_id])?;
    tx.execute("UPDATE device_rebind_permits SET used_at=?2,replacement_hash=?3 WHERE id=?1 AND used_at IS NULL",params![permit,now(),replacement.as_slice()])?;
    tx.execute("UPDATE device_rebind_permits SET revoked_at=?2 WHERE device_id=?1 AND id<>?3 AND used_at IS NULL AND revoked_at IS NULL",params![r.device_id,now(),permit])?;
    audit(&tx,"agent","device.rebind",&r.device_id,&json!({"permit_id":permit,"reason":reason,"approval":approval,"agent_version":r.agent_version}).to_string())?;
    tx.commit()?;drop(c);s.registry.wake.notify_one();
    Ok(Json(json!({"device_id":r.device_id,"approval":approval,"online":false,"awaiting_inventory":true})))
}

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

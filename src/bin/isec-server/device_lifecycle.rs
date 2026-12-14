//! Reversible device archive. Archived records retain history and credentials,
//! but remain revoked until an operator performs the separate restore flow.
use super::*;

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    let mut q=c.prepare("PRAGMA table_info(devices)")?;
    let names=q.query_map([],|r|r.get::<_,String>(1))?.collect::<Result<Vec<_>,_>>()?;drop(q);
    if !names.iter().any(|name|name=="archived_at"){
        c.execute("ALTER TABLE devices ADD COLUMN archived_at INTEGER",[])?;
    }
    if !names.iter().any(|name|name=="archived_reason"){
        c.execute("ALTER TABLE devices ADD COLUMN archived_reason TEXT",[])?;
    }
    c.execute_batch("CREATE TABLE IF NOT EXISTS deleted_devices(
        device_id TEXT PRIMARY KEY,
        token_hash BLOB UNIQUE NOT NULL,
        deleted_at INTEGER NOT NULL,
        reason TEXT NOT NULL
    );")?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArchiveInput{confirmation:String,reason:String,stop_management:bool}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnarchiveInput{confirmation:String}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteInput{confirmation:String,reason:String,stop_management:bool,agent_may_remain:bool}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BulkDeleteInput{ids:Vec<String>,confirmation:String,reason:String,agent_may_remain:bool}

fn unresolved(c:&Connection,id:&str)->Result<bool,ApiError>{
    Ok(c.query_row("SELECT
        EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND status IN ('running','manual_review')) OR
        EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=?1 AND status IN ('running','manual_review','reboot_required')) OR
        EXISTS(SELECT 1 FROM agent_releases WHERE device_id=?1 AND status IN ('running','installed_pending_restart','manual_review')) OR
        EXISTS(SELECT 1 FROM managed_removals WHERE device_id=?1 AND status NOT IN ('cancelled','expired','removed','failed')) OR
        EXISTS(SELECT 1 FROM headless_removals WHERE device_id=?1 AND status NOT IN ('cancelled','expired','removed','failed'))",
        [id],|r|r.get::<_,bool>(0))?)
}

fn delete_record(c:&Connection,id:&str,reason:&str)->Result<(),ApiError>{
    let row:Option<(Vec<u8>,bool)>=c.query_row("SELECT token_hash,archived_at IS NOT NULL FROM devices WHERE id=?1 AND revoked=1",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (token_hash,archived)=row.ok_or_else(||conflict("Device is not revoked or no longer exists"))?;
    c.execute("INSERT INTO deleted_devices(device_id,token_hash,deleted_at,reason) VALUES(?1,?2,?3,?4)",params![id,token_hash,now(),reason])?;
    c.execute("DELETE FROM policy_attempts WHERE device_id=?1",[id])?;
    c.execute("DELETE FROM policy_jobs WHERE assignment_id IN (SELECT id FROM patch_assignments WHERE device_id=?1)",[id])?;
    for sql in [
        "DELETE FROM policy_findings WHERE device_id=?1","DELETE FROM policy_members WHERE device_id=?1",
        "DELETE FROM server_review_plans WHERE device_id=?1","DELETE FROM removal_preflights WHERE device_id=?1",
        "DELETE FROM removal_capabilities WHERE device_id=?1","DELETE FROM headless_removals WHERE device_id=?1",
        "DELETE FROM managed_removals WHERE device_id=?1","DELETE FROM managed_removal_workers WHERE device_id=?1",
        "DELETE FROM agent_releases WHERE device_id=?1","DELETE FROM managed_updaters WHERE device_id=?1",
        "DELETE FROM patch_assignments WHERE device_id=?1","DELETE FROM jobs WHERE device_id=?1",
        "DELETE FROM changes WHERE device_id=?1","DELETE FROM dashboard_seen_cve WHERE device_id=?1",
        "DELETE FROM dashboard_cve_baseline WHERE device_id=?1","DELETE FROM dashboard_observed WHERE device_id=?1",
        "DELETE FROM device_roles WHERE device_id=?1","DELETE FROM device_inventory_summary WHERE device_id=?1",
        "DELETE FROM device_credential_blocks WHERE device_id=?1","DELETE FROM enrollments WHERE device_id=?1"
    ]{c.execute(sql,[id])?;}
    c.execute("DELETE FROM audit WHERE device_id=?1",[id])?;
    if c.execute("DELETE FROM devices WHERE id=?1",[id])?!=1{return Err(conflict("Device deletion state changed"))}
    audit(c,"admin","device.delete",id,&json!({"reason":reason,"was_archived":archived,"agent_may_remain":true}).to_string())
}

pub(super) async fn archive(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<ArchiveInput>)->Api{
    admin(&s,&h)?;
    let reason=input.reason.trim();
    if input.confirmation!=id||!valid_text(reason,500)||reason.len()<3{return Err(bad("Exact device ID and archive reason required"))}
    let revoked={
        let c=db(&s)?;
        let row:Option<(bool,Option<i64>)>=c.query_row("SELECT revoked,archived_at FROM devices WHERE id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let (revoked,archived)=row.ok_or_else(missing)?;
        if archived.is_some(){return Err(conflict("Device is already archived"))}
        if unresolved(&c,&id)?{return Err(conflict("Unresolved device operation; review before archive"))}
        revoked
    };
    if !revoked&&!input.stop_management{return Err(conflict("Explicit management stop confirmation required"))}
    if !revoked{registration::revoke(&s,&id,false)?;}
    let mut c=db(&s)?;let tx=c.transaction()?;
    if tx.execute("UPDATE devices SET archived_at=?2,archived_reason=?3,revoked=1 WHERE id=?1 AND archived_at IS NULL",params![id,now(),reason])?==0{
        return Err(conflict("Device archive state changed"))
    }
    audit(&tx,"admin","device.archive",&id,&json!({"reason":reason,"management_stopped":!revoked}).to_string())?;
    tx.commit()?;drop(c);s.registry.wake.notify_one();
    Ok(Json(json!({"ok":true,"device_id":id,"revoked":true,"archived":true})))
}

pub(super) async fn unarchive(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<UnarchiveInput>)->Api{
    admin(&s,&h)?;
    if input.confirmation!=id{return Err(bad("Exact device ID confirmation required"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    if tx.execute("UPDATE devices SET archived_at=NULL,archived_reason=NULL,revoked=1 WHERE id=?1 AND archived_at IS NOT NULL",[&id])?==0{
        let exists=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",[&id],|r|r.get::<_,bool>(0))?;
        return if exists{Err(conflict("Device is not archived"))}else{Err(missing())}
    }
    audit(&tx,"admin","device.unarchive",&id,"Record returned from archive; registration remains revoked")?;
    tx.commit()?;drop(c);s.registry.wake.notify_one();
    Ok(Json(json!({"ok":true,"device_id":id,"revoked":true,"archived":false})))
}

pub(super) async fn delete(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<DeleteInput>)->Api{
    admin(&s,&h)?;
    let reason=input.reason.trim();
    if input.confirmation!=id||!input.agent_may_remain||!valid_text(reason,500)||reason.len()<3{
        return Err(bad("Exact device ID, deletion reason and installed-agent acknowledgement required"))
    }
    let revoked={
        let c=db(&s)?;
        let row:Option<bool>=c.query_row("SELECT revoked FROM devices WHERE id=?1",[&id],|r|r.get(0)).optional()?;
        let revoked=row.ok_or_else(missing)?;
        if unresolved(&c,&id)?{return Err(conflict("Unresolved device operation; review before permanent deletion"))}
        revoked
    };
    if !revoked&&!input.stop_management{return Err(conflict("Explicit management stop confirmation required"))}
    if !revoked{registration::revoke(&s,&id,false)?;}

    let mut c=db(&s)?;let tx=c.transaction()?;
    delete_record(&tx,&id,reason)?;
    tx.commit()?;drop(c);s.registry.wake.notify_one();
    Ok(Json(json!({"ok":true,"device_id":id,"deleted":true})))
}

pub(super) async fn bulk_delete(State(s):State<App>,h:HeaderMap,Json(input):Json<BulkDeleteInput>)->Api{
    admin(&s,&h)?;
    let reason=input.reason.trim();
    let unique:BTreeSet<_>=input.ids.iter().collect();
    if input.ids.is_empty()||input.ids.len()>100||unique.len()!=input.ids.len()||
        input.confirmation!=format!("DELETE {}",input.ids.len())||!input.agent_may_remain||
        !valid_text(reason,500)||reason.len()<3||input.ids.iter().any(|id|Uuid::parse_str(id).is_err()){
        return Err(bad("Unique device IDs, exact batch confirmation, reason and installed-agent acknowledgement required"))
    }
    let mut c=db(&s)?;let tx=c.transaction()?;
    for id in &input.ids{
        let revoked:Option<bool>=tx.query_row("SELECT revoked FROM devices WHERE id=?1",[id],|r|r.get(0)).optional()?;
        if revoked.is_none(){return Err(missing())}
        if revoked!=Some(true){return Err(conflict("Bulk deletion accepts only revoked or archived devices"))}
        if unresolved(&tx,id)?{return Err(conflict("Unresolved device operation; review before bulk deletion"))}
    }
    for id in &input.ids{delete_record(&tx,id,reason)?;}
    audit(&tx,"admin","device.bulk_delete","",&json!({"count":input.ids.len(),"reason":reason,"agent_may_remain":true}).to_string())?;
    tx.commit()?;drop(c);s.registry.wake.notify_one();
    Ok(Json(json!({"ok":true,"deleted":input.ids.len()})))
}

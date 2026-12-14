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
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArchiveInput{confirmation:String,reason:String,stop_management:bool}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnarchiveInput{confirmation:String}

fn unresolved(c:&Connection,id:&str)->Result<bool,ApiError>{
    Ok(c.query_row("SELECT
        EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND status IN ('running','manual_review')) OR
        EXISTS(SELECT 1 FROM patch_assignments WHERE device_id=?1 AND status IN ('running','manual_review','reboot_required')) OR
        EXISTS(SELECT 1 FROM agent_releases WHERE device_id=?1 AND status IN ('running','installed_pending_restart','manual_review')) OR
        EXISTS(SELECT 1 FROM managed_removals WHERE device_id=?1 AND status NOT IN ('cancelled','expired','removed','failed')) OR
        EXISTS(SELECT 1 FROM headless_removals WHERE device_id=?1 AND status NOT IN ('cancelled','expired','removed','failed'))",
        [id],|r|r.get::<_,bool>(0))?)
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

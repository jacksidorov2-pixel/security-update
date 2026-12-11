//! Conservative device classification. Neither a VM, a daemon nor missing GUI
//! proves a server role. This release adds server-side classification using
//! existing inventory, preserving wire protocol 1 and registered identities.
use super::*;
pub(super) fn classify(platform:&str,os:&str,packages:impl Iterator<Item=String>,profile:Option<&str>)->Value{
    let os=os.to_ascii_lowercase();
    let mut server=platform=="linux"&&(os.contains("fedora server")||os.contains("(server edition)")||os.contains("ubuntu server"));
    let mut workstation=platform=="macos"||platform=="linux"&&(os.contains("fedora workstation")||os.contains("(workstation edition)")||os.contains("ubuntu desktop"));
    let mut evidence=Vec::new();
    if platform=="linux"{match profile{
        Some("fedora-server")=>{server=true;evidence.push("fedora_variant_server".to_owned())},
        Some("fedora-workstation")=>{workstation=true;evidence.push("fedora_variant_workstation".to_owned())},_=>{}
    }}
    if server{evidence.push("explicit_server_os".to_string())}
    if workstation{evidence.push(if platform=="macos"{"macos_platform"}else{"explicit_workstation_os"}.to_string())}
    if platform=="linux"{for p in packages{
        let name=p.split(':').next().unwrap_or(&p);
        let name=name.strip_suffix(".noarch").or_else(||name.strip_suffix(".x86_64")).or_else(||name.strip_suffix(".aarch64")).unwrap_or(name);
        match name{
            "fedora-release-identity-server"|"fedora-release-server"|"ubuntu-server"|"ubuntu-server-minimal"=>{server=true;evidence.push(name.to_owned())},
            "fedora-release-identity-workstation"|"fedora-release-workstation"|"ubuntu-desktop"|"ubuntu-desktop-minimal"|"kubuntu-desktop"|"xubuntu-desktop"|"lubuntu-desktop"=>{workstation=true;evidence.push(name.to_owned())},_=>{}
        }
    }}
    evidence.sort();evidence.dedup();
    let role=match (server,workstation){(true,false)=>"server",(false,true)=>"workstation",_=>"unknown"};
    json!({"role":role,"evidence":evidence,"confidence":if role=="unknown"{"undetermined"}else if platform=="macos"{"platform"}else{"profile"},"gui":null,"active_session":null})
}
fn automatic(platform:&str,inv:Option<&Inventory>,meta:Option<String>)->Value{
    if let Some(i)=inv{
        let complete=!i.sources.iter().any(|s|s.source=="inventory_limit");
        // Positive observations can conflict with one another; no negative
        // inference from a missing package or a failed scan.
        let packages=i.packages.iter().filter(|p|matches!(p.source.as_str(),"apt"|"rpm")&&i.sources.iter().any(|source|source.source==p.source&&source.state=="ok")).map(|p|p.name.clone());
        let obs=isec_update_center::inventory::device_observations::read(i);
        let mut a=classify(platform,&i.os_version,packages,obs.as_ref().and_then(|o|o.profile.as_deref()));a["arch"]=json!(i.arch);
        if let Some(o)=obs{a["gui"]=json!(o.gui);a["active_session"]=json!(o.active_session);a["ips"]=json!(o.ips);a["ips_truncated"]=json!(o.ips_truncated);}
        if platform=="linux"&&i.sources.iter().any(|s|s.source=="agent_mode"&&s.state=="ok"&&s.detail=="headless_inventory_only"){
            a["headless_inventory_only"]=json!(true);
        }
        if !complete&&platform=="linux"{a["role"]=json!("unknown");a["confidence"]=json!("undetermined");}
        return a
    }
    let meta=parse_value(meta);let mut a=classify(platform,meta["os_version"].as_str().unwrap_or(""),std::iter::empty(),None);a["arch"]=meta["arch"].clone();a
}
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS device_roles(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, automatic_json TEXT NOT NULL, override_role TEXT CHECK(override_role IN ('server','workstation','unknown')), environment TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0, observed_revision INTEGER NOT NULL DEFAULT 0);")?;
    let mut q=c.prepare("SELECT id,platform,inventory_json,(SELECT metadata_json FROM enrollments WHERE device_id=devices.id),inventory_revision FROM devices WHERE NOT EXISTS(SELECT 1 FROM device_roles WHERE device_id=devices.id AND observed_revision=devices.inventory_revision)")?;
    let mut rows=q.query([])?;
    while let Some(row)=rows.next()?{let id:String=row.get(0)?;let platform:String=row.get(1)?;let raw:Option<String>=row.get(2)?;let inv=raw.and_then(|v|serde_json::from_str::<Inventory>(&v).ok());let a=automatic(&platform,inv.as_ref(),row.get(3)?);
        let rev:i64=row.get(4)?;c.execute("INSERT INTO device_roles(device_id,automatic_json,observed_revision) VALUES(?1,?2,?3) ON CONFLICT(device_id) DO UPDATE SET automatic_json=CASE WHEN json_extract(device_roles.automatic_json,'$.headless_inventory_only')=1 THEN json_set(excluded.automatic_json,'$.headless_inventory_only',json('true')) ELSE excluded.automatic_json END,observed_revision=excluded.observed_revision,revision=device_roles.revision+1",params![id,a.to_string(),rev])?;
    }
    drop(rows);drop(q);
    // Existing unclaimed workstation plans must not survive reclassification.
    c.execute("INSERT INTO audit(ts,actor,action,device_id,detail) SELECT ?1,'server','device.role.restrict',device_id,'Unclaimed workstation assignment closed during role migration: '||id FROM patch_assignments WHERE status IN ('awaiting_user','awaiting_operator') AND device_id IN (SELECT device_id FROM device_roles WHERE (COALESCE(override_role,json_extract(automatic_json,'$.role'),'unknown')<>'workstation' OR json_extract(automatic_json,'$.headless_inventory_only')=1))",[now()])?;
    c.execute("UPDATE patch_assignments SET status='cancelled',updated_at=?1,message='Device is not eligible for workstation updates; re-approval required' WHERE status IN ('awaiting_user','awaiting_operator') AND device_id IN (SELECT device_id FROM device_roles WHERE (COALESCE(override_role,json_extract(automatic_json,'$.role'),'unknown')<>'workstation' OR json_extract(automatic_json,'$.headless_inventory_only')=1))",[now()])?;
    Ok(())
}
pub(super) fn observe(c:&Connection,id:&str,platform:&str,inv:Option<&Inventory>,meta:Option<String>)->Result<(),ApiError>{
    let mut a=automatic(platform,inv,meta);
    let before=read(c,id)?;
    // Sticky restrictive capability: a missing/legacy snapshot must not
    // silently reopen workstation installation. Conversion needs a separate
    // explicitly audited migration (not implemented in this release).
    if before["automatic"]["headless_inventory_only"]==true{
        a["headless_inventory_only"]=json!(true);
    }
    let raw=a.to_string();
    c.execute("INSERT INTO device_roles(device_id,automatic_json,observed_revision) VALUES(?1,?2,(SELECT inventory_revision FROM devices WHERE id=?1)) ON CONFLICT(device_id) DO UPDATE SET automatic_json=excluded.automatic_json,observed_revision=excluded.observed_revision,revision=device_roles.revision+CASE WHEN automatic_json<>excluded.automatic_json THEN 1 ELSE 0 END",params![id,raw])?;
    let after=read(c,id)?;
    if before["automatic"]["headless_inventory_only"]!=true&&after["automatic"]["headless_inventory_only"]==true{
        audit(c,"agent","device.mode.headless",id,"Headless inventory-only mode observed; workstation installation disabled")?;
    }
    if before["role"]!=after["role"]{audit(c,"agent","device.role.detected",id,&json!({"before":before["role"],"after":after["role"]}).to_string())?;}
    restrict(c,id)?;Ok(())
}
pub(super) fn role_value(raw:Option<String>,manual:Option<String>,env:Option<String>,revision:Option<i64>)->Value{
    let a=parse_value(raw);let role=manual.as_deref().unwrap_or_else(||a["role"].as_str().unwrap_or("unknown")).to_owned();
    json!({"role":role,"automatic":a,"override":manual,"environment":env.unwrap_or_default(),"revision":revision.unwrap_or(0)})
}
pub(super) fn read(c:&Connection,id:&str)->Result<Value,ApiError>{
    let row=c.query_row("SELECT automatic_json,override_role,environment,revision FROM device_roles WHERE device_id=?1",[id],|r|Ok(role_value(r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    Ok(row.unwrap_or_else(||role_value(None,None,None,None)))
}
pub(super) fn workstation(c:&Connection,id:&str)->Result<bool,ApiError>{
    let role=read(c,id)?;
    Ok(role["role"]=="workstation"&&role["automatic"]["headless_inventory_only"]!=true)
}
pub(super) fn require_workstation(c:&Connection,id:&str)->Result<(),ApiError>{
    let role=read(c,id)?;
    if role["automatic"]["headless_inventory_only"]==true{return Err(conflict("Headless inventory-only agent; server update workflow is not enabled"))}
    if role["role"]!="workstation"{return Err(conflict("Confirm workstation role before approving updates; server updates require a separate workflow"))}Ok(())
}
fn restrict(c:&Connection,id:&str)->Result<(),ApiError>{
    if workstation(c,id)?{return Ok(())}
    let n=c.execute("UPDATE patch_assignments SET status='cancelled',updated_at=?2,message='Device is not eligible for workstation updates; re-approval required' WHERE device_id=?1 AND status IN ('awaiting_user','awaiting_operator')",params![id,now()])?;
    if n>0{audit(c,"server","device.role.restrict",id,&format!("{n} unclaimed workstation assignments closed; history retained"))?}
    Ok(())
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Change{role:Option<String>,environment:String,revision:i64}
pub(super) async fn change(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(input):Json<Change>)->Api{
    admin(&s,&h)?;
    if input.role.as_deref().is_some_and(|v|!matches!(v,"server"|"workstation"|"unknown"))||(!input.environment.is_empty()&&!valid_text(&input.environment,80)){return Err(bad("invalid device role or environment"))}
    let mut c=db(&s)?;let tx=c.transaction()?;
    let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND revoked=0)",[&id],|r|r.get(0))?;if !active{return Err(missing())}
    let before=read(&tx,&id)?;
    if before["revision"].as_i64()!=Some(input.revision){return Err(conflict("device role changed; refresh"))}
    if tx.execute("UPDATE device_roles SET override_role=?2,environment=?3,revision=revision+1 WHERE device_id=?1",params![id,input.role,input.environment])?!=1{return Err(conflict("role not initialized"))}
    let after=read(&tx,&id)?;
    restrict(&tx,&id)?;
    super::server_plans::reconcile(&tx,&id)?;
    audit(&tx,"admin","device.role.change",&id,&json!({"before":before,"after":after}).to_string())?;
    tx.commit()?;Ok(Json(after))
}
#[cfg(test)]mod tests{use super::*;
    #[test]fn conservative_profiles(){let c=|os:&str,p:Vec<&str>|classify("linux",os,p.into_iter().map(str::to_owned),None);
        assert_eq!(c("Fedora Server 44",vec![])["role"],"server");
        assert_eq!(classify("linux","Fedora 44",std::iter::empty(),Some("fedora-server"))["role"],"server");
        assert_eq!(classify("linux","Fedora Workstation",std::iter::empty(),Some("fedora-server"))["role"],"unknown");
        assert_eq!(c("Ubuntu",vec!["ubuntu-server:amd64"])["role"],"server");
        assert_eq!(c("Ubuntu",vec!["ubuntu-desktop:amd64"])["role"],"workstation");
        assert_eq!(c("Fedora Server",vec!["fedora-release-workstation.noarch"])["role"],"unknown");
        assert_eq!(c("Ubuntu",vec!["openssh-server","nginx","qemu-guest-agent","gdm"])["role"],"unknown");
        assert_eq!(classify("macos","27.2",std::iter::empty(),None)["role"],"workstation");
    }
}

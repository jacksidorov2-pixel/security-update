//! Conservative device classification. Neither a VM, a daemon nor missing GUI
//! proves a server role. This release adds server-side classification using
//! existing inventory, preserving wire protocol 1 and registered identities.
use super::*;
pub(super) fn classify(platform:&str,os:&str,packages:impl Iterator<Item=String>)->Value{
    let os=os.to_ascii_lowercase();
    let mut server=platform=="linux"&&(os.contains("fedora server")||os.contains("(server edition)")||os.contains("ubuntu server"));
    let mut workstation=platform=="macos"||platform=="linux"&&(os.contains("fedora workstation")||os.contains("(workstation edition)")||os.contains("ubuntu desktop"));
    let mut evidence=Vec::new();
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
    json!({"role":role,"evidence":evidence,"confidence":if role=="unknown"{"undetermined"}else{"profile"},"gui":null,"active_session":null})
}
fn automatic(platform:&str,inv:Option<&Inventory>,meta:Option<String>)->Value{
    if let Some(i)=inv{
        let complete=!i.sources.iter().any(|s|s.source=="inventory_limit");
        // Positive observations can conflict with one another; no negative
        // inference from a missing package or a failed scan.
        let packages=i.packages.iter().filter(|p|matches!(p.source.as_str(),"apt"|"rpm")).map(|p|p.name.clone());
        let mut a=classify(platform,&i.os_version,packages);
        if !complete&&platform=="linux"{a["role"]=json!("unknown");a["confidence"]=json!("undetermined");}
        return a
    }
    let meta=parse_value(meta);classify(platform,meta["os_version"].as_str().unwrap_or(""),std::iter::empty())
}
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS device_roles(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, automatic_json TEXT NOT NULL, override_role TEXT CHECK(override_role IN ('server','workstation','unknown')), environment TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0);")?;
    let mut q=c.prepare("SELECT id,platform,inventory_json,(SELECT metadata_json FROM enrollments WHERE device_id=devices.id) FROM devices WHERE NOT EXISTS(SELECT 1 FROM device_roles WHERE device_id=devices.id)")?;
    let mut rows=q.query([])?;
    while let Some(row)=rows.next()?{let id:String=row.get(0)?;let platform:String=row.get(1)?;let raw:Option<String>=row.get(2)?;let inv=raw.and_then(|v|serde_json::from_str::<Inventory>(&v).ok());let a=automatic(&platform,inv.as_ref(),row.get(3)?);
        c.execute("INSERT OR IGNORE INTO device_roles(device_id,automatic_json) VALUES(?1,?2)",params![id,a.to_string()])?;
    }
    Ok(())
}
pub(super) fn observe(c:&Connection,id:&str,platform:&str,inv:Option<&Inventory>,meta:Option<String>)->Result<(),ApiError>{
    let a=automatic(platform,inv,meta);let raw=a.to_string();
    c.execute("INSERT INTO device_roles(device_id,automatic_json) VALUES(?1,?2) ON CONFLICT(device_id) DO UPDATE SET automatic_json=excluded.automatic_json,revision=device_roles.revision+1 WHERE automatic_json<>excluded.automatic_json",params![id,raw])?;
    Ok(())
}
pub(super) fn role_value(raw:Option<String>,manual:Option<String>,env:Option<String>,revision:Option<i64>)->Value{
    let a=parse_value(raw);let role=manual.as_deref().unwrap_or_else(||a["role"].as_str().unwrap_or("unknown")).to_owned();
    json!({"role":role,"automatic":a,"override":manual,"environment":env.unwrap_or_default(),"revision":revision.unwrap_or(0)})
}
pub(super) fn read(c:&Connection,id:&str)->Result<Value,ApiError>{
    let row=c.query_row("SELECT automatic_json,override_role,environment,revision FROM device_roles WHERE device_id=?1",[id],|r|Ok(role_value(r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    Ok(row.unwrap_or_else(||role_value(None,None,None,None)))
}
pub(super) fn workstation(c:&Connection,id:&str)->Result<bool,ApiError>{Ok(read(c,id)?["role"]=="workstation")}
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
    audit(&tx,"admin","device.role.change",&id,&json!({"before":before,"after":after}).to_string())?;
    tx.commit()?;Ok(Json(after))
}
#[cfg(test)]mod tests{use super::*;
    #[test]fn conservative_profiles(){let c=|os:&str,p:Vec<&str>|classify("linux",os,p.into_iter().map(str::to_owned));
        assert_eq!(c("Fedora Server 44",vec![])["role"],"server");
        assert_eq!(c("Ubuntu",vec!["ubuntu-server:amd64"])["role"],"server");
        assert_eq!(c("Ubuntu",vec!["ubuntu-desktop:amd64"])["role"],"workstation");
        assert_eq!(c("Fedora Server",vec!["fedora-release-workstation.noarch"])["role"],"unknown");
        assert_eq!(c("Ubuntu",vec!["openssh-server","nginx","qemu-guest-agent","gdm"])["role"],"unknown");
        assert_eq!(classify("macos","27.2",std::iter::empty())["role"],"workstation");
    }
}

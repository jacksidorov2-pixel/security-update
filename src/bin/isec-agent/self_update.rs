use super::*;
use isec_update_center::release::{self,Assignment,Claim,Manifest};

#[cfg(not(target_os="macos"))]
const CONFIG:&str="/etc/isec-update/agent-updater.json";
#[cfg(target_os="macos")]
const CONFIG:&str="/Library/Application Support/ISEC Update/agent-updater.json";
const PAYLOAD:&str="/usr/local/bin/isec-agent.payload";
const SUPERVISOR:&str="/usr/local/bin/isec-agent-supervisor";
const GOOD:&str="/usr/local/bin/isec-agent.known-good";
const LEGACY_UNIT:&str="/etc/systemd/system/isec-agent-updater.service";
const LOCK:&str="/etc/isec-update/install.lock";
const ENTRYPOINT:&[u8]=include_bytes!("../../../deploy/isec-agent-entrypoint.sh");
const SUPERVISOR_SCRIPT:&[u8]=include_bytes!("../../../deploy/isec-agent-supervisor.sh");

fn require_root()->Result<(),Error>{
    if !cfg!(any(target_os="linux",target_os="macos")){return Err("managed agent updater only supports Linux and macOS".into())}
    let id=std::process::Command::new("/usr/bin/id").arg("-u").output()?;
    if !id.status.success()||String::from_utf8_lossy(&id.stdout).trim()!="0"{return Err("managed updater must run as a root-owned system service".into())}
    Ok(())
}
/// Only the dedicated root system service reads this fixed configuration.
/// Never read a user-controlled config, CA file, executable or shell command.
fn managed_agent(executable:&Path)->Result<Agent,Error>{
    require_root()?;
    release::trusted_path(Path::new(CONFIG),true)?;
    release::trusted_path(executable,true)?;
    let config=read_config(Path::new(CONFIG))?;
    if config.allow_local_http{return Err("managed updater requires HTTPS".into())}
    if let Some(ca)=&config.ca_certificate{release::trusted_path(Path::new(ca),true)?;}
    if cfg!(target_os="macos")||Path::new(release::TRUST_PATH).exists(){release::pinned_key()?;}
    Agent::new(config)
}
pub(super) fn health()->Result<(),Error>{
    // Exercise the same config, TLS client construction and trust path as
    // managed-update, but never perform a network request or install anything.
    managed_agent(&std::env::current_exe()?)?; Ok(())
}
// The old system service may modify only /usr/local/bin and /etc/isec-update.
// Leave that service and its sandbox intact. The compatibility entrypoint
// dispatches old ExecStart=... managed-update to a stable watchdog.
pub(super) fn installed_path()->Option<PathBuf>{
    let p=std::env::current_exe().ok()?;
    if cfg!(target_os="macos"){return (p==Path::new(release::MAC_AGENT_PATH)).then_some(p)}
    (p==Path::new(release::AGENT_PATH)||p==Path::new(PAYLOAD)).then_some(p)
}
fn legacy_unit()->Result<bool,Error>{
    let path=Path::new(LEGACY_UNIT);
    match std::fs::symlink_metadata(path){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(e)=>Err(e.into()),
        Ok(_)=>{
            release::trusted_path(path,true)?;
            let raw=release::read_bounded(path,64*1024)?;
            Ok(std::str::from_utf8(&raw)?.lines().any(|l|l.trim()=="ExecStart=/usr/local/bin/isec-agent managed-update"))
        }
    }
}
fn protected_optional(path:&Path)->Result<(),Error>{
    match std::fs::symlink_metadata(path){
        Ok(_)=>release::trusted_path(path,true),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(e)=>Err(e.into())
    }
}
/// Run only under the fixed installer lock, via the installed signed agent.
/// Write the dispatch entrypoint LAST; every prior failure leaves the old
/// service's executable in place. The former direct-layout backup is retained
/// for manual recovery, but cannot be used as a payload rollback.
pub(super) fn migrate_legacy()->Result<(),Error>{
    require_root()?;
    if !cfg!(target_os="linux"){return Err("legacy migration requires Linux".into())}
    let entry=Path::new(release::AGENT_PATH);
    if installed_path().as_deref()!=Some(entry)||!legacy_unit()?{return Err("legacy migration requires old service and installed direct agent".into())}
    managed_agent(entry)?;
    let parent=entry.parent().ok_or("missing agent directory")?;
    release::trusted_path(parent,false)?;
    for path in [PAYLOAD,SUPERVISOR,GOOD]{protected_optional(Path::new(path))?}
    let bytes=release::read_bounded(entry,release::MAX_BINARY)?;
    release::verify_identity(&bytes,isec_update_center::AGENT_VERSION,std::env::consts::ARCH)?;
    // The current signed binary has launched and initialized successfully.
    write_executable(parent,Path::new(PAYLOAD),&bytes)?;
    write_executable(parent,Path::new(GOOD),&bytes)?;
    write_executable(parent,Path::new(SUPERVISOR),SUPERVISOR_SCRIPT)?;
    std::fs::File::open(parent)?.sync_all()?;
    write_executable(parent,entry,ENTRYPOINT)?;
    std::fs::File::open(parent)?.sync_all()?;
    println!("ISEC: migrated legacy service to independent Supervisor; systemd unit unchanged");
    Ok(())
}
pub(super) async fn managed()->Result<(),Error>{
    require_root()?;
    let path=installed_path().ok_or("managed update must run from a fixed installed path")?;
    let agent=managed_agent(&path)?;
    if path==Path::new(release::AGENT_PATH)&&legacy_unit()?{
        release::trusted_path(Path::new(LOCK).parent().ok_or("missing lock directory")?,false)?;
        protected_optional(Path::new(LOCK))?;
        let status=std::process::Command::new("/usr/bin/flock")
            .args(["-n",LOCK,release::AGENT_PATH,"managed-migrate"]).status()?;
        if !status.success(){return Err("legacy supervisor migration failed or installer lock busy; retry on next timer".into())}
        // Release the flock child before starting the watchdog itself. Stop
        // this old process from ever replacing the new stable entrypoint.
        #[cfg(target_os="linux")]{use std::os::unix::process::CommandExt;
            return Err(std::process::Command::new(SUPERVISOR).exec().into())}
        #[cfg(not(target_os="linux"))]{return Err("Linux required".into())}
    }
    if agent.approved().await?{
        agent.managed_release(&path).await?;
        // Never fail a signed upgrade because the optional preflight endpoint
        // is missing on an older server or temporarily unavailable.
        if cfg!(target_os="linux"){
            if let Err(e)=agent.removal_preflight(&path).await{eprintln!("Removal readiness check failed: {e}");}
        }
    }
    Ok(())
}

/// The ordinary user process notices an atomic replacement, then lets its
/// existing Restart=on-failure user unit start the new binary. Capture the
/// actual installed executable at startup; current_exe can later be deleted.
pub(super) fn executable_identity(path:&Path)->Option<(u64,u64)>{
    #[cfg(unix)]{let m=std::fs::metadata(path).ok()?;Some((m.dev(),m.ino()))}
    #[cfg(not(unix))]{let _=path;None}
}
pub(super) fn replaced(path:&Path,initial:Option<(u64,u64)>)->bool{
    #[cfg(target_os="linux")]{
        let running=std::fs::metadata("/proc/self/exe");
        let installed=std::fs::metadata(path);
        let _=initial;
        matches!((running,installed),(Ok(a),Ok(b)) if a.dev()!=b.dev()||a.ino()!=b.ino())
    }
    #[cfg(not(target_os="linux"))]{matches!((initial,executable_identity(path)),(Some(a),Some(b)) if a!=b)}
}
fn write_executable(parent:&Path,path:&Path,bytes:&[u8])->Result<(),Error>{
    #[cfg(unix)]use std::os::unix::fs::PermissionsExt;
    let mut f=tempfile::NamedTempFile::new_in(parent)?;f.write_all(bytes)?;
    #[cfg(unix)]f.as_file().set_permissions(std::fs::Permissions::from_mode(0o755))?;
    f.as_file().sync_all()?;f.persist(path).map_err(|e|e.error)?;Ok(())
}
/// No execution of the downloaded file during installation. Verification is
/// mandatory immediately before the atomic replacement; keep a rollback copy.
fn install_signed(path:&Path,m:&Manifest,pin:&str,bytes:&[u8],current:&str,platform:Platform)->Result<(),Error>{
    if !m.compatible(platform,std::env::consts::ARCH,current){return Err("agent release incompatible or downgrade".into())}
    m.verify_binary(pin,bytes)?;
    let parent=path.parent().ok_or("agent parent unavailable")?;
    let old=release::read_bounded(path,release::MAX_BINARY)?;
    let previous=if platform==Platform::Macos{"ru.isec.update.agent.previous"}else{"isec-agent.previous"};
    let backup=path.with_file_name(previous);
    write_executable(parent,&backup,&old)?;
    write_executable(parent,path,bytes)?;
    // APFS may reject directory fsync; the file itself was fsynced before rename.
    match std::fs::File::open(parent)?.sync_all(){
        Err(e) if platform==Platform::Macos&&matches!(e.kind(),std::io::ErrorKind::InvalidInput|std::io::ErrorKind::Unsupported)=>{},
        result=>result?,
    }
    Ok(())
}
fn supervisor_status(path:&Path)->&'static str{
    if cfg!(target_os="macos"){
        let plist=Path::new("/Library/LaunchDaemons/ru.isec.update.updater.plist");
        let script=Path::new("/Library/Application Support/ISEC Update/isec-macos-supervisor.sh");
        return if path==Path::new(release::MAC_AGENT_PATH)&&release::trusted_path(plist,true).is_ok()&&release::trusted_path(script,true).is_ok(){"configured"}else{"unknown"}
    }
    if release::trusted_path(Path::new(LEGACY_UNIT),true).is_err(){return "unknown"}
    let Ok(raw)=release::read_bounded(Path::new(LEGACY_UNIT),64*1024)else{return "unknown"};
    let Ok(unit)=std::str::from_utf8(&raw)else{return "unknown"};
    let trusted=release::trusted_path(Path::new(SUPERVISOR),true).is_ok();
    let direct=unit.lines().any(|l|l.trim()=="ExecStart=/usr/local/bin/isec-agent-supervisor");
    let legacy=unit.lines().any(|l|l.trim()=="ExecStart=/usr/local/bin/isec-agent managed-update");
    if trusted&&(direct||legacy&&path==Path::new(PAYLOAD)){return "configured"}
    if legacy&&path==Path::new(release::AGENT_PATH){return "legacy"}
    "unknown"
}
// Only inspect the fixed, root-owned installation layout. No shell, path
// or command is supplied by the server; no filesystem mutation is performed.
fn removal_checks(path:&Path)->Value{
    let marker=Path::new("/etc/isec-update/headless-mode");
    let service=Path::new("/etc/systemd/system/isec-agent-headless.service");
    let system_service_present=release::trusted_path(service,true).is_ok();
    let layout=match std::fs::symlink_metadata(marker){
        Ok(_) if release::trusted_path(marker,true).is_ok()&&release::read_bounded(marker,16).is_ok_and(|v|v==b"v1\n")&&system_service_present=>"headless",
        Err(e) if e.kind()==std::io::ErrorKind::NotFound&&matches!(std::fs::symlink_metadata(service),Err(x) if x.kind()==std::io::ErrorKind::NotFound)=>"desktop",
        _=>"unknown"
    };
    let protected_install=[path,Path::new(release::AGENT_PATH),Path::new(CONFIG),Path::new(release::TRUST_PATH),Path::new(SUPERVISOR),Path::new(LEGACY_UNIT)].iter().all(|p|release::trusted_path(p,true).is_ok())&&supervisor_status(path)=="configured";
    let updater_timer_present=release::trusted_path(Path::new("/etc/systemd/system/isec-agent-updater.timer"),true).is_ok();
    json!({"layout":layout,"protected_install":protected_install,"system_service_present":system_service_present,"updater_timer_present":updater_timer_present})
}
impl Agent{
    async fn removal_preflight(&self,path:&Path)->Result<(),Error>{
        let response=self.client.post(format!("{}/removal-preflight/poll",self.base)).bearer_auth(&self.config.token)
            .json(&json!({"version":isec_update_center::AGENT_VERSION})).send().await?;
        if response.status()==reqwest::StatusCode::NOT_FOUND{return Ok(())}
        let mut response=response.error_for_status()?;
        let mut data=Vec::new();
        while let Some(chunk)=response.chunk().await?{
            if data.len()+chunk.len()>4096{return Err("Preflight response too large".into())}
            data.extend_from_slice(&chunk);
        }
        let job:Value=serde_json::from_slice(&data)?;
        if job.is_null(){return Ok(())}
        let id=job["id"].as_str().ok_or("Missing preflight ID")?;Uuid::parse_str(id)?;
        let nonce=job["nonce"].as_str().filter(|v|v.len()==64&&v.bytes().all(|c|c.is_ascii_hexdigit())).ok_or("Invalid preflight nonce")?;
        if job["kind"]!="removal_preflight_v1"{return Err("Unknown preflight type".into())}
        let checks=removal_checks(path);
        let _:Value=self.call(Method::POST,&format!("/removal-preflight/{id}/report"),Some(&json!({"nonce":nonce,"checks":checks}))).await?;
        Ok(())
    }
    async fn download_release(&self,claim:&Claim,pin:&str)->Result<Vec<u8>,Error>{
        let m=&claim.manifest;m.verify(pin)?;
        let mut r=self.client.get(format!("{}/releases/{}/binary",self.base,claim.id)).bearer_auth(&self.config.token).send().await?.error_for_status()?;
        if r.content_length().is_some_and(|n|n!=m.size){return Err("agent release download size mismatch".into())}
        let mut bytes=Vec::new();
        while let Some(chunk)=r.chunk().await?{
            if bytes.len() as u64+chunk.len() as u64>m.size{return Err("agent release too large".into())}
            bytes.extend_from_slice(&chunk);
        }
        m.verify_binary(pin,&bytes)?;Ok(bytes)
    }
    /// Bootstrap once from the authenticated, certificate-validated server
    /// configured by the administrator. Existing trust anchors are immutable:
    /// malformed, unsafe or changed pins require administrator intervention.
    async fn acquire_pin(&self)->Result<String,Error>{
        let path=Path::new(release::TRUST_PATH);
        if cfg!(target_os="macos"){return release::pinned_key()}
        match std::fs::symlink_metadata(path){
            Ok(_)=>return release::pinned_key(),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into())
        }
        let parent=path.parent().ok_or("trust directory unavailable")?;
        release::trusted_path(parent,false)?;
        let key:Value=self.call::<Value,Value>(Method::GET,"/releases/signing-key",None).await
            .map_err(|e|format!("Cannot obtain initial agent signing key over HTTPS: {e}"))?;
        let key=key.get("public_key").and_then(Value::as_str).filter(|k|release::valid_public_key(k)).ok_or("invalid published signing key")?;
        let mut f=tempfile::NamedTempFile::new_in(parent)?;
        writeln!(f,"{key}")?;
        #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;f.as_file().set_permissions(std::fs::Permissions::from_mode(0o644))?;}
        f.as_file().sync_all()?;
        f.persist_noclobber(path).map_err(|e|e.error)?;
        std::fs::File::open(parent)?.sync_all()?;
        println!("Initial agent signing key pinned from trusted HTTPS server");
        release::pinned_key()
    }
    async fn managed_release(&self,path:&Path)->Result<(),Error>{
        let pin=self.acquire_pin().await?;
        // A poll is a heartbeat from the actual executable, independent of
        // the employee desktop/session. It also confirms a previous install.
        let mut heartbeat=json!({"version":isec_update_center::AGENT_VERSION,"arch":std::env::consts::ARCH,"public_key":pin,"supervisor":supervisor_status(path)});
        if let Ok(reason)=std::env::var("ISEC_ROLLBACK_REASON"){heartbeat["rollback"]=json!(reason);}
        let pending:Option<Assignment>=self.call(Method::POST,"/releases/managed-poll",Some(&heartbeat)).await?;
        let Some(a)=pending else{return Ok(())};
        Uuid::parse_str(&a.id)?;
        a.manifest.verify(&pin)?;
        if !a.manifest.compatible(release::local_platform(),std::env::consts::ARCH,isec_update_center::AGENT_VERSION){return Err("agent release incompatible or downgrade".into())}
        let claim:Claim=self.call(Method::POST,&format!("/releases/{}/claim",a.id),Some(&json!({"sha256":a.manifest.sha256}))).await?;
        if claim.id!=a.id||claim.manifest!=a.manifest||!valid_text(&claim.nonce,128){return Err("invalid agent release lease".into())}
        let attempt:Result<(),Error>=async{
            let bytes=self.download_release(&claim,&pin).await?;
            release::trusted_path(path,true)?;
            let previous=if cfg!(target_os="macos"){"ru.isec.update.agent.previous"}else{"isec-agent.previous"};
            protected_optional(&path.with_file_name(previous))?;
            install_signed(path,&claim.manifest,&pin,&bytes,isec_update_center::AGENT_VERSION,release::local_platform())
        }.await;
        let installed=attempt.is_ok();
        let message=match &attempt{Ok(())=>"Signed binary installed; awaiting new managed updater heartbeat".to_owned(),Err(e)=>format!("Agent update failed: {e}")};
        let report=json!({"nonce":claim.nonce,"installed":installed,"message":message.chars().filter(|c|!c.is_control()).take(200).collect::<String>()});
        for delay in [0,2,5]{
            if delay>0{sleep(Duration::from_secs(delay)).await}
            match self.call::<Value,_>(Method::POST,&format!("/releases/{}/report",a.id),Some(&report)).await{
                Ok(_)=>break,Err(e)=>eprintln!("Agent release report: {e}")
            }
        }
        if installed{println!("Installed signed agent {}; previous binary saved. Next timer verifies version.",claim.manifest.version);}
        attempt
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn atomic_signed_install_and_rejection(){
        let d=tempfile::tempdir().unwrap();
        let path=d.path().join("isec-agent");std::fs::write(&path,b"old").unwrap();
        let payload=d.path().join("new");
        let mut bytes=vec![0;64];bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&(if std::env::consts::ARCH=="aarch64"{183u16}else{62u16}).to_le_bytes());
        bytes.extend_from_slice(format!("{}0.4.9\0",release::IDENTITY_PREFIX).as_bytes());std::fs::write(&payload,&bytes).unwrap();
        let key=d.path().join("key");release::keygen(&key).unwrap();
        let m=release::sign(&key.join("private.pkcs8"),&payload,"0.4.9",std::env::consts::ARCH,&d.path().join("published")).unwrap();
        assert!(install_signed(&path,&m,&m.public_key,b"tampered","0.4.8",Platform::Linux).is_err());
        assert_eq!(std::fs::read(&path).unwrap(),b"old");
        install_signed(&path,&m,&m.public_key,&bytes,"0.4.8",Platform::Linux).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(),bytes);
        assert_eq!(std::fs::read(d.path().join("isec-agent.previous")).unwrap(),b"old");
        assert!(install_signed(&path,&m,&m.public_key,&bytes,"0.4.9",Platform::Linux).is_err());
    }
}

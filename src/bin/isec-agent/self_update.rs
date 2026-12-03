use super::*;
use isec_update_center::release::{self,Assignment,Claim,Manifest};

const CONFIG:&str="/etc/isec-update/agent-updater.json";

fn require_root()->Result<(),Error>{
    if !cfg!(target_os="linux"){return Err("managed agent updater only supports Linux".into())}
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
    if Path::new(release::TRUST_PATH).exists(){release::pinned_key()?;}
    Agent::new(config)
}
pub(super) fn health()->Result<(),Error>{
    // Exercise the same config, TLS client construction and trust path as
    // managed-update, but never perform a network request or install anything.
    managed_agent(&std::env::current_exe()?)?; Ok(())
}
pub(super) async fn managed()->Result<(),Error>{
    let agent=managed_agent(Path::new(release::AGENT_PATH))?;
    if agent.approved().await?{agent.managed_release().await?;}
    Ok(())
}

/// The ordinary user process notices an atomic replacement, then lets its
/// existing Restart=on-failure user unit start the new binary. No root
/// access to the user's session, and no restart while a local patch is active.
pub(super) fn replaced()->bool{
    #[cfg(target_os="linux")]{
        let running=std::fs::metadata("/proc/self/exe");
        let installed=std::fs::metadata(release::AGENT_PATH);
        matches!((running,installed),(Ok(a),Ok(b)) if a.dev()!=b.dev()||a.ino()!=b.ino())
    }
    #[cfg(not(target_os="linux"))]{false}
}
fn write_executable(parent:&Path,path:&Path,bytes:&[u8])->Result<(),Error>{
    #[cfg(unix)]use std::os::unix::fs::PermissionsExt;
    let mut f=tempfile::NamedTempFile::new_in(parent)?;f.write_all(bytes)?;
    #[cfg(unix)]f.as_file().set_permissions(std::fs::Permissions::from_mode(0o755))?;
    f.as_file().sync_all()?;f.persist(path).map_err(|e|e.error)?;Ok(())
}
/// No execution of the downloaded file during installation. Verification is
/// mandatory immediately before the atomic replacement; keep a rollback copy.
fn install_signed(path:&Path,m:&Manifest,pin:&str,bytes:&[u8],current:&str)->Result<(),Error>{
    if !m.compatible(Platform::Linux,std::env::consts::ARCH,current){return Err("agent release incompatible or downgrade".into())}
    m.verify_binary(pin,bytes)?;
    let parent=path.parent().ok_or("agent parent unavailable")?;
    let old=release::read_bounded(path,release::MAX_BINARY)?;
    write_executable(parent,&path.with_file_name("isec-agent.previous"),&old)?;
    write_executable(parent,path,bytes)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}
impl Agent{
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
    async fn managed_release(&self)->Result<(),Error>{
        let pin=self.acquire_pin().await?;
        // A poll is a heartbeat from the actual executable, independent of
        // the employee desktop/session. It also confirms a previous install.
        let mut heartbeat=json!({"version":isec_update_center::AGENT_VERSION,"arch":std::env::consts::ARCH,"public_key":pin});
        if let Ok(reason)=std::env::var("ISEC_ROLLBACK_REASON"){heartbeat["rollback"]=json!(reason);}
        let pending:Option<Assignment>=self.call(Method::POST,"/releases/managed-poll",Some(&heartbeat)).await?;
        let Some(a)=pending else{return Ok(())};
        Uuid::parse_str(&a.id)?;
        a.manifest.verify(&pin)?;
        if !a.manifest.compatible(Platform::Linux,std::env::consts::ARCH,isec_update_center::AGENT_VERSION){return Err("agent release incompatible or downgrade".into())}
        let claim:Claim=self.call(Method::POST,&format!("/releases/{}/claim",a.id),Some(&json!({"sha256":a.manifest.sha256}))).await?;
        if claim.id!=a.id||claim.manifest!=a.manifest||!valid_text(&claim.nonce,128){return Err("invalid agent release lease".into())}
        let attempt:Result<(),Error>=async{
            let bytes=self.download_release(&claim,&pin).await?;
            release::trusted_path(Path::new(release::AGENT_PATH),true)?;
            install_signed(Path::new(release::AGENT_PATH),&claim.manifest,&pin,&bytes,isec_update_center::AGENT_VERSION)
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
        assert!(install_signed(&path,&m,&m.public_key,b"tampered","0.4.8").is_err());
        assert_eq!(std::fs::read(&path).unwrap(),b"old");
        install_signed(&path,&m,&m.public_key,&bytes,"0.4.8").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(),bytes);
        assert_eq!(std::fs::read(d.path().join("isec-agent.previous")).unwrap(),b"old");
        assert!(install_signed(&path,&m,&m.public_key,&bytes,"0.4.9").is_err());
    }
}

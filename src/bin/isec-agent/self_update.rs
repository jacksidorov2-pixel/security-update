use super::*;
use isec_update_center::release::{self,Assignment,Claim,Manifest};
use tokio::process::Command;
use std::process::Stdio;

async fn prompt(m:&Manifest,manual:bool)->Result<bool,Error>{
    let text=format!("ISEC: доступно обновление самого агента {} → {}.\n\nПодключитесь к корпоративному VPN или офисной сети. Обновление заменит только бинарник агента и перезапустит его; настройки сохраняются. Может потребоваться пароль администратора.",isec_update_center::AGENT_VERSION,m.version);
    if manual{
        println!("{text}");print!("Подключены и согласны обновить агент? [да/нет]: ");io::stdout().flush()?;
        let mut answer=String::new();io::stdin().read_line(&mut answer)?;
        Ok(matches!(answer.trim(),"да"|"Да"|"y"|"Y"|"yes"))
    }else{
        let out=Command::new("/usr/bin/zenity").args(["--question","--title=ISEC · Обновление агента","--no-markup","--width=550","--timeout=120","--ok-label=Подключён и обновить","--cancel-label=Напомнить через 4 часа","--text",&text]).stdin(Stdio::null()).kill_on_drop(true).output().await?;
        match out.status.code(){Some(0)=>Ok(true),Some(5)=>Ok(false),Some(1) if !String::from_utf8_lossy(&out.stderr).to_lowercase().contains("cannot open display")=>Ok(false),_=>Err("desktop prompt unavailable".into())}
    }
}
/// Privileged local installer: no server access, no tokens, no shell. The
/// pinned key is root-owned; verify the exact bytes again after elevation.
pub(super) fn apply(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    if !cfg!(target_os="linux"){return Err("agent release installer only supports Linux".into())}
    let id=std::process::Command::new("/usr/bin/id").arg("-u").output()?;
    if !id.status.success()||String::from_utf8_lossy(&id.stdout).trim()!="0"{return Err("system elevation required".into())}
    let raw=args.next().ok_or("missing signed manifest")?;let file=args.next().ok_or("missing staged agent")?;
    if raw.len()>8192||args.next().is_some(){return Err("invalid release installer arguments".into())}
    let m:Manifest=serde_json::from_str(&raw)?;let pin=release::pinned_key()?;
    if !m.compatible(Platform::Linux,std::env::consts::ARCH,isec_update_center::AGENT_VERSION){return Err("agent release incompatible or downgrade".into())}
    let file=Path::new(&file);
    if !std::fs::symlink_metadata(file)?.is_file(){return Err("staged binary must be a regular file".into())}
    let bytes=release::read_bounded(file,release::MAX_BINARY)?;
    m.verify_binary(&pin,&bytes)?;
    let path=Path::new(release::AGENT_PATH);release::trusted_path(path,true)?;
    let parent=path.parent().ok_or("agent parent unavailable")?;
    // Stage both files as root in the destination directory. Atomic rename
    // means the current executable is never truncated even while running.
    let old=release::read_bounded(path,release::MAX_BINARY)?;
    fn write_executable(parent:&Path,path:&Path,bytes:&[u8])->Result<(),Error>{
        #[cfg(unix)]use std::os::unix::fs::PermissionsExt;
        let mut f=tempfile::NamedTempFile::new_in(parent)?;f.write_all(bytes)?;
        #[cfg(unix)]f.as_file().set_permissions(std::fs::Permissions::from_mode(0o755))?;
        f.as_file().sync_all()?;f.persist(path).map_err(|e|e.error)?;Ok(())
    }
    write_executable(parent,&path.with_file_name("isec-agent.previous"),&old)?;
    write_executable(parent,path,&bytes)?;
    std::fs::File::open(parent)?.sync_all()?;
    println!("Installed signed agent {}, previous binary saved as isec-agent.previous",m.version);Ok(())
}
impl Agent{
    async fn download_release(&self,claim:&Claim,pin:&str)->Result<tempfile::NamedTempFile,Error>{
        let m=&claim.manifest;m.verify(pin)?;
        let mut r=self.client.get(format!("{}/releases/{}/binary",self.base,claim.id)).bearer_auth(&self.config.token).send().await?.error_for_status()?;
        if r.content_length().is_some_and(|n|n!=m.size){return Err("agent release download size mismatch".into())}
        let mut bytes=Vec::new();
        while let Some(chunk)=r.chunk().await?{
            if bytes.len() as u64+chunk.len() as u64>m.size{return Err("agent release too large".into())}
            bytes.extend_from_slice(&chunk);
        }
        m.verify_binary(pin,&bytes)?;
        let mut f=tempfile::NamedTempFile::new()?;f.write_all(&bytes)?;f.as_file().sync_all()?;Ok(f)
    }
    pub(super) async fn local_release(&self,manual:bool)->Result<bool,Error>{
        if !cfg!(target_os="linux"){return Ok(false)}
        if manual{
            if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("interactive terminal required".into())}
        }else if !native::desktop_available(){return Ok(false)}
        let pending:Option<Assignment>=self.call::<Option<Assignment>,Value>(Method::GET,"/releases/pending",None).await?;
        let Some(a)=pending else{if manual{println!("Одобренного обновления агента нет.");}return Ok(false)};
        if !manual&&a.next_reminder>now(){return Ok(false)}
        Uuid::parse_str(&a.id)?;
        let pin=release::pinned_key()?;
        a.manifest.verify(&pin)?;
        if !a.manifest.compatible(Platform::Linux,std::env::consts::ARCH,isec_update_center::AGENT_VERSION){return Err("agent release incompatible or downgrade".into())}
        if !prompt(&a.manifest,manual).await?{
            if a.next_reminder<=now(){let _:Value=self.call(Method::POST,&format!("/releases/{}/defer",a.id),Some(&json!({}))).await?;}
            return Ok(false)
        }
        let claim:Claim=self.call(Method::POST,&format!("/releases/{}/claim",a.id),Some(&json!({"sha256":a.manifest.sha256,"consent":true,"network_confirmed":true}))).await?;
        if claim.id!=a.id||claim.manifest!=a.manifest||!valid_text(&claim.nonce,128){return Err("invalid agent release lease".into())}
        let attempt:Result<(),Error>=async{
            let file=self.download_release(&claim,&pin).await?;
            release::trusted_path(Path::new(release::AGENT_PATH),true)?;
            let binary=if manual{"/usr/bin/sudo"}else{"/usr/bin/pkexec"};
            let mut cmd=Command::new(binary);
            cmd.arg(release::AGENT_PATH).arg("apply-agent-release").arg(serde_json::to_string(&claim.manifest)?).arg(file.path());
            if manual{cmd.stdin(Stdio::inherit());}else{cmd.stdin(Stdio::null());}
            let status=cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
            if !status.success(){return Err(format!("agent installer returned {}",status.code().unwrap_or(-1)).into())}
            Ok(())
        }.await;
        let installed=attempt.is_ok();
        let message=match &attempt{Ok(())=>"Signed binary installed; awaiting new agent inventory".to_owned(),Err(e)=>format!("Agent update failed: {e}")};
        let report=json!({"nonce":claim.nonce,"installed":installed,"message":message.chars().filter(|c|!c.is_control()).take(200).collect::<String>()});
        // Restart even if reporting was interrupted: the new inventory also
        // confirms the signed release's version.
        for delay in [0,2,5]{
            if delay>0{sleep(Duration::from_secs(delay)).await}
            match self.call::<Value,_>(Method::POST,&format!("/releases/{}/report",a.id),Some(&report)).await{
                Ok(_)=>break,Err(e)=>eprintln!("Agent release report: {e}")
            }
        }
        if installed{println!("Агент обновлён. Перезапуск…");}
        else if let Err(e)=attempt{eprintln!("{e}")}
        Ok(installed)
    }
}

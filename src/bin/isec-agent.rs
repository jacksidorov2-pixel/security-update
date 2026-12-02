//! The background process is read-only. Installation can only be initiated
//! locally in a terminal, by claiming a typed request_update job.
use isec_update_center::{AgentConfig,JobKind,Lease,JobResult,Outcome,inventory,valid_text,now,EnrollmentRequest,Platform,updater::{UpdaterBundle,MAX_BUNDLE_BYTES,decode_hex}};
use reqwest::{Client,Method};
use serde::{de::DeserializeOwned,Serialize};
use serde_json::{Value,json};
use std::{io::{self,Write,IsTerminal},path::{Path,PathBuf},time::Duration};
use tokio::time::sleep;
use url::Url;
use uuid::Uuid;
#[cfg(unix)]use std::os::unix::fs::MetadataExt;
type Error=Box<dyn std::error::Error+Send+Sync>;
enum PreparedUpdater{Local(PathBuf),Signed(tempfile::NamedTempFile)}
impl PreparedUpdater{fn path(&self)->&Path{match self{Self::Local(p)=>p,Self::Signed(f)=>f.path()}}}
struct Agent{config:AgentConfig,client:Client,base:String}
impl Agent {
    fn new(config:AgentConfig)->Result<Self,Error>{
        let u=Url::parse(&config.server)?;let loopback=matches!(u.host_str(),Some("localhost"|"127.0.0.1"|"[::1]"));
        if !(u.scheme()=="https"||config.allow_local_http&&u.scheme()=="http"&&loopback)||!u.username().is_empty()||u.password().is_some()||u.query().is_some()||u.fragment().is_some()||u.path()!="/"||u.host().is_none(){return Err("server must be an HTTPS origin (loopback HTTP only in explicit pilot mode)".into())}
        if Uuid::parse_str(&config.device_id).is_err()||!valid_text(&config.token,512)||config.token.len()<32||config.token.chars().any(char::is_whitespace){return Err("invalid device credentials".into())}
        if !(15..=300).contains(&config.interval_seconds)||!(60..=86400).contains(&config.inventory_interval_seconds){return Err("poll interval 15–300s; inventory 60–86400s".into())}
        if config.updater_public_key.as_ref().is_some_and(|k|decode_hex::<32>(k).is_none()){return Err("invalid pinned updater public key".into())}
        let mut builder=Client::builder().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(90)).redirect(reqwest::redirect::Policy::none());
        if let Some(path)=&config.ca_certificate{let pem=std::fs::read(path)?;builder=builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?)}
        let base=format!("{}/api/v1/agent/{}",config.server.trim_end_matches('/'),config.device_id);Ok(Self{config,client:builder.build()?,base})
    }
    async fn call<T:DeserializeOwned,B:Serialize+?Sized>(&self,method:Method,path:&str,body:Option<&B>)->Result<T,Error>{
        let mut r=self.client.request(method,format!("{}{}",self.base,path)).bearer_auth(&self.config.token);if let Some(b)=body{r=r.json(b)};let resp=r.send().await?;let status=resp.status();if !status.is_success(){return Err(format!("server returned HTTP {status}").into())}Ok(resp.json().await?)
    }
    async fn approved(&self)->Result<bool,Error>{
        let result:Value=self.call::<Value,Value>(Method::GET,"/status",None).await?;
        match result.get("approval").and_then(Value::as_str){Some("approved")=>Ok(true),Some("pending")=>Ok(false),_=>Err("invalid approval status".into())}
    }
    async fn send_inventory(&self)->Result<(),Error>{let snapshot=tokio::time::timeout(Duration::from_secs(600),inventory::collect()).await?;let count=snapshot.packages.len();let _:Value=self.call(Method::POST,"/inventory",Some(&snapshot)).await?;println!("Inventory sent: {count} installed records");Ok(())}
    async fn finish(&self,lease:&Lease,outcome:Outcome,code:Option<i32>,message:&str)->Result<(),Error>{let r=JobResult{nonce:lease.nonce.clone(),outcome,exit_code:code,message:message.into()};let path=format!("/jobs/{}/result",lease.id);let mut last=None;for delay in [0,2,5,10]{if delay>0{sleep(Duration::from_secs(delay)).await}let response:Result<Value,Error>=self.call(Method::POST,&path,Some(&r)).await;match response{Ok(_)=>return Ok(()),Err(e)=>last=Some(e)}}Err(last.unwrap_or_else(||"result delivery failed".into()))}
    async fn poll(&self)->Result<(),Error>{let job:Option<Lease>=self.call(Method::POST,"/poll",Some(&json!({}))).await?;if let Some(job)=job{if Uuid::parse_str(&job.id).is_err()||job.expires_at<now(){return Err("invalid or expired task lease".into())}match job.kind{JobKind::Scan=>match self.send_inventory().await{Ok(())=>self.finish(&job,Outcome::Scanned,None,"Inventory received by server").await?,Err(_)=>self.finish(&job,Outcome::Failed,None,"Inventory collection or delivery failed").await?},JobKind::RequestUpdate=>{println!("Обновление назначено. Для запуска сотрудником: isec-agent update --config <путь к конфигу>");self.finish(&job,Outcome::AwaitingUser,None,"Waiting for employee to launch local updater").await?}}}Ok(())}
    async fn pending(&self)->Result<Value,Error>{self.call::<Value,Value>(Method::GET,"/pending",None).await}
    async fn prepare_updater(&self,id:&str)->Result<PreparedUpdater,Error>{
        if let Some(path)=&self.config.updater_path{return Ok(PreparedUpdater::Local(trusted_updater(path)?))}
        let pinned=self.config.updater_public_key.as_deref().ok_or("no trusted updater signing key; configure it once with trust-updater")?;
        let mut response=self.client.get(format!("{}/jobs/{id}/updater",self.base)).bearer_auth(&self.config.token).send().await?;
        if !response.status().is_success(){return Err(format!("updater download failed (HTTP {})",response.status()).into())}
        if response.content_length().is_some_and(|n|n>MAX_BUNDLE_BYTES as u64){return Err("updater bundle too large".into())}
        let mut raw=Vec::new();
        while let Some(chunk)=response.chunk().await?{
            if chunk.len()>MAX_BUNDLE_BYTES.saturating_sub(raw.len()){return Err("updater bundle too large".into())}
            raw.extend_from_slice(&chunk);
        }
        let bundle:UpdaterBundle=serde_json::from_slice(&raw)?;
        bundle.verify(pinned)?;
        println!("Подпись скрипта подтверждена (SHA-256: {}).",bundle.sha256());
        let mut file=tempfile::Builder::new().prefix("isec-updater-").suffix(".sh").tempfile()?;
        file.write_all(bundle.script.as_bytes())?;file.as_file().sync_all()?;
        Ok(PreparedUpdater::Signed(file))
    }
    async fn local_update(&self)->Result<(),Error>{
        if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("local interactive terminal required".into())}
        let pending=self.pending().await?;let id=pending.get("jobs").and_then(Value::as_array).and_then(|a|a.first()).and_then(|j|j.get("id")).and_then(Value::as_str).ok_or("no update requests awaiting local user")?;Uuid::parse_str(id)?;
        println!("ISEC: назначено обновление. Сохраните работу. Подключитесь к корпоративному VPN или офисной сети. Сам скрипт запросит подтверждение режима и установки.");print!("Запустить локальный Центр обновления? [y/N]: ");io::stdout().flush()?;let mut answer=String::new();io::stdin().read_line(&mut answer)?;if !matches!(answer.trim(),"y"|"Y"|"да"|"Да"|"1"){println!("Установка не начата. Задание остаётся доступным.");return Ok(())}
        // Download and verify before claiming, so delivery failures leave the job awaiting user.
        let updater=self.prepare_updater(id).await?;
        // Claim only after local consent and signature verification (or trusted local file).
        let lease:Lease=self.call(Method::POST,&format!("/jobs/{id}/claim"),Some(&json!({}))).await?;if lease.id!=id||lease.kind!=JobKind::RequestUpdate{return Err("invalid update lease".into())}
        let result=tokio::process::Command::new("/bin/bash").arg(updater.path()).env("PATH","/usr/bin:/bin:/usr/sbin:/sbin").env_remove("BASH_ENV").env_remove("ENV").stdin(std::process::Stdio::inherit()).stdout(std::process::Stdio::inherit()).stderr(std::process::Stdio::inherit()).status().await;
        let code=result.ok().and_then(|s|s.code()).unwrap_or(-1);let (outcome,message)=match code{0=>(Outcome::Completed,"Updater completed; CVE remediation requires verification"),2|3=>(Outcome::Cancelled,"Local update cancelled or network declined"),4=>(Outcome::ManualReview,"Manual review or reboot required"),_=>(Outcome::Failed,"Local updater returned an error")};
        let inventory_result=self.send_inventory().await;if inventory_result.is_err(){eprintln!("Inventory could not be uploaded after update; result will still be reported")};self.finish(&lease,outcome,Some(code),message).await?;println!("Результат попытки передан в Центр обновлений (код {code}).");Ok(())
    }
}
#[cfg(unix)]fn trusted_updater(path:&str)->Result<PathBuf,Error>{let p=Path::new(path);if !p.is_absolute(){return Err("updater path must be absolute".into())}let canonical=p.canonicalize()?;if canonical!=p{return Err("updater path must be canonical, without symlinks".into())}let meta=std::fs::metadata(&canonical)?;if !meta.is_file()||meta.uid()!=0||meta.mode()&0o022!=0{return Err("updater must be root-owned and not group/world writable".into())}for dir in canonical.ancestors().skip(1){let m=std::fs::metadata(dir)?;if !m.is_dir()||m.uid()!=0||m.mode()&0o022!=0{return Err("updater directory is not trusted".into())}}Ok(canonical)}
#[cfg(not(unix))]fn trusted_updater(_: &str)->Result<PathBuf,Error>{Err("unsupported platform".into())}
fn read_config(path:&Path)->Result<AgentConfig,Error>{let metadata=std::fs::symlink_metadata(path)?;if !metadata.is_file(){return Err("config must be a regular file, not a symlink".into())}#[cfg(unix)]{if metadata.mode()&0o077!=0{return Err("config permissions must be 0600 or stricter".into())}}
    if metadata.len()>16384{return Err("config is too large".into())}Ok(serde_json::from_slice(&std::fs::read(path)?)?)}
fn private_parent(path:&Path)->Result<(),Error>{
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let m=std::fs::symlink_metadata(parent)?;
    #[cfg(unix)]if !m.is_dir()||m.mode()&0o077!=0{return Err("config directory must be private (chmod 700)".into())}
    Ok(())
}
fn write_pending(path:&Path,c:&AgentConfig)->Result<(),Error>{
    #[cfg(unix)]use std::os::unix::fs::OpenOptionsExt;
    let mut f=std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(&serde_json::to_vec_pretty(c)?)?;f.sync_all()?;Ok(())
}
async fn command_text(path:&str,args:&[&str])->Option<String>{
    let output=tokio::time::timeout(Duration::from_secs(5),tokio::process::Command::new(path).args(args).kill_on_drop(true).output()).await.ok()?.ok()?;
    if !output.status.success(){return None}let v=String::from_utf8_lossy(&output.stdout).trim().to_owned();if v.is_empty(){None}else{Some(v)}
}
async fn hardware_uuid(platform:Platform)->Option<String>{
    let raw=match platform{
        Platform::Linux=>std::fs::read_to_string("/sys/class/dmi/id/product_uuid").ok(),
        Platform::Macos=>{let output=command_text("/usr/sbin/ioreg",&["-rd1","-c","IOPlatformExpertDevice"]).await?;
            output.lines().find(|line|line.contains("\"IOPlatformUUID\"")).and_then(|line|line.split_once('=')).map(|(_,value)|value.trim().trim_matches('"').to_owned())}
    }?;let parsed=Uuid::parse_str(raw.trim()).ok()?;
    if parsed.is_nil(){None}else{Some(parsed.to_string())}
}
async fn enroll(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    let mut config=None;let mut server=None;let mut key_file=None;let mut updater=None;let mut ca=None;let mut local=false;
    while let Some(flag)=args.next(){match flag.as_str(){
        "--config"=>config=Some(PathBuf::from(args.next().ok_or("missing configuration path")?)),
        "--server"=>server=Some(args.next().ok_or("missing server URL")?),
        "--key-file"=>key_file=Some(PathBuf::from(args.next().ok_or("missing key file")?)),
        "--updater-path"=>updater=Some(args.next().ok_or("missing updater path")?),
        "--ca-certificate"=>ca=Some(args.next().ok_or("missing CA certificate path")?),
        "--allow-local-http"=>local=true,
        _=>return Err("unknown enrollment option".into())
    }}
    let path=config.ok_or("--config is required")?;let server=server.ok_or("--server is required")?;private_parent(&path)?;
    if std::fs::symlink_metadata(&path).is_ok(){return Err("configuration already exists; no registration needed".into())}
    let mut pending_name=path.as_os_str().to_os_string();pending_name.push(".pending");let pending=PathBuf::from(pending_name);
    let has_pending=std::fs::symlink_metadata(&pending).is_ok();
    let mut cfg=if has_pending{
        let c=read_config(&pending)?;
        if c.server!=server||c.allow_local_http!=local||c.updater_path!=updater||c.ca_certificate!=ca{return Err("retry with original enrollment options (pending registration already exists)".into())}c
    }else{
        AgentConfig{server,device_id:Uuid::new_v4().to_string(),token:format!("{}{}",Uuid::new_v4().simple(),Uuid::new_v4().simple()),interval_seconds:60,inventory_interval_seconds:3600,allow_local_http:local,updater_path:updater,ca_certificate:ca,updater_public_key:None}
    };
    let agent=Agent::new(cfg.clone())?;
    if !has_pending{write_pending(&pending,&cfg)?}
    let key=if let Some(file)=key_file{
        let m=std::fs::symlink_metadata(&file)?;if !m.is_file()||m.mode()&0o077!=0||m.len()>1024{return Err("enrollment key file must be regular, private (0600) and <=1024 bytes".into())}
        std::fs::read_to_string(file)?.trim().to_owned()
    }else{rpassword::prompt_password("Ключ регистрации: ")?.trim().to_owned()};
    if key.len()!=64||!key.bytes().all(|b|b.is_ascii_hexdigit()){return Err("invalid enrollment key".into())}
    let identity=inventory::identity().await;
    let username=command_text("/usr/bin/id",&["-un"]).await.filter(|s|valid_text(s,160));
    let payload=EnrollmentRequest{device_id:cfg.device_id.clone(),token:cfg.token.clone(),platform:identity.platform,hostname:identity.hostname,os_version:identity.os_version,arch:identity.arch,agent_version:identity.agent_version,username,hardware_uuid:hardware_uuid(identity.platform).await};
    let response=agent.client.post(format!("{}/api/v1/enroll",cfg.server.trim_end_matches('/'))).bearer_auth(key).json(&payload).send().await?;
    if !response.status().is_success(){return Err(format!("registration failed (HTTP {}); retry with same arguments or a valid key",response.status()).into())}
    let answer:Value=response.json().await?;let state=answer.get("approval").and_then(Value::as_str).ok_or("missing approval status")?;
    if answer.get("device_id").and_then(Value::as_str)!=Some(cfg.device_id.as_str())||!matches!(state,"approved"|"pending"){return Err("invalid enrollment response".into())}
    // Pin the signer during the initial authenticated enrollment. Never silently
    // replace an existing pin (including a retry after a lost response).
    if let Some(key)=answer.get("updater_public_key").and_then(Value::as_str){
        if decode_hex::<32>(key).is_none(){return Err("invalid server updater signing key".into())}
        if cfg.updater_public_key.as_ref().is_some_and(|old|!old.eq_ignore_ascii_case(key)){return Err("server updater key changed during enrollment".into())}
        cfg.updater_public_key=Some(key.to_lowercase());replace_config(&pending,&cfg)?;
    }
    std::fs::hard_link(&pending,&path)?;std::fs::remove_file(&pending)?;
    println!("Устройство зарегистрировано: {}",cfg.device_id);
    if state=="pending"{println!("Ожидает одобрения в портале. Запустите агент в фоновом режиме.")}else{println!("Устройство одобрено. Конфигурация сохранена.");if let Err(e)=agent.send_inventory().await{eprintln!("Первая инвентаризация не отправлена; повторится при запуске агента: {e}")}}
    Ok(())
}
fn replace_config(path:&Path,c:&AgentConfig)->Result<(),Error>{
    private_parent(path)?;
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut tmp=tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&serde_json::to_vec_pretty(c)?)?;tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e|e.error)?;Ok(())
}
fn trust_updater(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    if args.next().as_deref()!=Some("--config"){return Err("trust-updater requires --config PATH --key HEX".into())}
    let path=PathBuf::from(args.next().ok_or("missing config path")?);
    if args.next().as_deref()!=Some("--key"){return Err("trust-updater requires --key HEX".into())}
    let key=args.next().ok_or("missing public key")?.to_lowercase();
    if args.next().is_some()||decode_hex::<32>(&key).is_none(){return Err("expected 64 hex characters (Ed25519 public key)".into())}
    let mut cfg=read_config(&path)?;
    if cfg.updater_public_key.as_ref().is_some_and(|old|!old.eq_ignore_ascii_case(&key)){return Err("a different updater key is already pinned; manual security review required".into())}
    cfg.updater_public_key=Some(key);
    // Explicit operator action selects central delivery rather than local file.
    cfg.updater_path=None;
    replace_config(&path,&cfg)?;
    println!("Ключ подписи сохранён. Локальный файл обновления не требуется.");Ok(())
}
fn unprivileged()->Result<(),Error>{if !cfg!(any(target_os="linux",target_os="macos")){return Err("only Linux and macOS are supported".into())}let id=if Path::new("/usr/bin/id").is_file(){"/usr/bin/id"}else{"/bin/id"};let r=std::process::Command::new(id).arg("-u").output()?;if !r.status.success()||String::from_utf8_lossy(&r.stdout).trim()=="0"{return Err("do not start the agent as root; run under the employee or a dedicated unprivileged account".into())}Ok(())}
#[tokio::main]async fn main()->Result<(),Error>{
    let mut args=std::env::args().skip(1);let command=args.next().unwrap_or_else(||"help".into());if command=="help"||command=="--help"{println!("isec-agent enroll --server https://updates.example.internal --config /path/to/agent.json\nisec-agent run|once|pending|update --config /path/to/agent.json\nisec-agent trust-updater --config /path/to/agent.json --key <64-hex-public-key>\nThe background agent is read-only. update requires local consent.");return Ok(())}if command=="enroll"{unprivileged()?;return enroll(args).await}if command=="trust-updater"{unprivileged()?;return trust_updater(args)}if !matches!(command.as_str(),"run"|"once"|"pending"|"update"){return Err("unknown command".into())}if args.next().as_deref()!=Some("--config"){return Err("--config is required".into())}let p=PathBuf::from(args.next().ok_or("config path is required")?);if args.next().is_some(){return Err("unexpected arguments".into())}unprivileged()?;let agent=Agent::new(read_config(&p)?)?;
    match command.as_str(){"once"=>{if agent.approved().await?{agent.send_inventory().await?;agent.poll().await?}else{println!("Ожидает одобрения в портале.")}},"pending"=>println!("{}",serde_json::to_string_pretty(&agent.pending().await?)?),"update"=>agent.local_update().await?,"run"=>{let mut last=0i64;loop{match agent.approved().await{Ok(true)=>{},Ok(false)=>{println!("Ожидает одобрения в портале.");sleep(Duration::from_secs(agent.config.interval_seconds)).await;continue},Err(e)=>{eprintln!("Connection failed: {e}");sleep(Duration::from_secs(agent.config.interval_seconds)).await;continue}}let t=now();if t.saturating_sub(last)>=agent.config.inventory_interval_seconds as i64{match agent.send_inventory().await{Ok(())=>last=t,Err(e)=>eprintln!("Inventory failed: {e}")}}if let Err(e)=agent.poll().await{eprintln!("Polling failed: {e}")}sleep(Duration::from_secs(agent.config.interval_seconds)).await}},_=>unreachable!()}Ok(())
}
#[cfg(test)]mod tests{use super::*;fn config(server:&str)->AgentConfig{AgentConfig{server:server.into(),device_id:Uuid::new_v4().to_string(),token:"a".repeat(64),interval_seconds:60,inventory_interval_seconds:3600,allow_local_http:false,updater_path:None,ca_certificate:None,updater_public_key:None}}#[test]fn rejects_insecure_and_redirect_urls(){assert!(Agent::new(config("http://example.org")).is_err());assert!(Agent::new(config("https://example.org/other")).is_err());assert!(Agent::new(config("https://user@example.org")).is_err());assert!(Agent::new(config("https://example.org")).is_ok());let mut c=config("http://127.0.0.1:8080");c.allow_local_http=true;assert!(Agent::new(c).is_ok());}}

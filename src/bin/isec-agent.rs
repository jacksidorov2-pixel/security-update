//! Unprivileged inventory and native, locally consented APT updates.
use isec_update_center::{AgentConfig,JobKind,Lease,JobResult,Outcome,inventory,valid_text,now,EnrollmentRequest,Platform};
use reqwest::{Client,Method};
use serde::{de::DeserializeOwned,Serialize};
use serde_json::{Value,json};
use std::{io::{self,Write,IsTerminal},path::{Path,PathBuf},time::Duration};
use tokio::time::sleep;
use url::Url;
use uuid::Uuid;
#[cfg(unix)]use std::os::unix::fs::MetadataExt;
type Error=Box<dyn std::error::Error+Send+Sync>;
#[path="isec-agent/native.rs"] mod native;
#[path="isec-agent/macos_native.rs"] mod macos_native;
#[path="isec-agent/major_policy.rs"] mod major_policy;
#[path="isec-agent/homebrew_native.rs"] mod homebrew_native;
#[path="isec-agent/homebrew_cask_native.rs"] mod homebrew_cask_native;
#[path="isec-agent/rpm_native.rs"] mod rpm_native;
#[path="isec-agent/zypper_native.rs"] mod zypper_native;
#[path="isec-agent/flatpak_native.rs"] mod flatpak_native;
#[path="isec-agent/self_update.rs"] mod self_update;
#[cfg(target_os="linux")]#[path="isec-agent/headless_remove.rs"] mod headless_remove;
#[cfg(any(target_os="linux",target_os="macos"))]#[path="isec-agent/managed_remove.rs"] mod managed_remove;
#[derive(Clone)]
struct Agent{config:AgentConfig,client:Client,base:String,inventory_gate:std::sync::Arc<tokio::sync::Mutex<()>>,mac_lock:Option<PathBuf>,headless:bool}
impl Agent {
    fn new(config:AgentConfig)->Result<Self,Error>{
        let u=Url::parse(&config.server)?;let loopback=matches!(u.host_str(),Some("localhost"|"127.0.0.1"|"[::1]"));
        if !(u.scheme()=="https"||config.allow_local_http&&u.scheme()=="http"&&loopback)||!u.username().is_empty()||u.password().is_some()||u.query().is_some()||u.fragment().is_some()||u.path()!="/"||u.host().is_none(){return Err("server must be an HTTPS origin (loopback HTTP only in explicit pilot mode)".into())}
        if Uuid::parse_str(&config.device_id).is_err()||!valid_text(&config.token,512)||config.token.len()<32||config.token.chars().any(char::is_whitespace){return Err("invalid device credentials".into())}
        if !(15..=300).contains(&config.interval_seconds)||!(60..=86400).contains(&config.inventory_interval_seconds){return Err("poll interval 15–300s; inventory 60–86400s".into())}
        let mut builder=Client::builder().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(90)).redirect(reqwest::redirect::Policy::none());
        if let Some(path)=&config.ca_certificate{let pem=std::fs::read(path)?;builder=builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?)}
        let base=format!("{}/api/v1/agent/{}",config.server.trim_end_matches('/'),config.device_id);Ok(Self{config,client:builder.build()?,base,inventory_gate:Default::default(),mac_lock:None,headless:false})
    }
    async fn call<T:DeserializeOwned,B:Serialize+?Sized>(&self,method:Method,path:&str,body:Option<&B>)->Result<T,Error>{
        let mut r=self.client.request(method,format!("{}{}",self.base,path)).bearer_auth(&self.config.token);if let Some(b)=body{r=r.json(b)};let resp=r.send().await?;let status=resp.status();if !status.is_success(){return Err(format!("server returned HTTP {status}").into())}Ok(resp.json().await?)
    }
    async fn approved(&self)->Result<bool,Error>{
        let result:Value=self.call::<Value,Value>(Method::GET,"/status",None).await?;
        match result.get("approval").and_then(Value::as_str){Some("approved")=>Ok(true),Some("pending")=>Ok(false),_=>Err("invalid approval status".into())}
    }
    async fn process_inventory_lock(&self)->Result<Option<std::fs::File>,Error>{
        let Some(path)=self.mac_lock.clone()else{return Ok(None)};
        Ok(Some(tokio::task::spawn_blocking(move||lock_inventory_file(&path)).await??))
    }
    async fn post_snapshot(&self,snapshot:&isec_update_center::Inventory,initial:bool)->Result<(),Error>{
        if !isec_update_center::valid_inventory(snapshot){return Err("local inventory validation failed".into())}
        let count=snapshot.packages.len();
        let _:Value=self.call(Method::POST,"/inventory",Some(snapshot)).await?;
        println!("{}: {count} installed records",if initial{"Initial macOS inventory sent"}else{"Inventory sent"});
        Ok(())
    }
    async fn send_inventory(&self,ask:bool)->Result<(),Error>{
        let _guard=self.inventory_gate.lock().await;let _process=self.process_inventory_lock().await?;
        if cfg!(target_os="macos"){
            // Explicit false only: an older server may omit the field. Never
            // replace existing full inventory with a startup-only snapshot.
            let status:Value=self.call::<Value,Value>(Method::GET,"/status",None).await?;
            if status["approval"]=="approved"&&status["has_inventory"]==false{
                println!("Collecting initial macOS installed versions");
                let initial=tokio::time::timeout(Duration::from_secs(30),inventory::macos_initial()).await?;
                self.post_snapshot(&initial,true).await?;
            }
            println!("Collecting full macOS inventory (applications and Apple catalogue)");
        }
        let started=std::time::Instant::now();
        let mut snapshot=tokio::time::timeout(Duration::from_secs(600),self.collect_snapshot(self.config.macos_app_store_catalog)).await
            .map_err(|_|"Full inventory exceeded 600 seconds; no snapshot sent")?;
        if snapshot.platform==Platform::Macos{
            println!("macOS inventory collected in {}s: {} applications, {} installed records, {} catalogue rows",started.elapsed().as_secs(),snapshot.mac_apps.len(),snapshot.packages.len(),snapshot.available.len());
            for source in &snapshot.sources{if source.state=="unavailable"{
                eprintln!("macOS inventory source {}: {} ({})",source.source,source.state,source.detail);
            }}
        }
        if self.headless{
            // The marker is a mode/capability, not an inferred device role.
            // Never omit it or downgrade the local service to workstation mode.
            snapshot.sources.retain(|s|s.source!="agent_mode");
            if snapshot.sources.len()>=40{return Err("No room for mandatory headless mode observation".into())}
            snapshot.sources.push(isec_update_center::SourceStatus{source:"agent_mode".into(),state:"ok".into(),detail:"headless_inventory_only".into()});
        }
        self.post_snapshot(&snapshot,false).await?;
        if ask&&!self.headless {match self.ask_major_if_needed(&mut snapshot).await{Ok(true)=>self.post_snapshot(&snapshot,false).await?,Ok(false)=>{},Err(e)=>eprintln!("macOS compatibility question unavailable: {e}")}}
        Ok(())
    }
    async fn finish(&self,lease:&Lease,outcome:Outcome,code:Option<i32>,message:&str)->Result<(),Error>{let r=JobResult{nonce:lease.nonce.clone(),outcome,exit_code:code,message:message.into()};let path=format!("/jobs/{}/result",lease.id);let mut last=None;for delay in [0,2,5,10]{if delay>0{sleep(Duration::from_secs(delay)).await}let response:Result<Value,Error>=self.call(Method::POST,&path,Some(&r)).await;match response{Ok(_)=>return Ok(()),Err(e)=>last=Some(e)}}Err(last.unwrap_or_else(||"result delivery failed".into()))}
    async fn poll(&self,ask:bool)->Result<(),Error>{let job:Option<Lease>=self.call(Method::POST,"/poll",Some(&json!({}))).await?;if let Some(job)=job{if Uuid::parse_str(&job.id).is_err()||job.expires_at<now(){return Err("invalid or expired task lease".into())}match job.kind{JobKind::Scan=>match self.send_inventory(ask).await{Ok(())=>self.finish(&job,Outcome::Scanned,None,"Inventory received by server").await?,Err(e)=>{eprintln!("Scan inventory failed: {e}");self.finish(&job,Outcome::Failed,None,"Inventory collection or delivery failed; see local agent log").await?}},JobKind::RequestUpdate=>{println!("Устаревшее задание обновления не выполняется; назначьте точные версии через новый портал.");self.finish(&job,Outcome::AwaitingUser,None,"Legacy task ignored; use exact package assignments").await?}}}Ok(())}
}
// Cross-process lock for the Mac LaunchAgent and Terminal. Separate file
// handles are advisory-locked until the snapshot/install/report is complete.
fn lock_inventory_file(path:&Path)->Result<std::fs::File,Error>{
    use std::os::unix::fs::OpenOptionsExt;
    private_parent(path)?;
    if std::fs::symlink_metadata(path).is_ok_and(|m|!m.is_file()||m.mode()&0o077!=0){return Err("unsafe inventory lock file".into())}
    let file=std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path)?;
    if !file.metadata()?.is_file()||file.metadata()?.mode()&0o077!=0{return Err("unsafe inventory lock file".into())}
    file.lock()?;
    Ok(file)
}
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
    let mut config=None;let mut server=None;let mut key_file=None;let updater:Option<String>=None;let mut ca=None;let mut local=false;let mut defer_inventory=false;
    while let Some(flag)=args.next(){match flag.as_str(){
        "--config"=>config=Some(PathBuf::from(args.next().ok_or("missing configuration path")?)),
        "--server"=>server=Some(args.next().ok_or("missing server URL")?),
        "--key-file"=>key_file=Some(PathBuf::from(args.next().ok_or("missing key file")?)),
        "--updater-path"=>return Err("legacy updater removed; no shell file required".into()),
        "--ca-certificate"=>ca=Some(args.next().ok_or("missing CA certificate path")?),
        "--allow-local-http"=>local=true,
        "--defer-inventory"=>defer_inventory=true,
        _=>return Err("unknown enrollment option".into())
    }}
    let path=config.ok_or("--config is required")?;let server=server.ok_or("--server is required")?;private_parent(&path)?;
    if std::fs::symlink_metadata(&path).is_ok(){return Err("configuration already exists; no registration needed".into())}
    let mut pending_name=path.as_os_str().to_os_string();pending_name.push(".pending");let pending=PathBuf::from(pending_name);
    let has_pending=std::fs::symlink_metadata(&pending).is_ok();
    let cfg=if has_pending{
        let c=read_config(&pending)?;
        if c.server!=server||c.allow_local_http!=local||c.updater_path!=updater||c.ca_certificate!=ca{return Err("retry with original enrollment options (pending registration already exists)".into())}c
    }else{
        AgentConfig{server,device_id:Uuid::new_v4().to_string(),token:format!("{}{}",Uuid::new_v4().simple(),Uuid::new_v4().simple()),interval_seconds:60,inventory_interval_seconds:3600,allow_local_http:local,updater_path:updater,ca_certificate:ca,updater_public_key:None,macos_app_store_catalog:true}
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
    std::fs::hard_link(&pending,&path)?;std::fs::remove_file(&pending)?;
    println!("Устройство зарегистрировано: {}",cfg.device_id);
    if state=="pending"{println!("Ожидает одобрения в портале. Запустите агент в фоновом режиме.")}else{println!("Устройство одобрено. Конфигурация сохранена.");if !defer_inventory{if let Err(e)=agent.send_inventory(false).await{eprintln!("Первая инвентаризация не отправлена; повторится при запуске агента: {e}")}}}
    Ok(())
}
async fn rebind(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    let mut config=None;let mut server=None;let mut permit_file=None;let mut device_id=None;let mut ca=None;let mut local=false;let mut replace=None;let mut defer_inventory=false;
    while let Some(flag)=args.next(){match flag.as_str(){
        "--config"=>config=Some(PathBuf::from(args.next().ok_or("missing configuration path")?)),
        "--server"=>server=Some(args.next().ok_or("missing server URL")?),
        "--permit-file"=>permit_file=Some(PathBuf::from(args.next().ok_or("missing permit file")?)),
        "--device-id"=>device_id=Some(args.next().ok_or("missing device ID")?),
        "--ca-certificate"=>ca=Some(args.next().ok_or("missing CA certificate path")?),
        "--allow-local-http"=>local=true,
        "--replace-existing"=>replace=Some(args.next().ok_or("missing exact device ID confirmation")?),
        "--defer-inventory"=>defer_inventory=true,
        _=>return Err("unknown secure rebind option".into())
    }}
    let path=config.ok_or("--config is required")?;let server=server.ok_or("--server is required")?;
    let id=device_id.ok_or("--device-id is required")?;Uuid::parse_str(&id)?;private_parent(&path)?;
    let mut pending_name=path.as_os_str().to_os_string();pending_name.push(".rebind-pending");let pending=PathBuf::from(pending_name);
    let existing=std::fs::symlink_metadata(&path).is_ok();
    if existing&&replace.as_deref()!=Some(id.as_str()){return Err("existing configuration requires --replace-existing with the exact device ID".into())}
    if !existing&&replace.is_some(){return Err("--replace-existing was supplied but no configuration exists".into())}
    let has_pending=std::fs::symlink_metadata(&pending).is_ok();
    let cfg=if has_pending{
        let c=read_config(&pending)?;
        if c.server!=server||c.device_id!=id||c.allow_local_http!=local||c.ca_certificate!=ca{return Err("retry with the original secure rebind options (pending replacement exists)".into())}c
    }else{
        let mut c=if existing{let c=read_config(&path)?;if c.device_id!=id{return Err("existing configuration belongs to a different device ID".into())}c}else{
            AgentConfig{server:server.clone(),device_id:id.clone(),token:String::new(),interval_seconds:60,inventory_interval_seconds:3600,allow_local_http:local,updater_path:None,ca_certificate:ca.clone(),updater_public_key:None,macos_app_store_catalog:true}
        };
        if c.server.trim_end_matches('/')!=server.trim_end_matches('/')||c.allow_local_http!=local{return Err("existing configuration server does not match secure rebind options".into())}
        c.server=server;c.ca_certificate=ca;c.token=format!("{}{}",Uuid::new_v4().simple(),Uuid::new_v4().simple());
        write_pending(&pending,&c)?;c
    };
    let permit_path=permit_file.ok_or("--permit-file is required")?;let m=std::fs::symlink_metadata(&permit_path)?;
    if !m.is_file()||m.mode()&0o077!=0||m.len()>1024{return Err("rebind permit file must be regular, private (0600) and <=1024 bytes".into())}
    let permit=std::fs::read_to_string(permit_path)?.trim().to_owned();
    if permit.len()!=64||!permit.bytes().all(|b|b.is_ascii_hexdigit()){return Err("invalid secure rebind permit".into())}
    let agent=Agent::new(cfg.clone())?;let identity=inventory::identity().await;
    let username=command_text("/usr/bin/id",&["-un"]).await.filter(|s|valid_text(s,160));
    let payload=EnrollmentRequest{device_id:cfg.device_id.clone(),token:cfg.token.clone(),platform:identity.platform,hostname:identity.hostname,os_version:identity.os_version,arch:identity.arch,agent_version:identity.agent_version,username,hardware_uuid:hardware_uuid(identity.platform).await};
    let response=agent.client.post(format!("{}/api/v1/rebind",cfg.server.trim_end_matches('/'))).bearer_auth(permit).json(&payload).send().await?;
    if !response.status().is_success(){return Err(format!("secure rebind failed (HTTP {}); the pending replacement is retained for an exact retry",response.status()).into())}
    let answer:Value=response.json().await?;let state=answer.get("approval").and_then(Value::as_str).ok_or("missing approval status")?;
    if answer.get("device_id").and_then(Value::as_str)!=Some(cfg.device_id.as_str())||!matches!(state,"approved"|"pending"){return Err("invalid secure rebind response".into())}
    std::fs::rename(&pending,&path)?;
    println!("Безопасная повторная привязка завершена: {}",cfg.device_id);
    if state=="pending"{println!("Сохранён прежний статус ожидания одобрения.")}else if !defer_inventory{if let Err(e)=agent.send_inventory(false).await{eprintln!("Новый снимок не отправлен; повторится при запуске агента: {e}")}}
    Ok(())
}
fn unprivileged()->Result<(),Error>{if !cfg!(any(target_os="linux",target_os="macos")){return Err("only Linux and macOS are supported".into())}let id=if Path::new("/usr/bin/id").is_file(){"/usr/bin/id"}else{"/bin/id"};let r=std::process::Command::new(id).arg("-u").output()?;if !r.status.success()||String::from_utf8_lossy(&r.stdout).trim()=="0"{return Err("do not start the agent as root; run under the employee or a dedicated unprivileged account".into())}Ok(())}
// Old macOS installers mutated an array element in the LaunchAgent plist.
// Accept ONLY the known template placeholder duplicated next to the real
// employee config, and only for the unprivileged macOS background command.
// Do not accept arbitrary trailing arguments or weaken privileged commands.
fn config_arg(command:&str,mut args:impl Iterator<Item=String>,mac:bool)->Result<PathBuf,Error>{
    if args.next().as_deref()!=Some("--config"){return Err("--config is required".into())}
    let path=PathBuf::from(args.next().ok_or("config path is required")?);
    let Some(extra)=args.next()else{return Ok(path)};
    if mac&&command=="run"&&args.next().is_none(){
        let placeholder=Path::new("/Users/REPLACE_ME/.config/isec-update/agent.json");
        let extra=PathBuf::from(extra);
        let real=if path==placeholder{Some(extra.as_path())}else if extra==placeholder{Some(path.as_path())}else{None};
        if let Some(real)=real.filter(|p|p.is_absolute()&&*p!=placeholder&&p.ends_with(".config/isec-update/agent.json")){
            eprintln!("Legacy macOS LaunchAgent placeholder ignored; rerun the signed installer to repair the plist.");
            return Ok(real.to_owned())
        }
    }
    Err("unexpected arguments (expected exactly --config PATH)".into())
}
#[tokio::main]async fn main()->Result<(),Error>{
    let mut args=std::env::args().skip(1);let command=args.next().unwrap_or_else(||"help".into());if command=="--version"{
        // black_box keeps the exact independent identity in stripped/LTO
        // binaries; sign-agent-release validates it without execution.
        let identity=std::hint::black_box(concat!("\0ISEC-AGENT-IDENTITY-V1:",env!("ISEC_AGENT_VERSION"),"\0"));
        let v=identity.strip_prefix(isec_update_center::release::IDENTITY_PREFIX).and_then(|v|v.strip_suffix('\0')).ok_or("invalid embedded agent identity")?;
        println!("{v}");return Ok(())
    }if command=="inventory-json"{unprivileged()?;let store=match args.next().as_deref(){None=>true,Some("--no-store-catalog") if args.next().is_none()=>false,_=>return Err("unexpected arguments".into())};println!("{}",serde_json::to_string(&inventory::collect_with_store(store).await)?);return Ok(())}if command=="managed-health"{if args.next().is_some(){return Err("managed-health accepts no arguments".into())}return self_update::health()}if command=="managed-migrate"{if args.next().is_some(){return Err("managed-migrate accepts no arguments".into())}return self_update::migrate_legacy()}if command=="managed-update"{if args.next().is_some(){return Err("managed-update accepts no arguments".into())}return self_update::managed().await}if command=="enable-managed-removal"{
 let flag=args.next();let owner=args.next();
 if flag.as_deref()!=Some("--owner")||owner.is_none()||args.next().is_some(){return Err("enable-managed-removal --owner ACCOUNT".into())}
 #[cfg(any(target_os="linux",target_os="macos"))]{return managed_remove::provision(&owner.unwrap())}
 #[cfg(not(any(target_os="linux",target_os="macos")))]{return Err("Unsupported platform".into())}
 }if command=="remove-revoked"{
 let flag=args.next();let permit=args.next();
 if flag.as_deref()!=Some("--permit-file")||permit.is_none()||args.next().is_some(){return Err("remove-revoked --permit-file /private/permit".into())}
 #[cfg(any(target_os="linux",target_os="macos"))]{return managed_remove::remove_revoked(Path::new(&permit.unwrap())).await}
 #[cfg(not(any(target_os="linux",target_os="macos")))]{return Err("Unsupported platform".into())}
 }if matches!(command.as_str(),"managed-removal-worker"|"resume-managed-removal"){
 if args.next().is_some(){return Err("No arguments accepted".into())}
 #[cfg(any(target_os="linux",target_os="macos"))]{return managed_remove::run(command=="resume-managed-removal").await}
 #[cfg(not(any(target_os="linux",target_os="macos")))]{return Err("Unsupported platform".into())}
 }if command=="remove-headless"{if args.next().is_some(){return Err("remove-headless accepts no arguments".into())}#[cfg(target_os="linux")]{return headless_remove::run().await}#[cfg(not(target_os="linux"))]{return Err("Headless removal requires Linux".into())}}if command=="help"||command=="--help"{println!("isec-agent enroll --server https://updates.example.internal --config /path/to/agent.json\nisec-agent rebind --server https://updates.example.internal --device-id UUID --config /path/to/agent.json --permit-file /private/permit\nisec-agent run|once|pending|update|refresh|macos-policy --config /path/to/agent.json\nisec-agent run-headless|once-headless --config /path/to/agent.json (Linux inventory and scan only)\nisec-agent server-plans --config /path/to/agent.json (Linux server review only)\ninventory-json [--no-store-catalog]\nmanaged-update (root system service only)\nremove-headless (Linux root TTY, explicit console permit)\nenable-managed-removal --owner ACCOUNT (local root provisioning)\nmanaged-removal-worker (dedicated system worker only)\nplan-native-zypper --stdin-plan (local root, dry-run only)\nAPT/Snap/RPM/Flatpak/Apple softwareupdate installation requires explicit local consent and native authentication.");return Ok(())}if command=="apply-native-apple"{return macos_native::apply(args).await}if command=="apply-native-apt"{return native::apply_native(args).await}if command=="plan-native-rpm"{return native::plan_rpm(args).await}if command=="plan-native-zypper"{return native::plan_zypper(args).await}if command=="plan-native-flatpak"{return native::plan_flatpak(args).await}if command=="enroll"{unprivileged()?;return enroll(args).await}if command=="rebind"{unprivileged()?;return rebind(args).await}if !matches!(command.as_str(),"run"|"once"|"pending"|"update"|"refresh"|"macos-policy"|"run-headless"|"once-headless"|"server-plans"){return Err("unknown command".into())}
    let headless=matches!(command.as_str(),"run-headless"|"once-headless"|"server-plans");
    if headless&&!cfg!(target_os="linux"){return Err("headless service is Linux only".into())}
    let p=config_arg(&command,args,cfg!(target_os="macos"))?;unprivileged()?;
    // The dedicated installation never runs the workstation flow, even if an
    // administrator accidentally invokes the ordinary command with its config.
    if !headless&&p.canonicalize().is_ok_and(|v|v==Path::new("/var/lib/isec-agent-headless/.config/isec-update/agent.json")){
        return Err("use run-headless or once-headless for the dedicated service".into())
    }
    let mut agent=Agent::new(read_config(&p)?)?;agent.headless=headless;
    if command=="server-plans"{
        // Review only. No shell, sudo, package manager or lease/claim path.
        let review:Value=agent.call::<Value,Value>(Method::GET,"/server-plans/pending",None).await?;
        if review.is_null(){println!("Нет действующего серверного плана для проверки.");}
        else{
            if review["status"]!="awaiting_review"||review["execution_enabled"]!=false{return Err("Unexpected server review response; installation disabled".into())}
            println!("Серверный план (только просмотр, установка не разрешена):");
            println!("{}",serde_json::to_string_pretty(&review)?);
        }
        return Ok(())
    }
    if cfg!(target_os="macos")||headless{let parent=p.parent().filter(|x|!x.as_os_str().is_empty()).unwrap_or(Path::new("."));agent.mac_lock=Some(parent.join("inventory.lock"));}
    match command.as_str(){"once"|"once-headless"=>{if agent.approved().await?{agent.send_inventory(false).await?;agent.poll(false).await?}else{println!("Ожидает одобрения в портале.")}},"pending"=>println!("{}",serde_json::to_string_pretty(&agent.patch_pending().await?)?),"update"=>agent.local_patch(true,&p).await?,"refresh"=>agent.refresh_indexes().await?,"macos-policy"=>agent.change_major_policy().await?,"run"|"run-headless"=>{
        println!("Background agent started (version {})",env!("ISEC_AGENT_VERSION"));
        if headless{println!("Linux headless inventory-only service");}
        let installed=self_update::installed_path();
        let identity=installed.as_deref().and_then(self_update::executable_identity);
        let worker=agent.clone();
        // Inventory/scan requests can take minutes on slow connections. They
        // must never delay receipt or presentation of an approved patch plan.
        tokio::spawn(async move{
            let mut last=0i64;
            let mut last_bundle_stamp:Option<u64>=None;
            loop{
                match worker.approved().await{
                    Ok(true)=>{
                        if let Err(e)=worker.poll(!worker.headless).await{eprintln!("Polling failed: {e}")}
                        let t=now();
                        let stamp=if cfg!(target_os="macos"){tokio::task::spawn_blocking(inventory::macos_apps::bundle_change_stamp).await.ok().flatten()}else{None};
                        let changed=stamp.is_some()&&stamp!=last_bundle_stamp;
                        if changed||t.saturating_sub(last)>=worker.config.inventory_interval_seconds as i64{
                            match worker.send_inventory(!worker.headless).await{
                                Ok(())=>{last=t;last_bundle_stamp=stamp;},
                                Err(e)=>eprintln!("Inventory failed: {e}")
                            }
                        }
                    },
                    Ok(false)=>{},
                    Err(e)=>eprintln!("Inventory status check failed: {e}"),
                }
                sleep(Duration::from_secs(worker.config.interval_seconds)).await;
            }
        });
        loop{
            if installed.as_deref().is_some_and(|p|self_update::replaced(p,identity)){println!("Agent binary replaced; restarting {}",if headless{"system service"}else{"user service"});std::process::exit(75)}
            if !headless{
                match agent.approved().await{
                    Ok(true)=>{if let Err(e)=agent.local_patch(false,&p).await{eprintln!("Native patch interaction failed: {e}")}},
                    Ok(false)=>println!("Ожидает одобрения в портале."),Err(e)=>eprintln!("Connection failed: {e}")
                }
            }
            sleep(Duration::from_secs(agent.config.interval_seconds)).await;
        }
    },_=>unreachable!()}Ok(())
}
#[cfg(test)]mod tests{use super::*;
#[test]fn mac_launchagent_legacy_argument_compatibility(){
    let real="/Users/Test User/.config/isec-update/agent.json";
    let old="/Users/REPLACE_ME/.config/isec-update/agent.json";
    let parse=|command:&str,tail:&[&str],mac|config_arg(command,tail.iter().map(|s|s.to_string()),mac);
    assert_eq!(parse("run",&["--config",real],true).unwrap(),PathBuf::from(real));
    for args in [["--config",real,old],["--config",old,real]]{
        assert_eq!(parse("run",&args,true).unwrap(),PathBuf::from(real));
        assert!(parse("run",&args,false).is_err());
        assert!(parse("once",&args,true).is_err());
    }
    for args in [vec!["--config",real,"--other"],vec!["--config",real,real],vec!["--config",old,old],vec!["--config",old,"/tmp/agent.json"],vec!["--config",real,old,"--other"]]{assert!(parse("run",&args,true).is_err())}
}

#[test]fn inventory_file_serializes_processes(){
    let d=tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
    let path=d.path().join("inventory.lock");let lock=lock_inventory_file(&path).unwrap();
    let other=std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    assert!(matches!(other.try_lock(),Err(std::fs::TryLockError::WouldBlock)));
    drop(lock);assert!(other.try_lock().is_ok());
}
fn config(server:&str)->AgentConfig{AgentConfig{server:server.into(),device_id:Uuid::new_v4().to_string(),token:"a".repeat(64),interval_seconds:60,inventory_interval_seconds:3600,allow_local_http:false,updater_path:None,ca_certificate:None,updater_public_key:None,macos_app_store_catalog:true}}#[test]fn rejects_insecure_and_redirect_urls(){assert!(Agent::new(config("http://example.org")).is_err());assert!(Agent::new(config("https://example.org/other")).is_err());assert!(Agent::new(config("https://user@example.org")).is_err());assert!(Agent::new(config("https://example.org")).is_ok());let mut c=config("http://127.0.0.1:8080");c.allow_local_http=true;assert!(Agent::new(c).is_ok());}}

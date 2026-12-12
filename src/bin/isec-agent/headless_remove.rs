//! Fixed-path headless deinstallation, invoked only by the local root operator.
//! No remote shell, recursive deletion, userdel, or package manager invocation.
use super::*;
use isec_update_center::release;
use std::{fs,process::Command};
use std::os::unix::fs::{MetadataExt,PermissionsExt};
const ROOT:&str="/etc/isec-update";
const CFG:&str="/etc/isec-update/agent-updater.json";
const LOCK:&str="/etc/isec-update/install.lock";
const MARKER:&str="/etc/isec-update/headless-mode";
const STATE:&str="/etc/isec-update/headless-removal-state.json";
const HELPER:&str="/etc/isec-update/headless-removal-helper";
const HOME:&str="/var/lib/isec-agent-headless";
const USER:&str="isec-agent-headless";
const USER_CFG:&str="/var/lib/isec-agent-headless/.config/isec-update/agent.json";
const UNITS:[(&str,&str);3]=[
    ("isec-agent-updater.timer",include_str!("../../../deploy/isec-agent-updater.timer")),
    ("isec-agent-updater.service",include_str!("../../../deploy/isec-agent-updater.service")),
    ("isec-agent-headless.service",include_str!("../../../deploy/isec-agent-headless.service")),
];
const BINARIES:[&str;7]=[
    "/usr/local/bin/isec-agent","/usr/local/bin/isec-agent.payload",
    "/usr/local/bin/isec-agent.previous","/usr/local/bin/isec-agent.known-good",
    "/usr/local/bin/isec-agent-supervisor","/usr/local/bin/isec-agent.new",
    "/usr/local/bin/isec-agent.payload.new",
];
#[derive(serde::Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RemovalState{device_id:String,job:String,receipt:String,claimed:bool,confirmed:bool}
fn exists(p:&str)->Result<bool,Error>{
    match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}
}
fn protected_optional(p:&str)->Result<bool,Error>{
    if !exists(p)?{return Ok(false)}
    release::trusted_path(Path::new(p),true)?;Ok(true)
}
fn delete(p:&str)->Result<(),Error>{
    if protected_optional(p)?{fs::remove_file(p)?;}Ok(())
}
fn save(s:&RemovalState)->Result<(),Error>{
    protected_optional(STATE)?;
    let mut f=tempfile::NamedTempFile::new_in(ROOT)?;
    f.as_file().set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(&serde_json::to_vec(s)?)?;f.as_file().sync_all()?;
    f.persist(STATE).map_err(|e|e.error)?;fs::File::open(ROOT)?.sync_all()?;Ok(())
}
fn cmd(p:&str,args:&[&str])->Result<String,Error>{
    let out=Command::new("/usr/bin/timeout").args(["-k","5s","90s",p]).args(args)
        .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").output()?;
    if !out.status.success(){return Err(format!("Local operation failed: {p} ({})",out.status).into())}
    Ok(String::from_utf8(out.stdout)?)
}
fn system(args:&[&str])->Result<String,Error>{cmd("/usr/bin/systemctl",args)}
fn show(unit:&str,properties:&[&str])->Result<String,Error>{
    let mut args=vec!["show","--all",unit];for property in properties{args.push("-p");args.push(property);}
    let out=Command::new("/usr/bin/timeout").args(["-k","5s","30s","/usr/bin/systemctl"]).args(args)
        .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").output()?;
    let text=String::from_utf8(out.stdout)?;
    if !out.status.success()&&!text.lines().any(|l|l=="LoadState=not-found"){return Err("systemctl show failed".into())}
    Ok(text)
}
fn trusted_config()->Result<AgentConfig,Error>{
    release::trusted_path(Path::new(CFG),true)?;
    let config=read_config(Path::new(CFG))?;
    if config.allow_local_http{return Err("Removal requires HTTPS".into())}
    if let Some(ca)=&config.ca_certificate{release::trusted_path(Path::new(ca),true)?;}
    Ok(config)
}
fn unit_path(name:&str)->String{format!("/etc/systemd/system/{name}")}
fn verify_units(initial:bool)->Result<(),Error>{
    release::trusted_path(Path::new("/etc/systemd/system"),false)?;
    for (unit,template) in UNITS{
        let path=unit_path(unit);
        let present=protected_optional(&path)?;
        if initial&&!present{return Err(format!("Missing required unit {unit}").into())}
        if present&&String::from_utf8(release::read_bounded(Path::new(&path),65536)?)?.trim_end()!=template.trim_end(){
            return Err(format!("Customized unit {unit}; manual removal required").into())
        }
        let props=show(unit,&["FragmentPath","DropInPaths","LoadState"])?;
        let fragment=props.lines().find_map(|l|l.strip_prefix("FragmentPath=")).ok_or("Missing FragmentPath")?;
        let dropins=props.lines().find_map(|l|l.strip_prefix("DropInPaths=")).ok_or("Missing DropInPaths")?;
        if !dropins.is_empty()||(!fragment.is_empty()&&fragment!=path){return Err(format!("Unexpected systemd fragment/drop-ins for {unit}").into())}
        if present&&fragment!=path{return Err(format!("Unit {unit} not loaded from expected path").into())}
        if !present&&!fragment.is_empty(){return Err(format!("Stale systemd unit {unit}; reload manually").into())}
    }
    Ok(())
}
fn verify_account()->Result<(),Error>{
    let row=cmd("/usr/bin/getent",&["passwd",USER])?;
    let f:Vec<_>=row.trim_end().split(':').collect();
    if f.len()!=7||f[0]!=USER||!f[2].parse::<u32>().is_ok_and(|u|u>0&&u<1000)||f[5]!=HOME||!matches!(f[6],"/usr/sbin/nologin"|"/sbin/nologin"){return Err("Dedicated account attributes changed".into())}
    if cmd("/usr/bin/id",&["-gn",USER])?.trim()!=USER||cmd("/usr/bin/id",&["-G",USER])?.trim()!=f[3]{return Err("Dedicated account has unexpected groups".into())}
    let uid:u32=f[2].parse()?;let gid:u32=f[3].parse()?;
    release::trusted_path(Path::new("/var/lib"),false)?;
    for p in [HOME,"/var/lib/isec-agent-headless/.config","/var/lib/isec-agent-headless/.config/isec-update"]{
        let m=fs::symlink_metadata(p)?;
        let forbidden=if p=="/var/lib/isec-agent-headless/.config"{0o022}else{0o077};
        if !m.is_dir()||m.uid()!=uid||m.gid()!=gid||m.mode()&forbidden!=0{return Err("Unexpected dedicated agent directory; manual removal required".into())}
    }
    Ok(())
}
fn stop_and_remove()->Result<(),Error>{
    system(&["daemon-reload"])?;verify_units(false)?;verify_account()?;
    // Only installed fixed units are touched. The timer is stopped before the
    // updater, then the inventory service. The installer lock prevents swaps.
    for (unit,_) in UNITS{
        if exists(&unit_path(unit))?{
            system(&["stop",unit])?;
            if unit!="isec-agent-updater.service"{system(&["disable",unit])?;}
            let props=show(unit,&["ActiveState","MainPID","ControlPID"])?;
            if !props.lines().any(|l|l=="ActiveState=inactive")||(unit.ends_with(".service")&&(!props.lines().any(|l|l=="MainPID=0")||!props.lines().any(|l|l=="ControlPID=0"))){return Err(format!("{unit} did not stop").into())}
        }
    }
    // No recursive removal or privileged traversal of a user directory.
    // Preserve the isolated service account, home and non-agent data.
    cmd("/usr/sbin/runuser",&["-u",USER,"--","/usr/bin/rm","-f","--",USER_CFG,"/var/lib/isec-agent-headless/.config/isec-update/inventory.lock"])?;
    if exists(USER_CFG)?{return Err("Agent user config still present".into())}
    for (unit,_) in UNITS{delete(&unit_path(unit))?;}
    system(&["daemon-reload"])?;
    for (unit,_) in UNITS{
        let props=show(unit,&["LoadState","ActiveState"])?;
        if !props.lines().any(|l|l=="LoadState=not-found")||!props.lines().any(|l|l=="ActiveState=inactive"){return Err(format!("{unit} still loaded").into())}
    }
    for p in BINARIES{delete(p)?;}
    for p in BINARIES{if exists(p)?{return Err("Agent executable still present".into())}}
    fs::File::open("/usr/local/bin")?.sync_all()?;fs::File::open("/etc/systemd/system")?.sync_all()?;
    Ok(())
}
fn confirm(id:&str)->Result<(),Error>{
    if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Local interactive administrator TTY required".into())}
    let expected=format!("REMOVE {id}");
    println!("Будут остановлены и удалены только системные компоненты headless-агента. Данные сервера и служебная учётная запись сохраняются.\nДля подтверждения введите: {expected}");
    io::stdout().flush()?;let mut line=String::new();io::stdin().read_line(&mut line)?;
    if line.trim()!=expected{return Err("Removal not confirmed".into())}
    Ok(())
}
pub(super) async fn run()->Result<(),Error>{
    if cmd("/usr/bin/id",&["-u"])?.trim()!="0"{return Err("Root administrator required".into())}
    if exists("/etc/isec-update/removal-worker")?{return Err("Dedicated managed removal worker provisioned; use its console removal workflow".into())}
    let exe=std::env::current_exe()?;
    if ![release::AGENT_PATH,"/usr/local/bin/isec-agent.payload",HELPER].iter().any(|p|exe==Path::new(p)){return Err("Run the installed signed agent or recovery helper only".into())}
    release::trusted_path(&exe,true)?;release::trusted_path(Path::new(ROOT),false)?;
    release::trusted_path(Path::new(MARKER),true)?;
    if release::read_bounded(Path::new(MARKER),16)?!=b"v1\n"{return Err("Not a supported headless installation".into())}
    release::trusted_path(Path::new(LOCK),true)?;
    let lock=fs::OpenOptions::new().read(true).write(true).open(LOCK)?;
    lock.try_lock()?;
    let mut state:RemovalState=if protected_optional(STATE)?{
        if exe!=Path::new(HELPER){return Err("Removal already started; run sudo /etc/isec-update/headless-removal-helper remove-headless".into())}
        if fs::symlink_metadata(STATE)?.mode()&0o077!=0{return Err("Recovery state must be private".into())}
        serde_json::from_slice(&release::read_bounded(Path::new(STATE),4096)?)?
    }else{
        if exe==Path::new(HELPER)||protected_optional(HELPER)?{return Err("Unexpected recovery helper; manual review required".into())}
        verify_units(true)?;verify_account()?;
        for p in BINARIES{protected_optional(p)?;}
        release::trusted_path(Path::new(CFG),true)?;release::pinned_key()?;
        let config=trusted_config()?;
        let a=Agent::new(config)?;
        let pending:Value=a.call::<Value,Value>(Method::GET,"/headless-removal/pending",None).await?;
        if pending["kind"]!="remove_headless_local_v1"{return Err("No valid removal permit; create it in the console first".into())}
        let job=pending["id"].as_str().ok_or("Missing permit ID")?.to_owned();Uuid::parse_str(&job)?;
        confirm(&a.config.device_id)?;
        // Independent copy survives deletion of the main executable. A local
        // retry can send the same scoped receipt even after token revocation.
        let mut f=tempfile::NamedTempFile::new_in(ROOT)?;
        f.as_file().set_permissions(fs::Permissions::from_mode(0o700))?;
        f.write_all(&release::read_bounded(&exe,release::MAX_BINARY)?)?;f.as_file().sync_all()?;
        f.persist_noclobber(HELPER).map_err(|e|e.error)?;fs::File::open(ROOT)?.sync_all()?;
        let state=RemovalState{device_id:a.config.device_id.clone(),job,receipt:format!("{}{}",Uuid::new_v4().simple(),Uuid::new_v4().simple()),claimed:false,confirmed:false};
        save(&state)?;state
    };
    Uuid::parse_str(&state.device_id)?;Uuid::parse_str(&state.job)?;
    if state.receipt.len()!=64||!state.receipt.bytes().all(|v|v.is_ascii_hexdigit()&&!v.is_ascii_uppercase())||state.confirmed&&!state.claimed{return Err("Invalid recovery state".into())}
    if exe==Path::new(HELPER){confirm(&state.device_id)?;}
    if !state.confirmed{
        release::trusted_path(Path::new(CFG),true)?;
        let config=trusted_config()?;
        if config.device_id!=state.device_id{return Err("Unexpected recovery configuration".into())}
        let a=Agent::new(config)?;
        if !state.claimed{
            let response:Value=a.call(Method::POST,&format!("/headless-removal/{}/claim",state.job),Some(&json!({"receipt":state.receipt}))).await?;
            if response["id"]!=state.job||response["claimed"]!=true{return Err("Permit claim not confirmed".into())}
            state.claimed=true;save(&state)?;
        }
        println!("Локальное удаление. При ошибке повторите через sudo {HELPER} remove-headless.");
        stop_and_remove()?;
        let response:Value=a.call(Method::POST,&format!("/headless-removal/{}/report",state.job),Some(&json!({"receipt":state.receipt,"core_removed":true}))).await?;
        if response["status"]!="core_removed"||response["ok"]!=true{return Err("Removal report not acknowledged".into())}
        state.confirmed=true;save(&state)?;
    }
    delete(CFG)?;
    delete(STATE)?;
    delete(HELPER)?;
    fs::File::open(ROOT)?.sync_all()?;
    println!("Системные компоненты агента удалены, отчёт принят, токен регистрации отозван. Учётная запись, каталог и закреплённый публичный ключ сохранены для повторной установки.");
    Ok(())
}

//! Dedicated, opt-in system worker. Root provisioning is local; the only
//! remotely selectable action is removal of this exact enrolled installation.
use super::*;
use isec_update_center::release;
use serde::{Deserialize,Serialize};
use std::{fs,process::{Command,Output}};
use std::os::unix::fs::{MetadataExt,PermissionsExt};

#[cfg(target_os="linux")] const ROOT:&str="/etc/isec-update";
#[cfg(target_os="macos")] const ROOT:&str="/Library/Application Support/ISEC Update";
#[cfg(target_os="linux")] const WORKER:&str="/etc/isec-update/removal-worker";
#[cfg(target_os="macos")] const WORKER:&str="/Library/Application Support/ISEC Update/removal-worker";
#[cfg(target_os="linux")] const SERVICE:&str="/etc/systemd/system/isec-agent-removal.service";
#[cfg(target_os="macos")] const SERVICE:&str="/Library/LaunchDaemons/ru.isec.update.removal.plist";
#[cfg(target_os="linux")] const SERVICE_TEXT:&str=include_str!("../../../deploy/isec-agent-removal.service");
#[cfg(target_os="macos")] const SERVICE_TEXT:&str=include_str!("../../../deploy/ru.isec.update.removal.plist");
#[cfg(target_os="linux")] const TIMER:&str="/etc/systemd/system/isec-agent-removal.timer";
#[cfg(target_os="linux")] const TIMER_TEXT:&str=include_str!("../../../deploy/isec-agent-removal.timer");
const USER_UNIT:&str=include_str!("../../../deploy/isec-agent.service");
const UPDATER:&str=include_str!("../../../deploy/isec-agent-updater.service");
const UPDATER_TIMER:&str=include_str!("../../../deploy/isec-agent-updater.timer");
const MAC_DAEMON:&str=include_str!("../../../deploy/ru.isec.update.updater.plist");
const LINUX_FILES:&[&str]=&["/usr/local/bin/isec-agent","/usr/local/bin/isec-agent.payload","/usr/local/bin/isec-agent.previous","/usr/local/bin/isec-agent.known-good","/usr/local/bin/isec-agent-supervisor","/usr/local/bin/isec-agent.new","/usr/local/bin/isec-agent.payload.new"];
const MAC_FILES:&[&str]=&["/Library/PrivilegedHelperTools/ru.isec.update.agent","/Library/PrivilegedHelperTools/ru.isec.update.agent.previous","/Library/Application Support/ISEC Update/isec-agent.known-good","/Library/Application Support/ISEC Update/isec-macos-supervisor.sh"];
#[derive(Clone,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Owner{user:String,uid:u32,home:String,layout:String,device_id:String}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct State{owner:Owner,job:String,receipt:String,phase:String,report_config:AgentConfig,#[serde(default,skip_serializing_if="Option::is_none")]revoked_permit:Option<String>}
fn path(name:&str)->PathBuf{Path::new(ROOT).join(name)}
fn exists(p:&Path)->Result<bool,Error>{match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}}
fn protected(p:&Path)->Result<bool,Error>{if !exists(p)?{return Ok(false)}release::trusted_path(p,true)?;Ok(true)}
fn delete(p:&Path)->Result<(),Error>{if protected(p)?{fs::remove_file(p)?;fs::File::open(p.parent().ok_or("No parent")?)?.sync_all()?;}Ok(())}
fn write(p:&Path,bytes:&[u8],mode:u32)->Result<(),Error>{
 let parent=p.parent().ok_or("No parent")?;release::trusted_path(parent,false)?;protected(p)?;
 let mut f=tempfile::NamedTempFile::new_in(parent)?;f.as_file().set_permissions(fs::Permissions::from_mode(mode))?;f.write_all(bytes)?;f.as_file().sync_all()?;
 f.persist(p).map_err(|e|e.error)?;fs::File::open(parent)?.sync_all()?;Ok(())
}
fn private_json<T:DeserializeOwned>(p:&Path)->Result<T,Error>{
 release::trusted_path(p,true)?;if fs::symlink_metadata(p)?.mode()&0o077!=0{return Err("Private worker state permissions invalid".into())}
 Ok(serde_json::from_slice(&release::read_bounded(p,16384)?)?)
}
fn output(program:&str,args:&[&str])->Result<Output,Error>{
 let mut c=if cfg!(target_os="linux"){let mut c=Command::new("/usr/bin/timeout");c.args(["-k","5s","90s",program]);c}
 else{let mut c=Command::new("/usr/bin/perl");c.args(["-e","alarm shift; exec @ARGV or die $!","90",program]);c};
 Ok(c.args(args).env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").output()?)
}
fn checked(program:&str,args:&[&str])->Result<String,Error>{let o=output(program,args)?;if !o.status.success(){return Err(format!("Fixed local operation failed: {program} ({})",o.status).into())}Ok(String::from_utf8(o.stdout)?)}
fn root()->Result<(),Error>{if checked("/usr/bin/id",&["-u"])?.trim()!="0"{return Err("Root required".into())}release::trusted_path(Path::new(ROOT),false)?;Ok(())}
fn config()->Result<AgentConfig,Error>{
 let p=path("agent-updater.json");release::trusted_path(&p,true)?;let c=read_config(&p)?;
 if c.allow_local_http{return Err("Managed removal requires HTTPS".into())}
 if let Some(ca)=&c.ca_certificate{release::trusted_path(Path::new(ca),true)?;}
 Ok(c)
}
fn try_install_lock()->Result<Option<fs::File>,Error>{
 let p=path("install.lock");release::trusted_path(&p,true)?;let f=fs::OpenOptions::new().read(true).write(true).open(p)?;
 match f.try_lock(){Ok(())=>Ok(Some(f)),Err(std::fs::TryLockError::WouldBlock)=>Ok(None),Err(e)=>Err(e.into())}
}
fn install_lock()->Result<fs::File,Error>{try_install_lock()?.ok_or_else(||"Installer or updater lock busy; retry later".into())}
fn resolve(user:&str,device_id:&str)->Result<Owner,Error>{
 if user.is_empty()||user.len()>128||user.starts_with('-')||!user.bytes().all(|v|v.is_ascii_alphanumeric()||b"._-".contains(&v)){return Err("Unsupported local account name".into())}
 let uid:u32=checked("/usr/bin/id",&["-u",user])?.trim().parse()?;
 let (home,layout)=if cfg!(target_os="linux"){
  let row=checked("/usr/bin/getent",&["passwd",user])?;let f:Vec<_>=row.trim_end().split(':').collect();
  if f.len()!=7||f[0]!=user||f[2].parse::<u32>()?!=uid{return Err("Ambiguous local account".into())}
  let marker=path("headless-mode");
  if protected(&marker)?{
   if release::read_bounded(&marker,16)?!=b"v1\n"||user!="isec-agent-headless"||uid==0||uid>=1000||f[5]!="/var/lib/isec-agent-headless"||!matches!(f[6],"/usr/sbin/nologin"|"/sbin/nologin"){return Err("Invalid dedicated headless account".into())}
   (f[5].to_owned(),"headless")
  }else{if uid<1000||user=="isec-agent-headless"{return Err("Ordinary non-system account required".into())}(f[5].to_owned(),"desktop")}
 }else{
  if uid<501{return Err("Ordinary macOS account required".into())}
  let row=checked("/usr/bin/dscacheutil",&["-q","user","-a","name",user])?;
  let homes:Vec<_>=row.lines().filter_map(|l|l.strip_prefix("dir: ")).collect();
  if homes.len()!=1{return Err("Ambiguous macOS home".into())}(homes[0].to_owned(),"macos")
 };
 if !home.starts_with('/')||home=="/"||home.len()>2048||home.chars().any(char::is_control)||Path::new(&home).components().any(|x|matches!(x,std::path::Component::ParentDir|std::path::Component::CurDir)){return Err("Unsafe home path".into())}
 Uuid::parse_str(device_id)?;
 Ok(Owner{user:user.into(),uid,home,layout:layout.into(),device_id:device_id.into()})
}
fn user_output(o:&Owner,program:&str,args:&[&str])->Result<Output,Error>{
 // The system worker has NoNewPrivileges and a restricted service context.
 // Avoid PAM session setup (runuser); only drop to the verified local UID/GID.
 #[cfg(target_os="linux")]{
  let uid=o.uid.to_string();
  let gid=checked("/usr/bin/id",&["-g",&o.user])?.trim().parse::<u32>()?.to_string();
  // Only the enrollment owner's UID and primary GID are needed for fixed
  // home-file and user-bus operations. Never inherit root supplementary groups.
  let mut argv=vec!["--reuid",uid.as_str(),"--regid",gid.as_str(),"--clear-groups","--reset-env","--no-new-privs","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--",program];
  argv.extend_from_slice(args);
  output("/usr/bin/setpriv",&argv)
 }
 #[cfg(target_os="macos")]{
  let mut argv=vec!["-n","-H","-u",o.user.as_str(),"--",program];
  argv.extend_from_slice(args);
  output("/usr/bin/sudo",&argv)
 }
}
fn user_check(o:&Owner,program:&str,args:&[&str])->Result<String,Error>{let out=user_output(o,program,args)?;if !out.status.success(){return Err(format!("Local account operation failed: {program}").into())}Ok(String::from_utf8(out.stdout)?)}
// Do not mistake privilege-drop, timeout or execution errors for missing files.
fn user_test(o:&Owner,args:&[&str])->Result<bool,Error>{
 let out=user_output(o,"/bin/test",args)?;
 match out.status.code(){
  Some(0)=>Ok(true),
  Some(1) if out.stderr.is_empty()=>Ok(false),
  _=>{
   // A failed fixed test is not absence. Log a bounded diagnostic without
   // reading or printing enrollment contents.
   let detail:String=String::from_utf8_lossy(&out.stderr).chars().filter(|c|!c.is_control()).take(240).collect();
   #[cfg(target_os="linux")]{
    if let Ok(status)=fs::read_to_string("/proc/self/status"){
     for line in status.lines().filter(|line|["Uid:","Gid:","CapEff:","CapPrm:","CapBnd:","NoNewPrivs:","Seccomp:"].iter().any(|p|line.starts_with(p))){eprintln!("Removal worker: {line}");}
    }
   }
   Err(format!("Unable to inspect local account file safely ({}): {detail}",out.status).into())
  }
 }
}
fn user_file(o:&Owner,p:&str,limit:usize)->Result<Option<Vec<u8>>,Error>{
 // lstat/test is done under the recorded account, not by traversing its
 // home as privileged root. No recursive file deletion is performed.
 if user_test(o,&["-L",p])?{return Err("Unexpected user file symlink".into())}
 if !user_test(o,&["-e",p])?{return Ok(None)}
 user_check(o,"/bin/test",&["-f",p])?;
 let n=(limit+1).to_string();let v=user_output(o,"/usr/bin/head",&["-c",&n,p])?;
 if !v.status.success()||v.stdout.len()>limit{return Err("User file unreadable or oversized".into())}Ok(Some(v.stdout))
}
fn user_remove(o:&Owner,p:&str)->Result<(),Error>{
 let _=user_check(o,"/bin/rm",&["-f","--",p])?;
 if user_test(o,&["-e",p])?||user_test(o,&["-L",p])?{return Err("User agent file remains".into())}Ok(())
}
fn verify_owner(o:&Owner,c:&AgentConfig,initial:bool)->Result<(),Error>{
 if resolve(&o.user,&c.device_id)?!=*o{return Err("Installation owner or enrollment changed".into())}
 #[cfg(target_os="linux")]{
  // Verify the actual child credentials before touching any user files.
  // A failure is never a reason to run user operations as root.
  let status=user_check(o,"/bin/cat",&["/proc/self/status"])?;
  let fields=|key:&str|status.lines().find_map(|line|line.strip_prefix(key)).map(|v|v.trim());
  let uid=o.uid.to_string();
  if !fields("Uid:").is_some_and(|v|v.split_whitespace().count()==4&&v.split_whitespace().all(|n|n==uid.as_str()))
     ||fields("NoNewPrivs:")!=Some("1")
     ||!["CapInh:","CapPrm:","CapEff:","CapBnd:","CapAmb:"].iter().all(|key|fields(key).is_some_and(|v|u64::from_str_radix(v,16)==Ok(0))){
   return Err("User child did not drop all capabilities".into())
  }
 }
 for p in [&o.home, &format!("{}/.config",o.home), &format!("{}/.config/isec-update",o.home)]{
  if user_test(o,&["-L",p])?{return Err("User directory symlink; manual review required".into())}
 }
 let p=format!("{}/.config/isec-update/agent.json",o.home);
 if let Some(raw)=user_file(o,&p,16384)?{
  let u:AgentConfig=serde_json::from_slice(&raw)?;
  if u.device_id!=c.device_id||u.token!=c.token||u.server.trim_end_matches('/')!=c.server.trim_end_matches('/'){return Err("User enrollment does not match system enrollment".into())}
 }else if initial{return Err("User enrollment missing".into())}
 Ok(())
}
fn fixed(p:&str,template:&str,required:bool)->Result<bool,Error>{
 let present=protected(Path::new(p))?;
 if required&&!present{return Err("Required system component missing".into())}
 if present&&String::from_utf8(release::read_bounded(Path::new(p),65536)?)?.trim_end()!=template.trim_end(){return Err("Customized system component; manual review required".into())}Ok(present)
}
#[cfg(target_os="linux")]
fn system(args:&[&str])->Result<String,Error>{checked("/usr/bin/systemctl",args)}
#[cfg(target_os="linux")]
fn system_show(unit:&str)->Result<String,Error>{
 let o=output("/usr/bin/systemctl",&["show","--all",unit,"-p","FragmentPath","-p","DropInPaths","-p","LoadState","-p","ActiveState","-p","MainPID","-p","ControlPID"])?;
 let s=String::from_utf8(o.stdout)?;if !o.status.success()&&!s.lines().any(|v|v=="LoadState=not-found"){return Err("systemd query failed".into())}Ok(s)
}
#[cfg(target_os="linux")]
fn linux_unit(name:&str,template:&str,initial:bool)->Result<bool,Error>{
 let p=format!("/etc/systemd/system/{name}");let present=fixed(&p,template,initial)?;
 let s=system_show(name)?;let fragment=s.lines().find_map(|v|v.strip_prefix("FragmentPath=")).ok_or("Unknown systemd fragment")?;
 if !s.lines().any(|v|v=="DropInPaths=")||(present&&fragment!=p)||(!present&&!fragment.is_empty()){return Err("Unexpected systemd fragment or drop-ins".into())}Ok(present)
}
#[cfg(target_os="linux")]
fn user_system(o:&Owner,args:&[&str])->Result<Output,Error>{
 let runtime=format!("XDG_RUNTIME_DIR=/run/user/{}",o.uid);let bus=format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{}/bus",o.uid);
 let mut a=vec![runtime.as_str(),bus.as_str(),"/usr/bin/systemctl","--user"];a.extend_from_slice(args);
 user_output(o,"/usr/bin/env",&a)
}
#[cfg(target_os="linux")]
fn linux_desktop(o:&Owner,initial:bool,remove:bool)->Result<(),Error>{
 let dir=format!("{}/.config/systemd/user",o.home);let unit=format!("{dir}/isec-agent.service");let wants=format!("{dir}/default.target.wants");let link=format!("{wants}/isec-agent.service");
 for p in [&format!("{}/.config/systemd",o.home),&dir,&wants]{if user_test(o,&["-L",p])?{return Err("Customized user unit directory".into())}}
 let present=user_file(o,&unit,65536)?;
 if initial&&present.is_none(){return Err("User agent service missing".into())}
 if present.as_ref().is_some_and(|v|String::from_utf8_lossy(v).trim_end()!=USER_UNIT.trim_end()){return Err("Customized user service".into())}
 let bus=format!("/run/user/{}/bus",o.uid);
 if user_test(o,&["-S",&bus])?{
  let s=user_system(o,&["show","--all","isec-agent.service","-p","FragmentPath","-p","DropInPaths","-p","LoadState","-p","ActiveState"])?;
  let t=String::from_utf8(s.stdout)?;
  if !t.lines().any(|v|v=="DropInPaths=")||!t.lines().any(|v|v=="FragmentPath="||v==format!("FragmentPath={unit}")){return Err("Unexpected user service fragment or drop-ins".into())}
  if remove&&present.is_some(){
   if !user_system(o,&["stop","isec-agent.service"])?.status.success(){return Err("User service did not stop".into())}
   if !user_system(o,&["disable","isec-agent.service"])?.status.success(){return Err("User service did not disable".into())}
   let s=user_system(o,&["show","--all","isec-agent.service","-p","ActiveState"])?;
   if !String::from_utf8(s.stdout)?.lines().any(|v|v=="ActiveState=inactive"){return Err("User service still active".into())}
  }
 }else{
  let name=format!("user@{}.service",o.uid);
  let s=system_show(&name)?;
  if !s.lines().any(|v|v=="ActiveState=inactive"||v=="ActiveState=failed"){return Err("User manager active but inaccessible".into())}
 }
 if remove{
  user_remove(o,&link)?;user_remove(o,&unit)?;
  if user_test(o,&["-S",&bus])?&&!user_system(o,&["daemon-reload"])?.status.success(){return Err("User manager reload failed".into())}
 }
 Ok(())
}
#[cfg(target_os="macos")]
fn launch_print(label:&str)->Result<bool,Error>{
 let out=output("/bin/launchctl",&["print",label])?;
 if out.status.success(){return Ok(true)}
 // Only launchd's explicit missing-service/domain errors count as absent.
 let msg=String::from_utf8_lossy(&out.stderr);
 if msg.contains("Could not find service")||msg.contains("Could not find domain")||msg.contains("No such process"){return Ok(false)}
 Err("Unable to verify launchd service".into())
}
#[cfg(target_os="macos")]
fn bootout(label:&str)->Result<(),Error>{
 if launch_print(label)?{checked("/bin/launchctl",&["bootout",label])?;}
 if launch_print(label)?{return Err("launchd service still loaded".into())}Ok(())
}
#[cfg(target_os="macos")]
fn mac_user(o:&Owner,initial:bool,remove:bool)->Result<(),Error>{
 let dir=format!("{}/Library/LaunchAgents",o.home);let plist=format!("{dir}/ru.isec.update.agent.plist");
 for p in [&format!("{}/Library",o.home),&dir]{if user_test(o,&["-L",p])?{return Err("Customized LaunchAgents directory".into())}}
 let present=user_file(o,&plist,65536)?;
 if initial&&present.is_none(){return Err("LaunchAgent missing".into())}
 if present.is_some(){
  let raw=user_check(o,"/usr/bin/plutil",&["-extract","ProgramArguments","json","-o","-",&plist])?;
  let expected=json!([release::MAC_AGENT_PATH,"run","--config",format!("{}/.config/isec-update/agent.json",o.home)]);
  if serde_json::from_str::<Value>(&raw)?!=expected{return Err("Customized LaunchAgent arguments".into())}
  if user_check(o,"/usr/bin/plutil",&["-extract","Label","raw","-o","-",&plist])?.trim()!="ru.isec.update.agent"{return Err("Unexpected LaunchAgent label".into())}
 }
 if remove{
  for domain in ["gui","user"]{bootout(&format!("{domain}/{}/ru.isec.update.agent",o.uid))?;}
  user_remove(o,&plist)?;
 }
 Ok(())
}
fn verify_layout(o:&Owner,c:&AgentConfig,initial:bool)->Result<(),Error>{
 verify_owner(o,c,initial)?;
 #[cfg(target_os="linux")]{
  linux_unit("isec-agent-updater.service",UPDATER,initial)?;linux_unit("isec-agent-updater.timer",UPDATER_TIMER,initial)?;
  if o.layout=="headless"{linux_unit("isec-agent-headless.service",include_str!("../../../deploy/isec-agent-headless.service"),initial)?;}
  else{linux_desktop(o,initial,false)?;}
  for p in LINUX_FILES{protected(Path::new(p))?;}
 }
 #[cfg(target_os="macos")]{
  fixed("/Library/LaunchDaemons/ru.isec.update.updater.plist",MAC_DAEMON,initial)?;mac_user(o,initial,false)?;
  for p in MAC_FILES{protected(Path::new(p))?;}
 }
 Ok(())
}
fn remove_core(o:&Owner,c:&AgentConfig)->Result<(),Error>{
 #[cfg(target_os="linux")]system(&["daemon-reload"])?;
 verify_layout(o,c,false)?;
 #[cfg(target_os="linux")]{
  let units=if o.layout=="headless"{vec!["isec-agent-updater.timer","isec-agent-updater.service","isec-agent-headless.service"]}else{vec!["isec-agent-updater.timer","isec-agent-updater.service"]};
  for unit in &units{
   let p=PathBuf::from(format!("/etc/systemd/system/{unit}"));
   if protected(&p)?{system(&["stop",unit])?;if *unit!="isec-agent-updater.service"{system(&["disable",unit])?;}
    let s=system_show(unit)?;if !s.lines().any(|v|v=="ActiveState=inactive")||unit.ends_with(".service")&&(!s.lines().any(|v|v=="MainPID=0")||!s.lines().any(|v|v=="ControlPID=0")){return Err("System service still running".into())}
   }
  }
  if o.layout=="desktop"{linux_desktop(o,false,true)?;}
  for unit in &units{delete(Path::new(&format!("/etc/systemd/system/{unit}")))?;}
  system(&["daemon-reload"])?;
  for unit in &units{let s=system_show(unit)?;if !s.lines().any(|v|v=="LoadState=not-found")||!s.lines().any(|v|v=="ActiveState=inactive"){return Err("System service still loaded".into())}}
  for p in LINUX_FILES{delete(Path::new(p))?;}
 }
 #[cfg(target_os="macos")]{
  bootout("system/ru.isec.update.updater")?;mac_user(o,false,true)?;
  delete(Path::new("/Library/LaunchDaemons/ru.isec.update.updater.plist"))?;
  for p in MAC_FILES{delete(Path::new(p))?;}
 }
 for name in ["agent.json","inventory.lock"]{user_remove(o,&format!("{}/.config/isec-update/{name}",o.home))?;}
 Ok(())
}
fn verify_worker_files()->Result<(),Error>{
 fixed(SERVICE,SERVICE_TEXT,true)?;
 #[cfg(target_os="linux")]fixed(TIMER,TIMER_TEXT,true)?;
 release::trusted_path(Path::new(WORKER),true)?;
 Ok(())
}
pub(super) fn provision(user:&str)->Result<(),Error>{
 root()?;let _lock=install_lock()?;
 if exists(&path("managed-removal-state.json"))?||exists(&path("headless-removal-state.json"))?||exists(&path("headless-removal-helper"))?{return Err("Removal recovery pending; do not reinstall".into())}
 let exe=self_update::installed_path().ok_or("Run installed signed agent only")?;release::trusted_path(&exe,true)?;
 release::pinned_key()?;let c=config()?;let o=resolve(user,&c.device_id)?;
 verify_layout(&o,&c,true)?;
 let owner_path=path("removal-owner.json");
 if exists(&owner_path)?&&private_json::<Owner>(&owner_path)?!=o{return Err("Existing removal worker owner differs".into())}
 fixed(SERVICE,SERVICE_TEXT,false)?;
 #[cfg(target_os="linux")]fixed(TIMER,TIMER_TEXT,false)?;
 write(Path::new(WORKER),&release::read_bounded(&exe,release::MAX_BINARY)?,0o700)?;
 write(&owner_path,&serde_json::to_vec(&o)?,0o600)?;
 write(Path::new(SERVICE),SERVICE_TEXT.as_bytes(),0o644)?;
 #[cfg(target_os="linux")]{
  write(Path::new(TIMER),TIMER_TEXT.as_bytes(),0o644)?;
  system(&["daemon-reload"])?;system(&["enable","--now","isec-agent-removal.timer"])?;
 }
 #[cfg(target_os="macos")]{
  protected(&path("removal.log"))?;protected(&path("removal.err.log"))?;
  checked("/bin/launchctl",&["enable","system/ru.isec.update.removal"])?;
  if !launch_print("system/ru.isec.update.removal")?{checked("/bin/launchctl",&["bootstrap","system",SERVICE])?;}
 }
 println!("Managed removal worker enabled for enrolled device.");Ok(())
}
fn save(s:&State)->Result<(),Error>{write(&path("managed-removal-state.json"),&serde_json::to_vec(s)?,0o600)}
async fn finish(s:&State)->Result<(),Error>{
 // The retained report configuration contains ONLY the scoped receipt, not
 // the old enrollment token. It can survive deletion of the root config.
 if s.report_config.device_id!=s.owner.device_id||s.report_config.token!=s.receipt||s.report_config.allow_local_http{return Err("Invalid cleanup receipt state".into())}
 Uuid::parse_str(&s.owner.device_id)?;Uuid::parse_str(&s.job)?;
 if let Some(ca)=&s.report_config.ca_certificate{release::trusted_path(Path::new(ca),true)?;}
 let reporter=Agent::new(s.report_config.clone())?;
 // ACK has been durably recorded. Validate fixed local worker components
 // again, then erase root credentials and all persistent worker files.
 fixed(SERVICE,SERVICE_TEXT,false)?;
 #[cfg(target_os="linux")]fixed(TIMER,TIMER_TEXT,false)?;
 delete(&path("agent-updater.json"))?;delete(&path("removal-owner.json"))?;
 #[cfg(target_os="linux")]{
  if protected(Path::new(TIMER))?{system(&["stop","isec-agent-removal.timer"])?;system(&["disable","isec-agent-removal.timer"])?;delete(Path::new(TIMER))?;}
  delete(Path::new(SERVICE))?;system(&["daemon-reload"])?;
 }
 #[cfg(target_os="macos")]{
  // Prevent new launches, including after reboot, before deleting our plist.
  checked("/bin/launchctl",&["disable","system/ru.isec.update.removal"])?;
  delete(Path::new(SERVICE))?;
 }
 delete(&path("managed-removal-state.json"))?;delete(Path::new(WORKER))?;
 // The running process can still report after its executable is unlinked.
 // If the final HTTPS report is lost, the console retains core_removed,
 // never infers complete removal from silence.
 let result:Result<Value,Error>=reporter.call(Method::POST,&format!("/managed-removal/{}/report",s.job),Some(&json!({"receipt":s.receipt,"core_removed":true,"cleanup_complete":true}))).await;
 #[cfg(target_os="macos")]{
  // The worker's loaded launchd entry can be removed only as the final
  // action: bootout may terminate this very process. No persistent plist,
  // binary or token remains; provisioning re-enables this exact label.
  if launch_print("system/ru.isec.update.removal")?{let _=checked("/bin/launchctl",&["bootout","system/ru.isec.update.removal"]);}
 }
 let v=result?;
 if v["ok"]!=true||v["status"]!="removed"{return Err("Final cleanup report not acknowledged".into())}
 println!("Core removal and persistent worker cleanup acknowledged.");Ok(())
}
pub(super) async fn run(resume:bool)->Result<(),Error>{
 root()?;let exe=std::env::current_exe()?;if exe!=Path::new(WORKER){return Err("Run the provisioned root worker only".into())}
 release::trusted_path(&exe,true)?;let Some(_lock)=try_install_lock()? else{if resume{return Err("Installer or updater lock busy".into())}return Ok(())};
 let state_path=path("managed-removal-state.json");let mut s:State=if exists(&state_path)?{
  let s:State=private_json(&state_path)?;
  if s.phase=="acknowledged"{return finish(&s).await}
  s
 }else{
  if resume{return Err("No recovery state".into())}
  if exists(&path("headless-removal-state.json"))?||exists(&path("headless-removal-helper"))?{return Err("Local removal in progress".into())}
  verify_worker_files()?;let c=config()?;let o:Owner=private_json(&path("removal-owner.json"))?;
  verify_layout(&o,&c,true)?;let a=Agent::new(c)?;
  let reply=a.client.post(format!("{}/managed-removal/poll",a.base)).bearer_auth(&a.config.token).json(&json!({"layout":o.layout,"version":isec_update_center::AGENT_VERSION})).send().await?;
  if reply.status()==reqwest::StatusCode::NOT_FOUND{return Ok(())}
  let v:Value=reply.error_for_status()?.json().await?;
  if v.is_null(){return Ok(())}if v["kind"]!="managed_remove_v1"{return Err("Unknown removal operation".into())}
  let job=v["id"].as_str().ok_or("Missing removal job")?.to_owned();Uuid::parse_str(&job)?;
  let receipt=format!("{}{}",Uuid::new_v4().simple(),Uuid::new_v4().simple());
  let mut report_config=a.config.clone();report_config.token=receipt.clone();
  let s=State{owner:o,job,receipt,phase:"prepared".into(),report_config,revoked_permit:None};save(&s)?;s
 };
 Uuid::parse_str(&s.owner.device_id)?;if s.phase!="prepared"{Uuid::parse_str(&s.job)?;}
 if s.receipt.len()!=64||!s.receipt.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()){return Err("Invalid receipt state".into())}
 let c=config()?;if c.device_id!=s.owner.device_id{return Err("Recovery identity mismatch".into())}
 let a=Agent::new(c.clone())?;
 if s.phase=="prepared"{
  let v:Value=if let Some(permit)=&s.revoked_permit{
   let reply=a.client.post(format!("{}/revoked-removal/claim",a.base)).json(&json!({"permit":permit,"receipt":s.receipt,"layout":s.owner.layout,"version":isec_update_center::AGENT_VERSION})).send().await?;
   reply.error_for_status()?.json().await?
  }else{a.call(Method::POST,&format!("/managed-removal/{}/claim",s.job),Some(&json!({"receipt":s.receipt,"layout":s.owner.layout}))).await?};
  if matches!(v["status"].as_str(),Some("cancelled"|"expired")){delete(&state_path)?;return Ok(())}
  if v["claimed"]!=true{return Err("Claim not confirmed".into())}
  if s.revoked_permit.is_some(){s.job=v["id"].as_str().ok_or("Missing removal job")?.to_owned();Uuid::parse_str(&s.job)?;}
  else if v["id"]!=s.job{return Err("Claim identity mismatch".into())}
  s.phase="claimed".into();s.revoked_permit=None;save(&s)?;
 }
 if s.phase=="review"{
  if !resume{
   let _:Value=a.call(Method::POST,&format!("/managed-removal/{}/report",s.job),Some(&json!({"receipt":s.receipt,"core_removed":false}))).await?;
   return Ok(())
  }
  if !io::stdin().is_terminal(){return Err("Recovery requires local administrator TTY".into())}
  println!("Enter RESUME {} to continue the already authorized removal",s.owner.device_id);
  let mut input=String::new();io::stdin().read_line(&mut input)?;
  if input.trim()!=format!("RESUME {}",s.owner.device_id){return Err("Recovery not confirmed".into())}
  s.phase="claimed".into();save(&s)?;
 }
 if s.phase=="claimed"{
  if let Err(e)=remove_core(&s.owner,&c){s.phase="review".into();save(&s)?;return Err(e)}
  s.phase="removed".into();save(&s)?;
 }
 if s.phase!="removed"{return Err("Unknown removal recovery phase".into())}
 let v:Value=a.call(Method::POST,&format!("/managed-removal/{}/report",s.job),Some(&json!({"receipt":s.receipt,"core_removed":true}))).await?;
 if v["ok"]!=true||v["status"]!="core_removed"{return Err("Removal report not acknowledged".into())}
 s.phase="acknowledged".into();save(&s)?;finish(&s).await
}
pub(super) async fn remove_revoked(permit_file:&Path)->Result<(),Error>{
 root()?;let exe=std::env::current_exe()?;if exe!=Path::new(WORKER){return Err("Run the provisioned root removal worker only".into())}
 release::trusted_path(&exe,true)?;release::trusted_path(permit_file,true)?;
 if fs::symlink_metadata(permit_file)?.mode()&0o077!=0{return Err("Permit file permissions must be 0600".into())}
 let permit=String::from_utf8(release::read_bounded(permit_file,1024)?)?.trim().to_owned();
 if !valid_text(&permit,512)||permit.len()<32||permit.chars().any(char::is_whitespace){return Err("Invalid revoked-removal permit file".into())}
 let _lock=install_lock()?;let state_path=path("managed-removal-state.json");
 if exists(&state_path)?{return Err("Removal recovery pending; use resume-managed-removal".into())}
 if exists(&path("headless-removal-state.json"))?||exists(&path("headless-removal-helper"))?{return Err("Local removal in progress".into())}
 verify_worker_files()?;let c=config()?;let o:Owner=private_json(&path("removal-owner.json"))?;verify_layout(&o,&c,true)?;
 let a=Agent::new(c.clone())?;let receipt=format!("{}{}",Uuid::new_v4().simple(),Uuid::new_v4().simple());
 let mut report_config=c.clone();report_config.token=receipt.clone();
 let mut s=State{owner:o,job:String::new(),receipt,phase:"prepared".into(),report_config,revoked_permit:Some(permit)};save(&s)?;
 let reply=a.client.post(format!("{}/revoked-removal/claim",a.base)).json(&json!({"permit":s.revoked_permit.as_ref().unwrap(),"receipt":s.receipt,"layout":s.owner.layout,"version":isec_update_center::AGENT_VERSION})).send().await?;
 let v:Value=reply.error_for_status()?.json().await?;
 if v["claimed"]!=true||v["kind"]!="managed_remove_v1"{return Err("Revoked removal claim not confirmed".into())}
 s.job=v["id"].as_str().ok_or("Missing removal job")?.to_owned();Uuid::parse_str(&s.job)?;
 s.phase="claimed".into();s.revoked_permit=None;save(&s)?;
 if let Err(e)=remove_core(&s.owner,&c){s.phase="review".into();save(&s)?;return Err(e)}
 s.phase="removed".into();save(&s)?;
 let result:Value=a.call(Method::POST,&format!("/managed-removal/{}/report",s.job),Some(&json!({"receipt":s.receipt,"core_removed":true}))).await?;
 if result["ok"]!=true||result["status"]!="core_removed"{return Err("Removal report not acknowledged".into())}
 s.phase="acknowledged".into();save(&s)?;finish(&s).await
}

//! Exact, separately consented Microsoft AutoUpdate pilot on macOS.
//! No configuration changes, disclosure of preferences or arbitrary app IDs.
use super::macos_apps::{Application,Origin,Scope,Signature};
use crate::{Inventory,Platform,MAX_PACKAGES,patch::{self,Plan,Update,PatchSource}};
use serde::{Deserialize,Serialize};
use std::{io::{IsTerminal,Write},collections::{BTreeMap,BTreeSet},path::{Path,PathBuf},process::Stdio,time::Duration};
use tokio::{process::Command,time::timeout};

pub const SOURCE:&str="microsoft_office_review";
pub const CATALOG:&str="microsoft_office_catalog";
pub const INSTALLED:&str="microsoft_office_installed";
pub const NATIVE:&str="microsoft_office";
const APP:&str="/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app";
const CLI:&str="/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app/Contents/MacOS/msupdate";
const TEAM:&str="UBF8T346G9";
const APPS:&[(&str,&str,&str)]=&[
    ("MSWD2019","com.microsoft.Word","Microsoft Word"),
    ("XCEL2019","com.microsoft.Excel","Microsoft Excel"),
    ("PPT32019","com.microsoft.Powerpoint","Microsoft PowerPoint"),
];
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation{pub app_id:String,pub installed:String,pub target:String,
    #[serde(default,skip_serializing_if="is_false")]pub native_ready:bool}
fn is_false(v:&bool)->bool{!*v}
pub fn app_name(id:&str)->Option<&'static str>{APPS.iter().find(|(a,_,_)|*a==id).map(|(_,_,n)|*n)}
fn app_bundle(id:&str)->Option<&'static str>{APPS.iter().find(|(a,_,_)|*a==id).map(|(_,b,_)|*b)}
fn app_path(id:&str)->Option<String>{Some(format!("/Applications/{}.app",app_name(id)?))}


fn digits(s:&str,max:usize)->Option<u64>{
    if s.is_empty()||s.len()>max||!s.bytes().all(|b|b.is_ascii_digit()){return None}
    let n=s.parse::<u64>().ok()?;
    (n.to_string()==s).then_some(n)
}
fn short(v:&str)->Option<(u64,u64)>{
    let p=v.split('.').collect::<Vec<_>>();
    if !(2..=3).contains(&p.len())||p[0]!="16"{return None}
    Some((digits(p[1],4)?,if p.len()==3{digits(p[2],3)?}else{0}))
}
fn build(v:&str)->Option<u64>{
    if !(8..=9).contains(&v.len()){return None}
    digits(v,9)
}
fn version(v:&str)->Option<(u64,u64,u64)>{
    let (s,b)=v.split_once('@')?;let (minor,patch)=short(s)?;
    Some((minor,build(b)?,patch))
}
/// Exact build, with the optional zero patch spelling normalized.
fn canonical(v:&str)->Option<String>{
    let (minor,build,patch)=version(v)?;
    Some(if patch==0{format!("16.{minor}@{build}")}else{format!("16.{minor}.{patch}@{build}")})
}
pub fn native_version(v:&str)->bool{canonical(v).as_deref()==Some(v)}
fn pin(v:&str)->Option<String>{
    let (minor,build,patch)=version(v)?;
    // Only Microsoft-documented major.minor.build syntax. A nonzero
    // display patch has no independently verified CLI mapping yet.
    if patch!=0{return None}
    Some(format!("16.{minor}.{build}"))
}
pub fn native_upgrade(id:&str,old:&str,target:&str)->bool{
    app_name(id).is_some()&&native_version(old)&&native_version(target)&&pin(target).is_some()&&newer(old,target)
        &&version(old).zip(version(target)).is_some_and(|((om,_,op),(tm,_,tp))|(tm,tp)>=(om,op))
}
fn installed(a:&Application)->Option<String>{
    let s=a.short_version.as_deref()?;
    let (minor,_)=short(s)?;
    let b=a.build_version.as_deref()?;
    // CFBundleVersion can contain either the date-build alone or
    // the Office major.minor prefix. Never infer a missing build.
    let b=if let Some(rest)=b.strip_prefix("16."){
        let (m,b)=rest.split_once('.')?;
        if digits(m,4)?!=minor{return None}b
    }else{b};
    build(b)?;
    Some(format!("{s}@{b}"))
}
fn identity(a:&Application)->Option<&'static str>{
    if a.scope!=Scope::Global||a.origin!=Origin::Unattributed||a.store_receipt||a.store_id.is_some()
        ||a.homebrew_receipt.is_some()||a.signature!=Signature::SignedMetadata||a.team_id.as_deref()!=Some(TEAM){return None}
    let (id,_,_)=APPS.iter().find(|(_,bundle,name)|a.bundle_id.as_deref()==Some(*bundle)&&a.name==*name&&a.relative_path==format!("{name}.app"))?;
    installed(a)?;Some(*id)
}
fn unique_identity(a:&Application,apps:&[Application])->Option<&'static str>{
    let id=identity(a)?;
    (apps.iter().filter(|x|x.bundle_id.as_ref().zip(a.bundle_id.as_ref()).is_some_and(|(x,y)|x.eq_ignore_ascii_case(y))).count()==1).then_some(id)
}
fn complete(i:&Inventory)->bool{
    i.platform==Platform::Macos&&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,10))
        &&["app_bundle","app_store_receipts"].iter().all(|tag|i.sources.iter().filter(|s|s.source==*tag).count()==1&&i.sources.iter().any(|s|s.source==*tag&&s.state=="ok"))
        &&i.sources.iter().filter(|s|s.source==super::homebrew::CASK).count()==1
        &&i.sources.iter().any(|s|s.source==super::homebrew::CASK&&matches!(s.state.as_str(),"ok"|"not_supported"))
        &&!i.sources.iter().any(|s|s.source=="inventory_limit")
}
fn native_agent(i:&Inventory)->bool{
    crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,11))
}
fn source_ok(i:&Inventory,tag:&str)->bool{
    i.sources.iter().filter(|s|s.source==tag).count()==1&&i.sources.iter().any(|s|s.source==tag&&s.state=="ok")
}
pub fn installed_verified(i:&Inventory)->bool{
    native_agent(i)&&complete(i)&&source_ok(i,INSTALLED)
}
pub fn native_installed(i:&Inventory,id:&str)->Option<String>{
    if !installed_verified(i){return None}
    let a=i.mac_apps.iter().find(|a|a.microsoft_signature_verified&&unique_identity(a,&i.mac_apps)==Some(id))?;
    canonical(&installed(a)?)
}
/// Detect unexpected changes among the independently verified pilot
/// apps; does not claim MAU owns a system-wide atomic transaction.
pub fn other_apps_unchanged(before:&Inventory,after:&Inventory,target:&str)->bool{
    installed_verified(before)&&installed_verified(after)&&APPS.iter().filter(|(id,_,_)|*id!=target)
        .all(|(id,_,_)|native_installed(before,id)==native_installed(after,id))
}
pub fn valid_inventory(i:&Inventory)->bool{
    if i.packages.iter().any(|p|matches!(p.source.as_str(),SOURCE|CATALOG|INSTALLED|NATIVE))
        ||i.available.iter().any(|a|matches!(a.source.as_str(),CATALOG|INSTALLED|NATIVE)){return false}
    let mut expected=BTreeMap::new();
    for a in &i.mac_apps{
        if a.microsoft_signature_verified&&(!installed_verified(i)||unique_identity(a,&i.mac_apps).is_none()){return false}
        let Some(o)=&a.microsoft_update else{continue};
        let actual=installed(a);
        if !complete(i)||unique_identity(a,&i.mac_apps)!=Some(o.app_id.as_str())
            ||!(actual.as_ref()==Some(&o.installed)||native_agent(i)&&actual.as_ref().and_then(|v|canonical(v)).as_ref()==Some(&o.installed))
            ||!newer(&o.installed,&o.target)||expected.insert(o.app_id.as_str(),o.target.as_str()).is_some(){return false}
        if o.native_ready&&(!a.microsoft_signature_verified||!installed_verified(i)||!native_upgrade(&o.app_id,&o.installed,&o.target)){return false}
    }
    let mut actual=BTreeMap::new();
    for a in i.available.iter().filter(|a|a.source==SOURCE){
        if a.cask_pin.is_some()||actual.insert(a.name.as_str(),a.target.as_str()).is_some(){return false}
    }
    actual==expected && (expected.is_empty()||source_ok(i,CATALOG))
}
pub fn native_candidates(i:&Inventory)->Vec<Update>{
    if !installed_verified(i)||!source_ok(i,CATALOG)||!valid_inventory(i){return vec![]}
    i.mac_apps.iter().filter_map(|a|{
        let o=a.microsoft_update.as_ref()?;
        if !o.native_ready||!a.microsoft_signature_verified||!native_upgrade(&o.app_id,&o.installed,&o.target){return None}
        Some(Update{source:PatchSource::MicrosoftOffice,name:o.app_id.clone(),installed:o.installed.clone(),target:o.target.clone(),rpm_pin:None,cask_pin:None})
    }).collect()
}
/// Installed build for fleet review, never a PatchSource or executable plan.
pub fn installed_review<'a>(i:&'a Inventory,id:&str)->Option<&'a str>{
    if !complete(i){return None}
    i.mac_apps.iter().find_map(|a|a.microsoft_update.as_ref().filter(|o|o.app_id==id).map(|o|o.installed.as_str()))
}
fn newer(old:&str,target:&str)->bool{
    match (version(old),version(target)){
        // Do not treat a different display patch number with the same
        // actual build as an update, or a smaller build as an upgrade.
        (Some((om,ob,_)),Some((tm,tb,_)))=>tm>=om&&tb>ob,
        _=>false,
    }
}
#[derive(Debug,PartialEq,Eq)]
enum Catalogue{Rows(BTreeMap<String,String>),Prerequisite}
fn row_version(words:&[&str])->Option<String>{
    // MAU text variants: "... Update 16.39.0 (20071300)" or
    // "16.39.20071300 ...". Only unambiguous numeric builds are accepted.
    let mut found=BTreeSet::new();
    if words.len()>=2{
        let s=words[words.len()-2];
        if let Some(b)=words.last()?.strip_prefix('(').and_then(|x|x.strip_suffix(')')){
            if short(s).is_some()&&build(b).is_some(){found.insert(format!("{s}@{b}"));}
        }
    }
    for word in words{
        let parts=word.split('.').collect::<Vec<_>>();
        if (3..=4).contains(&parts.len())&&build(parts[parts.len()-1]).is_some(){
            let s=parts[..parts.len()-1].join(".");
            if short(&s).is_some(){found.insert(format!("{s}@{}",parts[parts.len()-1]));}
        }
    }
    if found.len()!=1{return None}found.into_iter().next()
}
fn parse(text:&str)->Option<Catalogue>{
    if text.len()>256*1024{return None}
    let mut rows=BTreeMap::new();let mut seen=BTreeSet::new();
    let mut header=false;let mut empty=false;let mut prerequisite=false;
    for line in text.lines().map(str::trim).filter(|l|!l.is_empty()){
        if matches!(line,"Checking for updates..."|"Checking for updates…"){if header||empty{return None}continue}
        if matches!(line,"Updates available:"|"Available updates:"){if header||empty{return None}header=true;continue}
        if matches!(line,"No updates available"|"No updates available."|"No updates were found"){if header||empty||!seen.is_empty(){return None}empty=true;continue}
        if !header||empty||line.len()>1024{return None}
        let words=line.split_whitespace().collect::<Vec<_>>();
        let id=*words.first()?;
        if words.len()<3||id.len()>24||!id.bytes().all(|b|b.is_ascii_alphanumeric())||!seen.insert(id.to_ascii_uppercase())||seen.len()>200{return None}
        if id.eq_ignore_ascii_case("MSau04"){prerequisite=true;continue}
        if APPS.iter().any(|(app,_,_)|*app==id){
            rows.insert(id.to_owned(),row_version(&words[1..])?);
        }
        // Non-pilot app rows are not exposed, acted on or used as evidence.
        // An unrecognized ID is allowed only as a plausible MAU application ID.
        else if !id.bytes().any(|b|b.is_ascii_digit()){return None}
    }
    if prerequisite{return Some(Catalogue::Prerequisite)}
    if !empty&&(!header||seen.is_empty()){return None}
    Some(Catalogue::Rows(rows))
}
#[cfg(unix)]
fn protected_path(path:&Path,file:bool,executable:bool)->bool{
    use std::os::unix::fs::MetadataExt;
    let mut current=PathBuf::new();
    for c in path.components(){
        current.push(c);
        let Ok(m)=std::fs::symlink_metadata(&current)else{return false};
        // macOS uses root:admin directories. Treat only root and the
        // system admin group (gid 80) as privileged, never other writers.
        if m.file_type().is_symlink()||m.uid()!=0||m.mode()&0o002!=0||m.mode()&0o020!=0&&m.gid()!=80{return false}
        if current==path&&file{if !m.is_file()||executable&&m.mode()&0o111==0{return false}}else if !m.is_dir(){return false}
    }
    true
}
#[cfg(not(unix))]
fn protected_path(_: &Path,_:bool,_:bool)->bool{false}

async fn command(exe:&str,args:&[&str],seconds:u64)->Option<String>{
    // A timed-out/failed process or stderr diagnostics are not an empty catalogue.
    let out=timeout(Duration::from_secs(seconds),Command::new(exe).args(args)
        .env_clear().env("PATH","/usr/bin:/bin:/usr/sbin:/sbin").env("LC_ALL","C").env("LANG","C")
        .envs(std::env::var_os("HOME").map(|v|("HOME",v)))
        .stdin(Stdio::null()).kill_on_drop(true).output()).await.ok()?.ok()?;
    if !out.status.success()||out.stdout.len()>256*1024||out.stderr.len()>65536{return None}
    if exe==CLI&&!out.stderr.is_empty(){return None}
    String::from_utf8(out.stdout).ok()
}
async fn signed(path:&str,bundle:Option<&str>)->bool{
    let mut req=format!("=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"{TEAM}\"");
    if let Some(id)=bundle{req.push_str(&format!(" and identifier = \"{id}\""));}
    command("/usr/bin/codesign",&["--verify","--strict","-R",&req,path],20).await.is_some()
}
async fn trusted_updater()->bool{
    cfg!(target_os="macos")&&protected_path(Path::new(CLI),true,true)
        &&signed(APP,Some("com.microsoft.autoupdate2")).await&&signed(CLI,None).await
}
fn protected_app(id:&str)->bool{
    let Some(path)=app_path(id)else{return false};let Some(name)=app_name(id)else{return false};
    let p=Path::new(&path);
    protected_path(p,false,false)&&protected_path(&p.join("Contents/Info.plist"),true,false)
        &&protected_path(&p.join("Contents/MacOS").join(name),true,true)
}
fn registered(apps:&serde_json::Value,id:&str)->bool{
    let Some(path)=app_path(id)else{return false};
    let Some(rows)=apps.as_object()else{return false};
    if rows.len()>500{return false}
    let mut matches=rows.iter().filter(|(_,v)|v.get("Application ID").and_then(|a|a.as_str()).is_some_and(|v|v.eq_ignore_ascii_case(id)));
    matches.next().is_some_and(|(p,v)|p==&path&&v.get("Application ID").and_then(|x|x.as_str())==Some(id))&&matches.next().is_none()
}
async fn registrations()->Option<serde_json::Value>{
    // The official config command contains private preferences. Retain only
    // the local Applications dictionary, never send it to the server/log.
    let raw=command(CLI,&["--config","--format","plist"],20).await?;
    let mut f=tempfile::NamedTempFile::new().ok()?;
    f.write_all(raw.as_bytes()).ok()?;
    let path=f.path().to_str()?;
    let data=command("/usr/bin/plutil",&["-extract","Applications","json","-o","-",path],8).await?;
    serde_json::from_str(&data).ok()
}
async fn catalogue()->Option<Catalogue>{
    command(CLI,&["--list"],50).await.and_then(|t|parse(&t))
}

pub(super) async fn collect(i:&mut Inventory){
    use super::{status,candidate};
    if !complete(i)||i.packages.len()>=MAX_PACKAGES||i.available.len().saturating_add(APPS.len())>=MAX_PACKAGES{
        status(i,INSTALLED,"unavailable","Incomplete application or Homebrew evidence");
        status(i,CATALOG,"unavailable","Incomplete application or Homebrew evidence; MAU not queried");return
    }
    let eligible=i.mac_apps.iter().enumerate().filter_map(|(n,a)|unique_identity(a,&i.mac_apps).map(|id|(n,id))).collect::<Vec<_>>();
    if eligible.is_empty(){
        status(i,INSTALLED,"not_supported","No unique pilot Office bundle");
        status(i,CATALOG,"not_supported","No unique non-Store/non-Homebrew Microsoft Word, Excel or PowerPoint at standard paths");return
    }
    // Independently verify installed signatures even if MAU or its
    // catalogue is unavailable after an install.
    for (n,_) in &eligible{
        let a=&i.mac_apps[*n];let path=format!("/Applications/{}",a.relative_path);
        if !signed(&path,a.bundle_id.as_deref()).await{
            status(i,INSTALLED,"unavailable","Microsoft Office Developer ID signature could not be verified");
            status(i,CATALOG,"unavailable","Microsoft Office Developer ID signature could not be verified");return
        }
    }
    for (n,_) in &eligible{i.mac_apps[*n].microsoft_signature_verified=true}
    status(i,INSTALLED,"ok","Verified Microsoft Developer ID and unique installed bundle builds");
    if !Path::new(CLI).exists(){status(i,CATALOG,"not_supported","Microsoft AutoUpdate CLI not installed at the standard path");return}
    if !trusted_updater().await{status(i,CATALOG,"unavailable","Microsoft AutoUpdate path or Developer ID signature could not be verified");return}
    let Some(catalogue)=catalogue().await else{
        status(i,CATALOG,"unavailable","MAU list failed, timed out or returned an unrecognized format; no installation");return
    };
    let Catalogue::Rows(rows)=catalogue else{
        status(i,CATALOG,"unavailable","MAU itself requires an update; Office observations withheld");return
    };
    let config=if rows.is_empty(){None}else{registrations().await};
    let verified=eligible.len();let mut ready=0;
    for (n,id) in eligible{
        let Some(target)=rows.get(id).and_then(|v|canonical(v))else{continue};
        let Some(old)=installed(&i.mac_apps[n]).and_then(|v|canonical(&v))else{continue};
        if !newer(&old,&target){continue}
        let native_ready=native_upgrade(id,&old,&target)&&protected_app(id)&&config.as_ref().is_some_and(|v|registered(v,id));
        if native_ready{ready+=1;}
        i.mac_apps[n].microsoft_update=Some(Observation{app_id:id.into(),installed:old,target:target.clone(),native_ready});
        candidate(i,SOURCE,id,&target);
    }
    status(i,CATALOG,"ok",&format!("Microsoft AutoUpdate local list; {verified} verified pilot app(s); {ready} separately approvable exact build(s)"));
}

fn install_args(plan:&Plan)->Option<Vec<String>>{
    if !patch::is_mau_plan(plan)||!patch::valid_plan(plan){return None}
    let u=&plan.updates[0];
    Some(vec!["--install".into(),"--apps".into(),u.name.clone(),"--version".into(),pin(&u.target)?,"--wait".into(),"600".into()])
}
#[cfg(unix)]
async fn active_console()->bool{
    use std::os::unix::fs::MetadataExt;
    let Ok(m)=std::fs::metadata("/dev/console")else{return false};
    let uid=command("/usr/bin/id",&["-u"],5).await.and_then(|s|s.trim().parse::<u32>().ok());
    uid.is_some_and(|u|u!=0&&u==m.uid())
}
#[cfg(not(unix))]
async fn active_console()->bool{false}
/// Called only from a locally consented exact lease. Err means before
/// spawn; after spawn, even a timeout is an uncertain transaction rather
/// than proof of cancellation (MAU owns its XPC daemon).
pub async fn apply(plan:&Plan)->Result<(Option<i32>,String),String>{
    let args=install_args(plan).ok_or("Invalid exact Microsoft Office plan")?;
    let u=&plan.updates[0];let id=&u.name;
    if !cfg!(target_os="macos")||!std::io::stdin().is_terminal()||!std::io::stdout().is_terminal()||!active_console().await{
        return Err("MAU requires the active non-root employee Terminal".into())
    }
    if !trusted_updater().await||!protected_app(id){return Err("MAU or Office bundle path/signature is not trusted".into())}
    if !registrations().await.is_some_and(|v|registered(&v,id)){return Err("MAU registration changed or cannot be verified".into())}
    let Some(Catalogue::Rows(rows))=catalogue().await else{return Err("MAU catalogue unavailable or MAU prerequisite update".into())};
    if rows.get(id).and_then(|v|canonical(v)).as_deref()!=Some(u.target.as_str()){
        return Err("MAU exact offered version changed; rescan and approve again".into())
    }
    let Some(name)=app_name(id)else{return Err("Unsupported Office app".into())};
    let Some(a)=super::macos_apps::inspect_global(name).await else{return Err("Office bundle no longer available".into())};
    if identity(&a)!=Some(id.as_str())||installed(&a).and_then(|v|canonical(&v)).as_deref()!=Some(u.installed.as_str())||!protected_app(id)
        ||!signed(&app_path(id).ok_or("Invalid app path")?,app_bundle(id)).await{
        return Err("Office identity or installed build changed; rescan and approve again".into())
    }
    if !active_console().await||!super::cask::bundle_idle(&format!("{name}.app"),app_bundle(id).ok_or("Invalid bundle ID")?).await{
        return Err("Office application/helper is running or process state is unknown; close it and try again".into())
    }
    // The native command explicitly pins the build. No --terminate,
    // --all, sudo, shell, arbitrary URL or update of MAU.
    if !protected_path(Path::new(CLI),true,true)||!protected_app(id)||!active_console().await{
        return Err("MAU, bundle or console changed; nothing started".into())
    }
    let mut child=Command::new(CLI).args(&args).env_clear()
        .env("PATH","/usr/bin:/bin:/usr/sbin:/sbin").env("LC_ALL","C").env("LANG","C")
        .envs(std::env::var_os("HOME").map(|v|("HOME",v)))
        .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).kill_on_drop(true).spawn()
        .map_err(|_|"Could not start Microsoft AutoUpdate".to_owned())?;
    match timeout(Duration::from_secs(660),child.wait()).await{
        Ok(Ok(s))=>Ok((s.code(),"MAU command completed; verify the installed build independently".into())),
        _=>Ok((None,"MAU wait timed out or failed; native daemon may continue; verify manually before retry".into())),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn list_strict(){
        let text="Checking for updates...\nUpdates available:\n MSWD2019 Word Update 16.39.0 (20071300)\n XCEL2019 16.40.20081000 Excel Update\n WDAV00 Defender Update 101.1\n";
        let Catalogue::Rows(r)=parse(text).unwrap()else{panic!()};
        assert_eq!(r.len(),2);assert_eq!(r["MSWD2019"],"16.39.0@20071300");assert_eq!(r["XCEL2019"],"16.40@20081000");
        assert_eq!(parse("Checking for updates...\nNo updates available."),Some(Catalogue::Rows(BTreeMap::new())));
        assert_eq!(parse("Updates available:\n MSau04 AutoUpdate 4.80\n MSWD2019 Word Update 16.39.0 (20071300)"),Some(Catalogue::Prerequisite));
        for bad in ["","Checking for updates...","Updates available:","No updates available\nError","Updates available:\n MSWD2019 Word Update 16.39","Updates available:\n MSWD2019 16.39.20071300 16.40.20081000","Updates available:\n MSWD2019 Word Update 16.39.0 (20071300)\n MSWD2019 Word Update 16.39.0 (20071300)"]{assert!(parse(bad).is_none(),"{bad}")}
    }
    #[test]fn exact_native_command_and_registration(){
        use serde_json::json;
        let u=Update{source:PatchSource::MicrosoftOffice,name:"MSWD2019".into(),installed:"16.39@20071300".into(),target:"16.40@20081000".into(),rpm_pin:None,cask_pin:None};
        let plan=Plan{updates:vec![u.clone()]};
        assert_eq!(install_args(&plan).unwrap(),vec!["--install","--apps","MSWD2019","--version","16.40.20081000","--wait","600"]);
        for bad in ["WDAV00","--all","OPIM2019","TEAMS21","MSau04"]{
            let mut v=u.clone();v.name=bad.into();assert!(install_args(&Plan{updates:vec![v]}).is_none());
        }
        for bad in ["16.40.1@20081000","16.40.0@20081000","16.40@20070000","16.40@20081000 --all"]{
            let mut v=u.clone();v.target=bad.into();assert!(install_args(&Plan{updates:vec![v]}).is_none());
        }
        assert!(install_args(&Plan{updates:vec![u.clone(),u]}).is_none());
        let good=json!({"/Applications/Microsoft Word.app":{"Application ID":"MSWD2019"},"/Applications/Microsoft Defender.app":{"Application ID":"WDAV00"}});
        assert!(registered(&good,"MSWD2019"));
        assert!(!registered(&good,"WDAV00"));
        assert!(!registered(&json!({"/tmp/Microsoft Word.app":{"Application ID":"MSWD2019"}}),"MSWD2019"));
        let mut duplicate=good.clone();duplicate["/tmp/other.app"]=json!({"Application ID":"mswd2019"});
        assert!(!registered(&duplicate,"MSWD2019"));
        assert_eq!(canonical("16.40.0@20081000").unwrap(),"16.40@20081000");
        assert!(newer("16.40.2@20071300","16.40@20081000")); // legacy review only
        assert!(!native_upgrade("MSWD2019","16.40.2@20071300","16.40@20081000"));
    }
    #[test]fn version_order(){
        assert!(newer("16.9@19010100","16.10@19020100"));
        assert!(!newer("16.40@20071300","16.39@20081000"));
        assert!(!newer("16.40@20071300","16.40.1@20071300"));
        assert!(!newer("16.40@20071300","16.40@20071100"));
        assert!(!newer("16.40@20071300","17.1@20081000"));
    }
}

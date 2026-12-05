//! Read-only pilot for Microsoft AutoUpdate on macOS. No installation,
//! configuration changes, disclosure of preferences or arbitrary app IDs.
use super::macos_apps::{Application,Origin,Scope,Signature};
use crate::{Inventory,Platform,MAX_PACKAGES};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,BTreeSet},path::{Path,PathBuf},process::Stdio,time::Duration};
use tokio::{process::Command,time::timeout};

pub const SOURCE:&str="microsoft_office_review";
pub const CATALOG:&str="microsoft_office_catalog";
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
pub struct Observation{pub app_id:String,pub installed:String,pub target:String}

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
    (apps.iter().filter(|x|x.bundle_id==a.bundle_id).count()==1).then_some(id)
}
fn complete(i:&Inventory)->bool{
    i.platform==Platform::Macos&&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,10))
        &&["app_bundle","app_store_receipts"].iter().all(|tag|i.sources.iter().filter(|s|s.source==*tag).count()==1&&i.sources.iter().any(|s|s.source==*tag&&s.state=="ok"))
        &&i.sources.iter().filter(|s|s.source==super::homebrew::CASK).count()==1
        &&i.sources.iter().any(|s|s.source==super::homebrew::CASK&&matches!(s.state.as_str(),"ok"|"not_supported"))
        &&!i.sources.iter().any(|s|s.source=="inventory_limit")
}
pub fn valid_inventory(i:&Inventory)->bool{
    if i.packages.iter().any(|p|p.source==SOURCE||p.source==CATALOG)||i.available.iter().any(|a|a.source==CATALOG){return false}
    let mut expected=BTreeMap::new();
    for a in &i.mac_apps{
        let Some(o)=&a.microsoft_update else{continue};
        if !complete(i)||unique_identity(a,&i.mac_apps)!=Some(o.app_id.as_str())||installed(a).as_ref()!=Some(&o.installed)
            ||!newer(&o.installed,&o.target)||expected.insert(o.app_id.as_str(),o.target.as_str()).is_some(){return false}
    }
    let mut actual=BTreeMap::new();
    for a in i.available.iter().filter(|a|a.source==SOURCE){
        if a.cask_pin.is_some()||actual.insert(a.name.as_str(),a.target.as_str()).is_some(){return false}
    }
    actual==expected && (expected.is_empty()||i.sources.iter().filter(|s|s.source==CATALOG).count()==1&&i.sources.iter().any(|s|s.source==CATALOG&&s.state=="ok"))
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
fn protected(path:&Path)->bool{
    use std::os::unix::fs::MetadataExt;
    let mut current=PathBuf::new();
    for c in path.components(){
        current.push(c);
        let Ok(m)=std::fs::symlink_metadata(&current)else{return false};
        // macOS uses root:admin directories. Treat only root and the
        // system admin group (gid 80) as privileged, never other writers.
        if m.file_type().is_symlink()||m.uid()!=0||m.mode()&0o002!=0||m.mode()&0o020!=0&&m.gid()!=80{return false}
        if current==path{if !m.is_file()||m.mode()&0o111==0{return false}}else if !m.is_dir(){return false}
    }
    true
}
#[cfg(not(unix))]
fn protected(_: &Path)->bool{false}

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
pub(super) async fn collect(i:&mut Inventory){
    use super::{status,candidate};
    if !complete(i)||i.packages.len()>=MAX_PACKAGES||i.available.len().saturating_add(APPS.len())>=MAX_PACKAGES{status(i,CATALOG,"unavailable","Incomplete application or Homebrew evidence; MAU not queried");return}
    let eligible=i.mac_apps.iter().enumerate().filter_map(|(n,a)|unique_identity(a,&i.mac_apps).map(|id|(n,id))).collect::<Vec<_>>();
    if eligible.is_empty(){status(i,CATALOG,"not_supported","No unique non-Store/non-Homebrew Microsoft Word, Excel or PowerPoint at standard paths");return}
    if !Path::new(CLI).exists(){status(i,CATALOG,"not_supported","Microsoft AutoUpdate CLI not installed at the standard path");return}
    if !protected(Path::new(CLI))||!signed(APP,Some("com.microsoft.autoupdate2")).await||!signed(CLI,None).await{
        status(i,CATALOG,"unavailable","Microsoft AutoUpdate path or Developer ID signature could not be verified");return
    }
    let Some(catalogue)=command(CLI,&["--list"],50).await.and_then(|t|parse(&t))else{
        status(i,CATALOG,"unavailable","MAU list failed, timed out or returned an unrecognized format; no installation");return
    };
    let Catalogue::Rows(rows)=catalogue else{
        status(i,CATALOG,"unavailable","MAU itself requires an update; Office observations withheld");return
    };
    // Verify every eligible bundle before publishing anything. A failed
    // verification must not be represented as an empty or complete catalogue.
    for (n,_) in &eligible{
        let a=&i.mac_apps[*n];
        let path=format!("/Applications/{}",a.relative_path);
        if !signed(&path,a.bundle_id.as_deref()).await{
            status(i,CATALOG,"unavailable","Microsoft Office Developer ID signature could not be verified");return
        }
    }
    let verified=eligible.len();
    for (n,id) in eligible{
        let Some(target)=rows.get(id)else{continue};
        let Some(old)=installed(&i.mac_apps[n])else{continue};
        if !newer(&old,target){continue}
        i.mac_apps[n].microsoft_update=Some(Observation{app_id:id.into(),installed:old,target:target.clone()});
        candidate(i,SOURCE,id,target);
    }
    status(i,CATALOG,"ok",&format!("Microsoft AutoUpdate local list; {verified} verified pilot app(s); review only, no installation"));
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
    #[test]fn version_order(){
        assert!(newer("16.9@19010100","16.10@19020100"));
        assert!(!newer("16.40@20071300","16.39@20081000"));
        assert!(!newer("16.40@20071300","16.40.1@20071300"));
        assert!(!newer("16.40@20071300","16.40@20071100"));
        assert!(!newer("16.40@20071300","17.1@20081000"));
    }
}

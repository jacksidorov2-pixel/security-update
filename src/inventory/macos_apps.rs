//! Read-only macOS bundle inventory and regional public App Store observations.
//! No account/receipt contents, downloads, login, Spotlight reindex or execution.
use crate::{Available,Inventory,Platform,valid_text};
use serde::{Deserialize,Serialize};
use serde_json::Value;
use std::{collections::{BTreeMap,BTreeSet},path::{Path,PathBuf,Component},process::Stdio,time::Duration};
use tokio::{process::Command,task::JoinSet,time::{timeout,timeout_at,Instant}};

pub const STORE_REVIEW:&str="app_store_review";
pub const STORE_MANUAL:&str="app_store_manual";
// Historical identities retained only for old agent/server compatibility.
// New agents accept any unique Mac Store listing with verified MAS signature.
pub const MANUAL_APPS:&[(&str,&str,&str)]=&[
    ("409201541","com.apple.iWork.Pages","Pages"),
    ("361309726","com.apple.iWork.Pages","Pages"),
    ("409203825","com.apple.iWork.Numbers","Numbers"),
    ("361304891","com.apple.iWork.Numbers","Numbers"),
    ("409183694","com.apple.iWork.Keynote","Keynote"),
    ("361285480","com.apple.iWork.Keynote","Keynote"),
];
pub fn manual_app(key:&str)->Option<&'static str>{
    let (id,bundle)=key.split_once(':')?;
    MANUAL_APPS.iter().find(|(i,b,_)|*i==id&&*b==bundle).map(|(_,_,n)|*n)
}
pub fn manual_key(key:&str)->bool{
    key.split_once(':').is_some_and(|(id,bundle)|store_id(id)&&bundle_id(bundle))
}
pub fn manual_version(v:&str)->bool{version_parts(v).is_some()}
pub fn manual_upgrade(key:&str,old:&str,target:&str)->bool{
    manual_key(key)&&compare(old,target)==Some(std::cmp::Ordering::Less)
}
pub const MAX_APPS:usize=2000;
const MAX_LOOKUP:usize=50;
const MAX_RESPONSE:usize=4*1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Scope{System,Global,User}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Origin{System,AppStoreReceipt,HomebrewReceipt,Unattributed,ConflictingEvidence}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Signature{Unavailable,AdHoc,SignedMetadata,IdentifierMismatch}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum StoreState{Newer,Same,Older,Incompatible,UnknownVersion}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreObservation{
    pub country:String,pub version:String,pub minimum_os:String,pub state:StoreState,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomebrewReceipt{pub key:String,pub version:String}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Application{
    pub name:String,pub scope:Scope,pub relative_path:String,
    pub bundle_id:Option<String>,pub short_version:Option<String>,pub build_version:Option<String>,
    pub signature:Signature,pub team_id:Option<String>,pub signer:Option<String>,
    pub origin:Origin,pub store_receipt:bool,pub store_id:Option<String>,
    pub homebrew_receipt:Option<HomebrewReceipt>,pub store_catalog:Option<StoreObservation>,
    #[serde(default,skip_serializing_if="is_false")] pub apple_signature_verified:bool,
    #[serde(default,skip_serializing_if="Option::is_none")] pub microsoft_update:Option<super::mau::Observation>,
    #[serde(default,skip_serializing_if="is_false")] pub microsoft_signature_verified:bool,
}
#[derive(Debug,Clone)]
pub(super) struct BrewPath{pub path:PathBuf,pub receipt:HomebrewReceipt}
fn is_false(v:&bool)->bool{!*v}
fn bundle_id(v:&str)->bool{
    valid_text(v,200)&&v.contains('.')&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b".-".contains(&b))
}
fn store_id(v:&str)->bool{
    !v.is_empty()&&v.len()<=20&&v.bytes().all(|b|b.is_ascii_digit())&&!v.starts_with('0')&&v.parse::<u64>().is_ok()
}
fn team_id(v:&str)->bool{v.len()==10&&v.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())}
fn country(v:&str)->bool{v.len()==2&&v.bytes().all(|b|b.is_ascii_lowercase())}
fn relative(v:&str)->bool{
    valid_text(v,240)&&!v.starts_with('/')&&v.split('/').count()<=3
        &&v.split('/').all(|s|!s.is_empty()&&s!="."&&s!=".."&&!s.starts_with('.'))
        &&Path::new(v).extension().is_some_and(|s|s=="app")
}
fn version_parts(v:&str)->Option<Vec<u32>>{
    if !valid_text(v,60){return None}
    let mut parts=v.split('.').map(|s|{
        if s.is_empty()||s.len()>9||!s.bytes().all(|b|b.is_ascii_digit()){return None}
        s.parse::<u32>().ok()
    }).collect::<Option<Vec<_>>>()?;
    if parts.len()>6{return None}while parts.len()>1&&parts.last()==Some(&0){parts.pop();}
    Some(parts)
}
fn compare(a:&str,b:&str)->Option<std::cmp::Ordering>{
    let mut a=version_parts(a)?;let mut b=version_parts(b)?;
    let n=a.len().max(b.len());a.resize(n,0);b.resize(n,0);Some(a.cmp(&b))
}
fn store_state(installed:Option<&str>,target:&str,minimum:&str,os:&str)->StoreState{
    use std::cmp::Ordering::*;
    if compare(os,minimum)==Some(Less){return StoreState::Incompatible}
    if compare(os,minimum).is_none(){return StoreState::UnknownVersion}
    match installed.and_then(|v|compare(v,target)){
        Some(Less)=>StoreState::Newer,Some(Equal)=>StoreState::Same,Some(Greater)=>StoreState::Older,None=>StoreState::UnknownVersion,
    }
}
impl Application{
    pub fn observed_version(&self)->Option<&str>{self.short_version.as_deref().or(self.build_version.as_deref())}
    pub fn store_key(&self)->Option<String>{
        if self.origin!=Origin::AppStoreReceipt{return None}
        let id=self.store_id.as_deref()?;let bundle=self.bundle_id.as_deref()?;
        (store_id(id)&&bundle_id(bundle)).then(||format!("{id}:{bundle}"))
    }
}
fn valid_receipt(r:&HomebrewReceipt)->bool{
    let Some((arch,full))=r.key.split_once(':')else{return false};
    let parts:Vec<_>=full.split('/').collect();
    matches!(arch,"aarch64"|"x86_64")&&parts.len()==3&&r.key.len()<=300&&parts.iter().all(|p|token(p))
        && valid_text(&r.version,300)
}
fn token(v:&str)->bool{!v.is_empty()&&v.len()<=120&&v.as_bytes()[0].is_ascii_alphanumeric()&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b"@._+-".contains(&b))}
fn legacy_identity(a:&Application)->bool{
    a.scope==Scope::Global&&a.origin==Origin::AppStoreReceipt&&a.store_receipt&&a.homebrew_receipt.is_none()
        &&a.signature==Signature::SignedMetadata&&a.store_key().as_ref().and_then(|k|manual_app(k))
            .is_some_and(|n|a.name==n&&a.relative_path==format!("{n}.app"))
        &&a.short_version.as_ref().is_some_and(|v|manual_version(v))
        &&a.build_version.is_some()
}
fn manual_identity(a:&Application)->bool{
    a.scope!=Scope::System&&a.origin==Origin::AppStoreReceipt&&a.store_receipt&&a.homebrew_receipt.is_none()
        &&a.signature==Signature::SignedMetadata&&a.store_key().is_some()
        &&relative(&a.relative_path)&&a.short_version.as_ref().is_some_and(|v|manual_version(v))&&a.build_version.is_some()
}
fn expanded_agent(i:&Inventory)->bool{crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,22))}
pub fn restrict_legacy_signatures(i:&mut Inventory){
    for a in &mut i.mac_apps{if !legacy_identity(a){a.apple_signature_verified=false;}}
}
pub fn manual_inventory_verified(i:&Inventory)->bool{
    i.platform==Platform::Macos&&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,8))
        &&["app_bundle","app_store_receipts"].iter().all(|n|i.sources.iter().any(|s|s.source==*n&&s.state=="ok"))
        &&!i.sources.iter().any(|s|s.source=="inventory_limit")
}
/// Check the actual installed unique bundle, even when the public catalogue
/// is unavailable after a previously consented manual handoff.
pub fn manual_installed<'a>(i:&'a Inventory,key:&str)->Option<&'a str>{
    if !manual_inventory_verified(i)||!manual_key(key){return None}
    let mut matches=unique_store_rows(&i.mac_apps).into_iter().filter(|(_,id,b)|format!("{id}:{b}")==key);
    let (n,_,_)=matches.next()?;if matches.next().is_some(){return None}
    let a=&i.mac_apps[n];
    if !a.apple_signature_verified||!manual_identity(a)||(!expanded_agent(i)&&!legacy_identity(a)){return None}
    a.short_version.as_deref()
}
pub fn manual_candidates(i:&Inventory)->Vec<crate::patch::Update>{
    if !manual_inventory_verified(i)||!valid_inventory(i){return vec![]}
    i.available.iter().filter(|a|a.source==STORE_REVIEW).filter_map(|a|{
        let old=manual_installed(i,&a.name)?;
        if !manual_upgrade(&a.name,old,&a.target){return None}
        Some(crate::patch::Update{source:crate::patch::PatchSource::AppStoreManual,name:a.name.clone(),
            installed:old.to_owned(),target:a.target.clone(),rpm_pin:None,cask_pin:None})
    }).collect()
}
// Generic manual vendor handoff: a stable observed bundle identity, not an
// executable path or an assertion that the publisher's offer is verified.
// No application allowlist, URL, command, package download or elevation.
pub fn bundle_handoff_key(a:&Application)->Option<String>{
    use sha2::{Sha256,Digest};
    if a.scope==Scope::System||!relative(&a.relative_path)||!valid_text(&a.name,240)
        ||!a.observed_version().is_some_and(bundle_handoff_version){return None}
    let identity=serde_json::to_vec(&(a.scope,&a.relative_path,&a.bundle_id,&a.signature,&a.team_id,&a.signer,&a.origin)).ok()?;
    let hash=format!("{:x}",Sha256::digest(identity));
    let name:String=a.name.chars().take_while({
        let mut bytes=0;move |c|{bytes+=c.len_utf8();bytes<=200}
    }).collect();
    Some(format!("{name}#{hash}"))
}
pub fn bundle_handoff_version(v:&str)->bool{
    valid_text(v,200)&&v.trim()==v&&!matches!(v.to_ascii_lowercase().as_str(),"latest"|"unknown"|"current"|"newest")
}
pub fn bundle_handoff_valid_key(key:&str)->bool{
    key.rsplit_once('#').is_some_and(|(n,h)|valid_text(n,200)&&h.len()==64&&h.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')))
}
pub fn bundle_handoff_upgrade(key:&str,old:&str,target:&str)->bool{
    bundle_handoff_valid_key(key)&&bundle_handoff_version(old)&&bundle_handoff_version(target)&&old!=target
        &&compare(old,target).is_none_or(|o|o==std::cmp::Ordering::Less)
}
pub fn bundle_handoff_inventory(i:&Inventory)->bool{
    i.platform==Platform::Macos&&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,23))
        &&i.sources.iter().any(|s|s.source=="app_bundle"&&s.state=="ok")
        &&!i.sources.iter().any(|s|s.source=="inventory_limit")
}
pub fn bundle_handoff_installed<'a>(i:&'a Inventory,key:&str)->Option<&'a str>{
    if !bundle_handoff_inventory(i)||!bundle_handoff_valid_key(key){return None}
    let mut found=i.mac_apps.iter().filter(|a|bundle_handoff_key(a).as_deref()==Some(key));
    let app=found.next()?;if found.next().is_some(){return None}
    app.observed_version()
}
fn valid_app(a:&Application,os:&str)->bool{
    if !relative(&a.relative_path)||!valid_text(&a.name,240)||Path::new(&a.relative_path).file_stem().and_then(|s|s.to_str())!=Some(a.name.as_str())
        ||a.bundle_id.as_ref().is_some_and(|s|!bundle_id(s))
        ||a.short_version.as_ref().is_some_and(|s|!valid_text(s,200))
        ||a.build_version.as_ref().is_some_and(|s|!valid_text(s,200))
        ||a.signer.as_ref().is_some_and(|s|!valid_text(s,200))
        ||a.team_id.as_ref().is_some_and(|s|!team_id(s))
        ||(a.signature!=Signature::SignedMetadata&&(a.signer.is_some()||a.team_id.is_some()))
        ||a.store_id.as_ref().is_some_and(|s|!a.store_receipt||!store_id(s))
        ||a.homebrew_receipt.as_ref().is_some_and(|r|!valid_receipt(r)){return false}
    let origin_ok=match a.origin{
        Origin::System=>a.scope==Scope::System&&a.homebrew_receipt.is_none(),
        Origin::AppStoreReceipt=>a.scope!=Scope::System&&a.store_receipt&&a.homebrew_receipt.is_none(),
        Origin::HomebrewReceipt=>a.scope!=Scope::System&&!a.store_receipt&&a.homebrew_receipt.is_some(),
        Origin::Unattributed=>a.scope!=Scope::System&&!a.store_receipt&&a.homebrew_receipt.is_none(),
        Origin::ConflictingEvidence=>a.scope!=Scope::System,
    };
    origin_ok&&(!a.apple_signature_verified||manual_identity(a))&&a.store_catalog.as_ref().is_none_or(|s|a.store_key().is_some()&&country(&s.country)
        &&version_parts(&s.version).is_some()&&version_parts(&s.minimum_os).is_some()
        &&s.state==store_state(a.short_version.as_deref(),&s.version,&s.minimum_os,os))
}
/// The review-only catalog is a projection of consistent typed bundle data.
/// This projection never creates an executable installation candidate.
pub fn valid_inventory(i:&Inventory)->bool{
    if i.mac_apps.len()>MAX_APPS||(!i.mac_apps.is_empty()&&i.platform!=Platform::Macos){return false}
    let mut paths=BTreeSet::new();let mut ids=BTreeMap::new();let mut bundles=BTreeMap::new();
    for a in &i.mac_apps{
        if !valid_app(a,&i.os_version)||(!expanded_agent(i)&&a.apple_signature_verified&&!legacy_identity(a))||!paths.insert((a.scope,a.relative_path.as_str())){return false}
        if let Some(id)=&a.store_id{*ids.entry(id.as_str()).or_insert(0usize)+=1;}
        if let Some(b)=&a.bundle_id{*bundles.entry(b.as_str()).or_insert(0usize)+=1;}
        if let Some(r)=&a.homebrew_receipt{
            if !i.packages.iter().any(|p|p.source==super::homebrew::CASK&&p.name==r.key&&p.version==r.version){return false}
        }
    }
    let mut expected=BTreeMap::new();let mut region=None;
    for a in &i.mac_apps{
        if let Some(s)=&a.store_catalog{
            let (Some(id),Some(b),Some(k))=(a.store_id.as_deref(),a.bundle_id.as_deref(),a.store_key())else{return false};
            if ids.get(id)!=Some(&1)||bundles.get(b)!=Some(&1)||region.is_some_and(|r|r!=s.country.as_str()){return false}
            region=Some(s.country.as_str());
            if s.state==StoreState::Newer{expected.insert(k,s.version.as_str());}
        }
    }
    if i.available.iter().any(|a|a.source==STORE_MANUAL)||i.packages.iter().any(|a|a.source==STORE_MANUAL){return false}
    let mut actual=BTreeMap::new();
    for a in i.available.iter().filter(|a|a.source==STORE_REVIEW){
        if a.cask_pin.is_some()||actual.insert(a.name.clone(),a.target.as_str()).is_some(){return false}
    }
    // An inventory limit can truncate the final candidate list; do not accept
    // arbitrary extra observations, and otherwise require the exact projection.
    actual==expected || (i.sources.iter().any(|s|s.source=="inventory_limit")&&actual.iter().all(|(k,v)|expected.get(k)==Some(v)))
}
pub fn installed_review<'a>(i:&'a Inventory,key:&str)->Option<&'a str>{
    let mut a=i.mac_apps.iter().filter(|a|a.store_key().as_deref()==Some(key));
    let row=a.next()?;if a.next().is_some(){return None}row.short_version.as_deref()
}
fn regular(p:&Path,max:u64)->bool{std::fs::symlink_metadata(p).is_ok_and(|m|m.is_file()&&!m.file_type().is_symlink()&&m.len()>0&&m.len()<=max)}
fn directory(p:&Path)->bool{std::fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&!m.file_type().is_symlink())}
fn json_file(p:&Path)->Option<Value>{
    if !regular(p,2*1024*1024){return None}serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}
// Fast local change detection for all discovered bundles, independent of the
// application name, vendor, CVE database and remote update catalogues.
#[cfg(unix)]
fn bundle_stamp_for_roots(roots:&[(Scope,PathBuf)])->Option<u64>{
    use std::{hash::{Hash,Hasher},os::unix::fs::MetadataExt};
    let (paths,complete)=discover(roots);
    if !complete&&paths.is_empty(){return None}
    let mut h=std::collections::hash_map::DefaultHasher::new();
    complete.hash(&mut h);paths.len().hash(&mut h);
    for p in paths{
        (p.scope as u8,&p.relative,&p.path).hash(&mut h);
        let plist=p.path.join("Contents/Info.plist");
        if !directory(&p.path.join("Contents")){0u8.hash(&mut h);continue}
        match std::fs::symlink_metadata(&plist){
            Ok(m) if m.is_file()&&!m.file_type().is_symlink()=>{
                1u8.hash(&mut h);
                (m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()).hash(&mut h);
            }
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>0u8.hash(&mut h),
            _=>2u8.hash(&mut h), // inaccessible or unsupported entry does not disable all other apps
        }
    }
    Some(h.finish())
}
pub fn bundle_change_stamp()->Option<u64>{
    #[cfg(target_os="macos")]
    {return bundle_stamp_for_roots(&roots())}
    #[cfg(not(target_os="macos"))]
    {None}
}
fn roots()->Vec<(Scope,PathBuf)>{
    let mut roots=vec![(Scope::Global,PathBuf::from("/Applications")),(Scope::System,PathBuf::from("/System/Applications"))];
    if let Some(home)=std::env::var_os("HOME"){let home=PathBuf::from(home);if home.is_absolute(){roots.push((Scope::User,home.join("Applications")));}}
    roots
}
#[derive(Debug,Clone)]
struct BundlePath{scope:Scope,path:PathBuf,relative:String}
fn discover(roots:&[(Scope,PathBuf)])->(Vec<BundlePath>,bool){
    let mut result=vec![];let mut complete=true;let mut scanned=0usize;
    let mut stack=roots.iter().map(|(s,p)|(*s,p.clone(),p.clone(),0usize)).collect::<Vec<_>>();
    while let Some((scope,root,dir,depth))=stack.pop(){
        match std::fs::symlink_metadata(&dir){
            Ok(m) if m.is_dir()&&!m.file_type().is_symlink()=>{},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>continue,
            _=>{complete=false;continue}
        }
        let entries=match std::fs::read_dir(&dir){Ok(e)=>e,Err(_)=>{complete=false;continue}};
        for e in entries{
            scanned+=1;if scanned>20000||result.len()>=MAX_APPS{return (result,false)}
            let Ok(e)=e else{complete=false;continue};
            let path=e.path();let Ok(ty)=e.file_type()else{complete=false;continue};
            if !ty.is_dir()||ty.is_symlink()||e.file_name().to_string_lossy().starts_with('.') {continue}
            if path.extension().is_some_and(|x|x=="app"){
                let Some(rel)=path.strip_prefix(&root).ok().and_then(|s|s.to_str()).filter(|s|relative(s))else{complete=false;continue};
                result.push(BundlePath{scope,path:path.clone(),relative:rel.into()});
            }else if depth<2{stack.push((scope,root.clone(),path,depth+1))}
            // Stop at app bundles, not embedded helpers/plugins; depth limited.
        }
    }
    result.sort_by(|a,b|(&a.scope,&a.relative).cmp(&(&b.scope,&b.relative)));
    (result,complete)
}
async fn output(exe:&str,args:&[&str],secs:u64)->Option<std::process::Output>{
    let o=timeout(Duration::from_secs(secs),Command::new(exe).args(args).env_clear()
        .env("PATH","/usr/bin:/bin:/usr/sbin:/sbin").env("LC_ALL","C").envs(std::env::var_os("HOME").map(|v|("HOME",v)))
        .stdin(Stdio::null()).kill_on_drop(true).output()).await.ok()?.ok()?;
    (o.status.success()&&o.stdout.len()<=MAX_RESPONSE&&o.stderr.len()<=65536).then_some(o)
}
async fn text(exe:&str,args:&[&str],secs:u64)->Option<String>{Some(String::from_utf8(output(exe,args,secs).await?.stdout).ok()?.trim().to_owned())}
fn field(raw:&Value,key:&str,limit:usize)->Option<String>{
    raw[key].as_str().map(str::to_owned).or_else(||raw[key].as_u64().map(|v|v.to_string())).filter(|s|valid_text(s,limit))
}
async fn plist(path:&Path)->Option<(Option<String>,Option<String>,Option<String>)>{
    if !regular(path,1024*1024){return None}
    let p=path.to_str()?;
    if let Some(o)=output("/usr/bin/plutil",&["-convert","json","-o","-",p],5).await{
        if let Ok(v)=serde_json::from_slice::<Value>(&o.stdout){
            return Some((field(&v,"CFBundleIdentifier",200).filter(|s|bundle_id(s)),field(&v,"CFBundleShortVersionString",200),field(&v,"CFBundleVersion",200)))
        }
    }
    // Some real plists contain date/data values not representable in JSON.
    let id_args=["-extract","CFBundleIdentifier","raw","-o","-",p];
    let version_args=["-extract","CFBundleShortVersionString","raw","-o","-",p];
    let build_args=["-extract","CFBundleVersion","raw","-o","-",p];
    let (id,v,b)=tokio::join!(
        text("/usr/bin/plutil",&id_args,4),
        text("/usr/bin/plutil",&version_args,4),
        text("/usr/bin/plutil",&build_args,4));
    if id.is_none()&&v.is_none()&&b.is_none(){return None}
    Some((id.filter(|v|bundle_id(v)),v.filter(|v|valid_text(v,200)),b.filter(|v|valid_text(v,200))))
}
fn signature(raw:&str,id:Option<&str>)->(Signature,Option<String>,Option<String>){
    let mut identifiers=raw.lines().filter_map(|l|l.strip_prefix("Identifier="));
    let Some(observed)=identifiers.next()else{return (Signature::Unavailable,None,None)};
    if identifiers.next().is_some()||id.is_some_and(|i|i!=observed){return (Signature::IdentifierMismatch,None,None)}
    if raw.lines().any(|l|l=="Signature=adhoc"){return (Signature::AdHoc,None,None)}
    let mut teams=raw.lines().filter_map(|l|l.strip_prefix("TeamIdentifier="));
    let team=teams.next().filter(|v|team_id(v)).map(str::to_owned);if teams.next().is_some(){return (Signature::Unavailable,None,None)}
    let signer=raw.lines().find_map(|l|l.strip_prefix("Authority=")).filter(|s|valid_text(s,200)).map(str::to_owned);
    if team.is_none()&&signer.is_none(){return (Signature::Unavailable,None,None)}
    (Signature::SignedMetadata,team,signer)
}
async fn apple_signed_bundle(path:&Path,bundle:&str)->bool{
    let Some(path)=path.to_str()else{return false};
    if !bundle_id(bundle){return false}
    // Apple's anchor (not "anchor apple generic") restricts this to
    // Apple-signed code. No execution, no elevation and no receipt contents.
    let requirement=format!("=anchor apple and identifier = \"{bundle}\"");
    output("/usr/bin/codesign",&["--verify","--strict","-R",&requirement,path],20).await.is_some()
}
// Apple TN3127: this leaf extension identifies the Apple Mac OS
// Application Signing certificate, not arbitrary Developer ID code.
// https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements/
async fn store_signed_bundle(path:&Path,bundle:&str)->bool{
    let Some(path)=path.to_str()else{return false};
    if !bundle_id(bundle){return false}
    let requirement=format!("=anchor apple generic and identifier = \"{bundle}\" and certificate leaf[field.1.2.840.113635.100.6.1.9] exists");
    output("/usr/bin/codesign",&["--verify","--strict","-R",&requirement,path],20).await.is_some()
}
async fn inspect(p:BundlePath)->Option<(PathBuf,Application)>{
    let contents=p.path.join("Contents");if !directory(&contents){return None}
    let (id,short,build)=plist(&contents.join("Info.plist")).await?;
    let path=p.path.to_str()?;
    let sig=output("/usr/bin/codesign",&["-d","--verbose=4",path],6).await.and_then(|v|String::from_utf8(v.stderr).ok())
        .map(|s|signature(&s,id.as_deref())).unwrap_or((Signature::Unavailable,None,None));
    // Test the marker, never read the receipt (contains account-linked data).
    let receipt=directory(&contents.join("_MASReceipt"))&&regular(&contents.join("_MASReceipt/receipt"),16*1024*1024);
    let sid=if receipt&&p.scope!=Scope::System{
        text("/usr/bin/mdls",&["-raw","-name","kMDItemAppStoreAdamID",path],4).await.map(|s|s.trim_end_matches('\0').to_owned()).filter(|s|store_id(s))
    }else{None};
    let name=Path::new(&p.relative).file_stem()?.to_str()?.to_owned();
    let origin=if p.scope==Scope::System{Origin::System}else if receipt{Origin::AppStoreReceipt}else{Origin::Unattributed};
    let a=Application{name,scope:p.scope,relative_path:p.relative,bundle_id:id,short_version:short,build_version:build,
        signature:sig.0,team_id:sig.1,signer:sig.2,origin,store_receipt:receipt,store_id:sid,homebrew_receipt:None,store_catalog:None,apple_signature_verified:false,microsoft_update:None,microsoft_signature_verified:false};
    Some((p.path,a))
}
pub(super) async fn inspect_global(name:&str)->Option<Application>{
    let relative=format!("{name}.app");
    let path=PathBuf::from("/Applications").join(&relative);
    if !directory(&path){return None}
    inspect(BundlePath{scope:Scope::Global,path,relative}).await.map(|(_,a)|a)
}
fn associate(path:&Path,a:&mut Application,brew:&[BrewPath]){
    if a.scope==Scope::System{return}
    let mut matches=brew.iter().filter(|b|b.path==path);
    if let Some(r)=matches.next(){
        if matches.next().is_some(){a.origin=Origin::ConflictingEvidence;return}
        a.homebrew_receipt=Some(r.receipt.clone());a.origin=if a.store_receipt{Origin::ConflictingEvidence}else{Origin::HomebrewReceipt};
    }
}
fn safe_absolute(p:&Path)->bool{p.is_absolute()&&p.components().all(|c|matches!(c,Component::RootDir|Component::Normal(_)))}
fn configured_appdir(config:&Value)->Option<PathBuf>{
    if !config.as_object()?.keys().all(|k|matches!(k.as_str(),"default"|"env"|"explicit")){return None}
    let mut path=PathBuf::from("/Applications");
    for k in ["default","env","explicit"]{
        if let Some(v)=config.get(k){
            if v.is_null(){continue}
            if let Some(val)=v.as_object()?.get("appdir"){
                let s=val.as_str()?;path=if let Some(rest)=s.strip_prefix("~/"){PathBuf::from(std::env::var_os("HOME")?).join(rest)}else{PathBuf::from(s)};
            }
        }
    }
    if !safe_absolute(&path)||!roots().iter().any(|(scope,root)|*scope!=Scope::System&&*root==path){return None}
    Some(path)
}
fn artifact_paths(artifacts:&Value,appdir:&Path)->Vec<PathBuf>{
    let mut paths=BTreeSet::new();
    if let Some(rows)=artifacts.as_array(){
        for row in rows{
            let Some(args)=row["app"].as_array()else{continue};
            if !matches!(args.len(),1|2){continue}
            let Some(source)=args[0].as_str().filter(|v|relative(v)&&!v.contains('/'))else{continue};
            let dest=if args.len()==2{
                let Some(target)=args[1].as_object().filter(|m|m.len()==1).and_then(|m|m.get("target")).and_then(Value::as_str)else{continue};target
            }else{source};
            if !relative(dest){continue}
            let path=appdir.join(dest);
            if row.get("target").is_some_and(|t|t.as_str().map(Path::new)!=Some(path.as_path())){continue}
            paths.insert(path);
        }
    }
    paths.into_iter().collect()
}
/// Read only the old receipt's uninstall app targets; current brew recipes,
/// token/name guessing and executable Ruby receipts are not attribution proof.
pub(super) fn brew_paths(prefix:&Path,key:&str,installed:&str)->Vec<BrewPath>{
    let Some((_,full))=key.split_once(':')else{return vec![]};
    let Some((tap,tok))=full.rsplit_once('/')else{return vec![]};
    let info=HomebrewReceipt{key:key.into(),version:installed.into()};
    if !valid_receipt(&info)||!token(tok){return vec![]}
    let room=prefix.join("Caskroom");let cask=room.join(tok);let meta=cask.join(".metadata");
    if !directory(&room)||!directory(&cask)||!directory(&meta){return vec![]}
    let Some(tab)=json_file(&meta.join("INSTALL_RECEIPT.json"))else{return vec![]};
    if tab["source"]["tap"]!=tap||tab["source"]["version"]!=installed{return vec![]}
    let Some(appdir)=json_file(&meta.join("config.json")).and_then(|v|configured_appdir(&v))else{return vec![]};
    artifact_paths(&tab["uninstall_artifacts"],&appdir).into_iter().map(|path|BrewPath{path,receipt:info.clone()}).collect()
}
fn locale_country(locale:&str)->Option<String>{
    let locale=locale.split('@').next()?;let (_,region)=locale.rsplit_once('_')?;
    let v=region.to_ascii_lowercase();country(&v).then_some(v)
}
fn unique_store_rows(apps:&[Application])->Vec<(usize,String,String)>{
    let mut ids=BTreeMap::new();let mut bundles=BTreeMap::new();
    for a in apps{
        if let Some(id)=&a.store_id{*ids.entry(id.as_str()).or_insert(0usize)+=1;}
        if let Some(b)=&a.bundle_id{*bundles.entry(b.as_str()).or_insert(0usize)+=1;}
    }
    apps.iter().enumerate().filter_map(|(n,a)|{
        a.store_key()?;let id=a.store_id.as_ref()?;let b=a.bundle_id.as_ref()?;
        (ids.get(id.as_str())==Some(&1)&&bundles.get(b.as_str())==Some(&1)).then(||(n,id.clone(),b.clone()))
    }).collect()
}
fn lookup_response(raw:&Value,requested:&BTreeMap<String,String>)->Option<BTreeMap<String,(String,String)>>{
    let rows=raw["results"].as_array()?;if rows.len()>MAX_LOOKUP*2||raw["resultCount"].as_u64()!=Some(rows.len() as u64){return None}
    let mut found=BTreeMap::new();let mut seen=BTreeSet::new();
    for r in rows{
        let Some(id)=r["trackId"].as_u64().map(|v|v.to_string())else{continue};
        let Some(bundle)=requested.get(&id)else{continue};
        if !seen.insert(id.clone()){return None}
        // Cross-platform/universal iOS records and unrecognised versions are
        // not reliable evidence of a macOS release. Never guess by app name.
        if r["kind"]!="mac-software"||r["bundleId"]!=bundle.as_str(){continue}
        let Some(version)=r["version"].as_str().filter(|s|version_parts(s).is_some())else{continue};
        let Some(min)=r["minimumOsVersion"].as_str().filter(|s|version_parts(s).is_some())else{continue};
        found.insert(id,(version.into(),min.into()));
    }
    Some(found)
}
async fn lookup(country:&str,requested:&BTreeMap<String,String>)->Option<BTreeMap<String,(String,String)>>{
    if requested.is_empty()||requested.len()>MAX_LOOKUP{return None}
    let ids=requested.keys().cloned().collect::<Vec<_>>().join(",");
    let client=reqwest::Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(7)).timeout(Duration::from_secs(18)).build().ok()?;
    let mut r=client.get("https://itunes.apple.com/lookup").query(&[("id",ids.as_str()),("country",country),("entity","macSoftware")])
        .send().await.ok()?.error_for_status().ok()?;
    let mut body=vec![];while let Some(chunk)=r.chunk().await.ok()?{
        if body.len()+chunk.len()>MAX_RESPONSE{return None}body.extend_from_slice(&chunk);
    }
    lookup_response(&serde_json::from_slice(&body).ok()?,requested)
}
async fn collect_store(i:&mut Inventory,enabled:bool){
    use super::status;
    let source="app_store_catalog";
    if !enabled{status(i,source,"not_supported","Public regional catalogue disabled by local configuration");return}
    let apps=unique_store_rows(&i.mac_apps);
    let receipt_count=i.mac_apps.iter().filter(|a|a.store_receipt&&a.scope!=Scope::System).count();
    if apps.is_empty(){
        let has=i.mac_apps.iter().any(|a|a.store_receipt&&a.scope!=Scope::System);
        status(i,source,if has{"unavailable"}else{"not_supported"},if has{"No unique App Store ID + bundle identity; check Spotlight (no reindex attempted)"}else{"No App Store receipt observed; no catalogue query"});return
    }
    let Some(region)=text("/usr/bin/defaults",&["read","-g","AppleLocale"],4).await.and_then(|s|locale_country(&s))else{
        status(i,source,"unavailable","System locale country unknown; no storefront assumed");return
    };
    let requested=apps.iter().take(MAX_LOOKUP).map(|(_,id,b)|(id.clone(),b.clone())).collect::<BTreeMap<_,_>>();
    let Some(found)=lookup(&region,&requested).await else{status(i,source,"unavailable","Apple public regional lookup failed or returned invalid data");return};
    for (n,id,_) in &apps{
        let Some((version,minimum_os))=found.get(id)else{continue};
        let a=&mut i.mac_apps[*n];let state=store_state(a.short_version.as_deref(),version,minimum_os,&i.os_version);
        if state==StoreState::Newer&&i.available.len()<crate::MAX_PACKAGES{
            if let Some(name)=a.store_key(){i.available.push(Available{source:STORE_REVIEW.into(),name,target:version.clone(),cask_pin:None});}
        }
        a.store_catalog=Some(StoreObservation{country:region.clone(),version:version.clone(),minimum_os:minimum_os.clone(),state});
    }
    status(i,source,if found.len()==receipt_count{"ok"}else{"unavailable"},&format!("Public Mac catalogue ({region}), matched {}/{} receipt markers; account/actual offer not verified; review only",found.len(),receipt_count));
}
// Keep metadata collection independent of signature verification. A slow
// signature check never removes an installed application from inventory.
async fn verify_store_signatures(i:&mut Inventory,rows:Vec<(usize,PathBuf,String,bool)>){
    let mut tasks=JoinSet::new();let mut iter=rows.into_iter();
    let check=|(n,path,bundle,legacy):(usize,PathBuf,String,bool)|async move{
        let ok=store_signed_bundle(&path,&bundle).await||(legacy&&apple_signed_bundle(&path,&bundle).await);
        (n,ok)
    };
    for row in iter.by_ref().take(8){tasks.spawn(check(row));}
    let deadline=Instant::now()+Duration::from_secs(60);
    while !tasks.is_empty(){
        match timeout_at(deadline,tasks.join_next()).await{
            Ok(Some(Ok((n,ok))))=>{i.mac_apps[n].apple_signature_verified=ok;},
            Ok(Some(Err(_)))=>{},
            _=>break
        }
        if let Some(row)=iter.next(){tasks.spawn(check(row));}
    }
    tasks.abort_all();
}
// Read the actual installed bundle versions independently of any package
// manager or remote catalogue. Association is done after the other local
// sources return; the observations themselves never depend on their success.
pub(super) struct AppScan{rows:Vec<(PathBuf,Application)>,complete:bool,total:usize}
pub(super) async fn scan()->AppScan{
    let (paths,discovery_complete)=discover(&roots());let mut complete=discovery_complete;let total=paths.len();
    let mut iter=paths.into_iter();let mut tasks=JoinSet::new();let mut rows=Vec::new();
    for p in iter.by_ref().take(8){tasks.spawn(inspect(p));}
    let deadline=Instant::now()+Duration::from_secs(55);
    while !tasks.is_empty(){
        match timeout_at(deadline,tasks.join_next()).await{
            Ok(Some(Ok(Some(row))))=>rows.push(row),
            Ok(Some(_))=>complete=false,
            _=>{complete=false;break}
        }
        if let Some(p)=iter.next(){tasks.spawn(inspect(p));}
    }
    tasks.abort_all();
    if rows.len()!=total{complete=false}
    AppScan{rows,complete,total}
}
pub(super) async fn finish(i:&mut Inventory,brew:&[BrewPath],store_enabled:bool,scan:AppScan){
    use super::{add,status};
    let AppScan{rows,complete:discovery_complete,total}=scan;
    let mut complete=discovery_complete;let mut signatures=Vec::new();
    for (path,mut app) in rows{
        associate(&path,&mut app,brew);
        if valid_app(&app,&i.os_version){
            if manual_identity(&app){if let Some(bundle)=app.bundle_id.clone(){signatures.push((i.mac_apps.len(),path,bundle,legacy_identity(&app)));}}
            if let Some(v)=app.observed_version(){add(i,"app_bundle",&app.name,v)}else{complete=false}
            i.mac_apps.push(app);
        }else{complete=false}
    }
    if i.mac_apps.len()!=total{complete=false}
    verify_store_signatures(i,signatures).await;
    i.mac_apps.sort_by(|a,b|(&a.scope,&a.relative_path).cmp(&(&b.scope,&b.relative_path)));
    status(i,"app_bundle",if complete&&!i.mac_apps.is_empty(){"ok"}else{"unavailable"},
        "Standard app roots, two folder levels; actual bundle versions; nested app helpers not scanned");
    status(i,"app_store_receipts",if complete{"ok"}else{"unavailable"},"Receipt marker and Spotlight numeric ID only; receipt contents and account never read");
    if store_enabled&&(!discovery_complete||i.mac_apps.len()!=total){
        status(i,"app_store_catalog","unavailable","Application discovery incomplete; no public catalogue query");
    }else{collect_store(i,store_enabled).await;}
}

#[cfg(test)]mod tests{
#[cfg(unix)]
#[test]
fn detects_arbitrary_bundle_changes(){
    let tmp=tempfile::tempdir().unwrap();
    let roots=vec![(Scope::Global,tmp.path().to_path_buf())];
    let path=tmp.path().join("Any Product.app/Contents");
    std::fs::create_dir_all(&path).unwrap();
    let plist=path.join("Info.plist");std::fs::write(&plist,b"1.0").unwrap();
    let a=bundle_stamp_for_roots(&roots).unwrap();
    assert_eq!(Some(a),bundle_stamp_for_roots(&roots));
    std::fs::write(path.join("new.plist"),b"2.0").unwrap();
    std::fs::rename(path.join("new.plist"),&plist).unwrap();
    let b=bundle_stamp_for_roots(&roots).unwrap();assert_ne!(a,b);
    std::fs::create_dir_all(tmp.path().join("Other Product.app/Contents")).unwrap();
    let c=bundle_stamp_for_roots(&roots).unwrap();assert_ne!(b,c);
    std::fs::remove_dir_all(tmp.path().join("Other Product.app")).unwrap();
    assert_eq!(Some(b),bundle_stamp_for_roots(&roots));
}

    use super::*;use serde_json::json;
    fn app()->Application{Application{name:"Demo".into(),scope:Scope::Global,relative_path:"Demo.app".into(),bundle_id:Some("org.example.demo".into()),short_version:Some("1.9".into()),build_version:Some("123".into()),signature:Signature::SignedMetadata,team_id:Some("AB12345678".into()),signer:Some("Developer ID Application: Demo".into()),origin:Origin::AppStoreReceipt,store_receipt:true,store_id:Some("1234567".into()),homebrew_receipt:None,store_catalog:None,apple_signature_verified:false,microsoft_update:None,microsoft_signature_verified:false}}
    #[test]fn generic_handoff_identity_and_version(){
        let mut a=app();let k=bundle_handoff_key(&a).unwrap();
        assert!(bundle_handoff_upgrade(&k,"1.9","1.10"));
        assert!(!bundle_handoff_upgrade(&k,"1.10","1.9"));
        assert!(!bundle_handoff_upgrade(&k,"1.9","latest"));
        a.short_version=Some("1.10".into());assert_eq!(bundle_handoff_key(&a).as_deref(),Some(k.as_str()));
        a.team_id=Some("XY12345678".into());assert_ne!(bundle_handoff_key(&a).as_deref(),Some(k.as_str()));
        a.scope=Scope::System;assert!(bundle_handoff_key(&a).is_none());
    }
    #[test]fn identities_and_catalog(){
        let mut a=app();assert!(valid_app(&a,"15.2"));assert_eq!(a.store_key().unwrap(),"1234567:org.example.demo");
        let req=BTreeMap::from([("1234567".into(),"org.example.demo".into())]);
        let row=json!({"trackId":1234567,"bundleId":"org.example.demo","kind":"mac-software","version":"1.10","minimumOsVersion":"14.0"});
        let data=json!({"resultCount":1,"results":[row]});
        let result=lookup_response(&data,&req).unwrap();assert_eq!(result["1234567"],("1.10".to_owned(),"14.0".to_owned()));
        assert_eq!(store_state(Some("1.9"),"1.10","14.0","15.2"),StoreState::Newer);
        assert_eq!(store_state(Some("2.0"),"2.0.0","14","15"),StoreState::Same);
        assert_eq!(store_state(Some("1.10"),"1.9","14","15"),StoreState::Older);
        assert_eq!(store_state(Some("1.9"),"1.10","16","15"),StoreState::Incompatible);
        assert_eq!(store_state(Some("beta"),"1.10","14","15"),StoreState::UnknownVersion);
        for (k,v) in [("kind",json!("software")),("bundleId",json!("org.other")),("minimumOsVersion",Value::Null),("version",json!("latest"))]{
            let mut wrong=data.clone();wrong["results"][0][k]=v;assert!(lookup_response(&wrong,&req).unwrap().is_empty())
        }
        assert!(lookup_response(&json!({"resultCount":2,"results":[data["results"][0],data["results"][0]]}),&req).is_none());
        assert!(unique_store_rows(&[a.clone(),a.clone()]).is_empty());
        a.store_catalog=Some(StoreObservation{country:"ru".into(),version:"1.10".into(),minimum_os:"14.0".into(),state:StoreState::Newer});
        assert!(valid_app(&a,"15.2"));assert!(!valid_app(&a,"13.0"));a.relative_path="../Demo.app".into();assert!(!valid_app(&a,"15.2"));
        assert!(manual_key("1234567:org.example.demo"));assert!(!manual_key("1234567:org.example.demo\""));
        assert!(manual_upgrade("1234567:org.example.demo","1.9","1.10"));
        assert_eq!(locale_country("ru_RU@calendar=gregorian").as_deref(),Some("ru"));assert!(locale_country("en").is_none());
    }
    #[cfg(target_os="macos")]
    #[tokio::test]
    async fn native_apple_signing_requirement(){
        let path=Path::new("/System/Applications/TextEdit.app");
        assert!(apple_signed_bundle(path,"com.apple.TextEdit").await);
        assert!(!apple_signed_bundle(path,"com.apple.iWork.Pages").await);
        assert!(!store_signed_bundle(path,"com.apple.TextEdit").await);
        assert!(!store_signed_bundle(path,"com.apple.iWork.Pages").await);
    }
    #[tokio::test]
    #[ignore="requires public Apple catalogue; independent of fixture tests"]
    async fn live_public_mac_catalog(){
        let mut ids=BTreeMap::from([("497799835".to_owned(),"com.apple.dt.Xcode".to_owned())]);
        ids.extend(MANUAL_APPS.iter().map(|(id,bundle,_)|(id.to_string(),bundle.to_string())));
        match lookup("us",&ids).await{
            Some(rows) if !rows.is_empty()=>println!("Matched public Mac catalogue (Xcode and iWork IDs): {:?}",rows),
            Some(_)=>println!("No qualifying macOS listing; catalogue safely withheld"),
            None=>println!("Apple public endpoint unavailable; catalogue safely withheld"),
        }
    }
    #[test]fn attribution_without_name_guessing(){
        let path=PathBuf::from("/Applications/Demo.app");let mut a=app();
        let evidence=BrewPath{path:path.clone(),receipt:HomebrewReceipt{key:"aarch64:homebrew/cask/demo".into(),version:"1.9".into()}};
        associate(&path,&mut a,&[evidence.clone()]);assert_eq!(a.origin,Origin::ConflictingEvidence);assert!(a.store_key().is_none());
        let mut a=app();a.store_receipt=false;a.store_id=None;a.origin=Origin::Unattributed;
        associate(Path::new("/Applications/Other.app"),&mut a,&[evidence.clone()]);assert_eq!(a.origin,Origin::Unattributed);
        associate(&path,&mut a,&[evidence]);assert_eq!(a.origin,Origin::HomebrewReceipt);
        let rows=json!([{"app":["demo.app",{"target":"Demo.app"}],"target":"/Applications/Demo.app"},{"pkg":["x.pkg"]},{"app":["../Escape.app"]},{"app":["Other.app"],"target":"/tmp/Other.app"}]);
        assert_eq!(artifact_paths(&rows,Path::new("/Applications")),vec![path]);
        assert_eq!(signature("Identifier=org.example.demo\nTeamIdentifier=AB12345678\nAuthority=Demo",Some("org.example.demo")).0,Signature::SignedMetadata);
        assert_eq!(signature("Identifier=org.other\nSignature=adhoc",Some("org.example.demo")).0,Signature::IdentifierMismatch);
        assert_eq!(signature("Identifier=org.example.demo\nSignature=adhoc\nTeamIdentifier=not set",Some("org.example.demo")).0,Signature::AdHoc);
    }
    #[test]fn nested_bundle_discovery(){
        let d=tempfile::tempdir().unwrap();let root=d.path().join("Applications");
        for p in ["Demo.app/Contents/Helpers/Internal.app","Utilities/Tool.app","Folder/More/Deep.app","A/B/C/TooDeep.app"]{std::fs::create_dir_all(root.join(p)).unwrap()}
        #[cfg(unix)]std::os::unix::fs::symlink(root.join("Demo.app"),root.join("Alias.app")).unwrap();
        let (paths,ok)=discover(&[(Scope::Global,root)]);
        assert!(ok);assert_eq!(paths.iter().map(|p|p.relative.as_str()).collect::<Vec<_>>(),vec!["Demo.app","Folder/More/Deep.app","Utilities/Tool.app"]);
    }
    // Exercise real plutil, codesign, mdls and bundle path collection on macOS.
    // A dummy marker is deliberately not treated as a validated Apple receipt.
    #[cfg(target_os="macos")]
    #[tokio::test]async fn native_bundle_metadata(){
        let d=tempfile::tempdir().unwrap();let path=d.path().join("Demo.app");
        let contents=path.join("Contents");std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        std::fs::copy("/bin/sleep",contents.join("MacOS/Demo")).unwrap();
        std::fs::write(contents.join("Info.plist"),r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>org.example.demo</string><key>CFBundleExecutable</key><string>Demo</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleShortVersionString</key><string>1.9</string><key>CFBundleVersion</key><string>123</string></dict></plist>"#).unwrap();
        assert!(output("/usr/bin/codesign",&["--force","--sign","-",path.to_str().unwrap()],20).await.is_some());
        let (_,a)=inspect(BundlePath{scope:Scope::Global,path,relative:"Demo.app".into()}).await.unwrap();
        assert_eq!(a.bundle_id.as_deref(),Some("org.example.demo"));assert_eq!(a.short_version.as_deref(),Some("1.9"));assert_eq!(a.build_version.as_deref(),Some("123"));
        assert_eq!(a.origin,Origin::Unattributed);assert_eq!(a.signature,Signature::AdHoc);assert!(!a.store_receipt);
    }
}

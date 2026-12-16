//! Typed, exact Ubuntu APT/Snap update plans. Never carries shell commands.
use crate::{Inventory, Platform};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeSet,BTreeMap},cmp::Ordering};

pub const REMINDER_SECONDS: i64 = 4 * 3600;
pub const MAX_PLAN: usize = crate::MAX_PACKAGES;
// Bound native APT argv independently of the count; ordinary inventories can
// contain thousands of packages. Linux argv has a finite system limit.
pub const MAX_APT_ARG_BYTES:usize=1024*1024;
pub const MAX_PLAN_JSON:usize=16*1024*1024;
pub const MAX_INVENTORY_AGE: i64 = 86400;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all="lowercase")]
pub enum PatchSource { #[default] Apt, Snap, Rpm, #[serde(rename="flatpak_system")] FlatpakSystem, #[serde(rename="flatpak_user")] FlatpakUser, Apple, #[serde(rename="homebrew_formula")] HomebrewFormula, #[serde(rename="homebrew_cask_app")] HomebrewCask, #[serde(rename="app_store_manual")] AppStoreManual, #[serde(rename="microsoft_office")] MicrosoftOffice, #[serde(rename="macos_bundle_manual")] MacosBundleManual }
impl PatchSource {
    pub fn as_str(self)->&'static str{match self{Self::Apt=>"apt",Self::Snap=>"snap",Self::Rpm=>"rpm",Self::FlatpakSystem=>"flatpak_system",Self::FlatpakUser=>"flatpak_user",Self::Apple=>"apple",Self::HomebrewFormula=>"homebrew_formula",Self::HomebrewCask=>"homebrew_cask_app",Self::AppStoreManual=>"app_store_manual",Self::MicrosoftOffice=>"microsoft_office",Self::MacosBundleManual=>"macos_bundle_manual"}}
    pub fn from_name(name:&str)->Option<Self>{match name{"apt"=>Some(Self::Apt),"snap"=>Some(Self::Snap),"rpm"=>Some(Self::Rpm),"flatpak_system"=>Some(Self::FlatpakSystem),"flatpak_user"=>Some(Self::FlatpakUser),"apple"=>Some(Self::Apple),"homebrew_formula"=>Some(Self::HomebrewFormula),"homebrew_cask_app"=>Some(Self::HomebrewCask),"app_store_manual"=>Some(Self::AppStoreManual),"microsoft_office"=>Some(Self::MicrosoftOffice),"macos_bundle_manual"=>Some(Self::MacosBundleManual),_=>None}}
    pub fn is_flatpak(self)->bool{matches!(self,Self::FlatpakSystem|Self::FlatpakUser)}
    pub fn is_macos(self)->bool{matches!(self,Self::Apple|Self::HomebrewFormula|Self::HomebrewCask|Self::AppStoreManual|Self::MicrosoftOffice|Self::MacosBundleManual)}
    fn is_apt(&self)->bool{*self==Self::Apt}
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Update {
    // Omit default APT on the wire for older agents/reports.
    #[serde(default,skip_serializing_if="PatchSource::is_apt")] pub source: PatchSource,
    pub name: String,
    pub installed: String,
    pub target: String,
    #[serde(default,skip_serializing_if="Option::is_none")] pub rpm_pin: Option<crate::vendor_evidence::RpmPin>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub cask_pin: Option<crate::inventory::cask::Pin>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub updates: Vec<Update>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManualAppNotice {
    pub name:String,
    pub version:String,
    pub cves:Vec<String>,
    pub review:bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assignment {
    pub id: String,
    pub plan: Plan,
    pub next_reminder: i64,
    pub reminders: u32,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    pub manual_apps: Vec<ManualAppNotice>,
    #[serde(default,skip_serializing_if="std::ops::Not::not")]
    pub manual_apps_pending: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub plan: Plan,
    pub nonce: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackageResult {
    #[serde(default,skip_serializing_if="PatchSource::is_apt")] pub source: PatchSource,
    pub name: String,
    pub before: String,
    pub target: String,
    pub after: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub nonce: String,
    pub exit_code: Option<i32>,
    pub message: String,
    pub reboot_required: Option<bool>,
    pub inventory_verified: bool,
    pub packages: Vec<PackageResult>,
}

pub fn package_name(s: &str) -> bool {
    let Some((name, arch))=s.split_once(':') else {return false};
    name.len()>=2 && name.len()<=200 && (name.as_bytes()[0].is_ascii_lowercase()||name.as_bytes()[0].is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_lowercase()||b.is_ascii_digit()||b"+.-".contains(&b))
        && !arch.is_empty() && arch.len()<=32 && arch.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')
}
pub fn version(s: &str) -> bool {
    !s.is_empty() && s.len()<=200 && s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b|b.is_ascii_alphanumeric()||b".+~:-".contains(&b))
}
pub fn snap_name(s:&str)->bool{
    let b=s.as_bytes();
    (2..=40).contains(&b.len()) && b[0].is_ascii_alphanumeric() && b[b.len()-1].is_ascii_alphanumeric()
        && b.iter().any(|c|c.is_ascii_lowercase()) && b.iter().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||*c==b'-') && !s.contains("--")
}
pub fn snap_revision(v:&str)->Option<&str>{
    let (version,rev)=v.rsplit_once("@rev")?;
    if version.is_empty()||version.len()>200||version.chars().any(|c|c.is_control()||c.is_whitespace())
        || rev.is_empty()||rev.len()>10||!rev.bytes().all(|b|b.is_ascii_digit())||rev.parse::<u32>().ok()?==0{return None}
    Some(rev)
}
pub fn apt_distro(id:Option<&str>)->bool{matches!(id,Some("ubuntu"|"debian"|"linuxmint"|"pop"|"zorin"|"elementary"|"kali"))}
pub fn rpm_distro(id:Option<&str>)->bool{matches!(id,Some("fedora"|"rhel"|"centos"|"rocky"|"almalinux"|"ol"|"amzn"))}
fn modern(i:&Inventory)->bool{crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,7,0))}
fn rpm_token(value:&str,limit:usize,alphabet:&str)->bool{
    !value.is_empty()&&value.len()<=limit&&value.as_bytes()[0].is_ascii_alphanumeric()&&value.bytes().all(|c|c.is_ascii_alphanumeric()||alphabet.as_bytes().contains(&c))
}
pub fn rpm_name(s:&str)->bool{
    let Some((name,arch))=s.rsplit_once('.')else{return false};
    rpm_token(name,200,"._+-")&&rpm_token(arch,32,"_")&&arch!="src"&&arch!="nosrc"
}
pub fn rpm_evr(s:&str)->bool{
    let Some((epoch,rest))=s.split_once(':')else{return false};
    let Some((v,r))=rest.rsplit_once('-')else{return false};
    !epoch.is_empty()&&epoch.len()<=10&&epoch.bytes().all(|c|c.is_ascii_digit())&&epoch.parse::<u32>().is_ok()&&rpm_token(v,100,"._+~^")&&rpm_token(r,100,"._+~^")
}
pub fn normalize_evr(s:&str)->Option<String>{
    let s=s.strip_prefix("(none):").unwrap_or(s);
    let s=if s.contains(':'){s.to_owned()}else{format!("0:{s}")};
    if !rpm_evr(&s){return None}let (epoch,rest)=s.split_once(':')?;Some(format!("{}:{rest}",epoch.parse::<u32>().ok()?))
}
fn rpm_part_cmp(a:&str,b:&str)->Ordering{
    let (a,b)=(a.as_bytes(),b.as_bytes());let (mut i,mut j)=(0,0);
    loop{
        while i<a.len()&&!a[i].is_ascii_alphanumeric()&&!matches!(a[i],b'~'|b'^'){i+=1}
        while j<b.len()&&!b[j].is_ascii_alphanumeric()&&!matches!(b[j],b'~'|b'^'){j+=1}
        let (x,y)=(a.get(i).copied(),b.get(j).copied());
        if x==Some(b'~')||y==Some(b'~'){match (x==Some(b'~'),y==Some(b'~')){(true,true)=>{i+=1;j+=1;continue},(true,false)=>return Ordering::Less,_=>return Ordering::Greater}}
        if x==Some(b'^')||y==Some(b'^'){
            if x.is_none(){return Ordering::Less}if y.is_none(){return Ordering::Greater}
            match (x==Some(b'^'),y==Some(b'^')){(true,true)=>{i+=1;j+=1;continue},(true,false)=>return Ordering::Less,_=>return Ordering::Greater}
        }
        let (Some(x),Some(y))=(x,y)else{return x.is_some().cmp(&y.is_some())};
        let (di,dj)=(x.is_ascii_digit(),y.is_ascii_digit());if di!=dj{return di.cmp(&dj)}
        let (start_i,start_j)=(i,j);
        while a.get(i).is_some_and(|c|if di{c.is_ascii_digit()}else{c.is_ascii_alphabetic()}){i+=1}
        while b.get(j).is_some_and(|c|if dj{c.is_ascii_digit()}else{c.is_ascii_alphabetic()}){j+=1}
        let x=std::str::from_utf8(&a[start_i..i]).unwrap_or("");let y=std::str::from_utf8(&b[start_j..j]).unwrap_or("");
        let ord=if di{num_cmp(x,y)}else{x.cmp(y)};if ord!=Ordering::Equal{return ord}
    }
}
pub fn rpm_cmp(a:&str,b:&str)->Option<Ordering>{
    if !rpm_evr(a)||!rpm_evr(b){return None}
    fn split(s:&str)->Option<(&str,&str,&str)>{let (e,rest)=s.split_once(':')?;let (v,r)=rest.rsplit_once('-')?;Some((e,v,r))}
    let (ae,av,ar)=split(a)?;let (be,bv,br)=split(b)?;
    Some(num_cmp(ae,be).then_with(||rpm_part_cmp(av,bv)).then_with(||rpm_part_cmp(ar,br)))
}
pub fn rpm_nevra(name:&str,evr:&str)->Option<String>{
    if !rpm_name(name)||!rpm_evr(evr){return None}let (n,a)=name.rsplit_once('.')?;Some(format!("{n}-{evr}.{a}"))
}
pub fn parse_nevra(value:&str)->Option<(String,String)>{
    let (base,arch)=value.rsplit_once('.')?;let (n_v,r)=base.rsplit_once('-')?;let (n,v)=n_v.rsplit_once('-')?;
    let name=format!("{n}.{arch}");let evr=normalize_evr(&format!("{v}-{r}"))?;
    rpm_name(&name).then_some((name,evr))
}
pub fn rpm_upgrade_name(name:&str)->bool{
    if !rpm_name(name){return false}
    let n=name.rsplit_once('.').unwrap().0;
    // Install-only kernels use a different model (multiple installed NEVRAs).
    !["kernel","kernel-core","kernel-modules","kernel-modules-core","kernel-modules-extra","kernel-devel","kernel-debug","kernel-debug-core","kernel-debug-devel","kernel-debug-modules","kernel-debug-modules-extra","kernel-uki-virt","kernel-uki-virt-addons","kmod","gpg-pubkey"].iter().any(|k|n==*k||n.starts_with(&format!("{k}-")))
}
pub fn flatpak_commit(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
pub fn flatpak_name(s:&str)->bool{
    let Some((origin,r))=s.split_once(':')else{return false};
    let fields:Vec<_>=r.split('/').collect();
    s.len()<=300&&rpm_token(origin,120,"._-")&&fields.len()==4&&matches!(fields[0],"app"|"runtime")
        &&fields[1].contains('.')&&fields[1..].iter().all(|f|rpm_token(f,200,"._-"))
}
fn runtime_name(s:&str)->bool{s.split_once(':').is_some_and(|(_,r)|r.starts_with("runtime/"))}
fn can_add_dependency(u:&Update)->bool{matches!(u.source,PatchSource::Apt|PatchSource::Rpm)||(u.source.is_flatpak()&&runtime_name(&u.name))}
fn source_version(s:PatchSource,name:&str,v:&str)->bool{match s{PatchSource::Apt=>version(v),PatchSource::Snap=>snap_revision(v).is_some(),PatchSource::Rpm=>rpm_evr(v),PatchSource::FlatpakSystem|PatchSource::FlatpakUser=>flatpak_commit(v),PatchSource::Apple=>crate::inventory::apple::installed_valid(name,v),PatchSource::HomebrewFormula=>crate::inventory::homebrew::approved_name(name)&&crate::inventory::homebrew::version(v),PatchSource::HomebrewCask=>crate::inventory::cask::valid_name(name)&&crate::inventory::cask::version(v),PatchSource::AppStoreManual=>crate::inventory::macos_apps::manual_key(name)&&crate::inventory::macos_apps::manual_version(v),PatchSource::MicrosoftOffice=>crate::inventory::mau::app_name(name).is_some()&&crate::inventory::mau::native_version(v),PatchSource::MacosBundleManual=>crate::inventory::macos_apps::bundle_handoff_valid_key(name)&&crate::inventory::macos_apps::bundle_handoff_version(v)}}
pub fn valid_update(u:&Update)->bool{
    u.installed!=u.target && (u.source==PatchSource::HomebrewCask)==u.cask_pin.is_some() && u.cask_pin.as_ref().is_none_or(crate::inventory::cask::valid_pin) && u.rpm_pin.as_ref().is_none_or(|pin|u.source==PatchSource::Rpm&&!u.installed.is_empty()&&crate::vendor_evidence::valid_pin(pin)) && match u.source{
        PatchSource::Apt=>package_name(&u.name)&&(u.installed.is_empty()||matches!(debian_cmp(&u.target,&u.installed),Some(Ordering::Greater)))&&version(&u.target),
        PatchSource::Snap=>snap_name(&u.name)&&snap_revision(&u.installed).is_some()&&snap_revision(&u.target).is_some()
            &&snap_revision(&u.installed)!=snap_revision(&u.target),
        PatchSource::Rpm=>rpm_upgrade_name(&u.name)&&rpm_evr(&u.target)&&(u.installed.is_empty()||rpm_cmp(&u.target,&u.installed)==Some(Ordering::Greater)),
        PatchSource::FlatpakSystem|PatchSource::FlatpakUser=>flatpak_name(&u.name)&&flatpak_commit(&u.target)&&(flatpak_commit(&u.installed)||(u.installed.is_empty()&&runtime_name(&u.name))),
        PatchSource::Apple=>crate::inventory::apple::upgrade(&u.name,&u.installed,&u.target)||crate::inventory::apple::major_upgrade(&u.name,&u.installed,&u.target),
        PatchSource::HomebrewFormula=>crate::inventory::homebrew::approved_name(&u.name)&&crate::inventory::homebrew::version(&u.installed)&&crate::inventory::homebrew::version(&u.target),
        PatchSource::HomebrewCask=>crate::inventory::cask::upgrade(&u.name,&u.installed,&u.target),
        PatchSource::AppStoreManual=>crate::inventory::macos_apps::manual_upgrade(&u.name,&u.installed,&u.target),
        PatchSource::MicrosoftOffice=>crate::inventory::mau::native_upgrade(&u.name,&u.installed,&u.target),
        PatchSource::MacosBundleManual=>crate::inventory::macos_apps::bundle_handoff_upgrade(&u.name,&u.installed,&u.target)
    }
}
pub fn is_store_plan(p:&Plan)->bool{
    p.updates.len()==1&&p.updates[0].source==PatchSource::AppStoreManual
}
pub fn is_bundle_plan(p:&Plan)->bool{p.updates.len()==1&&p.updates[0].source==PatchSource::MacosBundleManual}
pub fn is_handoff_plan(p:&Plan)->bool{is_store_plan(p)||is_bundle_plan(p)}
pub fn is_mau_plan(p:&Plan)->bool{p.updates.len()==1&&p.updates[0].source==PatchSource::MicrosoftOffice}
pub fn has_major_update(p:&Plan)->bool{
    p.updates.iter().any(|u|u.source==PatchSource::Apple&&crate::inventory::apple::major_upgrade(&u.name,&u.installed,&u.target))
}
pub fn is_major_plan(p:&Plan)->bool{p.updates.len()==1&&has_major_update(p)}
pub fn valid_plan(p: &Plan) -> bool {
    let mut names=BTreeSet::new();
    !p.updates.is_empty() && p.updates.len()<=MAX_PLAN
        && (!p.updates.iter().any(|u|u.source==PatchSource::AppStoreManual)||is_store_plan(p))
        && (!p.updates.iter().any(|u|u.source==PatchSource::MicrosoftOffice)||is_mau_plan(p))
        && (!p.updates.iter().any(|u|u.source==PatchSource::MacosBundleManual)||is_bundle_plan(p))
        && (!has_major_update(p)||is_major_plan(p))
        && (!p.updates.iter().any(|u|u.source.is_macos())||p.updates.iter().all(|u|u.source.is_macos())) && p.updates.iter().all(|u|valid_update(u)&&names.insert((u.source,if u.source.is_flatpak(){u.name.split_once(':').unwrap().1}else{u.name.as_str()})))
        && p.updates.iter().filter(|u|matches!(u.source,PatchSource::Apt|PatchSource::Rpm)).map(|u|u.name.len()+u.target.len()+16).sum::<usize>()<=MAX_APT_ARG_BYTES
}
pub fn source_verified(i:&Inventory,source:PatchSource)->bool{
    if source==PatchSource::MacosBundleManual{return crate::inventory::macos_apps::bundle_handoff_inventory(i)}
    if source==PatchSource::MicrosoftOffice{return crate::inventory::mau::installed_verified(i)}
    if source==PatchSource::AppStoreManual{return crate::inventory::macos_apps::manual_inventory_verified(i)}
    i.platform==(if source.is_macos(){Platform::Macos}else{Platform::Linux}) && i.sources.iter().any(|s|s.source==source.as_str()&&s.state=="ok")
        && !i.sources.iter().any(|s|s.source=="inventory_limit")
}
fn zypper_native(i:&Inventory)->bool{
    crate::inventory::zypper_distro(i.distro_id.as_deref())&&i.native_rpm
        &&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,7,12))
        &&i.sources.iter().any(|s|s.source=="zypper_native"&&s.state=="ok")
}
fn distro_allowed(i:&Inventory,source:PatchSource)->bool{
    let id=i.distro_id.as_deref();
    match source{
        PatchSource::Apt|PatchSource::Snap=>id==Some("ubuntu")||(modern(i)&&apt_distro(id)),
        PatchSource::Rpm=>modern(i)&&(rpm_distro(id)||zypper_native(i)),
        PatchSource::FlatpakSystem|PatchSource::FlatpakUser=>crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,7,2)),
        PatchSource::Apple=>i.platform==Platform::Macos&&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,0)),
        PatchSource::HomebrewFormula=>i.platform==Platform::Macos&&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,5)),
        PatchSource::HomebrewCask=>i.platform==Platform::Macos&&crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,6)),
        PatchSource::AppStoreManual=>crate::inventory::macos_apps::manual_inventory_verified(i),
        PatchSource::MicrosoftOffice=>crate::inventory::mau::installed_verified(i),
        PatchSource::MacosBundleManual=>crate::inventory::macos_apps::bundle_handoff_inventory(i)
    }
}
pub fn supported_source(i:&Inventory,source:PatchSource)->bool{
    distro_allowed(i,source)&&source_verified(i,source)&&match source{
        PatchSource::Apt=>i.native_apt&&i.sources.iter().any(|s|s.source=="apt_updates"&&matches!(s.state.as_str(),"cached"|"ok")),
        PatchSource::Snap=>i.native_snap&&i.sources.iter().any(|s|s.source=="snap_updates"&&s.state=="ok"),
        PatchSource::Rpm=>i.native_rpm&&i.sources.iter().any(|s|s.source=="rpm_updates"&&matches!(s.state.as_str(),"cached"|"ok")),
        PatchSource::FlatpakSystem|PatchSource::FlatpakUser=>i.sources.iter().any(|s|s.source==format!("{}_updates",source.as_str())&&s.state=="ok"),
        PatchSource::Apple=>["apple_updates","apple_native"].iter().all(|name|i.sources.iter().any(|s|s.source==*name&&s.state=="ok")),
        PatchSource::HomebrewFormula=>["homebrew_formula_updates","homebrew_native"].iter().all(|name|i.sources.iter().any(|s|s.source==*name&&s.state=="ok")),
        PatchSource::HomebrewCask=>["homebrew_cask_app_updates","homebrew_cask_native"].iter().all(|name|i.sources.iter().any(|s|s.source==*name&&s.state=="ok")),
        PatchSource::AppStoreManual|PatchSource::MicrosoftOffice|PatchSource::MacosBundleManual=>false // deliberately absent from all bulk/policy/native paths
    }
}
// Debian version ordering: epoch, upstream, revision; tilde precedes every
// character, digit runs compare numerically, ASCII letters precede punctuation.
fn num_cmp(a:&str,b:&str)->Ordering{let a=a.trim_start_matches('0');let b=b.trim_start_matches('0');a.len().cmp(&b.len()).then_with(||a.cmp(b))}
fn part_cmp(a:&str,b:&str)->Ordering{
    let (a,b)=(a.as_bytes(),b.as_bytes());let (mut i,mut j)=(0,0);
    fn order(c:Option<u8>)->i16{match c{Some(b'~')=>-1,None=>0,Some(c) if c.is_ascii_digit()=>0,Some(c) if c.is_ascii_alphabetic()=>i16::from(c),Some(c)=>i16::from(c)+256}}
    while i<a.len()||j<b.len(){
        while a.get(i).is_some_and(|x|!x.is_ascii_digit())||b.get(j).is_some_and(|x|!x.is_ascii_digit()){
            let ord=order(a.get(i).copied()).cmp(&order(b.get(j).copied()));if ord!=Ordering::Equal{return ord}
            if i<a.len(){i+=1}if j<b.len(){j+=1}
        }
        let (start_i,start_j)=(i,j);while a.get(i).is_some_and(u8::is_ascii_digit){i+=1}while b.get(j).is_some_and(u8::is_ascii_digit){j+=1}
        let av=std::str::from_utf8(&a[start_i..i]).unwrap_or("");let bv=std::str::from_utf8(&b[start_j..j]).unwrap_or("");let ord=num_cmp(av,bv);if ord!=Ordering::Equal{return ord}
    }Ordering::Equal
}
pub fn debian_cmp(a:&str,b:&str)->Option<Ordering>{
    if !version(a)||!version(b){return None}
    fn split(v:&str)->Option<(&str,&str,&str)>{let (epoch,rest)=v.split_once(':').unwrap_or(("0",v));if epoch.is_empty()||!epoch.bytes().all(|x|x.is_ascii_digit())||rest.is_empty(){return None}let (up,rev)=rest.rsplit_once('-').unwrap_or((rest,"0"));if up.is_empty()||rev.is_empty(){return None}Some((epoch,up,rev))}
    let (ae,au,ar)=split(a)?;let (be,bu,br)=split(b)?;
    Some(num_cmp(ae,be).then_with(||part_cmp(au,bu)).then_with(||part_cmp(ar,br)))
}
fn installed_map(i:&Inventory)->BTreeMap<(&str,&str),Option<&str>>{
    let mut m=BTreeMap::new();for p in &i.packages{m.entry((p.source.as_str(),p.name.as_str())).and_modify(|v|*v=None).or_insert(Some(p.version.as_str()));}m
}
fn cask_matches(i:&Inventory,u:&Update,v:&str)->bool{
    if u.source!=PatchSource::HomebrewCask{return true}
    let Some(pin)=u.cask_pin.as_ref()else{return false};
    let mut apps=i.packages.iter().filter(|p|p.source==crate::inventory::cask::APP&&p.name==u.name);
    let mut receipts=i.packages.iter().filter(|p|p.source==crate::inventory::homebrew::CASK&&p.name==u.name);
    apps.next().is_some_and(|p|p.version==v&&p.cask_identity.as_ref().is_some_and(|e|crate::inventory::cask::signer_matches(e,pin)))&&apps.next().is_none()
        &&receipts.next().is_some_and(|p|p.version==v)&&receipts.next().is_none()
}
// Do not send expanded names to historical binaries. This is a compatibility
// gate only; 0.8.22+ agents use the local evidence rules for any official name.
pub fn compatible_update_name(i:&Inventory,source:PatchSource,name:&str)->bool{
    if source==PatchSource::Apple&&name==crate::inventory::apple::CLT{return crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,36))}
    if source==PatchSource::MacosBundleManual{return crate::inventory::macos_apps::bundle_handoff_inventory(i)}
    if crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,22)){return true}
    match source{
        PatchSource::HomebrewFormula=>crate::inventory::homebrew::legacy_name(name),
        PatchSource::HomebrewCask=>crate::inventory::cask::legacy_app_name(name).is_some(),
        PatchSource::AppStoreManual=>crate::inventory::macos_apps::manual_app(name).is_some(),
        _=>true,
    }
}
pub fn available_plan(i:&Inventory)->Plan{
    let installed=installed_map(i);let mut offered=BTreeMap::<(PatchSource,&str),Option<(&str,Option<&crate::inventory::cask::Pin>)>>::new();
    let supported:BTreeSet<_>=[PatchSource::Apt,PatchSource::Snap,PatchSource::Rpm,PatchSource::FlatpakSystem,PatchSource::FlatpakUser,PatchSource::Apple,PatchSource::HomebrewFormula,PatchSource::HomebrewCask].into_iter().filter(|s|supported_source(i,*s)).collect();
    for p in &i.available{let Some(source)=PatchSource::from_name(&p.source).filter(|s|supported.contains(s))else{continue};if !compatible_update_name(i,source,&p.name)||matches!(source,PatchSource::HomebrewFormula|PatchSource::HomebrewCask)&&!p.name.split_once(':').is_some_and(|(arch,_)|arch==i.arch){continue}let target=(p.target.as_str(),p.cask_pin.as_ref());offered.entry((source,&p.name)).and_modify(|v|if *v!=Some(target){*v=None}).or_insert(Some(target));}
    Plan{updates:offered.into_iter().filter_map(|((source,name),target)|{
        let installed=installed.get(&(source.as_str(),name)).copied().flatten()?;let (target,pin)=target?;
        let u=Update{source,name:name.to_owned(),installed:installed.to_owned(),target:target.to_owned(),rpm_pin:None,cask_pin:pin.cloned()};
        (valid_update(&u)&&!(source==PatchSource::Apple&&crate::inventory::apple::major_upgrade(name,installed,target))&&cask_matches(i,&u,installed)&&(source!=PatchSource::Apt||debian_cmp(target,installed)==Some(Ordering::Greater))).then_some(u)
    }).collect()}
}
pub fn matches_inventory(p: &Plan, i: &Inventory) -> bool {
    if !valid_plan(p){return false}
    if is_mau_plan(p){return crate::inventory::mau::native_candidates(i).contains(&p.updates[0])}
    if is_bundle_plan(p){let u=&p.updates[0];return crate::inventory::macos_apps::bundle_handoff_installed(i,&u.name)==Some(u.installed.as_str())}
    if is_store_plan(p){return crate::inventory::macos_apps::manual_candidates(i).contains(&p.updates[0])}
    if is_major_plan(p){return crate::inventory::apple::major_candidates(i).contains(&p.updates[0])}
    let candidates=available_plan(i);let exact:BTreeMap<_,_>=candidates.updates.iter().map(|u|((u.source,u.name.as_str()),u)).collect();
    p.updates.iter().all(|u|exact.get(&(u.source,u.name.as_str())).is_some_and(|v|v.installed==u.installed&&v.target==u.target&&v.cask_pin==u.cask_pin) && u.rpm_pin.as_ref().is_none_or(|_|!crate::inventory::zypper_distro(i.distro_id.as_deref())&&crate::vendor_evidence::pin_matches(i,u)))
}
pub fn results(p:&Plan, i:Option<&Inventory>)->Vec<PackageResult>{
    let installed=i.map(installed_map).unwrap_or_default();
    p.updates.iter().map(|u|PackageResult{source:u.source,name:u.name.clone(),before:u.installed.clone(),target:u.target.clone(),
        after:if u.source==PatchSource::MacosBundleManual{i.and_then(|i|crate::inventory::macos_apps::bundle_handoff_installed(i,&u.name)).map(str::to_owned)}else if u.source==PatchSource::MicrosoftOffice{i.and_then(|i|crate::inventory::mau::native_installed(i,&u.name))}else if u.source==PatchSource::AppStoreManual{i.and_then(|i|crate::inventory::macos_apps::manual_installed(i,&u.name)).map(str::to_owned)}else if i.is_some_and(|i|source_verified(i,u.source)){installed.get(&(u.source.as_str(),u.name.as_str())).copied().flatten().filter(|v|source_version(u.source,&u.name,v)&&i.is_some_and(|i|cask_matches(i,u,v))).map(str::to_owned)}else{None}}).collect()
}
pub fn inventory_verified(i:&Inventory)->bool{source_verified(i,PatchSource::Apt)}
pub fn plan_verified(p:&Plan,i:&Inventory)->bool{p.updates.iter().all(|u|source_verified(i,u.source))}
pub fn only_source(p:&Plan,source:PatchSource)->Plan{Plan{updates:p.updates.iter().filter(|u|u.source==source).cloned().collect()}}
pub fn report_status(p:&Plan,r:&Report)->Option<&'static str>{
    if r.packages.len()!=p.updates.len(){return None}
    let mut seen=BTreeSet::new();
    let exact:BTreeMap<_,_>=p.updates.iter().map(|u|((u.source,u.name.as_str()),u)).collect();
    for x in &r.packages{
        if !seen.insert((x.source,&x.name))||x.after.as_ref().is_some_and(|v|!source_version(x.source,&x.name,v))||!exact.get(&(x.source,x.name.as_str())).is_some_and(|u|u.installed==x.before&&u.target==x.target){return None}
    }
    // Manual App Store success is derived only from later authenticated inventory.
    if is_handoff_plan(p){return (r.exit_code.is_none()&&r.reboot_required!=Some(true)).then_some("manual_review")}
    let all=r.inventory_verified&&r.packages.iter().all(|x|x.after.as_ref()==Some(&x.target));
    if is_mau_plan(p){
        if r.reboot_required==Some(true){return None}
        return Some(if all&&r.exit_code==Some(0){"succeeded"}else if r.exit_code==Some(1)&&r.message.starts_with("MAU not started:"){"failed"}else{"manual_review"})
    }
    let apple_pending=r.exit_code==Some(0)&&r.inventory_verified&&r.reboot_required==Some(true)
        &&p.updates.iter().all(|u|u.source.is_macos())
        &&r.packages.iter().any(|x|x.source==PatchSource::Apple&&x.name=="macOS"&&x.after.as_ref()==Some(&x.before))
        &&r.packages.iter().all(|x|x.after.as_ref()==Some(&x.target)||(x.source==PatchSource::Apple&&x.name=="macOS"&&x.after.as_ref()==Some(&x.before)));
    Some(if apple_pending{"reboot_required"}else if all&&r.exit_code==Some(0){
        if r.reboot_required==Some(true){"reboot_required"}else{"succeeded"}
    }else if r.exit_code.is_none()||r.packages.iter().any(|x|x.after.as_ref()==Some(&x.target))||r.exit_code==Some(0){"manual_review"}else{"failed"})
}
/// Validate installed state independently of the conservative catalog. New
/// packages are represented by an empty installed version; they are accepted
/// only as consented and recorded required dependencies, never the catalog.
pub fn matches_installed(p:&Plan,i:&Inventory)->bool{
    if !valid_plan(p)||p.updates.iter().any(|u|!distro_allowed(i,u.source)||!compatible_update_name(i,u.source,&u.name)){return false}
    if is_mau_plan(p){let u=&p.updates[0];return crate::inventory::mau::native_installed(i,&u.name).as_deref()==Some(u.installed.as_str())}
    if is_bundle_plan(p){let u=&p.updates[0];return crate::inventory::macos_apps::bundle_handoff_installed(i,&u.name)==Some(u.installed.as_str())}
    if is_store_plan(p){let u=&p.updates[0];return crate::inventory::macos_apps::manual_installed(i,&u.name)==Some(u.installed.as_str())}
    let installed=installed_map(i);
    p.updates.iter().all(|u|source_verified(i,u.source)&&(!matches!(u.source,PatchSource::HomebrewFormula|PatchSource::HomebrewCask)||u.name.split_once(':').is_some_and(|(arch,_)|arch==i.arch))&&{
        let current=installed.get(&(u.source.as_str(),u.name.as_str()));
        if can_add_dependency(u)&&u.installed.is_empty(){
            current.is_none()&&(!u.source.is_flatpak()||!i.packages.iter().any(|p|p.source==u.source.as_str()&&p.name.split_once(':').map(|x|x.1)==u.name.split_once(':').map(|x|x.1)))
        }
        else{current.is_some_and(|v|*v==Some(u.installed.as_str()))&&cask_matches(i,u,&u.installed)}
    })
}
pub fn same_plan(a:&Plan,b:&Plan)->bool{
    if !valid_plan(a)||!valid_plan(b)||a.updates.len()!=b.updates.len(){return false}
    let entries:BTreeMap<_,_>=b.updates.iter().map(|u|((u.source,u.name.as_str()),u)).collect();
    a.updates.iter().all(|u|entries.get(&(u.source,u.name.as_str()))==Some(&u))
}
pub fn extends_plan(original:&Plan,expanded:&Plan)->bool{
    if !valid_plan(original)||!valid_plan(expanded)||expanded.updates.len()<=original.updates.len(){return false}
    let old:BTreeMap<_,_>=original.updates.iter().map(|u|((u.source,u.name.as_str()),u)).collect();
    let new:BTreeMap<_,_>=expanded.updates.iter().map(|u|((u.source,u.name.as_str()),u)).collect();
    old.iter().all(|(k,u)|new.get(k)==Some(u))&&new.iter().all(|(k,u)|old.contains_key(k)||(u.rpm_pin.is_none()&&can_add_dependency(u)&&original.updates.iter().any(|o|o.source==u.source)))
}
// APT's C-locale simulation has both a traditional one-line summary and
// newer styled summaries. Count actual Inst actions, not package-list prose.
fn counts(line:&str)->Option<(usize,usize,usize)>{
    let l=line.trim();
    if let Some(rest)=l.strip_prefix("Upgrading: "){
        let mut words=rest.split_whitespace();
        let upgraded=words.next()?.trim_end_matches(',').parse().ok()?;
        if words.next()? !="Installing:"{return None}let installed=words.next()?.trim_end_matches(',').parse().ok()?;
        if words.next()? !="Removing:"{return None}let removed=words.next()?.trim_end_matches(',').parse().ok()?;
        return Some((upgraded,installed,removed))
    }
    let mut w=l.split_whitespace();let upgraded=w.next()?.parse().ok()?;
    if w.next()? !="upgraded,"{return None}let installed=w.next()?.parse().ok()?;
    if w.next()? !="newly"||w.next()? !="installed,"{return None}let removed=w.next()?.parse().ok()?;
    if w.next()? !="to"||w.next()? !="remove"{return None}
    Some((upgraded,installed,removed))
}
fn action(line:&str)->Option<Update>{
    let (left,right)=line.split_once(" (")?;
    let (inside,_)=right.split_once(')')?;
    let target=inside.split_whitespace().next()?;
    let arch=inside.rsplit_once(" [")?.1.strip_suffix(']')?;
    let mut fields=left.split_whitespace();let raw=fields.next()?;
    let installed=match fields.next(){Some(v)=>v.strip_prefix('[')?.strip_suffix(']')?,None=>""};
    if fields.next().is_some(){return None}
    let name=if let Some((_,a))=raw.rsplit_once(':'){if a!=arch{return None}raw.to_owned()}else{format!("{raw}:{arch}")};
    let u=Update{source:PatchSource::Apt,name,installed:installed.to_owned(),target:target.to_owned(),rpm_pin:None,cask_pin:None};
    (package_name(&u.name)&&version(&u.target)&&(u.installed.is_empty()||version(&u.installed))).then_some(u)
}
/// Parse exact changes from APT; no removals, downgrades, duplicate/ambiguous
/// architecture, or configuration of packages outside the transaction.
pub fn simulation_plan(text:&str)->Result<Plan,String>{
    let mut actual=BTreeMap::new();let mut configured=BTreeSet::new();let mut summary=None;
    for line in text.lines(){
        if let Some(c)=counts(line){if summary.replace(c).is_some(){return Err("APT returned multiple transaction summaries".into())}}
        if line.starts_with("Remv ")||line.starts_with("Purg "){return Err(format!("APT requires a removal: {}",line.split_whitespace().nth(1).unwrap_or("?")))}
        if let Some(raw)=line.strip_prefix("Inst "){
            let u=action(raw).ok_or_else(||format!("Unrecognized APT install action: {raw}"))?;
            if !valid_update(&u){return Err(format!("APT proposed reinstall or downgrade: {}",u.name))}
            if actual.insert(u.name.clone(),u).is_some(){return Err("APT returned duplicate package actions".into())}
        }
        if let Some(raw)=line.strip_prefix("Conf "){
            let u=action(raw).ok_or_else(||format!("Unrecognized APT configure action: {raw}"))?;
            if !u.installed.is_empty()||!configured.insert((u.name,u.target)){return Err("Unexpected APT configure action".into())}
        }
    }
    let (up,new,removed)=summary.ok_or("APT transaction summary not recognized")?;
    if removed!=0{return Err("APT requires package removals".into())}
    if up!=actual.values().filter(|u|!u.installed.is_empty()).count()||new!=actual.values().filter(|u|u.installed.is_empty()).count(){return Err("APT action count differs from transaction summary".into())}
    for (name,target) in configured{if !actual.get(&name).is_some_and(|u|u.target==target){return Err(format!("APT would configure unrelated package {name}"))}}
    Ok(Plan{updates:actual.into_values().collect()})
}
pub fn simulation_matches(p:&Plan,text:&str)->bool{
    if !valid_plan(p)||p.updates.iter().any(|u|u.source!=PatchSource::Apt){return false}
    let Ok(actual)=simulation_plan(text)else{return false};
    actual.updates.len()==p.updates.len()&&p.updates.iter().all(|u|actual.updates.binary_search_by(|v|v.name.cmp(&u.name)).ok().is_some_and(|n|actual.updates[n]==*u))
}
/// Return the exact expanded transaction or a useful failure reason. The
/// employee consents to required extras, which are recorded before execution.
pub fn resolve_simulation(p:&Plan,text:&str)->Result<Plan,String>{
    let actual=simulation_plan(text)?;
    let map:BTreeMap<_,_>=actual.updates.iter().map(|u|(u.name.as_str(),u)).collect();
    for u in &p.updates{
        match map.get(u.name.as_str()){
            None=>return Err(format!("APT omitted approved package {}",u.name)),
            Some(v) if *v!=u=>return Err(format!("APT changed approved version of {}: {} -> {}",u.name,v.installed,v.target)),
            _=>{}
        }
    }
    if !valid_plan(&actual){return Err("APT transaction empty or too large".into())}
    Ok(actual)
}
#[cfg(test)]mod tests{
    use super::*;
    fn p()->Plan{Plan{updates:vec![Update{source:PatchSource::Apt,name:"git:amd64".into(),installed:"1:2.0-1ubuntu1".into(),target:"1:2.0-1ubuntu2".into(),rpm_pin:None,cask_pin:None}]}}
    #[test]fn rpm_order_and_exact_nevra(){
        for (a,b) in [("0:1.9-1.fc43","0:1.10-1.fc43"),("0:2.0~rc1-1","0:2.0-1"),("0:1.0-1","0:1.0^git-1"),("0:1.0^git-1","0:1.0.1-1"),("0:9-1","1:1-1")]{assert_eq!(rpm_cmp(a,b),Some(Ordering::Less),"{a} {b}")}
        assert_eq!(parse_nevra("demo-package-1:2.0-1.fc43.x86_64"),Some(("demo-package.x86_64".into(),"1:2.0-1.fc43".into())));
        assert!(rpm_nevra("--evil.x86_64","0:2-1").is_none());assert!(!rpm_upgrade_name("kernel-core.x86_64"));
    }
    #[test]fn debian_order_and_large_plan(){
        for (a,b) in [("1.0~rc1","1.0"),("1.9","1.10"),("1:1.0","2:0.1"),("1.0-1ubuntu2","1.0-1ubuntu10"),("1.0-1","1.0-1+b1")]{assert_eq!(debian_cmp(a,b),Some(Ordering::Less),"{a} {b}")}
        assert_eq!(debian_cmp("1.0","1.0-0"),Some(Ordering::Equal));
        let p=Plan{updates:(0..1500).map(|n|Update{source:PatchSource::Apt,name:format!("pkg{n}:amd64"),installed:"1.0".into(),target:"2.0".into(),rpm_pin:None,cask_pin:None}).collect()};assert!(valid_plan(&p));
    }
    #[test]fn strict_plan(){
        let mut p=p();assert!(valid_plan(&p));p.updates[0].name="--option:amd64".into();assert!(!valid_plan(&p));
        assert!(!version("2.0 /tmp/file.deb"));assert!(!version("1.0*"));
    }
    #[test]fn exact_snap_revision(){
        let u=Update{source:PatchSource::Snap,name:"core22".into(),installed:"20260708@rev3000".into(),target:"20261106@rev3177".into(),rpm_pin:None,cask_pin:None};
        assert!(valid_update(&u));assert_eq!(snap_revision(&u.target),Some("3177"));
        assert!(!snap_name("--dangerous"));assert!(!snap_name("foo/bar"));assert!(snap_name("firmware-updater"));
        for bad in ["v@revx1","v@rev0","v@rev3 --dangerous","v@rev1;whoami","v@rev4294967296"]{assert!(snap_revision(bad).is_none())}
        let mut u=u;u.target="different@rev3000".into();assert!(!valid_update(&u));
        let p:Plan=serde_json::from_str(r#"{"updates":[{"name":"git:amd64","installed":"1","target":"2"}]}"#).unwrap();
        assert_eq!(p.updates[0].source,PatchSource::Apt);assert!(!serde_json::to_string(&p).unwrap().contains("source"));
    }
    #[test]fn apt_real_fixture(){
        let Ok(path)=std::env::var("ISEC_APT_FIXTURE_DIR")else{return};
        let original=Plan{updates:vec![Update{source:PatchSource::Apt,name:"isec-demo:amd64".into(),installed:"1.0".into(),target:"2.0".into(),rpm_pin:None,cask_pin:None}]};
        let read=|name:&str|std::fs::read_to_string(std::path::Path::new(&path).join(name)).unwrap();
        let resolved=resolve_simulation(&original,&read("selected.txt")).unwrap();
        assert_eq!(resolved.updates.len(),3);assert!(extends_plan(&original,&resolved));
        assert!(simulation_matches(&resolved,&read("expanded.txt")));
        assert!(simulation_matches(&resolved,&read("upgrade.txt")));
        assert!(!simulation_matches(&original,&read("selected.txt")));
    }
    #[test]fn dependency_expansion_and_modern_summary(){
        let original=Plan{updates:vec![Update{source:PatchSource::Apt,name:"isec-demo:amd64".into(),installed:"1.0".into(),target:"2.0".into(),rpm_pin:None,cask_pin:None}]};
        let text="2 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst isec-common [1.0] (2.0 localhost [all])\nInst isec-newdep (1.0 localhost [all])\nInst isec-demo [1.0] (2.0 localhost [amd64])\nConf isec-common (2.0 localhost [all])\nConf isec-newdep (1.0 localhost [all])\nConf isec-demo (2.0 localhost [amd64])\n";
        let expanded=resolve_simulation(&original,text).unwrap();
        assert_eq!(expanded.updates.len(),3);assert!(extends_plan(&original,&expanded));assert!(expanded.updates.iter().any(|u|u.name=="isec-newdep:all"&&u.installed.is_empty()));
        assert!(!simulation_matches(&original,text));assert!(simulation_matches(&expanded,text));
        assert!(simulation_matches(&expanded,&text.replace("2 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.","Summary:\n  Upgrading: 2, Installing: 1, Removing: 0, Not Upgrading: 0")));
        assert!(resolve_simulation(&original,&text.replace("Inst isec-demo [1.0] (2.0","Inst isec-demo [1.0] (3.0")).is_err());
        assert!(simulation_plan(&format!("{text}Conf unrelated (2.0 localhost [amd64])\n")).is_err());
        assert!(simulation_plan(&text.replace("0 to remove","1 to remove")).is_err());
        assert!(simulation_plan(&text.replace("1 newly installed","0 newly installed")).is_err());
    }
    #[test]fn simulation_exact(){
        let p=p();let line="1 upgraded, 0 newly installed, 0 to remove\nInst git [1:2.0-1ubuntu1] (1:2.0-1ubuntu2 Ubuntu [amd64])\n";
        assert!(simulation_matches(&p,line));assert!(!simulation_matches(&p,&format!("{line}Inst libc6 [1] (2 repo)\n")));assert!(!simulation_matches(&p,&format!("{line}Remv libc6\n")));
        assert!(!simulation_matches(&p,&line.replace("1:2.0-1ubuntu2","1:3.0")));assert!(!simulation_matches(&p,"0 upgraded, 0 newly installed"));
    }
}

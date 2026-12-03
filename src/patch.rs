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
pub enum PatchSource { #[default] Apt, Snap }
impl PatchSource {
    pub fn as_str(self)->&'static str{match self{Self::Apt=>"apt",Self::Snap=>"snap"}}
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
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub updates: Vec<Update>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assignment {
    pub id: String,
    pub plan: Plan,
    pub next_reminder: i64,
    pub reminders: u32,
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
fn source_version(s:PatchSource,v:&str)->bool{match s{PatchSource::Apt=>version(v),PatchSource::Snap=>snap_revision(v).is_some()}}
pub fn valid_update(u:&Update)->bool{
    u.installed!=u.target && match u.source{
        PatchSource::Apt=>package_name(&u.name)&&version(&u.installed)&&version(&u.target),
        PatchSource::Snap=>snap_name(&u.name)&&snap_revision(&u.installed).is_some()&&snap_revision(&u.target).is_some()
            &&snap_revision(&u.installed)!=snap_revision(&u.target)
    }
}
pub fn valid_plan(p: &Plan) -> bool {
    let mut names=BTreeSet::new();
    !p.updates.is_empty() && p.updates.len()<=MAX_PLAN && p.updates.iter().all(|u|valid_update(u)&&names.insert((u.source,&u.name)))
        && p.updates.iter().filter(|u|u.source==PatchSource::Apt).map(|u|u.name.len()+u.target.len()+16).sum::<usize>()<=MAX_APT_ARG_BYTES
}
pub fn source_verified(i:&Inventory,source:PatchSource)->bool{
    i.platform==Platform::Linux && i.sources.iter().any(|s|s.source==source.as_str()&&s.state=="ok")
        && !i.sources.iter().any(|s|s.source=="inventory_limit")
}
pub fn supported_source(i:&Inventory,source:PatchSource)->bool{
    i.distro_id.as_deref()==Some("ubuntu")&&source_verified(i,source)&&match source{
        PatchSource::Apt=>i.native_apt&&i.sources.iter().any(|s|s.source=="apt_updates"&&matches!(s.state.as_str(),"cached"|"ok")),
        PatchSource::Snap=>i.native_snap&&i.sources.iter().any(|s|s.source=="snap_updates"&&s.state=="ok")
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
pub fn available_plan(i:&Inventory)->Plan{
    let installed=installed_map(i);let mut offered=BTreeMap::<(PatchSource,&str),Option<&str>>::new();
    let apt=supported_source(i,PatchSource::Apt);let snap=supported_source(i,PatchSource::Snap);
    for p in &i.available{let source=match p.source.as_str(){"apt" if apt=>PatchSource::Apt,"snap" if snap=>PatchSource::Snap,_=>continue};let target=p.target.as_str();offered.entry((source,&p.name)).and_modify(|v|if *v!=Some(target){*v=None}).or_insert(Some(target));}
    Plan{updates:offered.into_iter().filter_map(|((source,name),target)|{
        let installed=installed.get(&(source.as_str(),name)).copied().flatten()?;let target=target?;
        let u=Update{source,name:name.to_owned(),installed:installed.to_owned(),target:target.to_owned()};
        (valid_update(&u)&&(source!=PatchSource::Apt||debian_cmp(target,installed)==Some(Ordering::Greater))).then_some(u)
    }).collect()}
}
pub fn matches_inventory(p: &Plan, i: &Inventory) -> bool {
    if !valid_plan(p){return false}
    let candidates=available_plan(i);let exact:BTreeMap<_,_>=candidates.updates.iter().map(|u|((u.source,u.name.as_str()),u)).collect();
    p.updates.iter().all(|u|exact.get(&(u.source,u.name.as_str())).is_some_and(|v|*v==u))
}
pub fn results(p:&Plan, i:Option<&Inventory>)->Vec<PackageResult>{
    let installed=i.map(installed_map).unwrap_or_default();let apt=i.is_some_and(|i|source_verified(i,PatchSource::Apt));let snap=i.is_some_and(|i|source_verified(i,PatchSource::Snap));
    p.updates.iter().map(|u|PackageResult{source:u.source,name:u.name.clone(),before:u.installed.clone(),target:u.target.clone(),
        after:if match u.source{PatchSource::Apt=>apt,PatchSource::Snap=>snap}{installed.get(&(u.source.as_str(),u.name.as_str())).copied().flatten().filter(|v|source_version(u.source,v)).map(str::to_owned)}else{None}}).collect()
}
pub fn inventory_verified(i:&Inventory)->bool{source_verified(i,PatchSource::Apt)}
pub fn plan_verified(p:&Plan,i:&Inventory)->bool{p.updates.iter().all(|u|source_verified(i,u.source))}
pub fn only_source(p:&Plan,source:PatchSource)->Plan{Plan{updates:p.updates.iter().filter(|u|u.source==source).cloned().collect()}}
pub fn report_status(p:&Plan,r:&Report)->Option<&'static str>{
    if r.packages.len()!=p.updates.len(){return None}
    let mut seen=BTreeSet::new();
    let exact:BTreeMap<_,_>=p.updates.iter().map(|u|((u.source,u.name.as_str()),u)).collect();
    for x in &r.packages{
        if !seen.insert((x.source,&x.name))||x.after.as_ref().is_some_and(|v|!source_version(x.source,v))||!exact.get(&(x.source,x.name.as_str())).is_some_and(|u|u.installed==x.before&&u.target==x.target){return None}
    }
    let all=r.inventory_verified&&r.packages.iter().all(|x|x.after.as_ref()==Some(&x.target));
    Some(if all&&r.exit_code==Some(0){
        if r.reboot_required==Some(true){"reboot_required"}else{"succeeded"}
    }else if r.exit_code.is_none()||r.packages.iter().any(|x|x.after.as_ref()==Some(&x.target))||r.exit_code==Some(0){"manual_review"}else{"failed"})
}
/// APT simulation must propose exactly the approved upgrades, no new packages,
/// removals or unexpected versions. Missing or ambiguous architecture fails closed.
pub fn simulation_matches(p:&Plan, text:&str)->bool{
    if !valid_plan(p)||p.updates.iter().any(|u|u.source!=PatchSource::Apt)||!text.contains(" upgraded,") {return false}
    let mut seen=BTreeSet::new();
    let mut aliases=BTreeMap::<&str,Option<&Update>>::new();
    for u in &p.updates{aliases.insert(&u.name,Some(u));if let Some((name,_))=u.name.split_once(':'){aliases.entry(name).and_modify(|v|*v=None).or_insert(Some(u));}}
    for line in text.lines(){
        if line.starts_with("Remv ")||line.starts_with("Purg "){return false}
        if let Some(line)=line.strip_prefix("Conf "){
            let Some(name)=line.split_whitespace().next()else{return false};
            if aliases.get(name).copied().flatten().is_none(){return false}
        }
        let Some(line)=line.strip_prefix("Inst ") else{continue};
        let mut words=line.split_whitespace();
        let Some(name)=words.next()else{return false};
        let Some(before)=words.next().and_then(|v|v.strip_prefix('[')).and_then(|v|v.strip_suffix(']'))else{return false};
        let Some(target)=words.next().and_then(|v|v.strip_prefix('(')).map(|v|v.trim_end_matches(')'))else{return false};
        let Some(u)=aliases.get(name).copied().flatten()else{return false};
        if before!=u.installed||target!=u.target||!seen.insert(&u.name){return false}
    }
    seen.len()==p.updates.len()
}
#[cfg(test)]mod tests{
    use super::*;
    fn p()->Plan{Plan{updates:vec![Update{source:PatchSource::Apt,name:"git:amd64".into(),installed:"1:2.0-1ubuntu1".into(),target:"1:2.0-1ubuntu2".into()}]}}
    #[test]fn debian_order_and_large_plan(){
        for (a,b) in [("1.0~rc1","1.0"),("1.9","1.10"),("1:1.0","2:0.1"),("1.0-1ubuntu2","1.0-1ubuntu10"),("1.0-1","1.0-1+b1")]{assert_eq!(debian_cmp(a,b),Some(Ordering::Less),"{a} {b}")}
        assert_eq!(debian_cmp("1.0","1.0-0"),Some(Ordering::Equal));
        let p=Plan{updates:(0..1500).map(|n|Update{source:PatchSource::Apt,name:format!("pkg{n}:amd64"),installed:"1.0".into(),target:"2.0".into()}).collect()};assert!(valid_plan(&p));
    }
    #[test]fn strict_plan(){
        let mut p=p();assert!(valid_plan(&p));p.updates[0].name="--option:amd64".into();assert!(!valid_plan(&p));
        assert!(!version("2.0 /tmp/file.deb"));assert!(!version("1.0*"));
    }
    #[test]fn exact_snap_revision(){
        let u=Update{source:PatchSource::Snap,name:"core22".into(),installed:"20260708@rev3000".into(),target:"20261106@rev3177".into()};
        assert!(valid_update(&u));assert_eq!(snap_revision(&u.target),Some("3177"));
        assert!(!snap_name("--dangerous"));assert!(!snap_name("foo/bar"));assert!(snap_name("firmware-updater"));
        for bad in ["v@revx1","v@rev0","v@rev3 --dangerous","v@rev1;whoami","v@rev4294967296"]{assert!(snap_revision(bad).is_none())}
        let mut u=u;u.target="different@rev3000".into();assert!(!valid_update(&u));
        let p:Plan=serde_json::from_str(r#"{"updates":[{"name":"git:amd64","installed":"1","target":"2"}]}"#).unwrap();
        assert_eq!(p.updates[0].source,PatchSource::Apt);assert!(!serde_json::to_string(&p).unwrap().contains("source"));
    }
    #[test]fn simulation_exact(){
        let p=p();let line="1 upgraded, 0 newly installed, 0 to remove\nInst git [1:2.0-1ubuntu1] (1:2.0-1ubuntu2 Ubuntu [amd64])\n";
        assert!(simulation_matches(&p,line));assert!(!simulation_matches(&p,&format!("{line}Inst libc6 [1] (2 repo)\n")));assert!(!simulation_matches(&p,&format!("{line}Remv libc6\n")));
        assert!(!simulation_matches(&p,&line.replace("1:2.0-1ubuntu2","1:3.0")));assert!(!simulation_matches(&p,"0 upgraded, 0 newly installed"));
    }
}

//! Typed, exact Ubuntu APT/Snap update plans. Never carries shell commands.
use crate::{Inventory, Platform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const REMINDER_SECONDS: i64 = 4 * 3600;
pub const MAX_PLAN: usize = 100;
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
pub fn matches_inventory(p: &Plan, i: &Inventory) -> bool {
    valid_plan(p)&&p.updates.iter().all(|u|{
        let source=u.source.as_str();
        supported_source(i,u.source)
            && i.packages.iter().filter(|x|x.source==source&&x.name==u.name).count()==1
            && i.packages.iter().any(|x|x.source==source&&x.name==u.name&&x.version==u.installed)
            && i.available.iter().any(|x|x.source==source&&x.name==u.name&&x.target==u.target)
    })
}
pub fn results(p:&Plan, i:Option<&Inventory>)->Vec<PackageResult>{
    p.updates.iter().map(|u|PackageResult{source:u.source,name:u.name.clone(),before:u.installed.clone(),target:u.target.clone(),
        after:i.filter(|i|source_verified(i,u.source)).and_then(|i|i.packages.iter().find(|x|x.source==u.source.as_str()&&x.name==u.name))
            .filter(|x|source_version(u.source,&x.version)).map(|x|x.version.clone())}).collect()
}
pub fn inventory_verified(i:&Inventory)->bool{source_verified(i,PatchSource::Apt)}
pub fn plan_verified(p:&Plan,i:&Inventory)->bool{p.updates.iter().all(|u|source_verified(i,u.source))}
pub fn only_source(p:&Plan,source:PatchSource)->Plan{Plan{updates:p.updates.iter().filter(|u|u.source==source).cloned().collect()}}
pub fn report_status(p:&Plan,r:&Report)->Option<&'static str>{
    if r.packages.len()!=p.updates.len(){return None}
    let mut seen=BTreeSet::new();
    for x in &r.packages{
        if !seen.insert((x.source,&x.name))||x.after.as_ref().is_some_and(|v|!source_version(x.source,v))||!p.updates.iter().any(|u|u.source==x.source&&u.name==x.name&&u.installed==x.before&&u.target==x.target){return None}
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
    for line in text.lines(){
        if line.starts_with("Remv ")||line.starts_with("Purg "){return false}
        if let Some(line)=line.strip_prefix("Conf "){
            let Some(name)=line.split_whitespace().next()else{return false};
            if p.updates.iter().filter(|u|u.name==name||!name.contains(':')&&u.name.split(':').next()==Some(name)).count()!=1{return false}
        }
        let Some(line)=line.strip_prefix("Inst ") else{continue};
        let mut words=line.split_whitespace();
        let Some(name)=words.next()else{return false};
        let Some(before)=words.next().and_then(|v|v.strip_prefix('[')).and_then(|v|v.strip_suffix(']'))else{return false};
        let Some(target)=words.next().and_then(|v|v.strip_prefix('(')).map(|v|v.trim_end_matches(')'))else{return false};
        let mut candidates=p.updates.iter().filter(|u|u.name==name||!name.contains(':')&&u.name.split(':').next()==Some(name));
        let Some(u)=candidates.next()else{return false};
        if candidates.next().is_some()||before!=u.installed||target!=u.target||!seen.insert(&u.name){return false}
    }
    seen.len()==p.updates.len()
}
#[cfg(test)]mod tests{
    use super::*;
    fn p()->Plan{Plan{updates:vec![Update{source:PatchSource::Apt,name:"git:amd64".into(),installed:"1:2.0-1ubuntu1".into(),target:"1:2.0-1ubuntu2".into()}]}}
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

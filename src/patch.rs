//! Typed, exact Ubuntu APT update plans. Never carries shell commands.
use crate::{Inventory, Platform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const REMINDER_SECONDS: i64 = 4 * 3600;
pub const MAX_PLAN: usize = 100;
pub const MAX_INVENTORY_AGE: i64 = 86400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Update {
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
pub fn valid_plan(p: &Plan) -> bool {
    let mut names=BTreeSet::new();
    !p.updates.is_empty() && p.updates.len()<=MAX_PLAN && p.updates.iter().all(|u|
        package_name(&u.name)&&version(&u.installed)&&version(&u.target)&&u.installed!=u.target&&names.insert(&u.name))
}
pub fn supported(i: &Inventory) -> bool {
    i.platform==Platform::Linux && i.distro_id.as_deref()==Some("ubuntu") && i.native_apt
        && i.sources.iter().any(|s|s.source=="apt"&&s.state=="ok")
        && i.sources.iter().any(|s|s.source=="apt_updates"&&matches!(s.state.as_str(),"cached"|"ok"))
        && !i.sources.iter().any(|s|s.source=="inventory_limit")
}
pub fn matches_inventory(p: &Plan, i: &Inventory) -> bool {
    supported(i)&&valid_plan(p)&&p.updates.iter().all(|u|
        i.packages.iter().filter(|x|x.source=="apt"&&x.name==u.name).count()==1
        && i.packages.iter().any(|x|x.source=="apt"&&x.name==u.name&&x.version==u.installed)
        && i.available.iter().any(|x|x.source=="apt"&&x.name==u.name&&x.target==u.target))
}
pub fn results(p:&Plan, i:Option<&Inventory>)->Vec<PackageResult>{
    p.updates.iter().map(|u|PackageResult{name:u.name.clone(),before:u.installed.clone(),target:u.target.clone(),
        after:i.and_then(|i|i.packages.iter().find(|x|x.source=="apt"&&x.name==u.name)).map(|x|x.version.clone())}).collect()
}
pub fn inventory_verified(i:&Inventory)->bool{
    i.platform==Platform::Linux&&i.sources.iter().any(|s|s.source=="apt"&&s.state=="ok")&&!i.sources.iter().any(|s|s.source=="inventory_limit")
}
pub fn report_status(p:&Plan,r:&Report)->Option<&'static str>{
    if r.packages.len()!=p.updates.len(){return None}
    let mut seen=BTreeSet::new();
    for x in &r.packages{
        if !seen.insert(&x.name)||x.after.as_ref().is_some_and(|v|!version(v))||!p.updates.iter().any(|u|u.name==x.name&&u.installed==x.before&&u.target==x.target){return None}
    }
    let all=r.inventory_verified&&r.packages.iter().all(|x|x.after.as_ref()==Some(&x.target));
    Some(if all&&r.exit_code==Some(0){
        if r.reboot_required==Some(true){"reboot_required"}else{"succeeded"}
    }else if r.exit_code.is_none()||r.packages.iter().any(|x|x.after.as_ref()==Some(&x.target))||r.exit_code==Some(0){"manual_review"}else{"failed"})
}
/// APT simulation must propose exactly the approved upgrades, no new packages,
/// removals or unexpected versions. Missing or ambiguous architecture fails closed.
pub fn simulation_matches(p:&Plan, text:&str)->bool{
    if !valid_plan(p)||!text.contains(" upgraded,") {return false}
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
    fn p()->Plan{Plan{updates:vec![Update{name:"git:amd64".into(),installed:"1:2.0-1ubuntu1".into(),target:"1:2.0-1ubuntu2".into()}]}}
    #[test]fn strict_plan(){
        let mut p=p();assert!(valid_plan(&p));p.updates[0].name="--option:amd64".into();assert!(!valid_plan(&p));
        assert!(!version("2.0 /tmp/file.deb"));assert!(!version("1.0*"));
    }
    #[test]fn simulation_exact(){
        let p=p();let line="1 upgraded, 0 newly installed, 0 to remove\nInst git [1:2.0-1ubuntu1] (1:2.0-1ubuntu2 Ubuntu [amd64])\n";
        assert!(simulation_matches(&p,line));assert!(!simulation_matches(&p,&format!("{line}Inst libc6 [1] (2 repo)\n")));assert!(!simulation_matches(&p,&format!("{line}Remv libc6\n")));
        assert!(!simulation_matches(&p,&line.replace("1:2.0-1ubuntu2","1:3.0")));assert!(!simulation_matches(&p,"0 upgraded, 0 newly installed"));
    }
}

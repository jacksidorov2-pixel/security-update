//! Evidence delivered by the enrolled endpoint from native package metadata.
//! Repository IDs and APT trust describe local configuration, NOT independent
//! cryptographic attestation of the installed binary or remote vendor.
use crate::{Inventory,Platform,now,patch,valid_text,MAX_PACKAGES};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{cmp::Ordering,collections::{BTreeMap,BTreeSet}};

pub const MAX_ADVISORIES:usize=20000;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct AptEvidence{pub name:String,pub installed:String,pub target:String,pub source_package:String,pub source_version:String,pub suite:String}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
pub struct RpmAdvisory{pub cve:String,pub name:String,pub fixed:String,pub severity:String,pub repo:String}
/// Exact candidate seen in a locally enabled vendor-named repository.
/// It does not show exclusive provenance or pin the installation transaction.
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
pub struct RpmCandidateOrigin{pub name:String,pub target:String,pub repo:String}
pub fn valid_origin(e:&RpmCandidateOrigin)->bool{
    patch::rpm_name(&e.name)&&patch::normalize_evr(&e.target).as_ref()==Some(&e.target)
        &&valid_text(&e.repo,100)&&e.repo.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))
}

/// Repository ID and source/vendor identity enforced for a CVE-approved
/// exact RPM. This is local package metadata, not vendor-key attestation.
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
pub struct RpmPin{pub repo:String,pub source_package:String,pub vendor:String}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
pub struct RpmCandidateEvidence{pub name:String,pub target:String,pub pin:RpmPin}
pub fn rpm_source_name(s:&str)->Option<String>{
    let (nv,_)=s.strip_suffix(".src.rpm")?.rsplit_once('-')?;
    let (n,_)=nv.rsplit_once('-')?;
    patch::rpm_name(&format!("{n}.noarch")).then(||n.to_owned())
}
pub fn valid_pin(p:&RpmPin)->bool{
    valid_text(&p.repo,100)&&p.repo.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))
        &&patch::rpm_name(&format!("{}.noarch",p.source_package))&&valid_text(&p.vendor,100)
}
pub fn valid_evidence(e:&RpmCandidateEvidence)->bool{
    patch::rpm_name(&e.name)&&patch::normalize_evr(&e.target).as_ref()==Some(&e.target)&&valid_pin(&e.pin)
}
pub fn pin_scope(i:&Inventory,p:&RpmPin,evr:&str)->bool{
    let id=i.distro_id.as_deref().unwrap_or("");
    let major=i.distro_version.as_deref().unwrap_or("").split('.').next().unwrap_or("");
    rpm_repos(i).contains(&p.repo)&&if id=="rhel"{
        p.vendor=="Red Hat, Inc."&&crate::rhel_vex::ordinary_release(evr,major)
    }else{
        crate::rpm_feed::vendor_tag(id,&p.vendor)&&crate::rpm_feed::ordinary_release(evr,id,major)
    }
}
/// Require exact local candidate and installed source metadata, fresh native
/// advisories and a successful (not cache-fallback) package update query.
pub fn pin_matches(i:&Inventory,u:&patch::Update)->bool{
    let Some(p)=u.rpm_pin.as_ref()else{return false};
    if u.source!=patch::PatchSource::Rpm||!valid_pin(p)
        ||!crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,7,8))
        ||!pin_scope(i,p,&u.target)||!pin_scope(i,p,&u.installed)
        ||!i.rpm_advisory_at.is_some_and(|t|t<=now()+300&&now().saturating_sub(t)<=86400)
        ||!["rpm_updates","rpm_advisories","rpm_vendor_identity","rpm_candidate_evidence"].iter().all(|name|i.sources.iter().any(|s|s.source==*name&&s.state=="ok")){return false}
    let mut installed=i.packages.iter().filter(|x|x.source=="rpm"&&x.name==u.name);
    if !installed.next().is_some_and(|x|x.version==u.installed&&x.source_package.as_ref()==Some(&p.source_package))||installed.next().is_some(){return false}
    let mut candidates=i.rpm_candidate_evidence.iter().filter(|e|e.name==u.name&&e.target==u.target&&e.pin.repo==p.repo);
    candidates.next().is_some_and(|e|valid_evidence(e)&&e.pin==*p)&&candidates.next().is_none()
}
/// Manual CVE approval only for explicit native CVE advisory (not VEX or
/// central review suggestions). Keep the exact repository through consent.
pub fn rpm_fix(i:&Inventory,u:&patch::Update,f:&Value)->Option<patch::Update>{
    if f["state"]!="repository_advisory"||f["source_version"].as_str()!=Some(u.installed.as_str()){return None}
    let repo=f["repository"].as_str()?;let fixed=f["fixed_source_version"].as_str()?;
    if !matches!(patch::rpm_cmp(&u.target,fixed),Some(Ordering::Equal|Ordering::Greater)){return None}
    if !i.rpm_advisories.iter().any(|a|valid_rpm(a)&&a.name==u.name&&a.repo==repo&&Some(a.cve.as_str())==f["cve"].as_str()&&a.fixed==fixed){return None}
    let e=i.rpm_candidate_evidence.iter().find(|e|e.name==u.name&&e.target==u.target&&e.pin.repo==repo)?;
    let mut pinned=u.clone();pinned.rpm_pin=Some(e.pin.clone());
    pin_matches(i,&pinned).then_some(pinned)
}

pub fn debian_suite(i:&Inventory)->Option<&'static str>{
    if i.platform!=Platform::Linux||i.distro_id.as_deref()!=Some("debian"){return None}
    match i.distro_version.as_deref(){Some("11")=>Some("bullseye"),Some("12")=>Some("bookworm"),Some("13")=>Some("trixie"),_=>None}
}
pub fn valid_apt(e:&AptEvidence)->bool{
    patch::package_name(&e.name)&&patch::debian_cmp(&e.installed,&e.target)==Some(Ordering::Less)
        &&patch::package_name(&format!("{}:all",e.source_package))
        &&patch::debian_cmp(&e.source_version,&e.source_version).is_some()
        &&!e.source_version.contains("~bpo")&&!e.source_version.contains("+bpo")
        &&valid_text(&e.suite,40)
}
pub fn suite_matches(suite:&str,channel:&str)->bool{
    channel==suite||channel==format!("{suite}-security")||channel==format!("{suite}-updates")
}
pub fn cve(s:&str)->bool{
    let Some((y,n))=s.strip_prefix("CVE-").and_then(|v|v.split_once('-'))else{return false};
    y.len()==4&&(4..=20).contains(&n.len())&&y.bytes().chain(n.bytes()).all(|b|b.is_ascii_digit())
}
pub fn valid_rpm(e:&RpmAdvisory)->bool{
    cve(&e.cve)&&patch::rpm_name(&e.name)&&patch::normalize_evr(&e.fixed).as_ref()==Some(&e.fixed)
        &&matches!(e.severity.as_str(),"critical"|"high"|"medium"|"low"|"unknown")
        &&valid_text(&e.repo,100)&&e.repo.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))
}
pub fn valid(i:&Inventory)->bool{
    i.apt_evidence.len()<=MAX_PACKAGES&&i.apt_evidence.iter().all(valid_apt)
        &&i.rpm_advisories.len()<=MAX_ADVISORIES&&i.rpm_advisories.iter().all(valid_rpm)
        &&i.rpm_candidate_origins.len()<=MAX_PACKAGES&&i.rpm_candidate_origins.iter().all(valid_origin)
        &&i.rpm_candidate_evidence.len()<=MAX_PACKAGES&&i.rpm_candidate_evidence.iter().all(valid_evidence)
        &&i.rpm_advisory_at.is_none_or(|t|t>0&&t<=now()+300)
}
pub fn rpm_repos(i:&Inventory)->Vec<String>{
    if i.platform!=Platform::Linux{return vec![]}
    let id=i.distro_id.as_deref().unwrap_or("");
    let release=i.distro_version.as_deref().unwrap_or("");
    let major=release.split('.').next().unwrap_or("");
    if major.is_empty()||major.len()>2||!major.bytes().all(|b|b.is_ascii_digit()){return vec![]}
    match id{
        "fedora" if release==major=>vec!["fedora".into(),"updates".into()],
        "rocky"|"almalinux" if matches!(major,"8"|"9"|"10")=>vec!["baseos".into(),"appstream".into()],
        "rhel" if matches!(major,"8"|"9"|"10")&&matches!(i.arch.as_str(),"x86_64"|"aarch64"|"ppc64le"|"s390x")=>
            ["baseos","appstream"].iter().map(|r|format!("rhel-{major}-for-{}-{r}-rpms",i.arch)).collect(),
        _=>vec![]
    }
}
fn priority(s:&str)->&'static str{match s.trim().to_ascii_lowercase().as_str(){"critical"=>"critical","important"|"high"=>"high","moderate"|"medium"=>"medium","low"=>"low",_=>"unknown"}}
fn row(cve_id:&str,sev:&str,nevra:&str,repo:&str)->Option<RpmAdvisory>{
    let (name,fixed)=patch::parse_nevra(nevra)?;
    let v=RpmAdvisory{cve:cve_id.into(),name,fixed,severity:priority(sev).into(),repo:repo.into()};
    valid_rpm(&v).then_some(v)
}
// DNF4 changes the first column to the CVE ID with --with-cve.
pub fn parse_dnf4(raw:&str,repo:&str)->Option<Vec<RpmAdvisory>>{
    let mut out=BTreeSet::new();
    for line in raw.lines().filter(|l|!l.trim().is_empty()){
        let f:Vec<_>=line.split_whitespace().collect();
        if f.len()!=3||!f[0].starts_with("CVE-"){return None}
        // DNF4 filters may be combined with OR semantics; an explicitly
        // non-security advisory is not an error and must not hide valid rows.
        let sev=match f[1].strip_suffix("/Sec."){Some(s)=>s,None if matches!(f[1],"bugfix"|"enhancement"|"newpackage"|"unknown")=>continue,None=>return None};
        out.insert(row(f[0],sev,f[2],repo)?);
        if out.len()>MAX_ADVISORIES{return None}
    }
    Some(out.into_iter().collect())
}
#[derive(Deserialize)]struct Dnf5Row{advisory_name:String,advisory_type:String,advisory_severity:String,nevra:String,references:Vec<Dnf5Ref>}
#[derive(Deserialize)]struct Dnf5Ref{reference_id:String,reference_type:String}
pub fn parse_dnf5(raw:&str,repo:&str,id:&str)->Option<Vec<RpmAdvisory>>{
    let data:Vec<Dnf5Row>=serde_json::from_str(raw).ok()?;
    let mut out=BTreeSet::new();
    for a in data{
        if a.advisory_type!="security"{continue}
        if !(id=="fedora"&&a.advisory_name.starts_with("FEDORA-")||id=="rhel"&&a.advisory_name.starts_with("RHSA-")||id=="rocky"&&a.advisory_name.starts_with("RLSA-")||id=="almalinux"&&a.advisory_name.starts_with("ALSA-")){continue}
        for r in a.references{
            if r.reference_type!="cve"{continue}
            // Invalid CVEs or NEVRAs fail the affected repository as a whole.
            out.insert(row(&r.reference_id,&a.advisory_severity,&a.nevra,repo)?);
            if out.len()>MAX_ADVISORIES{return None}
        }
    }
    Some(out.into_iter().collect())
}
pub fn rpm_assess(i:&Inventory,limit:usize)->Value{
    let repos=rpm_repos(i);
    if repos.is_empty(){return json!({"status":"unsupported","items":[]})}
    let vendor=i.distro_id.as_deref().unwrap_or("unknown");
    let base=|status:&str|json!({"status":status,"vendor":vendor,"items":[],"coverage":"available_advisories"});
    let minimum=if matches!(vendor,"rocky"|"almalinux"){(0,7,5)}else{(0,7,4)};
    if !crate::release::version(&i.agent_version).is_some_and(|v|v>=minimum){return base("agent_upgrade_required")}
    if !patch::source_verified(i,patch::PatchSource::Rpm)||!i.sources.iter().any(|s|s.source=="rpm_advisories"&&s.state=="ok"){return base("incomplete_inventory")}
    let Some(at)=i.rpm_advisory_at.filter(|t|*t<=now()+300)else{return base("incomplete_inventory")};
    // Require one installed version of the exact binary + arch. Install-only
    // packages with multiple versions cannot be attributed automatically.
    let mut installed=BTreeMap::<&str,Option<&str>>::new();
    for p in i.packages.iter().filter(|p|p.source=="rpm"){installed.entry(&p.name).and_modify(|v|*v=None).or_insert(Some(&p.version));}
    let mut unique=BTreeMap::<(&str,&str),&RpmAdvisory>::new();
    for a in &i.rpm_advisories{
        if !valid_rpm(a)||!repos.contains(&a.repo){continue}
        let Some(Some(v))=installed.get(a.name.as_str())else{continue};
        if patch::rpm_cmp(v,&a.fixed)!=Some(Ordering::Less){continue}
        unique.entry((&a.cve,&a.name)).and_modify(|old|{
            if patch::rpm_cmp(&a.fixed,&old.fixed)==Some(Ordering::Greater){*old=a}
        }).or_insert(a);
    }
    let mut all=BTreeSet::new();let mut critical=BTreeSet::new();let mut high=BTreeSet::new();
    let mut items=Vec::new();let total=unique.len();
    for ((id,name),a) in unique{
        all.insert(id);if a.severity=="critical"{critical.insert(id);}else if a.severity=="high"{high.insert(id);}
        if items.len()<limit{items.push(json!({"cve":id,"priority":a.severity,"source_package":name,"source_version":installed[name],"fixed_source_version":a.fixed,"binaries":[name],"state":"repository_advisory","vendor":vendor,"repository":a.repo}))}
    }
    json!({"status":if now().saturating_sub(at)>86400{"stale"}else{"partial"},"vendor":vendor,"coverage":"available_advisories","fetched_at":at,"total":total,"cve_count":all.len(),"critical":critical.len(),"high":high.len(),"items":items})
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn native_parser(){
        let a=parse_dnf4("CVE-2026-1234 Important/Sec. demo-1:2.0-1.el9.x86_64\n","rhel-9-for-x86_64-baseos-rpms").unwrap();
        assert_eq!(a[0].fixed,"1:2.0-1.el9");assert_eq!(a[0].severity,"high");
        assert!(parse_dnf4("CVE-2026-1234 bugfix demo-2.0-1.x86_64","updates").unwrap().is_empty());
        let raw=r#"[{"advisory_name":"FEDORA-2026-abcdef","advisory_type":"security","advisory_severity":"Moderate","nevra":"demo-0:2-1.fc44.noarch","references":[{"reference_id":"CVE-2026-1234","reference_type":"cve"}]}]"#;
        assert_eq!(parse_dnf5(raw,"updates","fedora").unwrap()[0].name,"demo.noarch");
        assert!(parse_dnf5(raw,"updates","rhel").unwrap().is_empty());
    }
}

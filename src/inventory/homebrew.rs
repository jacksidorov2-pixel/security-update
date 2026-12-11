//! Homebrew inventory and a deliberately narrow, employee-owned CLI pilot.
//! No brew installation, root invocation, tap changes, metadata refresh,
//! Cask installation, global upgrade, or implicit consent.
use crate::{Available,Inventory,Package,MAX_PACKAGES,valid_text};
use crate::patch::{PatchSource,Update};
use serde_json::Value;
use std::{collections::{BTreeMap,BTreeSet},path::Path,process::Stdio,time::Duration};
use tokio::{io::AsyncReadExt,process::Command,time::timeout};

pub const FORMULA:&str="homebrew_formula";
pub const REVIEW:&str="homebrew_formula_review";
pub const KEG:&str="homebrew_keg";
pub const CASK:&str="homebrew_cask";
const MAX_JSON:usize=16*1024*1024;
// Historical compatibility only. New agents use verified native metadata,
// never a product list. Older binaries cannot execute newly eligible names.
const LEGACY_PILOT:&[&str]=&["tree","hello","dos2unix","less","file","gnu-sed","grep","findutils","zip","unzip","jq","ripgrep","fd","bat"];

pub fn approved_name(s:&str)->bool{
    let Some((arch,formula))=s.split_once(':')else{return false};
    matches!(arch,"aarch64"|"x86_64")&&formula.strip_prefix("homebrew/core/").is_some_and(token)
}
pub fn legacy_name(s:&str)->bool{
    approved_name(s)&&s.rsplit('/').next().is_some_and(|n|LEGACY_PILOT.contains(&n))
}
pub fn version(s:&str)->bool{
    !s.is_empty()&&s.len()<=200&&s.as_bytes()[0].is_ascii_digit()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b".+_-".contains(&b))
}
pub fn native_name(s:&str)->bool{
    approved_name(s)&&s.split_once(':').is_some_and(|(arch,_)|arch==std::env::consts::ARCH)
}
fn token(s:&str)->bool{
    !s.is_empty()&&s.len()<=120&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"@._+-".contains(&b))
}
fn identity(arch:&str,row:&Value,is_cask:bool)->Option<(String,String,String)>{
    let short=row[if is_cask{"token"}else{"name"}].as_str()?;
    let full=row[if is_cask{"full_token"}else{"full_name"}].as_str().unwrap_or(short);
    let tap=row["tap"].as_str().unwrap_or("unknown/local");
    let (owner,repo)=tap.split_once('/')?;
    if !token(short)||!token(owner)||!token(repo)||!valid_text(full,300){return None}
    let key=format!("{arch}:{tap}/{short}");
    if !valid_text(&key,300){return None}
    Some((key,short.to_owned(),full.to_owned()))
}
fn package(source:&str,name:&str,v:&str)->Package{
    Package{source:source.into(),name:name.into(),version:v.into(),source_package:None,source_version:None,cask_identity:None}
}
fn valid_record_version(v:&str)->bool{valid_text(v,300)&&!v.chars().any(char::is_whitespace)}
fn array<'a>(v:&'a Value,key:&str)->Result<&'a Vec<Value>,String>{v[key].as_array().ok_or_else(||format!("Homebrew JSON missing {key} array"))}
#[derive(Debug,Clone)]
struct Formula{key:String,short:String,full:String,versions:BTreeSet<String>,active:Option<String>,eligible:bool,covered:bool}
#[derive(Debug,Clone)]
struct Cask{key:String,short:String,full:String,installed:String}
#[derive(Debug,Clone,Default)]
pub struct Snapshot{
    pub packages:Vec<Package>,
    pub available:Vec<Available>,
    pub safe:Vec<Update>,
    pub updates_ok:bool,
    pub native_ok:bool,
    pub cask_native_ok:bool,
    pub cask_evidence:BTreeMap<String,super::cask::Evidence>,
}
fn empty_array(v:&Value,key:&str)->bool{v[key].as_array().is_some_and(|a|a.is_empty())}
fn stable_target(f:&Value)->Option<String>{
    let stable=f["versions"]["stable"].as_str()?;
    let revision=f["revision"].as_u64()?;
    if !version(stable){return None}
    Some(if revision==0{stable.into()}else{format!("{stable}_{revision}")})
}
fn stable_leaf(f:&Value,active:&Value,key:&str,leaf:&BTreeSet<String>,short:&str,full:&str)->bool{
    approved_name(key)&&f["tap"]=="homebrew/core"&&f["pinned"]==false&&f["keg_only"]==false
        && f["deprecated"]==false&&f["disabled"]==false&&f["service"].is_null()
        && ["dependencies","build_dependencies","recommended_dependencies","optional_dependencies","uses_from_macos","requirements"]
            .iter().all(|k|empty_array(f,k))
        && f["bottle"]["stable"]["files"].as_object().is_some_and(|m|!m.is_empty())
        && active["installed_on_request"]==true&&active["poured_from_bottle"]==true
        && empty_array(active,"used_options")&&empty_array(active,"runtime_dependencies")
        && leaf.iter().any(|n|n==short||n==full)
        && active["version"].as_str().is_some_and(version)
        && stable_target(f).is_some()
}
fn parse_installed(arch:&str,raw:&Value,leaves:&BTreeSet<String>)->Result<(Snapshot,Vec<Formula>,Vec<Cask>),String>{
    let mut result=Snapshot::default();let mut formulae=vec![];let mut casks=vec![];let mut keys=BTreeSet::new();
    for f in array(raw,"formulae")?{
        let (key,short,full)=identity(arch,f,false).ok_or("Invalid Homebrew formula identity")?;
        if !keys.insert((FORMULA,key.clone())){return Err("Duplicate Homebrew formula".into())}
        let installed=array(f,"installed")?;
        let mut versions=BTreeSet::new();
        for k in installed{
            let v=k["version"].as_str().filter(|v|valid_record_version(v)).ok_or("Invalid Homebrew keg version")?;
            if !versions.insert(v.to_owned()){return Err("Duplicate Homebrew keg version".into())}
        }
        if versions.is_empty(){continue}
        let linked=f["linked_keg"].as_str().filter(|v|versions.contains(*v));
        let active=linked.or_else(||if versions.len()==1{versions.iter().next().map(String::as_str)}else{None}).map(str::to_owned);
        for v in &versions{
            // Preserve all retained kegs without pretending that several
            // installed versions are one exact active package.
            result.packages.push(package(if active.as_ref()==Some(v)||active.is_none(){FORMULA}else{KEG},&key,v));
        }
        let eligible=linked.and_then(|v|installed.iter().find(|k|k["version"]==v))
            .is_some_and(|k|stable_leaf(f,k,&key,leaves,&short,&full));
        formulae.push(Formula{key,short,full,versions,active,eligible,covered:stable_target(f).is_some()});
    }
    for c in array(raw,"casks")?{
        let (key,short,full)=identity(arch,c,true).ok_or("Invalid Homebrew Cask identity")?;
        if !keys.insert((CASK,key.clone())){return Err("Duplicate Homebrew Cask".into())}
        let Some(v)=c["installed"].as_str()else{continue};
        if !valid_record_version(v){return Err("Invalid Homebrew Cask version".into())}
        result.packages.push(package(CASK,&key,v));casks.push(Cask{key,short,full,installed:v.into()});
    }
    result.packages.sort_by(|a,b|(&a.source,&a.name,&a.version).cmp(&(&b.source,&b.name,&b.version)));
    if result.packages.len()>=MAX_PACKAGES{return Err("Homebrew installed record limit".into())}
    Ok((result,formulae,casks))
}
fn outdated_versions(row:&Value)->Option<BTreeSet<String>>{
    let a=row["installed_versions"].as_array()?;
    let mut v=BTreeSet::new();for x in a{let s=x.as_str().filter(|v|valid_record_version(v))?;if !v.insert(s.to_owned()){return None}}
    (!v.is_empty()).then_some(v)
}
fn match_name(name:&str,short:&str,full:&str,key:&str)->bool{
    name==short||name==full||key.split_once(':').is_some_and(|(_,k)|k==name)
}
fn parse_updates(arch:&str,raw:&Value,outdated:&Value,formulae:&[Formula],casks:&[Cask],native:bool)->Result<(Vec<Available>,Vec<Update>),String>{
    let mut available=vec![];let mut safe=vec![];let mut seen=BTreeSet::new();
    // Require the manager's actual offered version to match the stable
    // formula definition. Never synthesize it from a release string.
    let targets:BTreeMap<_,_>=array(raw,"formulae")?.iter().filter_map(|f|Some((identity(arch,f,false)?.0,stable_target(f)?))).collect();
    for row in array(outdated,"formulae")?{
        let n=row["name"].as_str().ok_or("Invalid outdated formula name")?;
        let target=row["current_version"].as_str().filter(|v|valid_record_version(v)).ok_or("Invalid outdated formula target")?;
        let versions=outdated_versions(row).ok_or("Invalid outdated formula installed versions")?;
        let matches:Vec<_>=formulae.iter().filter(|f|match_name(n,&f.short,&f.full,&f.key)).collect();
        if matches.len()!=1{continue}
        let f=matches[0];
        if f.versions!=versions||versions.contains(target){continue}
        if !seen.insert((FORMULA,f.key.clone())){return Err("Duplicate outdated formula".into())}
        let allowed=native&&f.eligible&&f.covered&&row["pinned"]==false&&targets.get(&f.key).is_some_and(|v|v==target)&&version(target)
            &&f.active.as_deref().is_some_and(|v|v!=target&&version(v));
        available.push(Available{source:if allowed{FORMULA}else{REVIEW}.into(),name:f.key.clone(),target:target.into(),cask_pin:None});
        if allowed{safe.push(Update{source:PatchSource::HomebrewFormula,name:f.key.clone(),installed:f.active.clone().unwrap(),target:target.into(),rpm_pin:None,cask_pin:None})}
    }
    for row in array(outdated,"casks")?{
        let n=row["name"].as_str().ok_or("Invalid outdated Cask name")?;
        let target=row["current_version"].as_str().filter(|v|valid_record_version(v)).ok_or("Invalid outdated Cask target")?;
        let versions=outdated_versions(row).ok_or("Invalid outdated Cask installed versions")?;
        let matches:Vec<_>=casks.iter().filter(|c|match_name(n,&c.short,&c.full,&c.key)).collect();
        if matches.len()!=1{continue}
        let c=matches[0];if !versions.contains(&c.installed)||c.installed==target{continue}
        if !seen.insert((CASK,c.key.clone())){return Err("Duplicate outdated Cask".into())}
        available.push(Available{source:CASK.into(),name:c.key.clone(),target:target.into(),cask_pin:None});
    }
    if available.len()>=MAX_PACKAGES{return Err("Homebrew candidate record limit".into())}
    Ok((available,safe))
}

#[derive(Debug,Clone,Copy)]
pub struct Scope{pub arch:&'static str,pub brew:&'static str,prefix:&'static str,arch_flag:&'static str}
const SCOPES:[Scope;2]=[
    Scope{arch:"aarch64",brew:"/opt/homebrew/bin/brew",prefix:"/opt/homebrew",arch_flag:"-arm64"},
    Scope{arch:"x86_64",brew:"/usr/local/bin/brew",prefix:"/usr/local",arch_flag:"-x86_64"},
];
pub fn native_scope()->Option<Scope>{SCOPES.into_iter().find(|s|s.arch==std::env::consts::ARCH&&Path::new(s.brew).is_file())}
impl Scope{
    pub fn prefix(self)->&'static str{self.prefix}
    pub fn command(self,args:&[&str])->Command{
        // The architecture and absolute brew path come from the local
        // platform, never from a remote executable or shell fragment.
        let mut cmd=Command::new("/usr/bin/arch");
        cmd.arg(self.arch_flag).arg(self.brew).args(args).env_clear()
            .env("PATH",format!("{}/bin:{}/sbin:/usr/bin:/bin:/usr/sbin:/sbin",self.prefix,self.prefix))
            .env("LC_ALL","C").env("LANG","C").env("HOMEBREW_NO_AUTO_UPDATE","1")
            .env("HOMEBREW_NO_ANALYTICS","1").env("HOMEBREW_NO_ENV_HINTS","1")
            .env("HOMEBREW_NO_COLOR","1").env("HOMEBREW_NO_INSTALL_CLEANUP","1").env("HOMEBREW_NO_AUTOREMOVE","1")
            .current_dir("/").kill_on_drop(true);
        for k in ["HOME","USER","LOGNAME","TMPDIR","TERM"]{if let Some(v)=std::env::var_os(k){cmd.env(k,v);}}
        cmd
    }
    pub async fn read(self,args:&[&str],seconds:u64)->Result<String,String>{
        let mut c=self.command(args);c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child=c.spawn().map_err(|_|"Homebrew command unavailable")?;
        let stdout=child.stdout.take().ok_or("Homebrew output unavailable")?;
        let stderr=child.stderr.take().ok_or("Homebrew diagnostics unavailable")?;
        let result=timeout(Duration::from_secs(seconds),async{
            let mut out=Vec::new();let mut err=Vec::new();
            let mut stdout=stdout.take((MAX_JSON+1)as u64);let mut stderr=stderr.take(1024*1024+1);
            let (a,b)=tokio::join!(stdout.read_to_end(&mut out),stderr.read_to_end(&mut err));
            a.map_err(|_|"Homebrew output read failed")?;b.map_err(|_|"Homebrew diagnostics read failed")?;
            if out.len()>MAX_JSON||err.len()>1024*1024{return Err("Homebrew output limit exceeded")}
            let status=child.wait().await.map_err(|_|"Homebrew wait failed")?;
            if !status.success(){return Err("Homebrew command failed")}
            if args.contains(&"--dry-run")&&!err.is_empty(){out.push(b'\n');out.extend(err);}
            String::from_utf8(out).map_err(|_|"Invalid Homebrew output encoding")
        }).await.map_err(|_|"Homebrew command timed out")?;
        result.map_err(str::to_owned)
    }
    async fn base_snapshot(self)->Result<(Snapshot,Value),String>{
        let raw:Value=serde_json::from_str(&self.read(&["info","--json=v2","--installed"],55).await?).map_err(|_|"Invalid Homebrew inventory JSON")?;
        let native=self.arch==std::env::consts::ARCH;
        // Query the documented native leaves list, including Cask users.
        let leaves=if native{self.read(&["leaves"],20).await.ok().map(|t|t.lines().map(str::trim).filter(|s|!s.is_empty()).map(str::to_owned).collect::<BTreeSet<_>>())}else{None};
        let empty=BTreeSet::new();
        let (mut snapshot,formulae,casks)=parse_installed(self.arch,&raw,leaves.as_ref().unwrap_or(&empty))?;
        if let Ok(t)=self.read(&["outdated","--json=v2"],55).await{
            if let Ok(o)=serde_json::from_str::<Value>(&t){
                if let Ok((a,s))=parse_updates(self.arch,&raw,&o,&formulae,&casks,native&&leaves.is_some()){
                    snapshot.available=a;snapshot.safe=s;snapshot.updates_ok=true;
                }
            }
        }
        snapshot.native_ok=native&&snapshot.updates_ok&&leaves.is_some();
        Ok((snapshot,raw))
    }
    // Local transaction verification retains the original strict full snapshot.
    pub async fn snapshot(self)->Result<Snapshot,String>{
        let (mut snapshot,raw)=self.base_snapshot().await?;
        if self.arch==std::env::consts::ARCH{super::cask::enrich(self,&raw,&mut snapshot).await;}
        Ok(snapshot)
    }
    // Inventory must not lose installed receipts just because optional Cask
    // bundle verification exceeds its budget. Never promote unfinished evidence.
    async fn inventory_snapshot(self)->Result<(Snapshot,bool),String>{
        let (snapshot,raw)=self.base_snapshot().await?;
        if self.arch!=std::env::consts::ARCH{return Ok((snapshot,true))}
        let (snapshot,complete)=bounded_enrichment(snapshot,Duration::from_secs(45),|mut enriched|async move{
            super::cask::enrich(self,&raw,&mut enriched).await;
            enriched
        }).await;
        Ok((snapshot,complete))
    }
}
async fn bounded_enrichment<F,Fut>(base:Snapshot,budget:Duration,enrich:F)->(Snapshot,bool)
where F:FnOnce(Snapshot)->Fut,Fut:std::future::Future<Output=Snapshot>{
    match timeout(budget,enrich(base.clone())).await{
        Ok(enriched)=>(enriched,true),
        Err(_)=>(base,false),
    }
}
async fn scan_scope(scope:Scope)->Option<Result<(Snapshot,bool),String>>{
    if !Path::new(scope.brew).is_file(){return None}
    Some(match timeout(Duration::from_secs(190),scope.inventory_snapshot()).await{
        Ok(result)=>result,
        Err(_)=>Err("Homebrew inventory exceeded its time budget".into()),
    })
}
pub(super) async fn collect(i:&mut Inventory)->Vec<super::macos_apps::BrewPath>{
    use super::status;
    let mut native_seen=false;let mut native_ok=false;let mut native_updates=false;let mut native_ready=false;
    let mut paths=vec![];let mut cask_native=false;let mut cask_evidence=false;let mut all_ok=true;let mut any=false;let mut casks_ok=true;
    // The two read-only prefixes are independent; do not make a working
    // native prefix wait for a missing/broken Rosetta prefix.
    let (arm,intel)=tokio::join!(scan_scope(SCOPES[0]),scan_scope(SCOPES[1]));
    for (scope,result) in SCOPES.into_iter().zip([arm,intel]){
        let Some(result)=result else{continue};
        any=true;let native=scope.arch==std::env::consts::ARCH;
        if native{native_seen=true}
        let tag=if scope.arch=="aarch64"{"homebrew_arm64"}else{"homebrew_intel"};
        match result{
            Ok((s,enriched))=>{
                if native{native_ok=true;native_updates=s.updates_ok;native_ready=s.native_ok;cask_native=s.cask_native_ok;cask_evidence=enriched}
                if !s.updates_ok{casks_ok=false}
                for p in &s.packages{if i.packages.len()<MAX_PACKAGES{i.packages.push(p.clone())}}
                for a in &s.available{if i.available.len()<MAX_PACKAGES{i.available.push(a.clone())}}
                for p in s.packages.iter().filter(|p|p.source==CASK).take(super::macos_apps::MAX_APPS){
                    paths.extend(super::macos_apps::brew_paths(Path::new(scope.prefix),&p.name,&p.version));
                }
                status(i,tag,if s.updates_ok{"ok"}else{"unavailable"},if s.updates_ok{"Installed Formula/Cask receipts and local offered versions; prefix-scoped"}else{"Installed receipts collected; Homebrew outdated query unavailable or unrecognized"});
            },
            Err(e)=>{all_ok=false;casks_ok=false;
                // Only internally authored, non-secret error categories from the adapter.
                let detail=if valid_text(&e,300){e.as_str()}else{"Homebrew inventory failed"};
                status(i,tag,"unavailable",detail)
            }
        }
    }
    status(i,FORMULA,if native_ok{"ok"}else if any{"unavailable"}else{"not_supported"},"Native active formula versions; retained kegs separately; other prefix review-only");
    status(i,"homebrew_formula_updates",if native_updates{"ok"}else if native_seen{"unavailable"}else{"not_supported"},"Homebrew outdated JSON; no forced update or greedy Cask scan");
    status(i,"homebrew_native",if native_ready{"ok"}else if native_seen{"unavailable"}else{"not_supported"},"Pilot: core CLI formula, explicit local consent, no dependency changes; Formula only");
    status(i,CASK,if !any{"not_supported"}else if all_ok{"ok"}else{"unavailable"},"Homebrew Cask receipts, may differ from self-updated app bundle");
    status(i,super::cask::APP,if native_ok&&cask_evidence{"ok"}else if native_seen{"unavailable"}else{"not_supported"},if native_ok&&!cask_evidence{"Installed Cask receipts retained; optional bundle evidence exceeded its budget"}else{"Native Cask receipt and matching bundle metadata/signing identity; full signature checked during installation"});
    for tag in ["homebrew_cask_app_updates","homebrew_cask_native"]{status(i,tag,if cask_native{"ok"}else if native_seen{"unavailable"}else{"not_supported"},"App-only Cask pilot, exact signed bundle and archive evidence; no privileged installers");}
    status(i,"homebrew_cask_updates",if !any{"not_supported"}else if casks_ok{"ok"}else{"unavailable"},"Cask catalogue including review-only receipts; no greedy/latest");
    paths.retain(|r|i.packages.iter().any(|p|p.source==CASK&&p.name==r.receipt.key&&p.version==r.receipt.version));
    paths
}

// Verify the entire installed Homebrew prefix, not just the requested target.
// Retained old kegs are expected because cleanup is explicitly disabled.
pub fn exact_after(before:&Snapshot,after:&Snapshot,u:&Update)->bool{
    let others=|s:&Snapshot|s.packages.iter().filter(|p|p.name!=u.name||!matches!(p.source.as_str(),FORMULA|KEG))
        .map(|p|(p.source.clone(),p.name.clone(),p.version.clone())).collect::<BTreeSet<_>>();
    let kegs=|s:&Snapshot|s.packages.iter().filter(|p|p.name==u.name&&matches!(p.source.as_str(),FORMULA|KEG)).map(|p|p.version.clone()).collect::<BTreeSet<_>>();
    let mut expected=kegs(before);expected.insert(u.target.clone());
    others(before)==others(after)&&kegs(after)==expected
        &&after.packages.iter().filter(|p|p.source==FORMULA&&p.name==u.name).map(|p|p.version.as_str()).collect::<Vec<_>>()==vec![u.target.as_str()]
}

#[cfg(test)]
mod tests{
    use super::*;use serde_json::json;
    fn fixture()->(Value,Value){
        (json!({"formulae":[{"name":"tree","full_name":"tree","tap":"homebrew/core","versions":{"stable":"2.2.0"},"revision":1,"pinned":false,"keg_only":false,"deprecated":false,"disabled":false,"service":null,
            "dependencies":[],"build_dependencies":[],"recommended_dependencies":[],"optional_dependencies":[],"uses_from_macos":[],"requirements":[],"bottle":{"stable":{"files":{"arm64_sonoma":{}}}},
            "linked_keg":"2.1.0","installed":[{"version":"2.1.0","installed_on_request":true,"poured_from_bottle":true,"used_options":[],"runtime_dependencies":[]},{"version":"2.0.0"}]}],
            "casks":[{"token":"firefox","full_token":"firefox","tap":"homebrew/cask","installed":"120.0"}]}),
         json!({"formulae":[{"name":"tree","installed_versions":["2.0.0","2.1.0"],"current_version":"2.2.0_1","pinned":false}],"casks":[{"name":"firefox","installed_versions":["120.0"],"current_version":"121.0","pinned":false}]}))
    }
    fn parse(raw:&Value,o:&Value,native:bool)->Snapshot{
        let leaves=BTreeSet::from(["tree".into()]);let (mut s,f,c)=parse_installed("aarch64",raw,&leaves).unwrap();
        let (a,u)=parse_updates("aarch64",raw,o,&f,&c,native).unwrap();s.available=a;s.safe=u;s
    }
    #[test]fn exact_scope_receipts_and_pilot(){
        let (raw,o)=fixture();let s=parse(&raw,&o,true);assert_eq!(s.safe.len(),1);assert_eq!(s.safe[0].target,"2.2.0_1");
        assert!(s.packages.iter().any(|p|p.source==KEG&&p.version=="2.0.0"));
        assert!(s.available.iter().any(|a|a.source==CASK&&a.target=="121.0"));
        assert!(parse(&raw,&o,false).safe.is_empty());
        for key in ["dependencies","build_dependencies","uses_from_macos","requirements"]{
            let mut r=raw.clone();r["formulae"][0][key]=json!(["extra"]);assert!(parse(&r,&o,true).safe.is_empty())
        }
        let mut r=raw.clone();r["formulae"][0]["tap"]=json!("third/party");assert!(parse(&r,&o,true).safe.is_empty());
        let mut r=raw.clone();r["formulae"][0]["linked_keg"]=Value::Null;assert!(parse(&r,&o,true).safe.is_empty());
        let mut r=raw.clone();r["formulae"][0]["pinned"]=json!(true);assert!(parse(&r,&o,true).safe.is_empty());
        let mut o2=o.clone();o2["formulae"][0]["current_version"]=json!("2.3.0");assert!(parse(&raw,&o2,true).safe.is_empty());
        assert!(approved_name("aarch64:homebrew/core/python@3.14"));assert!(!legacy_name("aarch64:homebrew/core/python@3.14"));
        assert!(!approved_name("aarch64:homebrew/core/--force"));assert!(!approved_name("aarch64:homebrew/core/../tree"));
        let mut r=raw.clone();let mut offer=o.clone();
        r["formulae"][0]["name"]=json!("new-tool");r["formulae"][0]["full_name"]=json!("new-tool");
        offer["formulae"][0]["name"]=json!("new-tool");
        let leaves=BTreeSet::from(["new-tool".into()]);
        let (_,f,c)=parse_installed("aarch64",&r,&leaves).unwrap();
        let (_,safe)=parse_updates("aarch64",&r,&offer,&f,&c,true).unwrap();
        assert_eq!(safe.len(),1);assert_eq!(safe[0].name,"aarch64:homebrew/core/new-tool");
        r["formulae"][0]["dependencies"]=json!(["dep"]);
        let (_,f,c)=parse_installed("aarch64",&r,&leaves).unwrap();
        assert!(parse_updates("aarch64",&r,&offer,&f,&c,true).unwrap().1.is_empty());
    }
    #[tokio::test]async fn slow_cask_enrichment_preserves_receipts_and_review_offers(){
        let (raw,o)=fixture();let s=parse(&raw,&o,true);
        let before=s.packages.clone();let offers=s.available.clone();
        let (out,complete)=bounded_enrichment(s,Duration::from_millis(5),|mut x|async move{
            x.packages.clear();x.available.clear();x.cask_native_ok=true;
            std::future::pending::<()>().await;x
        }).await;
        assert!(!complete);assert!(!out.cask_native_ok);assert_eq!(out.packages,before);assert_eq!(out.available,offers);
        assert!(out.packages.iter().any(|p|p.source==CASK));
        let (_,complete)=bounded_enrichment(out,Duration::from_secs(1),|x|async{x}).await;assert!(complete);
    }
    #[test]fn exact_post_inventory_detects_extra_changes(){
        let (raw,o)=fixture();let s=parse(&raw,&o,true);let u=&s.safe[0];let mut after=s.clone();
        for p in &mut after.packages{if p.source==FORMULA&&p.name==u.name{p.source=KEG.into();}}
        after.packages.push(package(FORMULA,&u.name,&u.target));assert!(exact_after(&s,&after,u));
        let mut a=after.clone();a.packages.push(package(FORMULA,"aarch64:homebrew/core/extra","1"));assert!(!exact_after(&s,&a,u));
        let mut a=after.clone();a.packages.retain(|p|p.version!="2.0.0");assert!(!exact_after(&s,&a,u));
        let mut a=after.clone();a.packages.iter_mut().find(|p|p.source==CASK).unwrap().version="122".into();assert!(!exact_after(&s,&a,u));
    }
}

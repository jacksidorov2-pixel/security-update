//! DNF4 native transaction and DNF5 stored transaction replay.
//! Resolve original approved upgrades, record mandatory dependency versions,
//! then resolve again under elevation and compare the entire transaction.
use super::*;
use isec_update_center::patch::{self,Plan,PatchSource,Update};
use std::collections::BTreeMap;
use std::process::Stdio;
use tokio::process::Command;

fn transaction_plan(raw:&str)->Result<Plan,Error>{
    let record:Value=serde_json::from_str(raw)?;
    let fields=record.as_object().ok_or("invalid DNF transaction JSON")?;
    if fields.keys().any(|k|!matches!(k.as_str(),"version"|"rpms"|"groups"|"environments"))||record["version"]!="1.0"{return Err("unknown DNF transaction format".into())}
    for key in ["groups","environments"]{if !record[key].is_null()&&!record[key].as_array().is_some_and(|x|x.is_empty()){return Err("DNF group/environment changes are not allowed".into())}}
    let rows=record["rpms"].as_array().ok_or("missing DNF transaction RPMs")?;
    if rows.len()>2*patch::MAX_PLAN{return Err("DNF transaction exceeds package limits".into())}
    let mut incoming=BTreeMap::<String,(String,bool)>::new();
    let mut outgoing=BTreeMap::<String,String>::new();
    for row in rows{
        let action=row["action"].as_str().ok_or("DNF action missing")?;
        let (name,version)=patch::parse_nevra(row["nevra"].as_str().ok_or("DNF NEVRA missing")?).ok_or("invalid DNF NEVRA")?;
        if let Some(path)=row["package_path"].as_str(){
            let p=Path::new(path);
            if p.is_absolute()||p.components().any(|c|!matches!(c,std::path::Component::Normal(_)|std::path::Component::CurDir)){return Err("unexpected stored RPM package path".into())}
        }
        let duplicated=match action{
            "Upgrade"|"Install"=>incoming.insert(name,(version,action=="Install")).is_some(),
            "Replaced"=>outgoing.insert(name,version).is_some(),
            _=>return Err("DNF action is not allowed".into())
        };
        if duplicated{return Err("DNF duplicated a package action".into())}
    }
    let mut plan=Plan{updates:vec![]};
    for (name,(target,is_install)) in incoming{
        let replaced=outgoing.remove(&name);
        let installed=match (is_install,replaced){(true,None)=>String::new(),(false,Some(v))=>v,_=>return Err("DNF replacement does not match the incoming action".into())};
        plan.updates.push(Update{source:PatchSource::Rpm,name,installed,target,rpm_pin:None,cask_pin:None});
    }
    if !outgoing.is_empty()||!patch::valid_plan(&plan){return Err("DNF transaction contained a removal, downgrade, install-only package or invalid version".into())}
    Ok(plan)
}
fn validate_original(original:&Plan)->Result<(),Error>{
    if !patch::valid_plan(original)||original.updates.iter().any(|u|u.source!=PatchSource::Rpm||u.installed.is_empty()){return Err("invalid original RPM upgrade plan".into())}Ok(())
}
fn check_resolved(original:&Plan,raw:&str)->Result<Plan,Error>{
    validate_original(original)?;
    let mut plan=transaction_plan(raw)?;
    if original.updates.iter().any(|u|u.rpm_pin.is_some()){
        let record:Value=serde_json::from_str(raw)?;
        let rows=record["rpms"].as_array().ok_or("DNF transaction RPMs missing")?;
        let repos:BTreeMap<_,_>=rows.iter().filter(|r|r["action"]=="Upgrade")
            .filter_map(|r|Some((patch::parse_nevra(r["nevra"].as_str()?)?,r["repo_id"].as_str()))).collect();
        let indices:BTreeMap<_,_>=plan.updates.iter().enumerate().map(|(i,u)|(u.name.clone(),i)).collect();
        for requested in original.updates.iter().filter(|u|u.rpm_pin.is_some()){
            let pin=requested.rpm_pin.as_ref().unwrap();
            let wanted=patch::rpm_nevra(&requested.name,&requested.target).ok_or("invalid pinned RPM")?;
            let repo=repos.get(&(requested.name.clone(),requested.target.clone())).copied().flatten()
                .ok_or_else(||format!("Pinned RPM not resolved with repository: {wanted}"))?;
            // DNF5 --store mangles repository IDs for replay. DNF4
            // uses the real repo ID; its Python helper checks source/vendor too.
            if repo!=pin.repo&&repo!=format!("@stored_transaction({})",pin.repo){return Err(format!("RPM repository changed for {wanted}; expected {}",pin.repo).into())}
            let i=*indices.get(&requested.name).ok_or("Pinned RPM omitted")?;
            plan.updates[i].rpm_pin=Some(pin.clone());
        }
    }
    if !patch::same_plan(original,&plan)&&!patch::extends_plan(original,&plan){return Err("DNF changed an approved package/version; no installation started".into())}
    Ok(plan)
}
fn dnf_command(root:bool)->Command{
    let mut c=Command::new("/usr/bin/dnf5");
    let home=if root{"/root".to_owned()}else{std::env::var("HOME").unwrap_or_else(|_|"/tmp".into())};
    c.env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("LANG","C").env("HOME",home).current_dir("/")
        .args(["--assumeyes","--setopt=gpgcheck=1","--setopt=*.gpgcheck=1","--setopt=localpkg_gpgcheck=1","--setopt=obsoletes=0","--setopt=install_weak_deps=False","--setopt=installonly_limit=0"])
        .stdin(Stdio::null()).stdout(if root{Stdio::inherit()}else{Stdio::null()}).stderr(Stdio::inherit());
    c
}
// Allow large downloads to complete without silently splitting the approved set.
fn storage_timeout(count:usize)->Duration{
    Duration::from_secs(if count>=1000{3600}else if count>=100{1800}else{600})
}
// Never transmit raw package-manager output: repo URLs, proxy settings,
// credentials and local paths may occur even in ordinary error messages.
// Scan both streams as they arrive, keep only fixed, safe diagnostic labels.
// Bound the buffer even when DNF emits a giant line or progress without LF.
const REASONS:&[(&str,&[&str])]=&[
    ("insufficient disk space",&["no space left on device","not enough space","insufficient disk space","disk space error","needs more space"]),
    ("package signature/trust error",&["gpg check failed","gpg signature verification failed","public key is not installed","signature verification failed","not signed","bad gpg signature"]),
    ("package manager lock",&["another app is currently holding","could not acquire lock","failed to acquire lock","rpmdb is locked","cannot acquire lock","waiting for process with pid"]),
    ("dependency or package conflict",&["nothing provides","conflicting requests","cannot install both","cannot install the best","problem:","cannot resolve dependencies","conflicts with"]),
    ("approved package unavailable",&["no match for argument","no packages to upgrade","no match for","unable to find a match","not available"]),
    ("repository/download/network error",&["failed to download","failed to load repository","cannot download","all mirrors were tried","curl error","status code:","failed to synchronize cache","failed to fetch","error downloading"]),
    ("superuser privileges required",&["requires superuser privileges","user has insufficient privileges","must be run as root"]),
    ("permission denied",&["permission denied","operation not permitted"]),
];
#[derive(Debug,Default)]
struct DnfEvidence{flags:u16}
impl DnfEvidence{
    fn observe(&mut self,bytes:&[u8]){
        let line=String::from_utf8_lossy(bytes).to_ascii_lowercase();
        for (i,(_,patterns)) in REASONS.iter().enumerate(){
            if patterns.iter().any(|p|line.contains(*p)){self.flags|=1<<i;}
        }
    }
    fn summary(&self)->String{
        let labels:Vec<_>=REASONS.iter().enumerate().filter(|(i,_)|self.flags&(1<<*i)!=0).map(|(_, (label,_))|*label).collect();
        if labels.is_empty(){"unclassified failure; inspect local DNF logs".into()}else{labels.join("; ")}
    }
}
async fn read_evidence(mut stream:impl tokio::io::AsyncRead+Unpin)->Result<DnfEvidence,Error>{
    use tokio::io::AsyncReadExt;
    let mut evidence=DnfEvidence::default();
    let mut buf=[0u8;8192];let mut overlap=Vec::new();
    loop{
        let n=stream.read(&mut buf).await?;if n==0{break}
        overlap.extend_from_slice(&buf[..n]);evidence.observe(&overlap);
        // Keep enough overlap to detect a keyword split at a read boundary.
        let tail=overlap.len().saturating_sub(128);overlap.drain(..tail);
    }
    Ok(evidence)
}
async fn capture_dnf(mut cmd:Command,timeout:Option<Duration>,stage:&str,count:usize)->Result<DnfEvidence,Error>{
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(timeout.is_some());
    let mut child=cmd.spawn().map_err(|e|format!("DNF5 {stage}: could not start ({e})"))?;
    let stdout=child.stdout.take().ok_or("DNF5 stdout unavailable")?;
    let stderr=child.stderr.take().ok_or("DNF5 stderr unavailable")?;
    let task=async{
        let (status,out,err)=tokio::join!(child.wait(),read_evidence(stdout),read_evidence(stderr));
        Ok::<_,Error>((status?,out?,err?))
    };
    let (status,out,err)=if let Some(limit)=timeout{
        match tokio::time::timeout(limit,task).await{
            Ok(result)=>result?,
            Err(_)=>{let _=child.kill().await;return Err(format!("DNF5 {stage}: timed out after {} s; approved {count} RPMs",limit.as_secs()).into())}
        }
    }else{task.await?};
    let evidence=DnfEvidence{flags:out.flags|err.flags};
    if !status.success(){
        return Err(format!("DNF5 {stage}: exit {}; approved {count} RPMs; {}",status.code().unwrap_or(-1),evidence.summary()).into())
    }
    Ok(evidence)
}
fn transaction_dir(root:bool)->Result<tempfile::TempDir,Error>{
    // /tmp may be a small tmpfs on Fedora. A private, uniquely named
    // directory in /var/tmp is removed on exit; root never trusts user data.
    tempfile::Builder::new().prefix(if root{"isec-rpm-"}else{"isec-rpm-resolve-"})
        .tempdir_in("/var/tmp").map_err(|e|format!("DNF5 {} storage directory: {e}",if root{"root"}else{"user"}).into())
}
async fn stored_transaction(original:&Plan,dir:&Path,root:bool)->Result<String,Error>{
    validate_original(original)?;
    let store=format!("--store={}",dir.display());
    let specs=original.updates.iter().map(|u|patch::rpm_nevra(&u.name,&u.target).ok_or("invalid RPM target")).collect::<Result<Vec<_>,_>>()?;
    let count=specs.len();let timeout=storage_timeout(count);
    let stage=if root{"root preparation/download"}else{"user preparation/download"};
    // Keep plan-native-rpm stdout strictly JSON.
    if root{println!("DNF5: {stage}, {count} RPMs (limit {} s)",timeout.as_secs());}
    else{eprintln!("DNF5: {stage}, {count} RPMs (limit {} s)",timeout.as_secs());}
    let mut cmd=dnf_command(root);
    // Fedora or local drop-ins may set best=False. Require exact upgrades
    // or an explicit failure, never silently omit unavailable/broken targets.
    cmd.args(["--setopt=best=True","--setopt=skip_broken=False","--setopt=skip_unavailable=False"]).arg("upgrade").arg("--downloadonly").arg(store).args(specs);
    // DNF5 5.2.17 (Fedora 43) considers --store alone privileged.
    // --downloadonly explicitly permits unprivileged preparation; the
    // --store branch still writes the complete transaction and RPMs first.
    // This is never passed to replay, which remains separately elevated.
    let evidence=capture_dnf(cmd,Some(timeout),stage,count).await?;
    let manifest=dir.join("transaction.json");
    let f=std::fs::symlink_metadata(&manifest).map_err(|e|format!("DNF5 {stage}: exit 0; approved {count} RPMs; {}; stored manifest unavailable ({e}); no installation started",evidence.summary()))?;
    if !f.is_file()||f.len()>patch::MAX_PLAN_JSON as u64{return Err(format!("DNF5 {stage}: invalid stored transaction file; approved {count} RPMs").into())}
    std::fs::read_to_string(manifest).map_err(|e|format!("DNF5 {stage}: cannot read stored manifest ({e})").into())
}
// Older DNF5 stores the *live* repository ID in transaction.json, then
// accidentally reuses that AVAILABLE repository during replay. Newer DNF5
// already mangles IDs as @stored_transaction(repo). Normalize only inbound
// rows, AFTER verification against the approved original repository. This
// gives the stored RPMs a distinct COMMANDLINE repo; no live substitution.
fn isolated_replay_manifest(raw:&str)->Result<String,Error>{
    let mut data:Value=serde_json::from_str(raw)?;
    for row in data["rpms"].as_array_mut().ok_or("DNF5 RPM manifest missing")?.iter_mut().filter(|r|matches!(r["action"].as_str(),Some("Upgrade"|"Install"))){
        let repo=row["repo_id"].as_str().ok_or("Stored RPM repository missing")?;
        if repo.is_empty()||repo=="@System"{return Err("Invalid stored RPM repository".into())}
        if !repo.starts_with("@stored_transaction(")||!repo.ends_with(')'){
            row["repo_id"]=json!(format!("@stored_transaction({repo})"));
        }
    }
    Ok(serde_json::to_string(&data)?)
}
async fn verify_stored_payloads(dir:&Path,raw:&str,original:&Plan)->Result<(),Error>{
    let data:Value=serde_json::from_str(raw)?;
    let root=dir.canonicalize()?;
    let mut seen=std::collections::BTreeSet::new();let mut payloads=Vec::new();
    let pins:BTreeMap<_,_>=original.updates.iter().filter_map(|u|Some(((u.name.as_str(),u.target.as_str()),u.rpm_pin.as_ref()?))).collect();
    for row in data["rpms"].as_array().ok_or("DNF5 RPM manifest missing")?.iter().filter(|r|matches!(r["action"].as_str(),Some("Upgrade"|"Install"))){
        let rel=row["package_path"].as_str().ok_or("Exact replay requires every inbound RPM to be stored locally")?;
        let path=dir.join(rel);let canonical=path.canonicalize()?;
        if !canonical.starts_with(&root)||!std::fs::symlink_metadata(&path)?.is_file()||!seen.insert(canonical.clone()){
            return Err("Missing, duplicate or unsafe stored RPM file".into())
        }
        let (name,target)=patch::parse_nevra(row["nevra"].as_str().ok_or("RPM NEVRA missing")?).ok_or("Invalid RPM NEVRA")?;
        payloads.push((canonical,name,target));
    }
    // A stored synthetic repository is created after normal repo config.
    // Independently verify all signatures AND exact headers. Batch bounded
    // queries to avoid starting 2,090 separate processes for 1,045 RPMs.
    for batch in payloads.chunks(64){
        let paths=batch.iter().map(|(p,_,_)|p);
        let sig=Command::new("/usr/bin/rpmkeys").env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C").arg("--checksig").args(paths.clone()).kill_on_drop(true).output().await?;
        let verified=String::from_utf8_lossy(&sig.stdout);
        let successful=verified.lines().filter_map(|l|l.trim_end().strip_suffix(" signatures OK")).filter_map(|l|l.split_once(": ").map(|(p,_)|p)).collect::<std::collections::BTreeSet<_>>();
        if !sig.status.success()||successful.len()!=batch.len()||batch.iter().any(|(path,_,_)|path.to_str().is_none_or(|p|!successful.contains(p))){
            return Err("Stored RPM signature is absent, untrusted or invalid; no installation started".into())
        }
        let output=Command::new("/usr/bin/rpm").env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C").args(["-qp","--qf","%{NAME}.%{ARCH}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{VENDOR}\t%{MODULARITYLABEL}\n"]).args(paths).kill_on_drop(true).output().await?;
        let text=String::from_utf8(output.stdout)?;
        let rows=text.lines().collect::<Vec<_>>();
        if !output.status.success()||rows.len()!=batch.len(){return Err("Stored RPM header query failed; no installation started".into())}
        for ((_,name,target),line) in batch.iter().zip(rows){
            let fields:Vec<_>=line.split('\t').collect();
            if fields.len()!=5||fields[0]!=name||patch::normalize_evr(fields[1]).as_ref()!=Some(target){
                return Err(format!("Downloaded RPM header differs from approved exact version: {name}").into())
            }
            if let Some(p)=pins.get(&(name.as_str(),target.as_str())).copied(){
                if isec_update_center::vendor_evidence::rpm_source_name(fields[2]).as_ref()!=Some(&p.source_package)||fields[3]!=p.vendor||!matches!(fields[4],"(none)"|""){
                    return Err(format!("Downloaded RPM header differs from approved source identity: {name}").into())
                }
            }
        }
    }
    Ok(())
}
const DNF4:&str=include_str!("dnf4_native.py");
async fn dnf4(original:&Plan,effective:Option<&Plan>)->Result<String,Error>{
    validate_original(original)?;
    let python=inventory::dnf4_python().await.ok_or("DNF4 system Python API unavailable")?;
    let home=if effective.is_some(){"/root".to_owned()}else{std::env::var("HOME").unwrap_or_else(|_|"/tmp".into())};
    let raw=serde_json::to_vec(&json!({"original":original,"effective":effective}))?;
    let mut c=Command::new(python);
    c.args(["-I","-c",DNF4]).env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("LANG","C").env("HOME",home).current_dir("/")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(if effective.is_some(){Stdio::inherit()}else{Stdio::piped()}).kill_on_drop(true);
    let mut child=c.spawn()?;
    use tokio::io::AsyncWriteExt;
    let mut stdin=child.stdin.take().ok_or("DNF4 stdin unavailable")?;
    let task=async move{let(sent,out)=tokio::join!(async move{let r=stdin.write_all(&raw).await;drop(stdin);r},child.wait_with_output());let out=out?;if out.status.success(){sent?;}Ok::<_,Error>(out)};
    let out=if effective.is_none(){tokio::time::timeout(Duration::from_secs(600),task).await.map_err(|_|"DNF4 resolution timed out")??}else{task.await?};
    if !out.status.success(){
        let stderr=String::from_utf8_lossy(&out.stderr);
        let reason=stderr.lines().rev().find(|l|l.starts_with("DNF4:")).or_else(||stderr.lines().last()).unwrap_or("");
        return Err(format!("DNF4 returned {}: {}",out.status.code().unwrap_or(-1),reason.chars().take(300).collect::<String>()).into())
    }
    if out.stdout.len()>patch::MAX_PLAN_JSON{return Err("DNF4 transaction output too large".into())}
    Ok(String::from_utf8(out.stdout)?)
}
pub(super) async fn resolve(original:&Plan)->Result<Plan,Error>{
    let raw=if Path::new("/usr/bin/dnf5").is_file(){
        let dir=transaction_dir(false)?;
        stored_transaction(original,&dir.path().join("transaction"),false).await?
    }else{dnf4(original,None).await?};
    check_resolved(original,&raw)
}
pub(super) async fn apply(original:&Plan,effective:&Plan)->Result<(),Error>{
    validate_original(original)?;
    if !patch::same_plan(original,effective)&&!patch::extends_plan(original,effective){return Err("invalid expanded RPM plan".into())}
    if Path::new("/usr/bin/dnf5").is_file(){
        let dir=transaction_dir(true)?;
        let transaction=dir.path().join("transaction");
        let raw=stored_transaction(original,&transaction,true).await?;
        let fresh=check_resolved(original,&raw).map_err(|e|format!("DNF5 root manifest verification: {e}"))?;
        if !patch::same_plan(&fresh,effective){return Err("DNF5 transaction changed after consent; no installation started".into())}
        // Strict replay of root-owned, freshly generated transaction. No
        // ignore-extras, ignore-installed, skip-broken or skip-unavailable.
        println!("DNF5: verifying exact transaction ({} RPMs)",fresh.updates.len());
        verify_stored_payloads(&transaction,&raw,original).await.map_err(|e|format!("DNF5 root signature/pin verification: {e}"))?;
        let replay=isolated_replay_manifest(&raw).map_err(|e|format!("DNF5 root replay manifest isolation: {e}"))?;
        // Normalized manifest must still describe the identical consented
        // action set AND the original pins (the wrapper is recognized).
        let isolated=check_resolved(original,&replay).map_err(|e|format!("DNF5 root replay manifest verification: {e}"))?;
        if !patch::same_plan(&isolated,effective){return Err("DNF5 isolated replay changed approved plan".into())}
        std::fs::write(transaction.join("transaction.json"),replay)?;
        let mut cmd=dnf_command(true);
        // Replay exclusively uses the verified, root-owned RPM files, with
        // no duplicate same-NEVRA package from a live repository.
        cmd.arg("--disable-repo=*").args(["--setopt=best=True","--setopt=skip_broken=False","--setopt=skip_unavailable=False"]);
        println!("DNF5: installing exact transaction ({} RPMs)",fresh.updates.len());
        cmd.arg("replay").arg(transaction);
        // Do not impose a new timeout on a running RPM install: interruption
        // may leave an inconsistent system. Report observed versions afterward.
        capture_dnf(cmd,None,"root exact replay",fresh.updates.len()).await?;
    }else{
        // DNF4 compares the resolved action tuples inside the same process,
        // before invoking the normal signed RPM transaction.
        let raw=dnf4(original,Some(effective)).await?;
        if !patch::same_plan(&check_resolved(original,&raw)?,effective){return Err("DNF4 transaction verification failed".into())}
    }
    Ok(())
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn exact_and_expanded_transaction(){
        let p=Plan{updates:vec![Update{source:PatchSource::Rpm,name:"demo-package.x86_64".into(),installed:"0:1.0-1.fc43".into(),target:"1:2.0-1.fc43".into(),rpm_pin:None,cask_pin:None}]};
        let v=json!({"version":"1.0","rpms":[{"action":"Upgrade","nevra":"demo-package-1:2.0-1.fc43.x86_64","reason":"User","package_path":"packages/demo.rpm"},{"action":"Replaced","nevra":"demo-package-0:1.0-1.fc43.x86_64","reason":"User"}]});
        assert!(patch::same_plan(&p,&check_resolved(&p,&v.to_string()).unwrap()));
        for action in ["Remove","Install","Downgrade","Reinstall","Reason Change"]{let mut b=v.clone();b["rpms"][1]["action"]=json!(action);assert!(check_resolved(&p,&b.to_string()).is_err())}
        let mut b=v.clone();b["rpms"][0]["nevra"]=json!("demo-package-1:2.1-1.fc43.x86_64");assert!(check_resolved(&p,&b.to_string()).is_err());
        let mut b=v.clone();b["rpms"].as_array_mut().unwrap().extend([json!({"action":"Install","nevra":"extra-0:1-1.x86_64"}),json!({"action":"Upgrade","nevra":"lib-0:2-1.x86_64"}),json!({"action":"Replaced","nevra":"lib-0:1-1.x86_64"})]);
        let resolved=check_resolved(&p,&b.to_string()).unwrap();assert_eq!(resolved.updates.len(),3);assert!(patch::extends_plan(&p,&resolved));assert!(!patch::same_plan(&p,&resolved));
        let mut bad=b.clone();bad["rpms"][2]["nevra"]=json!("kernel-core-0:1-1.x86_64");assert!(check_resolved(&p,&bad.to_string()).is_err());
        let mut b=v.clone();b["groups"]=json!([{"id":"test"}]);assert!(check_resolved(&p,&b.to_string()).is_err());
        let mut pinned=p.clone();pinned.updates[0].rpm_pin=Some(isec_update_center::vendor_evidence::RpmPin{repo:"updates".into(),source_package:"demo-package".into(),vendor:"Fedora Project".into()});
        assert!(check_resolved(&pinned,&v.to_string()).is_err());
        let mut b=v.clone();b["rpms"][0]["repo_id"]=json!("@stored_transaction(updates)");
        assert!(patch::same_plan(&pinned,&check_resolved(&pinned,&b.to_string()).unwrap()));
        b["rpms"][0]["repo_id"]=json!("@stored_transaction(third-party)");
        assert!(check_resolved(&pinned,&b.to_string()).is_err());
    }

    #[test]fn old_stored_repo_isolated_without_changing_actions(){
        let record=json!({"version":"1.0","rpms":[
            {"action":"Upgrade","nevra":"demo-0:2-1.noarch","repo_id":"updates","package_path":"packages/demo.rpm"},
            {"action":"Replaced","nevra":"demo-0:1-1.noarch","repo_id":"@System"},
            {"action":"Install","nevra":"extra-0:1-1.noarch","repo_id":"@stored_transaction(fedora)","package_path":"packages/extra.rpm"}]});
        let isolated=isolated_replay_manifest(&record.to_string()).unwrap();
        let data:Value=serde_json::from_str(&isolated).unwrap();
        assert_eq!(data["rpms"][0]["repo_id"],"@stored_transaction(updates)");
        assert_eq!(data["rpms"][1],record["rpms"][1]);assert_eq!(data["rpms"][2],record["rpms"][2]);
        assert!(patch::same_plan(&transaction_plan(&record.to_string()).unwrap(),&transaction_plan(&isolated).unwrap()));
        assert_eq!(isolated_replay_manifest(&isolated).unwrap(),isolated);
    }
    #[test]fn large_pinned_transaction_is_exact(){
        let mut original=Plan{updates:vec![]};
        let mut rows=vec![];
        for i in 0..1045{
            let name=format!("isec-scale-{i}");
            original.updates.push(Update{source:PatchSource::Rpm,name:format!("{name}.noarch"),installed:"0:1-1.fc43".into(),target:"0:2-1.fc43".into(),rpm_pin:Some(isec_update_center::vendor_evidence::RpmPin{repo:"updates".into(),source_package:name.clone(),vendor:"Fedora Project".into()}),cask_pin:None});
            rows.push(json!({"action":"Upgrade","nevra":format!("{name}-0:2-1.fc43.noarch"),"repo_id":"@stored_transaction(updates)"}));
            rows.push(json!({"action":"Replaced","nevra":format!("{name}-0:1-1.fc43.noarch")}));
        }
        let mut record=json!({"version":"1.0","rpms":rows});
        assert!(patch::same_plan(&original,&check_resolved(&original,&record.to_string()).unwrap()));
        assert_eq!(storage_timeout(1045).as_secs(),3600);
        assert_eq!(storage_timeout(3).as_secs(),600);
        record["rpms"][2088]["repo_id"]=json!("third-party");
        assert!(check_resolved(&original,&record.to_string()).is_err());
    }
    #[tokio::test]async fn bounded_diagnostics_from_both_streams(){
        // Output includes deliberately fake sensitive strings. Only fixed
        // labels must survive; even a giant line is processed in bounded space.
        let (mut writer,reader)=tokio::io::duplex(8192);
        let write=async move{
            use tokio::io::AsyncWriteExt;
            writer.write_all(&vec![b'x';200_000]).await.unwrap();
            writer.write_all(b"nothing provides private-package https://user:fake-secret@example.invalid/").await.unwrap();
        };
        let ((),result)=tokio::join!(write,read_evidence(reader));
        assert_eq!(result.unwrap().summary(),"dependency or package conflict");
        let mut second=DnfEvidence::default();
        second.observe(b"No space left on device; password=fake-secret");
        second.observe(b"Failed to download https://user:fake-secret@example.invalid");
        assert_eq!(second.summary(),"insufficient disk space; repository/download/network error");
        let mut privilege=DnfEvidence::default();
        privilege.observe(b"The requested operation requires superuser privileges. Please log in as a user with elevated rights");
        assert_eq!(privilege.summary(),"superuser privileges required");
    }
    #[cfg(unix)]
    #[tokio::test]async fn subprocess_exit_and_deadline(){
        let mut cmd=Command::new("/bin/sh");
        cmd.args(["-c","printf 'Nothing provides foo'; printf 'No space left on device' >&2; exit 1"]);
        let e=capture_dnf(cmd,Some(Duration::from_secs(5)),"test",1045).await.unwrap_err().to_string();
        assert!(e.contains("exit 1; approved 1045 RPMs"));
        assert!(e.contains("insufficient disk space; dependency or package conflict"));
        let mut cmd=Command::new("/bin/sh");
        cmd.args(["-c","printf 'Nothing provides foo' >&2; exit 0"]);
        assert_eq!(capture_dnf(cmd,Some(Duration::from_secs(5)),"test",1).await.unwrap().summary(),"dependency or package conflict");
        let mut cmd=Command::new("/bin/sleep");cmd.arg("5");
        let e=capture_dnf(cmd,Some(Duration::from_millis(50)),"test",1).await.unwrap_err().to_string();
        assert!(e.contains("timed out"));
    }
}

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
            _=>return Err(format!("DNF action {action} is not allowed").into())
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
    let record:Value=serde_json::from_str(raw)?;
    for requested in original.updates.iter().filter(|u|u.rpm_pin.is_some()){
        let pin=requested.rpm_pin.as_ref().unwrap();
        let wanted=patch::rpm_nevra(&requested.name,&requested.target).ok_or("invalid pinned RPM")?;
        let row=record["rpms"].as_array().and_then(|rows|rows.iter().find(|r|r["action"]=="Upgrade"&&r["nevra"].as_str().and_then(patch::parse_nevra)==Some((requested.name.clone(),requested.target.clone())))).ok_or_else(||format!("Pinned RPM not resolved: {wanted}"))?;
        let repo=row["repo_id"].as_str().ok_or("DNF did not report pinned RPM repository")?;
        // DNF5 --store mangles repository IDs for replay. DNF4
        // uses the real repo ID; its Python helper checks source/vendor too.
        if repo!=pin.repo&&repo!=format!("@stored_transaction({})",pin.repo){return Err(format!("RPM repository changed for {wanted}; expected {}",pin.repo).into())}
        let u=plan.updates.iter_mut().find(|u|u.name==requested.name).ok_or("Pinned RPM omitted")?;
        u.rpm_pin=Some(pin.clone());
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
async fn stored_transaction(original:&Plan,dir:&Path,root:bool)->Result<String,Error>{
    validate_original(original)?;
    let store=format!("--store={}",dir.display());
    let specs=original.updates.iter().map(|u|patch::rpm_nevra(&u.name,&u.target).ok_or("invalid RPM target")).collect::<Result<Vec<_>,_>>()?;
    let status=tokio::time::timeout(Duration::from_secs(600),dnf_command(root).arg("upgrade").arg(store).args(specs).kill_on_drop(true).status()).await.map_err(|_|"DNF5 transaction storage timed out")??;
    if !status.success(){return Err(format!("DNF5 transaction storage exited {}",status.code().unwrap_or(-1)).into())}
    let manifest=dir.join("transaction.json");
    let f=std::fs::symlink_metadata(&manifest)?;
    if !f.is_file()||f.len()>patch::MAX_PLAN_JSON as u64{return Err("invalid DNF5 stored transaction file".into())}
    Ok(std::fs::read_to_string(manifest)?)
}
async fn verify_stored_payloads(dir:&Path,raw:&str,original:&Plan)->Result<(),Error>{
    let data:Value=serde_json::from_str(raw)?;
    let root=dir.canonicalize()?;
    let mut seen=std::collections::BTreeSet::new();
    for row in data["rpms"].as_array().ok_or("DNF5 RPM manifest missing")?.iter().filter(|r|matches!(r["action"].as_str(),Some("Upgrade"|"Install"))){
        let rel=row["package_path"].as_str().ok_or("Pinned replay requires every inbound RPM to be stored locally")?;
        let path=dir.join(rel);let canonical=path.canonicalize()?;
        if !canonical.starts_with(&root)||!std::fs::symlink_metadata(&path)?.is_file()||!seen.insert(canonical.clone()){
            return Err("Missing, duplicate or unsafe stored RPM file".into())
        }
        // A stored synthetic repository is created after normal repo
        // configuration. Independently require trusted RPM signatures, not
        // merely an unsigned package with valid content digests.
        let sig=Command::new("/usr/bin/rpmkeys").env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C").arg("--checksig").arg(&canonical).kill_on_drop(true).output().await?;
        let verified=String::from_utf8_lossy(&sig.stdout);
        if !sig.status.success()||!verified.lines().any(|l|l.trim_end().ends_with(" signatures OK")){
            return Err("Stored RPM signature is absent, untrusted or invalid; no installation started".into())
        }
        let (name,target)=patch::parse_nevra(row["nevra"].as_str().ok_or("RPM NEVRA missing")?).ok_or("Invalid RPM NEVRA")?;
        if let Some(p)=original.updates.iter().find(|u|u.name==name&&u.target==target).and_then(|u|u.rpm_pin.as_ref()){
            // Read the downloaded binary's actual header in addition to
            // the repository metadata used during the exact solver step.
            let output=Command::new("/usr/bin/rpm").env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C").args(["-qp","--qf","%{NAME}.%{ARCH}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{VENDOR}\t%{MODULARITYLABEL}\n"]).arg(&canonical).kill_on_drop(true).output().await?;
            let text=String::from_utf8(output.stdout)?;
            let fields:Vec<_>=text.trim_end_matches('\n').split('\t').collect();
            if !output.status.success()||fields.len()!=5||fields[0]!=name||patch::normalize_evr(fields[1]).as_ref()!=Some(&target)
                ||isec_update_center::vendor_evidence::rpm_source_name(fields[2]).as_ref()!=Some(&p.source_package)||fields[3]!=p.vendor||!matches!(fields[4],"(none)"|""){
                return Err(format!("Downloaded RPM header differs from approved source identity: {name}").into())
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
        let dir=tempfile::Builder::new().prefix("isec-rpm-resolve-").tempdir()?;
        stored_transaction(original,&dir.path().join("transaction"),false).await?
    }else{dnf4(original,None).await?};
    check_resolved(original,&raw)
}
pub(super) async fn apply(original:&Plan,effective:&Plan)->Result<(),Error>{
    validate_original(original)?;
    if !patch::same_plan(original,effective)&&!patch::extends_plan(original,effective){return Err("invalid expanded RPM plan".into())}
    if Path::new("/usr/bin/dnf5").is_file(){
        let dir=tempfile::Builder::new().prefix("isec-rpm-").tempdir()?;
        let transaction=dir.path().join("transaction");
        let raw=stored_transaction(original,&transaction,true).await?;
        let fresh=check_resolved(original,&raw)?;
        if !patch::same_plan(&fresh,effective){return Err("DNF5 transaction changed after consent; no installation started".into())}
        // Strict replay of root-owned, freshly generated transaction. No
        // ignore-extras, ignore-installed, skip-broken or skip-unavailable.
        let pinned=original.updates.iter().any(|u|u.rpm_pin.is_some());
        if pinned{verify_stored_payloads(&transaction,&raw,original).await?;}
        let mut cmd=dnf_command(true);
        // Pinning is meaningful only if replay cannot obtain a same-NEVRA
        // substitute from an enabled live repository. Stored repos are
        // reconstructed by libdnf5 from the freshly downloaded local files.
        if pinned{cmd.arg("--disable-repo=*");}
        let status=cmd.arg("replay").arg(transaction).status().await?;
        if !status.success(){return Err(format!("DNF5 exact replay exited {}",status.code().unwrap_or(-1)).into())}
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
}

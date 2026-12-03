//! DNF5 exact stored transaction replay. Never run a global upgrade. Native
//! dependency expansions remain manual-review in this first RPM pilot.
use super::*;
use isec_update_center::patch::{self,Plan,PatchSource};
use std::collections::{BTreeMap,BTreeSet};
use std::process::Stdio;
use tokio::process::Command;

fn transaction_matches(plan:&Plan,raw:&str)->Result<(),Error>{
    if !patch::valid_plan(plan)||plan.updates.iter().any(|u|u.source!=PatchSource::Rpm){return Err("invalid RPM plan".into())}
    let record:Value=serde_json::from_str(raw)?;
    let fields=record.as_object().ok_or("invalid DNF5 transaction JSON")?;
    if fields.keys().any(|k|!matches!(k.as_str(),"version"|"rpms"|"groups"|"environments"))||record["version"]!="1.0"{return Err("unknown DNF5 transaction format".into())}
    for key in ["groups","environments"]{if !record[key].is_null()&&!record[key].as_array().is_some_and(|x|x.is_empty()){return Err("DNF5 group/environment changes are not allowed".into())}}
    let rows=record["rpms"].as_array().ok_or("missing DNF5 transaction RPMs")?;
    // Each ordinary upgrade must have exactly one Upgrade and one Replaced.
    // Reject install-only packages, removals, downgrades, obsoletes, and
    // extra dependencies; no implicit changes even when DNF is configured.
    if rows.len()!=2*plan.updates.len(){return Err("DNF5 requires additional or missing RPM actions; review the package plan".into())}
    let expected:BTreeMap<_,_>=plan.updates.iter().map(|u|(u.name.as_str(),u)).collect();
    let mut seen=BTreeSet::new();
    for row in rows{
        let action=row["action"].as_str().ok_or("DNF5 action missing")?;
        let (name,version)=patch::parse_nevra(row["nevra"].as_str().ok_or("DNF5 NEVRA missing")?).ok_or("invalid DNF5 NEVRA")?;
        let target=expected.get(name.as_str()).ok_or("DNF5 selected a package outside the approved plan")?;
        let want=match action{"Upgrade"=>&target.target,"Replaced"=>&target.installed,_=>return Err(format!("DNF5 action {action} is not allowed").into())};
        if &version!=want||!seen.insert((name,action.to_owned())){return Err("DNF5 changed a version or duplicated an action".into())}
        if let Some(path)=row["package_path"].as_str(){
            let p=Path::new(path);
            if p.is_absolute()||p.components().any(|c|!matches!(c,std::path::Component::Normal(_)|std::path::Component::CurDir)){return Err("unexpected stored RPM package path".into())}
        }
    }
    Ok(())
}
fn dnf_command()->Command{
    let mut c=Command::new("/usr/bin/dnf5");
    c.env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("LANG","C").env("HOME","/root")
        .args(["--assumeyes","--setopt=gpgcheck=1","--setopt=*.gpgcheck=1","--setopt=localpkg_gpgcheck=1","--setopt=obsoletes=0","--setopt=install_weak_deps=False","--setopt=installonly_limit=0"])
        .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
    c
}
pub(super) async fn apply(plan:&Plan)->Result<(),Error>{
    if !Path::new("/usr/bin/dnf5").is_file()||!patch::valid_plan(plan)||plan.updates.iter().any(|u|u.source!=PatchSource::Rpm){return Err("DNF5 exact transaction support required".into())}
    let dir=tempfile::Builder::new().prefix("isec-rpm-").tempdir()?;
    // DNF5 owns this root-private local directory; no server or user supplies
    // the replay JSON or file paths. Store downloads, but does not install.
    let transaction=dir.path().join("transaction");
    let store=format!("--store={}",transaction.display());
    let specs=plan.updates.iter().map(|u|patch::rpm_nevra(&u.name,&u.target).ok_or("invalid RPM target")).collect::<Result<Vec<_>,_>>()?;
    let status=dnf_command().arg("upgrade").arg(store).args(specs).status().await?;
    if !status.success(){return Err(format!("DNF5 transaction storage exited {}",status.code().unwrap_or(-1)).into())}
    let manifest=transaction.join("transaction.json");
    let f=std::fs::symlink_metadata(&manifest)?;
    if !f.is_file()||f.len()>patch::MAX_PLAN_JSON as u64{return Err("invalid DNF5 stored transaction file".into())}
    transaction_matches(plan,&std::fs::read_to_string(manifest)?)?;
    // Replay refuses extra actions / changed installed RPMs; never pass
    // ignore-extras, ignore-installed, skip-broken or skip-unavailable.
    let status=dnf_command().arg("replay").arg(transaction).status().await?;
    if !status.success(){return Err(format!("DNF5 exact replay exited {}",status.code().unwrap_or(-1)).into())}
    Ok(())
}
#[cfg(test)]mod tests{
    use super::*;
    use isec_update_center::patch::Update;
    #[test]fn exact_dnf_transaction(){
        let p=Plan{updates:vec![Update{source:PatchSource::Rpm,name:"demo-package.x86_64".into(),installed:"0:1.0-1.fc43".into(),target:"1:2.0-1.fc43".into()}]};
        let v=json!({"version":"1.0","rpms":[{"action":"Upgrade","nevra":"demo-package-1:2.0-1.fc43.x86_64","reason":"User","package_path":"packages/demo.rpm"},{"action":"Replaced","nevra":"demo-package-0:1.0-1.fc43.x86_64","reason":"User"}]});
        assert!(transaction_matches(&p,&v.to_string()).is_ok());
        for action in ["Remove","Install","Downgrade","Reinstall","Reason Change"]{let mut b=v.clone();b["rpms"][1]["action"]=json!(action);assert!(transaction_matches(&p,&b.to_string()).is_err())}
        let mut b=v.clone();b["rpms"][0]["nevra"]=json!("demo-package-1:2.1-1.fc43.x86_64");assert!(transaction_matches(&p,&b.to_string()).is_err());
        let mut b=v.clone();b["rpms"].as_array_mut().unwrap().push(json!({"action":"Install","nevra":"extra-0:1-1.x86_64"}));assert!(transaction_matches(&p,&b.to_string()).is_err());
        let mut b=v.clone();b["groups"]=json!([{"id":"test"}]);assert!(transaction_matches(&p,&b.to_string()).is_err());
    }
}

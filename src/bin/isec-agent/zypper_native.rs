//! Local, root-authorized Zypper dry-run diagnostic. Never commits a transaction.
//! Remote assignment/apply remains disabled on SUSE: a preview is not a replay.
use super::{inventory,Error,Duration};
use isec_update_center::{Inventory,MAX_PACKAGES,patch::{self,Plan,PatchSource,Update}};
use quick_xml::{events::{BytesStart,Event},Reader};
use std::{collections::{BTreeMap,BTreeSet},process::Stdio};
use tokio::{io::AsyncReadExt,process::Command};

fn attributes(e:&BytesStart<'_>,reader:&Reader<&[u8]>)->Option<BTreeMap<String,String>>{
    let mut out=BTreeMap::new();
    for a in e.attributes(){
        let a=a.ok()?;
        let key=std::str::from_utf8(a.key.as_ref()).ok()?.to_owned();
        let value=a.decode_and_unescape_value(reader.decoder()).ok()?.into_owned();
        if out.insert(key,value).is_some(){return None}
    }
    Some(out)
}

/// libzypp's XML install-summary lists exact incoming/outgoing editions.
/// Only ordinary package installs and strictly increasing upgrades qualify.
/// Every other action group, incomplete summary, repository warning or unexpected prompt
/// makes the preview unavailable. Never use free-form progress text as a plan.
fn summary(raw:&str)->Option<Plan>{
    if raw.len()>patch::MAX_PLAN_JSON{return None}
    let mut reader=Reader::from_str(raw);
    let mut path=Vec::<String>::new();
    let mut roots=0;
    let mut expected=None;
    let mut complete=false;
    let mut prompted=false;
    let mut skipped_check=false;
    let mut groups=BTreeSet::new();
    let mut rows=BTreeMap::<String,Update>::new();
    loop{
        let (e,empty)=match reader.read_event().ok()?{
            Event::Start(e)=>(e,false),
            Event::Empty(e)=>(e,true),
            Event::End(e)=>{
                let name=path.pop()?;
                if name.as_bytes()!=e.name().as_ref(){return None}
                if name=="install-summary"{complete=true;}
                continue
            }
            Event::DocType(_)=>return None,
            Event::Text(t) if path.is_empty()||path.as_slice()==["stream"]||path.iter().any(|x|x=="install-summary")&&path.last().is_none_or(|x|x!="description")=>{
                if !t.as_ref().iter().all(|b|b.is_ascii_whitespace()){return None}
                continue
            }
            Event::Eof=>break,
            _=>continue,
        };
        let name=std::str::from_utf8(e.name().as_ref()).ok()?.to_owned();
        if path.len()>64{return None}
        let a=attributes(&e,&reader)?;
        if path.is_empty(){
            if name!="stream"||roots!=0||empty{return None}
            roots+=1;
        }else if name=="install-summary"{
            if !path.iter().map(String::as_str).eq(["stream"])||expected.is_some()||empty{return None}
            let count=a.get("packages-to-change")?.parse::<usize>().ok()?;
            if count==0||count>patch::MAX_PLAN{return None}
            expected=Some(count);
        }else if path.iter().map(String::as_str).eq(["stream","install-summary"]){
            if !matches!(name.as_str(),"to-upgrade"|"to-install")||!groups.insert(name.clone())||empty{return None}
        }else if path.len()==3&&path[1]=="install-summary"{
            if name!="solvable"||a.get("type")?.as_str()!="package"{return None}
            let arch=a.get("arch")?;
            let key=format!("{}.{}",a.get("name")?,arch);
            let repository=a.get("repository")?;
            if !patch::rpm_name(&key)||repository.is_empty()||repository=="@System"||repository.chars().any(char::is_control){return None}
            let target=patch::normalize_evr(a.get("edition")?)?;
            let installed=if path[2]=="to-upgrade"{
                if a.get("arch-old")?!=arch{return None}
                patch::normalize_evr(a.get("edition-old")?)?
            }else{
                if a.contains_key("edition-old")||a.contains_key("arch-old"){return None}
                String::new()
            };
            if rows.len()>=patch::MAX_PLAN||rows.insert(key.clone(),Update{source:PatchSource::Rpm,name:key,installed,target,rpm_pin:None}).is_some(){return None}
        }else if path.len()==4&&path[1]=="install-summary"{
            if name!="description"{return None}
        }else if path.iter().any(|x|x=="install-summary"){return None}
        if path.as_slice()==["stream"]&&!matches!(name.as_str(),"message"|"progress"|"prompt"|"install-summary"|"fileconflict-summary"){return None}
        if path.as_slice()==["stream","fileconflict-summary"]&&name!="message"{return None}
        if name=="message"&&a.get("type").map(String::as_str)!=Some("info"){
            // A cache-only dry-run cannot check files in undownloaded RPMs.
            // Permit ONLY this documented post-summary warning, never solver
            // or repository errors. The caller labels the result a preview.
            if path.as_slice()!=["stream","fileconflict-summary"]||!complete||!prompted||skipped_check||empty
                ||a.get("type").map(String::as_str)!=Some("warning"){return None}
            let Event::Text(t)=reader.read_event().ok()? else{return None};
            let text=std::str::from_utf8(t.as_ref()).ok()?;
            let (n,rest)=text.split_once(' ')?;
            let n=n.parse::<usize>().ok()?;
            if n==0||n>expected?||!matches!(rest,
                "package had to be excluded from file conflicts check because it is not yet download."|
                "packages had to be excluded from file conflicts check because they are not yet download."|
                "package had to be excluded from file conflicts check because it is not yet downloaded."|
                "packages had to be excluded from file conflicts check because they are not yet downloaded."){return None}
            let Event::End(end)=reader.read_event().ok()? else{return None};
            if end.name().as_ref()!=b"message"{return None}
            skipped_check=true;
            continue
        }
        if name=="prompt"{
            // The documented noninteractive continuation prompt is normal
            // during --dry-run. Solver, license and key prompts are not.
            if path.as_slice()!=["stream"]||!complete||prompted||a.get("id").map(String::as_str)!=Some("0"){return None}
            prompted=true;
        }
        if !empty{path.push(name)}
    }
    if !path.is_empty()||roots!=1||!complete||expected!=Some(rows.len()){return None}
    let plan=Plan{updates:rows.into_values().collect()};
    patch::valid_plan(&plan).then_some(plan)
}

fn original_valid(p:&Plan)->bool{
    patch::valid_plan(p)&&p.updates.iter().all(|u|u.source==PatchSource::Rpm&&!u.installed.is_empty()&&u.rpm_pin.is_none())
}
fn current(p:&Plan,i:&Inventory,require_candidates:bool)->bool{
    if !inventory::zypper_distro(i.distro_id.as_deref())||!patch::source_verified(i,PatchSource::Rpm)
        ||i.packages.len()>=MAX_PACKAGES||i.available.len()>=MAX_PACKAGES
        ||!i.sources.iter().any(|s|s.source=="rpm_updates"&&s.state=="cached"){return false}
    let mut installed=BTreeMap::<&str,Vec<&str>>::new();
    for pkg in i.packages.iter().filter(|pkg|pkg.source=="rpm"){installed.entry(&pkg.name).or_default().push(&pkg.version)}
    let mut candidates=BTreeMap::<&str,BTreeSet<&str>>::new();
    for pkg in i.available.iter().filter(|pkg|pkg.source=="rpm"){candidates.entry(&pkg.name).or_default().insert(&pkg.target);}
    p.updates.iter().all(|u|{
        let old=installed.get(u.name.as_str());
        let present=if u.installed.is_empty(){old.is_none()}else{old.is_some_and(|v|v.as_slice()==[u.installed.as_str()])};
        present&&(!require_candidates||candidates.get(u.name.as_str()).is_some_and(|v|v.len()==1&&v.contains(u.target.as_str())))
    })
}
async fn catalogue()->Result<Inventory,Error>{
    let mut i=inventory::identity().await;
    if !inventory::zypper_distro(i.distro_id.as_deref()){return Err("Zypper diagnostic requires SUSE/openSUSE".into())}
    inventory::collect_rpm(&mut i).await;
    Ok(i)
}
pub(super) async fn preview(original:&Plan)->Result<Plan,Error>{
    if !original_valid(original){return Err("invalid original Zypper RPM upgrade plan".into())}
    let id=Command::new("/usr/bin/id").arg("-u").env_clear().stdin(Stdio::null()).output().await?;
    if !id.status.success()||id.stdout!=b"0\n"{return Err("Zypper dry-run requires local administrator privileges".into())}
    let before=catalogue().await?;
    if !current(original,&before,true){return Err("Zypper plan no longer matches the complete cached inventory".into())}
    let mut cmd=Command::new("/usr/bin/zypper");
    cmd.env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("LANG","C").env("HOME","/root").current_dir("/")
        .args(["--non-interactive","--no-refresh","--xmlout","update","--dry-run","--no-recommends","--"])
        .args(original.updates.iter().map(|u|format!("{}={}",u.name,u.target)))
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child=cmd.spawn()?;
    // Bound the streams while reading, not only after allocation.
    let mut stdout=child.stdout.take().ok_or("missing Zypper output")?.take((patch::MAX_PLAN_JSON+1) as u64);
    let mut stderr=child.stderr.take().ok_or("missing Zypper diagnostics")?.take(1024*1024+1);
    let (mut out,mut err)=(Vec::new(),Vec::new());
    let status=tokio::time::timeout(Duration::from_secs(120),async{
        tokio::try_join!(stdout.read_to_end(&mut out),stderr.read_to_end(&mut err))?;
        child.wait().await
    }).await.map_err(|_|"Zypper dry-run timed out")??;
    if !status.success()||out.len()>patch::MAX_PLAN_JSON||err.len()>1024*1024||!err.iter().all(|b|b.is_ascii_whitespace()){
        return Err(format!("Zypper dry-run failed or reported diagnostics (exit {})",status.code().unwrap_or(-1)).into())
    }
    let raw=std::str::from_utf8(&out)?;
    let plan=summary(raw).ok_or("Zypper dry-run XML contains an incomplete or unsupported transaction")?;
    if !patch::same_plan(original,&plan)&&!patch::extends_plan(original,&plan){return Err("Zypper changed an approved package or version".into())}
    if !current(&plan,&before,false){return Err("Zypper transaction conflicts with installed RPM versions".into())}
    // Check once more after solving: a preview may be stale by the time it
    // returns. No transaction is applied, even when both observations agree.
    let after=catalogue().await?;
    if !current(original,&after,true)||!current(&plan,&after,false){return Err("Zypper RPM state changed during preview".into())}
    Ok(plan)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn row(name:&str,target:&str,old:&str)->String{
        let prev=if old.is_empty(){String::new()}else{format!(r#" edition-old="{old}" arch-old="noarch""#)};
        format!(r#"<solvable type="package" name="{name}" edition="{target}" arch="noarch" repository="fixture"{prev}><description>Test &amp; data</description></solvable>"#)
    }
    fn xml(groups:&str,count:usize)->String{
        format!(r#"<?xml version="1.0"?><stream><message type="info">Reading</message><install-summary packages-to-change="{count}">{groups}</install-summary><prompt id="0"><text>Continue?</text></prompt></stream>"#)
    }
    fn upgrade()->String{format!("<to-upgrade>{}</to-upgrade>",row("demo","1:1.10-1","1:1.9-1"))}
    #[test]fn exact_versions_and_dependency(){
        let orig=summary(&xml(&upgrade(),1)).unwrap();
        let group=format!("{}<to-install>{}</to-install>",upgrade(),row("dependency","2.1-1",""));
        let expanded=summary(&xml(&group,2)).unwrap();
        assert!(original_valid(&orig));
        assert!(patch::extends_plan(&orig,&expanded));
        assert_eq!(expanded.updates.iter().find(|u|u.name=="dependency.noarch").unwrap().target,"0:2.1-1");
    }
    #[test]fn accepts_only_known_cache_only_conflict_check_warning(){
        let good=xml(&upgrade(),1);
        let with_warning=good.replace("</stream>",r#"<fileconflict-summary><message type="warning">1 package had to be excluded from file conflicts check because it is not yet download.</message></fileconflict-summary></stream>"#);
        assert!(summary(&with_warning).is_some());
        assert!(summary(&with_warning.replace("1 package had","2 package had")).is_none());
        assert!(summary(&with_warning.replace("because it is not yet download.","because repository was skipped.")).is_none());
    }
    #[test]fn rejects_unsafe_transactions(){
        let good=xml(&upgrade(),1);
        for action in ["to-remove","to-downgrade","to-reinstall","to-change-arch","to-change-vendor","unknown"]{
            assert!(summary(&good.replace("to-upgrade",action)).is_none(),"{action}");
        }
        for bad in [good.replace("packages-to-change=\"1\"","packages-to-change=\"2\""),
            good.replace("arch-old=\"noarch\"","arch-old=\"x86_64\""),
            good.replace("1:1.10-1","1:1.8-1"),good.replace("type=\"package\"","type=\"pattern\""),
            good.replace("type=\"info\"","type=\"warning\""),good.replace("id=\"0\"","id=\"1\""),
            good.replace("</stream>",""),good.replace("</install-summary>",""),
            good.replace("<to-upgrade>","<to-upgrade><unknown/>"),
            xml(&format!("<to-upgrade>{0}{0}</to-upgrade>",row("demo","1:1.10-1","1:1.9-1")),2),
            xml(&format!("<to-install>{}</to-install>",row("demo","1:1.10-1","1:1.9-1")),1),
            xml(&format!("<to-upgrade>{}</to-upgrade>",row("kernel-default","1:1.10-1","1:1.9-1")),1)]{
            assert!(summary(&bad).is_none(),"{bad}");
        }
    }
}

//! Exact Zypper preview and same-process interactive transaction gate.
//! The root helper sends a single affirmative response only after verifying the live summary.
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
fn summary(raw:&str)->Option<Plan>{parse_summary(raw,None)}
fn parse_summary(raw:&str,trusted:Option<&BTreeSet<String>>)->Option<Plan>{
    if raw.len()>patch::MAX_PLAN_JSON{return None}
    let mut reader=Reader::from_str(raw);
    let mut path=Vec::<String>::new();
    let mut roots=0;
    let mut expected=None;
    let mut complete=false;
    let mut prompted=false;
    let mut skipped_check=false;
    let mut prompt_text=String::new();
    let mut prompt_options=BTreeSet::new();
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
            Event::Text(t) if trusted.is_some()&&path.as_slice()==["stream","prompt","text"]=>{
                prompt_text.push_str(std::str::from_utf8(t.as_ref()).ok()?);continue
            }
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
            if !patch::rpm_name(&key)||repository.is_empty()||repository=="@System"||repository.chars().any(char::is_control)
                ||trusted.is_some_and(|repos|!repos.contains(repository)){return None}
            let target=patch::normalize_evr(a.get("edition")?)?;
            let installed=if path[2]=="to-upgrade"{
                if a.get("arch-old")?!=arch{return None}
                patch::normalize_evr(a.get("edition-old")?)?
            }else{
                if a.contains_key("edition-old")||a.contains_key("arch-old"){return None}
                String::new()
            };
            if rows.len()>=patch::MAX_PLAN||rows.insert(key.clone(),Update{source:PatchSource::Rpm,name:key,installed,target,rpm_pin:None,cask_pin:None}).is_some(){return None}
        }else if path.len()==4&&path[1]=="install-summary"{
            if name!="description"{return None}
        }else if path.iter().any(|x|x=="install-summary"){return None}
        if path.as_slice()==["stream"]&&!matches!(name.as_str(),"message"|"progress"|"prompt"|"install-summary"|"fileconflict-summary"){return None}
        if path.as_slice()==["stream","fileconflict-summary"]&&name!="message"{return None}
        if trusted.is_some(){
            if name=="fileconflict-summary"{return None}
            if path.as_slice()==["stream","prompt"]{
                match name.as_str(){
                    "text" if !empty=>{},
                    "option" if empty=>{if !prompt_options.insert(a.get("value")?.clone()){return None}},
                    _=>return None,
                }
            }else if path.iter().any(|x|x=="prompt"){return None}
        }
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
    if trusted.is_some(){
        // The same id is also used for post-install notifications. Only the
        // initial Continue prompt with the standard yes/no choices qualifies.
        let lines:Vec<_>=prompt_text.lines().map(str::trim).collect();
        if !prompted||!prompt_options.contains("y")||!prompt_options.contains("n")
            ||!matches!(lines.as_slice(),["Continue?"]|["Backend:  classic_rpmtrans","Continue?"]|["Backend:  single_rpmtrans","Continue?"]){return None}
    }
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
    let mut cmd=zypper_command();
    cmd.args(["--non-interactive","--no-refresh","--xmlout","update","--dry-run","--no-recommends","--no-force-resolution","--no-allow-downgrade","--no-allow-name-change","--no-allow-arch-change","--no-allow-vendor-change","--"])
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

fn zypper_command()->Command{
    let mut cmd=Command::new("/usr/bin/zypper");
    cmd.env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("LANG","C").env("HOME","/root").current_dir("/")
        .stdin(Stdio::null()).kill_on_drop(true);
    cmd
}
/// Refuse repositories with disabled signature checking. The normal libzypp
/// trust policy is unchanged: signed metadata authenticates RPM checksums;
/// without trusted metadata, packages need valid signatures. No trust
/// questions or unsigned exceptions are accepted by the transaction gate.
fn trusted_repos(raw:&str)->Option<BTreeSet<String>>{
    if raw.len()>patch::MAX_PLAN_JSON{return None}
    let mut reader=Reader::from_str(raw);
    let mut path=Vec::<String>::new();
    let mut roots=0;let mut lists=0;
    let mut seen=BTreeSet::new();let mut trusted=BTreeSet::new();
    loop{
        let (e,empty)=match reader.read_event().ok()?{
            Event::Start(e)=>(e,false),Event::Empty(e)=>(e,true),
            Event::End(e)=>{if path.pop()?.as_bytes()!=e.name().as_ref(){return None}continue},
            Event::DocType(_)=>return None,Event::Eof=>break,_=>continue
        };
        let name=std::str::from_utf8(e.name().as_ref()).ok()?.to_owned();
        if path.len()>16{return None}
        let a=attributes(&e,&reader)?;
        match path.as_slice(){
            []=>{if name!="stream"||roots!=0||empty{return None}roots+=1;},
            [root] if root=="stream"=>{
                if name=="repo-list"&&!empty{lists+=1}
                else if name!="message"||a.get("type").map(String::as_str)!=Some("info"){return None}
            },
            [root,list] if root=="stream"&&list=="repo-list"=>{
                if name!="repo"{return None}
                let alias=a.get("alias")?.clone();
                if alias.is_empty()||alias.chars().any(char::is_control)||!seen.insert(alias.clone()){return None}
                match a.get("enabled")?.as_str(){
                    "0"=>{},
                    "1"=>{
                        if a.get("gpgcheck")?=="1"&&a.get("repo_gpgcheck")?=="1"
                            &&a.get("raw_repo_gpgcheck").is_none_or(|v|v!="0")
                            &&a.get("raw_pkg_gpgcheck").is_none_or(|v|v!="0"){trusted.insert(alias);}
                        else{return None}
                    },
                    _=>return None
                }
            },
            [root,list,repo] if root=="stream"&&list=="repo-list"&&repo=="repo"=>{
                if !matches!(name.as_str(),"url"|"extra"){return None}
            },
            _=>return None
        }
        if !empty{path.push(name)}
    }
    if roots!=1||lists!=1||!path.is_empty()||trusted.is_empty(){return None}
    Some(trusted)
}
fn global_gpg_policy(raw:&str)->bool{
    // Reject explicitly relaxed global policy, including INI inline comments.
    // The configuration remains entirely under local administrator control.
    raw.lines().all(|line|{
        let line=line.trim();if line.starts_with('#')||line.starts_with(';'){return true}
        let Some((key,value))=line.split_once('=')else{return true};
        if !matches!(key.trim(),"gpgcheck"|"repo_gpgcheck"|"pkg_gpgcheck"){return true}
        let v=value.split(['#',';']).next().unwrap_or("").trim().to_ascii_lowercase();
        matches!(v.as_str(),"1"|"yes"|"true"|"on")
    })
}
async fn verify_repos()->Result<BTreeSet<String>,Error>{
    // Newer openSUSE splits vendor defaults (/usr/etc) and local
    // administrator overrides (/etc). Check both, never assume that a
    // missing legacy pathname means GPG checking is disabled.
    let mut paths=vec![std::path::PathBuf::from("/usr/etc/zypp/zypp.conf"),std::path::PathBuf::from("/etc/zypp/zypp.conf")];
    for dir in ["/usr/etc/zypp/zypp.conf.d","/etc/zypp/zypp.conf.d"]{
        match std::fs::read_dir(dir){
            Ok(entries)=>for entry in entries{
                let p=entry?.path();
                if p.extension().is_some_and(|x|x=="conf"){
                    if paths.len()>=1024{return Err("Too many Zypper configuration files".into())}
                    paths.push(p);
                }
            },
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(format!("Cannot check Zypper configuration directory {dir}: {e}").into())
        }
    }
    let mut found=false;
    for path in paths{
        match std::fs::read_to_string(&path){
            Ok(conf)=>{found=true;if conf.len()>1024*1024||!global_gpg_policy(&conf){return Err("Zypper signature policy is relaxed; installation blocked".into())}},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(format!("Cannot check Zypper signature configuration {}: {e}",path.display()).into())
        }
    }
    if !found{return Err("Zypper signature configuration not found".into())}
    let out=tokio::time::timeout(Duration::from_secs(30),zypper_command().args(["--non-interactive","--no-refresh","--xmlout","repos"]).output()).await??;
    if !out.status.success()||!out.stderr.iter().all(|b|b.is_ascii_whitespace()){return Err("Zypper repository trust could not be verified".into())}
    trusted_repos(std::str::from_utf8(&out.stdout)?).ok_or_else(||"Zypper enabled repository signature policy could not be verified".into())
}
pub(super) async fn apply(original:&Plan,effective:&Plan)->Result<(),Error>{
    use tokio::io::AsyncWriteExt;
    if !original_valid(original)||(!patch::same_plan(original,effective)&&!patch::extends_plan(original,effective)){
        return Err("invalid approved Zypper transaction".into())
    }
    let before=catalogue().await?;
    if !current(original,&before,true)||!current(effective,&before,false){return Err("Zypper versions changed after consent".into())}
    let trusted=verify_repos().await?;
    let mut cmd=Command::new("/usr/bin/python3");
    cmd.env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("LANG","C").env("HOME","/root").current_dir("/")
        .args(["-I","-c",include_str!("zypper_pty.py")])
        .args(original.updates.iter().map(|u|format!("{}={}",u.name,u.target)))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
    // The transport owns its child. On refusal/EOF it cancels before commit.
    // Once approved it waits for the real transaction rather than killing RPM.
    let mut child=cmd.spawn()?;
    let mut input=child.stdin.take().ok_or("missing Zypper decision pipe")?;
    let mut output=child.stdout.take().ok_or("missing Zypper summary pipe")?;
    let resolved=tokio::time::timeout(Duration::from_secs(125),async{
        let size=output.read_u32().await? as usize;
        if size==0||size>patch::MAX_PLAN_JSON{return Err::<Plan,Error>("invalid Zypper confirmation size".into())}
        let mut bytes=vec![0;size];output.read_exact(&mut bytes).await?;
        let mut raw=String::from_utf8(bytes)?;
        if !raw.trim_end().ends_with("</prompt>"){return Err("missing native confirmation".into())}
        raw.push_str("</stream>");
        let actual=parse_summary(&raw,Some(&trusted)).ok_or("unsafe or unexpected Zypper live transaction")?;
        if !patch::same_plan(effective,&actual){return Err("Zypper live transaction differs from the consented exact plan".into())}
        Ok(actual)
    }).await;
    let reason=match resolved{Ok(Ok(_))=>None,Ok(Err(e))=>Some(e),Err(_)=>Some("Zypper native confirmation timed out".into())};
    if let Some(e)=reason{
        drop(input);let _=child.wait().await;
        return Err(e)
    }
    // Only the original update process is released, once, after comparison.
    let sent=input.write_all(b"y").await;drop(input);
    let status=child.wait().await?;
    sent?;
    if !status.success(){return Err(format!("Zypper transaction exited {}",status.code().unwrap_or(-1)).into())}
    Ok(())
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
    #[test]fn interactive_prompt_trust_and_plan(){
        let good=xml(&upgrade(),1).replace("<text>Continue?</text>","<text>Backend:  classic_rpmtrans\nContinue?</text><option value=\"y\"/><option value=\"n\"/>");
        let repos=BTreeSet::from(["fixture".to_owned()]);
        assert!(parse_summary(&good,Some(&repos)).is_some());
        assert!(parse_summary(&good.replace("Continue?","View notifications?"),Some(&repos)).is_none());
        assert!(parse_summary(&good.replace("repository=\"fixture\"","repository=\"untrusted\""),Some(&repos)).is_none());
        assert!(parse_summary(&good.replace("<option value=\"y\"/>",""),Some(&repos)).is_none());
        let signed=r#"<stream><repo-list><repo alias="fixture" enabled="1" gpgcheck="1" repo_gpgcheck="1" pkg_gpgcheck="1"><url>dir:/fixture</url></repo></repo-list></stream>"#;
        assert_eq!(trusted_repos(signed),Some(repos));
        assert!(trusted_repos(&signed.replace("gpgcheck=\"1\"","gpgcheck=\"0\"")).is_none());
        assert!(global_gpg_policy("# gpgcheck=0\ngpgcheck = on"));
        assert!(!global_gpg_policy("pkg_gpgcheck = off"));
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

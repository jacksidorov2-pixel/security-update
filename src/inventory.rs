//! Inventory only: no shell, sudo, repository refresh or installation.
use crate::{Available, Inventory, Package, Platform, SourceStatus, AGENT_VERSION, MAX_PACKAGES, PROTOCOL, valid_text};
use sha2::{Digest,Sha256};
use std::{path::Path, time::Duration, collections::BTreeSet};
use tokio::{process::Command, time::timeout};
mod zypper;
pub mod apple;
pub mod homebrew;
pub mod cask;
pub mod macos_apps;
pub mod mau;
pub mod device_observations;

/// Shared distribution gate for the read-only local Zypper diagnostic.
pub fn zypper_distro(id:Option<&str>)->bool{zypper::distro(id)}

fn find(paths:&[&str])->Option<String>{paths.iter().find(|p|Path::new(p).is_file()).map(|p|p.to_string())}
async fn run(path:&str,args:&[&str], seconds:u64)->Result<(i32,String),String>{
    let mut cmd=Command::new(path);cmd.args(args).env("LC_ALL","C").env("LANG","C").env("PATH","/usr/bin:/bin:/usr/sbin:/sbin").env("HOMEBREW_NO_AUTO_UPDATE","1").kill_on_drop(true).stdin(std::process::Stdio::null());
    let result=timeout(Duration::from_secs(seconds),cmd.output()).await.map_err(|_|"timeout".to_string())?.map_err(|_|"command unavailable".to_string())?;
    if result.stdout.len()>16*1024*1024{return Err("output limit exceeded".into())}
    let mut text=String::from_utf8(result.stdout).map_err(|_|"non-UTF8 output".to_string())?;if path=="/usr/sbin/softwareupdate"{if result.stderr.len()>=1024*1024{return Err("output limit exceeded".into())}text.push('\n');text.push_str(&String::from_utf8_lossy(&result.stderr));}
    if path.ends_with("/snap")&&result.status.success()&&text.trim().is_empty(){
        let message=String::from_utf8_lossy(&result.stderr);let message=message.trim();
        if matches!(message,"All snaps up to date."|"All snaps up to date"|"No updates available"|"No snaps installed"){text=message.to_owned()}
    }
    Ok((result.status.code().unwrap_or(-1),text))
}
fn status(i:&mut Inventory,source:&str,state:&str,detail:&str){i.sources.push(SourceStatus{source:source.into(),state:state.into(),detail:detail.into()})}
fn add(i:&mut Inventory,source:&str,name:&str,version:&str){let (name,version)=(name.trim(),version.trim());if i.packages.len()<MAX_PACKAGES&&valid_text(name,300)&&valid_text(version,300){i.packages.push(Package{source:source.into(),name:name.into(),version:version.into(),source_package:None,source_version:None,cask_identity:None})}}
fn candidate(i:&mut Inventory,source:&str,name:&str,target:&str){if i.available.len()<MAX_PACKAGES&&valid_text(name,300)&&valid_text(target,300){i.available.push(Available{source:source.into(),name:name.into(),target:target.into(),cask_pin:None})}}
fn os_release(text:&str,key:&str)->String{text.lines().find_map(|l|l.strip_prefix(format!("{key}=").as_str())).unwrap_or("").trim_matches(['\'', '"']).to_owned()}
fn dpkg_rows(text:&str)->Vec<(&str,&str,&str,&str)>{text.lines().filter_map(|l|{let v:Vec<_>=l.split('\t').collect();if v.len()==5&&v[2]=="installed"{Some((v[0],v[1],v[3],v[4]))}else{None}}).collect()}

fn two_cols(text:&str)->Vec<(&str,&str)>{text.lines().filter_map(|l|{let mut p=l.split_whitespace();Some((p.next()?,p.next()?))}).collect()}
fn apk_rows(text:&str)->Vec<(String,String)>{text.split("\n\n").filter_map(|block|{let n=block.lines().find_map(|l|l.strip_prefix("P:"))?;let v=block.lines().find_map(|l|l.strip_prefix("V:"))?;Some((n.to_string(),v.to_string()))}).collect()}
fn snap_rows(text:&str,updates:bool)->Option<Vec<(String,String)>>{
    if text.trim()=="All snaps up to date."||text.trim()=="All snaps up to date"||text.trim()=="No updates available"||text.trim()=="No snaps installed"{return Some(vec![])}
    let mut lines=text.lines().filter(|l|!l.trim().is_empty());
    let header=lines.next()?.split_whitespace().collect::<Vec<_>>();
    if header.get(..3)!=Some(&["Name","Version","Rev"][..]){return None}
    let mut rows=Vec::new();
    for line in lines{
        let fields:Vec<_>=line.split_whitespace().collect();
        if fields.len()<3||!valid_text(fields[0],300)||!valid_text(fields[1],200)||!valid_text(fields[2],32){return None}
        let version=format!("{}@rev{}",fields[1],fields[2]);
        // Keep local/unasserted installed revisions in inventory, but never offer
        // them for automatic installation. Store candidates must be asserted.
        if updates&&crate::patch::snap_revision(&version).is_none(){continue}
        rows.push((fields[0].to_owned(),version));
    }
    Some(rows)
}
pub async fn collect_snap(i:&mut Inventory){
    let Some(p)=find(&["/usr/bin/snap","/bin/snap"])else{return};
    match run(&p,&["list"],30).await{
        Ok((0,t))=>match snap_rows(&t,false){
            Some(rows)=>{for(n,v)in rows{add(i,"snap",&n,&v)}status(i,"snap","ok","Installed snap revisions")},
            None=>status(i,"snap","unavailable","Unrecognized installed snap list")
        },
        _=>status(i,"snap","unavailable","snap list failed")
    }
    match run(&p,&["refresh","--list"],60).await{
        Ok((0,t))=>match snap_rows(&t,true){
            Some(rows)=>{for(n,v)in rows{candidate(i,"snap",&n,&v)}status(i,"snap_updates","ok","Snap Store offered revisions; no installation")},
            None=>status(i,"snap_updates","unavailable","Unrecognized refresh list")
        },
        _=>status(i,"snap_updates","unavailable","Refresh list failed")
    }
    i.native_snap=crate::patch::apt_distro(i.distro_id.as_deref())&&i.sources.iter().any(|s|s.source=="snap"&&s.state=="ok")&&i.sources.iter().any(|s|s.source=="snap_updates"&&s.state=="ok");
}
const RPM_FORMAT:&str="%{NAME}.%{ARCH}|%{EPOCH}:%{VERSION}-%{RELEASE}\\n";
fn rpm_rows(t:&str)->Option<Vec<(String,String)>>{
    let mut rows=Vec::new();
    for line in t.lines().filter(|l|!l.trim().is_empty()){
        let (name,version)=line.split_once('|').or_else(||line.split_once('\t'))?;
        // gpg-pubkey has no architecture and is not an update candidate.
        if name.starts_with("gpg-pubkey."){continue}
        if !crate::patch::rpm_name(name){return None}let version=crate::patch::normalize_evr(version)?;
        rows.push((name.to_owned(),version));
    }Some(rows)
}
pub async fn dnf4_python()->Option<String>{
    // RHEL 8 uses platform-python; newer systems use /usr/bin/python3.
    for p in ["/usr/bin/python3","/usr/libexec/platform-python"]{
        if Path::new(p).is_file()&&matches!(run(p,&["-I","-c","import dnf.cli.cli, dnf.transaction; assert hasattr(dnf.transaction, 'PKG_UPGRADED')"],10).await,Ok((0,_))){return Some(p.to_owned())}
    }None
}
async fn rpm_advisories(i:&mut Inventory,dnf:&str,dnf5:bool){
    use crate::vendor_evidence as ve;
    let allowed=ve::rpm_repos(i);if allowed.is_empty(){return}
    // Never enable a disabled repository. Enumerate the actual enabled
    // repositories first, then restrict each read-only query to one of them.
    let enabled=match run(dnf,&["-q","repolist","--enabled"],25).await{
        Ok((0,t))=>t.lines().filter_map(|l|l.split_whitespace().next().map(str::to_owned)).collect::<BTreeSet<_>>(),
        _=>{status(i,"rpm_advisories","unavailable","Cannot enumerate enabled DNF repositories");return}
    };
    let selected:Vec<_>=allowed.iter().filter(|r|enabled.contains(*r)).collect();
    if selected.is_empty(){status(i,"rpm_advisories","unavailable","No supported enabled vendor repository");return}
    let mut rows=BTreeSet::new();
    let mut origins=BTreeSet::new();let mut origin_ok=true;
    let mut evidence=BTreeSet::new();let mut evidence_ok=true;
    let offered=i.available.iter().filter(|a|a.source=="rpm").map(|a|(a.name.clone(),a.target.clone())).collect::<BTreeSet<_>>();
    for repo in selected{
        let opt=format!("--repo={repo}");
        let skip=format!("--setopt={repo}.skip_if_unavailable=false");
        // Let DNF load missing updateinfo as needed; repoquery need not
        // have cached that metadata. DNF still honors cache expiration.
        let mut args=vec!["-q",opt.as_str(),skip.as_str()];
        if dnf5{args.extend(["advisory","list","--available","--security","--with-cve","--json"])}
        else{args.extend(["updateinfo","list","--available","--security","--with-cve"])}
        let result=run(dnf,&args,60).await;
        let parsed=match result{
            Ok((0,t))=>if dnf5{ve::parse_dnf5(&t,repo,i.distro_id.as_deref().unwrap_or(""))}else{ve::parse_dnf4(&t,repo)},
            _=>None
        };
        let Some(parsed)=parsed else{status(i,"rpm_advisories","unavailable","Vendor advisory query failed or unsupported format");return};
        rows.extend(parsed);if rows.len()>ve::MAX_ADVISORIES{status(i,"rpm_advisories","unavailable","Advisory limit exceeded");return}
        // Separate cache-only query of each enabled vendor-named repository:
        // find exact offered NEVRAs visible there, not a transaction pin.
        if !offered.is_empty(){
            let qf="%{name}.%{arch}|%{epoch}:%{version}-%{release}\\n";
            let args=["-q","--cacheonly",opt.as_str(),skip.as_str(),"repoquery","--upgrades","--latest-limit=1","--queryformat",qf];
            match run(dnf,&args,30).await{
                Ok((0,t))=>if let Some(found)=rpm_rows(&t){for (name,target) in found{if offered.contains(&(name.clone(),target.clone())){origins.insert(ve::RpmCandidateOrigin{name,target,repo:repo.to_string()});}}}else{origin_ok=false},
                _=>origin_ok=false
            }
        }
        // A separate metadata query means older/unsupported DNF query tags
        // cannot invalidate the normal inventory or basic origin observations.
        if !offered.is_empty(){
            // Older DNF5 supports \\n but not \\t in queryformat.
            let qf="%{name}.%{arch}|%{epoch}:%{version}-%{release}|%{sourcerpm}|%{vendor}\\n";
            let args=["-q","--cacheonly",opt.as_str(),skip.as_str(),"repoquery","--upgrades","--latest-limit=1","--queryformat",qf];
            match run(dnf,&args,30).await{
                Ok((0,t))=>{
                    for l in t.lines().filter(|l|!l.trim().is_empty()){
                        let parts:Vec<_>=l.split('|').collect();
                        if parts.len()!=4{evidence_ok=false;break}
                        let Some(target)=crate::patch::normalize_evr(parts[1])else{continue};
                        if !offered.contains(&(parts[0].to_owned(),target.clone())){continue}
                        let Some(src)=ve::rpm_source_name(parts[2])else{continue};
                        let e=ve::RpmCandidateEvidence{name:parts[0].into(),target,pin:ve::RpmPin{repo:repo.to_string(),source_package:src,vendor:parts[3].into()}};
                        if ve::valid_evidence(&e){evidence.insert(e);}
                    }
                },_=>evidence_ok=false
            }
        }
        if evidence.len()>MAX_PACKAGES{evidence_ok=false;evidence.clear();}
        if origins.len()>MAX_PACKAGES{origin_ok=false;origins.clear();}
    }
    i.rpm_advisories=rows.into_iter().collect();i.rpm_advisory_at=Some(crate::now());
    status(i,"rpm_advisories","ok","Advisories from locally enabled distribution repository IDs; partial coverage");
    if origin_ok&&origins.len()<=MAX_PACKAGES{
        i.rpm_candidate_origins=origins.into_iter().collect();
        status(i,"rpm_candidate_origin","ok","Exact offered NEVRAs also visible in enabled vendor-named repositories; not a transaction pin");
    }else{status(i,"rpm_candidate_origin","unavailable","Candidate repository comparison incomplete");}
    if evidence_ok&&origin_ok{
        i.rpm_candidate_evidence=evidence.into_iter().collect();
        status(i,"rpm_candidate_evidence","ok","Local vendor and source RPM metadata for exact candidates; transaction must enforce repository pin");
    }else{status(i,"rpm_candidate_evidence","unavailable","Vendor candidate metadata incomplete");}
}
async fn apt_evidence(i:&mut Inventory){
    use crate::vendor_evidence as ve;
    let Some(suite)=ve::debian_suite(i)else{return};
    match run("/usr/bin/python3",&["-I","-c",include_str!("adapters/apt_origin.py"),suite],30).await{
        Ok((0,t))=>match serde_json::from_str::<Vec<ve::AptEvidence>>(&t){
            Ok(rows) if rows.len()<=MAX_PACKAGES&&rows.iter().all(ve::valid_apt)=>{
                let candidates:BTreeSet<_>=i.available.iter().filter(|x|x.source=="apt").map(|x|(x.name.as_str(),x.target.as_str())).collect();
                i.apt_evidence=rows.into_iter().filter(|e|candidates.contains(&(e.name.as_str(),e.target.as_str()))).collect();
                status(i,"apt_origin","ok","Candidate source versions and Debian origin from local APT trust");
            },_=>status(i,"apt_origin","unavailable","Invalid APT candidate evidence")
        },
        _=>status(i,"apt_origin","unavailable","python3-apt unavailable or query failed")
    }
}
// RPM source name and vendor are read from the local database. Only an
// ordinary distributor RPM with a consistent release tag and no module label
// can participate in central repository review. No attestation claim.
fn rpm_identity(line:&str,vendor:&str,major:&str)->Option<((String,String),String)>{
    let parts:Vec<_>=line.split('\t').collect();if parts.len()!=5||!(if vendor=="rhel"{parts[3]=="Red Hat, Inc."}else{crate::rpm_feed::vendor_tag(vendor,parts[3])})||!matches!(parts[4],"(none)"|""){return None}
    let name=parts[0];let evr=crate::patch::normalize_evr(parts[1])?;
    if !crate::patch::rpm_name(name){return None}
    if !(if vendor=="rhel"{crate::rhel_vex::ordinary_release(&evr,major)}else{crate::rpm_feed::ordinary_release(&evr,vendor,major)}){return None}
    let srpm=parts[2].strip_suffix(".src.rpm")?;let (n_v,_r)=srpm.rsplit_once('-')?;let (src,_v)=n_v.rsplit_once('-')?;
    if !crate::patch::rpm_name(&format!("{src}.noarch")){return None}
    Some(((name.into(),evr),src.into()))
}
async fn collect_rpm_identity(i:&mut Inventory,rpm:&str){
    let (vendor,major)=if let Some(major)=crate::rhel_vex::major(i){("rhel".to_owned(),major.to_owned())}
        else if let Some(scope)=crate::rpm_feed::scope(i){(scope.vendor,scope.release)}else{return};
    let format="%{NAME}.%{ARCH}\\t%{EPOCH}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\t%{VENDOR}\\t%{MODULARITYLABEL}\\n";
    match run(rpm,&["-qa","--qf",format],45).await{
        Ok((0,raw))=>{let mut map=std::collections::BTreeMap::new();for row in raw.lines(){if let Some((key,src))=rpm_identity(row,&vendor,&major){map.entry(key).and_modify(|v|*v=None).or_insert(Some(src));}}
            let mut n=0;for p in i.packages.iter_mut().filter(|p|p.source=="rpm"){
                if let Some(Some(src))=map.get(&(p.name.clone(),p.version.clone())){p.source_package=Some(src.clone());n+=1;}
            }status(i,"rpm_vendor_identity",if n>0{"ok"}else{"unavailable"},"Local RPM vendor/source metadata; ordinary distribution non-modular RPMs only");},
        _=>status(i,"rpm_vendor_identity","unavailable","RPM source/vendor metadata unavailable")
    }
}
pub async fn collect_rpm(i:&mut Inventory){
    let Some(rpm)=find(&["/usr/bin/rpm","/bin/rpm"])else{return};
    match run(&rpm,&["-qa","--qf",RPM_FORMAT],45).await{
        Ok((0,t))=>match rpm_rows(&t){Some(rows) if !rows.is_empty()=>{for(n,v)in rows{add(i,"rpm",&n,&v)}status(i,"rpm","ok","Installed RPM NEVRA")},_=>status(i,"rpm","unavailable","Incomplete RPM inventory")},
        _=>status(i,"rpm","unavailable","rpm query failed")
    }
    // SUSE uses libzypp even if a DNF executable is also installed.
    if zypper::distro(i.distro_id.as_deref()) {
        i.native_rpm=false;
        if i.packages.len()>=MAX_PACKAGES||!i.sources.iter().any(|s|s.source=="rpm"&&s.state=="ok") {
            status(i,"rpm_updates","unavailable","Zypper requires complete installed RPM inventory");
            return;
        }
        let Some(p)=find(&["/usr/bin/zypper","/bin/zypper"])else{
            status(i,"rpm_updates","unavailable","Zypper executable unavailable");return;
        };
        match run(&p,&["--non-interactive","--no-refresh","--xmlout","list-updates","--type","package"],90).await{
            Ok((0,raw))=>match zypper::parse(&raw,&i.packages){
                Some(rows)=>{
                    for(n,v)in rows{candidate(i,"rpm",&n,&v)}
                    i.native_rpm=Path::new("/usr/bin/zypper").is_file()&&Path::new("/usr/bin/python3").is_file();
                    status(i,"rpm_updates","cached","Zypper cached exact package candidates; no dist-upgrade");
                    if i.native_rpm{status(i,"zypper_native","ok","Exact interactive Zypper transaction gate; local consent and administrator authorization required")}
                    else{status(i,"zypper_native","unavailable","System Python 3 or Zypper unavailable")}
                },
                None=>status(i,"rpm_updates","unavailable","Zypper XML incomplete, unrecognized or repository warning"),
            },
            _=>status(i,"rpm_updates","unavailable","Zypper cached query failed or timed out"),
        }
        return;
    }
    collect_rpm_identity(i,&rpm).await;
    let dnf5=find(&["/usr/bin/dnf5"]);
    let dnf4=if dnf5.is_none(){dnf4_python().await.is_some()}else{false};
    if let Some(dnf)=dnf5.clone().or_else(||find(&["/usr/bin/dnf4","/usr/bin/dnf","/usr/bin/yum"])){
        let qf="%{name}.%{arch}|%{epoch}:%{version}-%{release}\\n";
        // DNF5 reads repository metadata without installing. Existing caches
        // are refreshed by DNF when expired; no global system upgrade.
        let query=|cached|{let mut a=vec!["-q"];if cached{a.push("--cacheonly")}a.extend(["repoquery","--upgrades","--latest-limit=1","--queryformat",qf]);a};
        let args=query(false);let fresh=run(&dnf,&args,90).await;
        let (answer,state)=if matches!(&fresh,Ok((0,_))){(fresh,"ok")}else{(run(&dnf,&query(true),45).await,"cached")};
        match answer{
            Ok((0,t))=>match rpm_rows(&t){Some(rows)=>{for(n,v)in rows{candidate(i,"rpm",&n,&v)}status(i,"rpm_updates",state,if dnf5.is_some(){"DNF5 exact candidate NEVRA"}else{if dnf4{"DNF4 exact candidate NEVRA"}else{"DNF4 exact candidates; API unavailable"}})},None=>status(i,"rpm_updates","unavailable","Unrecognized repoquery output")},
            _=>status(i,"rpm_updates","unavailable","DNF repository query failed")
        }
        rpm_advisories(i,&dnf,dnf5.is_some()).await;
    }else if find(&["/usr/bin/zypper"]).is_some(){
        status(i,"rpm_updates","not_supported","Zypper catalog is restricted to SUSE/openSUSE distributions");
    }
    i.native_rpm=(dnf5.is_some()||dnf4)&&crate::patch::rpm_distro(i.distro_id.as_deref())&&i.sources.iter().any(|s|s.source=="rpm"&&s.state=="ok")&&i.sources.iter().any(|s|s.source=="rpm_updates"&&matches!(s.state.as_str(),"ok"|"cached"));
}
fn flatpak_rows(t:&str)->Option<Vec<(String,String,String)>>{
    let mut rows=Vec::new();
    for l in t.lines().filter(|l|!l.trim().is_empty()){
        let f:Vec<_>=l.split('\t').collect();
        if f.len()!=3{return None}
        let (r,commit,origin)=(f[0],f[1],f[2]);
        let parts:Vec<_>=r.split('/').collect();
        if !(parts.len()==3||parts.len()==4&&matches!(parts[0],"app"|"runtime"))||!parts[(parts.len()-3)..].iter().all(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)))||!valid_text(origin,120)||commit.len()!=64||!commit.bytes().all(|b|b.is_ascii_hexdigit()){return None}
        rows.push((r.to_owned(),commit.to_ascii_lowercase(),origin.to_owned()))
    }Some(rows)
}
pub const FLATPAK_ADAPTER:&str=include_str!("adapters/flatpak.py");
#[derive(serde::Deserialize)]
struct FlatpakCatalog{installed:Vec<FlatpakInstalled>,available:Vec<FlatpakAvailable>,updates_ok:bool}
#[derive(serde::Deserialize)]
struct FlatpakInstalled{name:String,version:String}
#[derive(serde::Deserialize)]
struct FlatpakAvailable{name:String,target:String}
pub async fn collect_flatpak(i:&mut Inventory){
    let Some(p)=find(&["/usr/bin/flatpak","/bin/flatpak"])else{return};
    for (scope,source) in [("--system","flatpak_system"),("--user","flatpak_user")]{
        let updates=format!("{source}_updates");
        if let Ok((0,raw))=run("/usr/bin/python3",&["-I","-c",FLATPAK_ADAPTER,"catalog",source],90).await{
            if let Ok(c)=serde_json::from_str::<FlatpakCatalog>(&raw){
                if c.installed.iter().all(|r|crate::patch::flatpak_name(&r.name)&&crate::patch::flatpak_commit(&r.version))
                    &&c.available.iter().all(|r|crate::patch::flatpak_name(&r.name)&&crate::patch::flatpak_commit(&r.target)){
                    for r in c.installed{add(i,source,&r.name,&r.version)}
                    status(i,source,"ok","Installed exact Flatpak ref and commit via libflatpak");
                    for r in c.available{candidate(i,source,&r.name,&r.target)}
                    status(i,&updates,if c.updates_ok{"ok"}else{"unavailable"},if c.updates_ok{"Signed remote commits; native transactions available"}else{"Flatpak update query failed"});
                    continue
                }
            }
        }
        match run(&p,&["list",scope,"--columns=ref:full,active:full,origin:full"],30).await{
            Ok((0,t))=>match flatpak_rows(&t){Some(rows)=>{for (r,v,origin) in rows{add(i,source,&format!("{origin}:{r}"),&v)}status(i,source,"ok","Installed exact Flatpak ref and commit")},None=>status(i,source,"unavailable","Unrecognized installed Flatpak refs")},_=>status(i,source,"unavailable","Flatpak list failed")}
        match run(&p,&["remote-ls",scope,"--cached","--updates","--columns=ref:full,commit:full,origin:full"],45).await{
            Ok((0,t))=>match flatpak_rows(&t){Some(rows)=>{for(r,v,origin)in rows{candidate(i,source,&format!("{origin}:{r}"),&v)}status(i,&updates,"cached","Exact remote commit; read-only (libflatpak API unavailable)")},None=>status(i,&updates,"unavailable","Unrecognized Flatpak update list")},_=>status(i,&updates,"unavailable","Cached Flatpak query failed")}
    }
}
async fn linux(i:&mut Inventory){
    if let Some(p)=find(&["/usr/bin/dpkg-query","/bin/dpkg-query"]).filter(|_|!crate::patch::rpm_distro(i.distro_id.as_deref())&&!zypper::distro(i.distro_id.as_deref())){
        match run(&p,&["-W","-f=${Package}:${Architecture}\\t${Version}\\t${db:Status-Status}\\t${source:Package}\\t${source:Version}\\n"],30).await {
            Ok((0,t))=>{
                let rows=dpkg_rows(&t);
                let complete=t.lines().all(|l|{let f:Vec<_>=l.split('\t').collect();f.len()==5&&valid_text(f[0],300)&&matches!(f[2],"installed"|"config-files"|"not-installed")&&(f[2]!="installed"||[f[1],f[3],f[4]].iter().all(|v|valid_text(v,300)))});
                if rows.is_empty()||!complete{status(i,"apt","unavailable","Incomplete dpkg inventory")}else{
                    for(n,v,src,sv)in rows{if i.packages.len()<MAX_PACKAGES{i.packages.push(Package{source:"apt".into(),name:n.into(),version:v.into(),source_package:Some(src.into()),source_version:Some(sv.into()),cask_identity:None})}}
                    status(i,"apt","ok","Installed dpkg inventory including source versions")
                }
            },_=>status(i,"apt","unavailable","dpkg-query failed")
        }
        if let Some(p)=find(&["/usr/bin/apt-get","/bin/apt-get"]){
            match run(&p,&["-s","--no-remove","--with-new-pkgs","--no-install-recommends","upgrade"],120).await{
                Ok((0,t))=>match crate::patch::simulation_plan(&t){
                    Ok(plan)=>{
                        let installed:std::collections::BTreeMap<_,_>=i.packages.iter().filter(|p|p.source=="apt").map(|p|(p.name.as_str(),p.version.as_str())).collect();
                        let rows:Vec<_>=plan.updates.into_iter().filter(|u|!u.installed.is_empty()&&installed.get(u.name.as_str())==Some(&u.installed.as_str())).collect();
                        for u in rows{candidate(i,"apt",&u.name,&u.target)}
                        status(i,"apt_updates","cached","Local APT indexes; new dependencies require separate approval")
                    },
                    Err(e)=>{eprintln!("APT inventory simulation: {e}");status(i,"apt_updates","unavailable","Cached simulation output not recognized")}
                },_=>status(i,"apt_updates","unavailable","Cached simulation failed")
            }
        }
        i.native_apt=crate::patch::apt_distro(i.distro_id.as_deref())&&i.sources.iter().any(|s|s.source=="apt"&&s.state=="ok")&&i.sources.iter().any(|s|s.source=="apt_updates"&&s.state=="cached");
        if i.native_apt{apt_evidence(i).await;}
    } else if find(&["/usr/bin/rpm","/bin/rpm"]).is_some(){
        collect_rpm(i).await;
    }else if let Some(p)=find(&["/usr/bin/pacman","/bin/pacman"]){match run(&p,&["-Q"],30).await{Ok((0,t))=>{for(n,v)in two_cols(&t){add(i,"pacman",n,v)}status(i,"pacman","ok","Installed package inventory")},_=>status(i,"pacman","unavailable","pacman query failed")};status(i,"pacman_updates","not_supported","No repository refresh in the read-only agent")}
    else if let Ok(t)=std::fs::read_to_string("/lib/apk/db/installed"){let rows=apk_rows(&t);if rows.is_empty(){status(i,"apk","unavailable","No APK records")}else{for(n,v)in rows{add(i,"apk",&n,&v)}status(i,"apk","ok","Installed APK database")};status(i,"apk_updates","not_supported","No repository refresh in the read-only agent")}
    else{status(i,"system","not_supported","Unknown system package manager")}
    collect_snap(i).await;
    collect_flatpak(i).await;
    i.reboot_required=if Path::new("/run/reboot-required").exists()||Path::new("/var/run/reboot-required").exists(){Some(true)}else if i.sources.iter().any(|s|s.source=="apt"&&s.state=="ok"){Some(false)}else{None};
}
async fn macos(i:&mut Inventory,store_enabled:bool){
    apple::collect_installed(i).await;
    // Preserve the first minimal snapshot flow. The full scan obtains the
    // old Homebrew receipt targets before classifying actual app bundles.
    // Read bundle metadata, both Brew prefixes and Apple concurrently.
    // Bounded optional verification leaves room inside the 600 s scan.
    let mut apple_inventory=i.clone();apple_inventory.sources.clear();
    let (brew,(),apps)=tokio::join!(homebrew::collect(i),apple::collect_updates(&mut apple_inventory),macos_apps::scan());
    i.sources.extend(apple_inventory.sources);
    for a in apple_inventory.available{if i.available.len()<MAX_PACKAGES{i.available.push(a)}}
    macos_apps::finish(i,&brew,store_enabled,apps).await;
    // MAU is an optional catalogue, not a prerequisite for sending fresh
    // bundle versions. Commit its evidence only as a consistent whole.
    let mut office=i.clone();
    if timeout(Duration::from_secs(150),mau::collect(&mut office)).await.is_ok(){
        *i=office;
    }else{
        status(i,mau::INSTALLED,"unavailable","Microsoft AutoUpdate verification exceeded its time budget");
        status(i,mau::CATALOG,"unavailable","Microsoft AutoUpdate catalogue exceeded its time budget");
    }
}
pub fn linux_openvpn_identifier(raw:&[u8])->Option<String>{
    let machine=raw.strip_suffix(b"\n").unwrap_or(raw);
    if machine.len()!=32||!machine.iter().all(u8::is_ascii_hexdigit)||machine.iter().any(u8::is_ascii_uppercase){return None}
    let mut h=Sha256::new();h.update(b"OpenVPN 3");h.update(machine);h.update(b"Linux");Some(crate::release::hex(&h.finalize()))
}
async fn device_identifier(platform:Platform)->(Option<String>,Option<String>){
    match platform{
        Platform::Linux=>{
            let value=std::fs::read("/etc/machine-id").ok().and_then(|v|linux_openvpn_identifier(&v));
            let kind=value.as_ref().map(|_|"openvpn3_machine_hash".into());(value,kind)
        },
        Platform::Macos=>{
            let value=run("/usr/sbin/ioreg",&["-rd1","-c","IOPlatformExpertDevice"],5).await.ok().filter(|(rc,_)|*rc==0).and_then(|(_,output)|output.lines().find(|line|line.contains("\"IOPlatformUUID\"")).and_then(|line|line.split_once('=')).map(|(_,value)|value.trim().trim_matches('"').to_owned())).and_then(|value|uuid::Uuid::parse_str(&value).ok()).filter(|value|!value.is_nil()).map(|value|value.to_string());
            let kind=value.as_ref().map(|_|"platform_uuid".into());(value,kind)
        }
    }
}
pub async fn identity()->Inventory{
    let platform=if cfg!(target_os="macos"){Platform::Macos}else{Platform::Linux};
    // Prefer the actual displayed ComputerName on macOS, where the network
    // hostname can differ. Ignore failed command output, and fall back.
    let mut hostname=None;
    if platform==Platform::Macos{
        hostname=run("/usr/sbin/scutil",&["--get","ComputerName"],5).await.ok().filter(|(rc,_)|*rc==0).map(|(_,s)|s.trim().to_owned()).filter(|s|valid_text(s,253));
    }
    if hostname.is_none(){if let Some(p)=find(&["/bin/hostname","/usr/bin/hostname"]){
        hostname=run(&p,&[],5).await.ok().filter(|(rc,_)|*rc==0).map(|(_,s)|s.trim().to_owned()).filter(|s|valid_text(s,253));
    }}
    let hostname=hostname.unwrap_or_else(||"unknown".into());
    let os_version=if platform==Platform::Macos{run("/usr/bin/sw_vers",&["-productVersion"],5).await.ok().filter(|(rc,_)|*rc==0).map(|(_,s)|s.trim().to_string()).filter(|s|valid_text(s,200)).unwrap_or_else(||"unknown".into())}else{let t=std::fs::read_to_string("/etc/os-release").unwrap_or_default();let s=os_release(&t,"PRETTY_NAME");if s.is_empty(){"Linux".into()}else{s}};
    let release=std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let distro_id=(platform==Platform::Linux).then(||os_release(&release,"ID")).filter(|v|!v.is_empty());
    let distro_version=(platform==Platform::Linux).then(||os_release(&release,"VERSION_ID")).filter(|v|!v.is_empty());
    let (hardware_uuid,hardware_uuid_kind)=device_identifier(platform).await;
    Inventory{protocol:PROTOCOL,agent_version:AGENT_VERSION.into(),platform,hostname,os_version,arch:std::env::consts::ARCH.into(),hardware_uuid,hardware_uuid_kind,packages:vec![],available:vec![],sources:vec![],reboot_required:None,macos_major_policy:None,mac_apps:vec![],distro_id,distro_version,native_apt:false,native_snap:false,native_rpm:false,agent_release_key:crate::release::pinned_key().ok(),apt_evidence:vec![],rpm_advisories:vec![],rpm_advisory_at:None,rpm_candidate_origins:vec![],rpm_candidate_evidence:vec![]}
}
/// Only for an approved Mac with no previous inventory. The agent immediately
/// follows this with a full scan; no patch candidate is claimed here.
pub async fn macos_initial()->Inventory{
    let mut i=identity().await;
    if i.platform==Platform::Macos{
        apple::collect_installed(&mut i).await;
        status(&mut i,"app_bundle","unavailable","Initial inventory; full application scan pending");
        status(&mut i,"apple_updates","unavailable","Initial inventory; Apple catalogue scan pending");
    }
    i
}
pub async fn collect()->Inventory{collect_with_store(true).await}
pub async fn collect_with_store(store_enabled:bool)->Inventory{
    let mut i=identity().await;
    match i.platform{Platform::Linux=>linux(&mut i).await,Platform::Macos=>macos(&mut i,store_enabled).await};
    let mut seen=BTreeSet::new();i.packages.retain(|p|seen.insert((p.source.clone(),p.name.clone(),p.version.clone(),p.cask_identity.clone())));i.packages.sort_by(|a,b|(&a.source,&a.name,&a.version).cmp(&(&b.source,&b.name,&b.version)));let mut seen=BTreeSet::new();i.available.retain(|p|seen.insert((p.source.clone(),p.name.clone(),p.target.clone(),p.cask_pin.clone())));
    if i.packages.len()>=MAX_PACKAGES||i.available.len()>=MAX_PACKAGES{status(&mut i,"inventory_limit","unavailable","Inventory reached record limit; list may be incomplete")}
    device_observations::collect(&mut i).await;
    i
}
#[cfg(test)]mod tests{use super::*;#[test]fn apt_parse(){assert_eq!(dpkg_rows("git:amd64\t2.0\tinstalled\tgit\t2.0\nfoo:amd64\t1.0\tconfig-files\tfoo\t1.0"),vec![("git:amd64","2.0","git","2.0")]);}#[test]fn alpine(){assert_eq!(apk_rows("P:foo-bar\nV:1.0-r0\nA:x86_64\n\n"),vec![("foo-bar".into(),"1.0-r0".into())]);}#[test]fn parse_release(){assert_eq!(os_release("ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"","PRETTY_NAME"),"Ubuntu 24.04 LTS");}#[test]fn openvpn_machine_id(){let id=b"0123456789abcdef0123456789abcdef";let expected="ea8e1d91a828af98191e7402f1dff3c50ff36ba746f2a208dca68665940b013e";assert_eq!(linux_openvpn_identifier(id).as_deref(),Some(expected));assert_eq!(linux_openvpn_identifier(&[id.as_slice(),b"\n"].concat()).as_deref(),Some(expected));assert!(linux_openvpn_identifier(b"").is_none());assert!(linux_openvpn_identifier(b"0123456789ABCDEF0123456789ABCDEF").is_none());assert!(linux_openvpn_identifier(&[id.as_slice(),b"\n\n"].concat()).is_none());}}

#[cfg(test)]mod snap_tests{use super::*;#[test]fn real_list_columns(){
    let t="Name                 Version               Rev   Channel          Publisher    Notes\ncore22               20261106              3177  latest/stable    canonical    base\nfirmware-updater     0+git.021a495         293   latest/stable    canonical    -\n";
    assert_eq!(snap_rows(t,true).unwrap(),vec![("core22".into(),"20261106@rev3177".into()),("firmware-updater".into(),"0+git.021a495@rev293".into())]);
    assert!(snap_rows("All snaps up to date.",true).unwrap().is_empty());assert!(snap_rows("connection refused",true).is_none());
}}

#[cfg(test)]mod linux_sources_tests{use super::*;
    #[test]fn exact_rpm_inventory(){let r=rpm_rows("demo.x86_64\t(none):1.0-1.fc43\nlib.noarch\t2:3-4\n").unwrap();assert_eq!(r,vec![("demo.x86_64".into(),"0:1.0-1.fc43".into()),("lib.noarch".into(),"2:3-4".into())]);assert!(rpm_rows("oops").is_none());}
    #[test]fn exact_flatpak_inventory(){let hash="a".repeat(64);let rows=flatpak_rows(&format!("app/org.example.App/x86_64/stable\t{hash}\tflathub\n")).unwrap();assert_eq!(rows[0].1,hash);assert!(flatpak_rows("org.example.App\t123abc\tflathub").is_none());}
}

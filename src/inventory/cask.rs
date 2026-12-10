//! App-only Cask adapter. Eligibility comes from exact local receipts and recipes, not product names.
use serde::{Deserialize,Serialize};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,path::{Path,PathBuf},time::Duration,process::Stdio};
use tokio::{process::Command,time::timeout};
use super::homebrew::{Snapshot,Scope,CASK};
use crate::{Package,patch::{self,PatchSource,Update}};

pub const APP:&str="homebrew_cask_app";
#[derive(Debug,Clone,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin{
    pub sha256:String,pub recipe_sha256:String,pub bundle_id:String,pub team_id:String,
}
pub fn valid_pin(p:&Pin)->bool{
    patch::flatpak_commit(&p.sha256)&&patch::flatpak_commit(&p.recipe_sha256)
        &&!p.bundle_id.is_empty()&&p.bundle_id.len()<=200&&p.bundle_id.contains('.')
        &&p.bundle_id.bytes().all(|b|b.is_ascii_alphanumeric()||b".-".contains(&b))
        &&p.team_id.len()==10&&p.team_id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())
}
pub fn legacy_app_name(name:&str)->Option<&'static str>{
    let (arch,full)=name.split_once(':')?;
    if !matches!(arch,"aarch64"|"x86_64"){return None}
    Some(match full.strip_prefix("homebrew/cask/")?{
        "krita"=>"Krita.app","joplin"=>"Joplin.app","freecad"=>"FreeCAD.app","kdenlive"=>"kdenlive.app",_=>return None
    })
}
pub fn valid_name(name:&str)->bool{
    let Some((arch,full))=name.split_once(':')else{return false};
    matches!(arch,"aarch64"|"x86_64")&&full.strip_prefix("homebrew/cask/").is_some_and(|n|
        !n.is_empty()&&n.len()<=120&&n.as_bytes()[0].is_ascii_alphanumeric()&&n.bytes().all(|b|b.is_ascii_alphanumeric()||b"@._+-".contains(&b)))
}
pub fn native_name(name:&str)->bool{valid_name(name)&&name.split_once(':').is_some_and(|(a,_)|a==std::env::consts::ARCH)}
fn parts(v:&str)->Option<Vec<u32>>{
    if v.len()>40{return None}
    let a=v.split('.').map(|s|if !s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit())&&(s.len()==1||!s.starts_with('0')){s.parse::<u32>().ok()}else{None}).collect::<Option<Vec<_>>>()?;
    (a.len()>=2&&a.len()<=5).then_some(a)
}
pub fn version(v:&str)->bool{parts(v).is_some()}
pub fn upgrade(name:&str,old:&str,new:&str)->bool{valid_name(name)&&parts(old).zip(parts(new)).is_some_and(|(a,b)|{
    let n=a.len().max(b.len());let mut a=a;let mut b=b;a.resize(n,0);b.resize(n,0);b>a
})}
fn empty(v:&Value)->bool{v.is_null()||v.as_object().is_some_and(|m|m.is_empty())||v.as_array().is_some_and(|a|a.is_empty())}
fn harmless_zap(v:&Value)->bool{
    let Some(a)=v.as_array()else{return false};
    !a.is_empty()&&a.iter().all(|x|x.as_object().is_some_and(|m|m.len()==1&&m.get("trash").is_some_and(|t|t.as_str().is_some_and(|s|crate::valid_text(s,4096))
        ||t.as_array().is_some_and(|a|a.iter().all(|x|x.as_str().is_some_and(|s|crate::valid_text(s,4096)))))))
}
// Cask native upgrade uninstalls the old artifact then installs the new one.
// Only one ordinary app move is allowed. Zap is declarative and isn't invoked
// by upgrade; all pkg, binary, uninstall, script/flight block etc. are rejected.
fn artifacts(v:&Value,app:&str)->bool{
    let Some(a)=v.as_array()else{return false};let mut apps=0;let mut zaps=0;
    for r in a{
        let Some(m)=r.as_object()else{return false};
        if let Some(x)=m.get("app"){
            if m.keys().any(|k|!matches!(k.as_str(),"app"|"target")){return false}
            let Some(args)=x.as_array()else{return false};
            if !matches!(args.len(),1|2)||!args[0].as_str().is_some_and(|s|s.eq_ignore_ascii_case(app)){return false}
            if args.len()==2&&!args[1].as_object().is_some_and(|m|m.len()==1&&m.get("target").and_then(Value::as_str)==Some(app)){return false}
            if args.len()==1&&args[0].as_str()!=Some(app)&&!m.get("target").is_some_and(|t|t.as_str()==Some(format!("/Applications/{app}").as_str())||t.as_str()==Some(app)){return false}
            if m.get("target").is_some_and(|t|t.as_str()!=Some(format!("/Applications/{app}").as_str())&&t.as_str()!=Some(app)){return false}
            apps+=1;
        }else if m.len()==1&&m.get("zap").is_some_and(harmless_zap){zaps+=1}
        else{return false}
    }
    apps==1&&zaps<=1
}
// Derive the app path from the actual declarative recipe, not a token-to-path
// mapping. Only a single plain .app in /Applications is accepted.
fn artifact_app(v:&Value)->Option<String>{
    let rows=v.as_array()?;
    let mut apps=rows.iter().filter(|r|r.get("app").is_some());
    let row=apps.next()?;if apps.next().is_some(){return None}
    let args=row["app"].as_array()?;
    let source=args.first()?.as_str()?;
    let app=row.get("target").and_then(Value::as_str).map(|p|p.strip_prefix("/Applications/").unwrap_or(p))
        .or_else(||args.get(1).and_then(|a|a.get("target")).and_then(Value::as_str)).unwrap_or(source);
    if app.len()>200||!crate::valid_text(app,200)||app.starts_with('.')||app.starts_with('-')||app.contains('/')||app.contains('\\')||!app.ends_with(".app")||app.len()<=4{return None}
    artifacts(v,app).then(||app.to_owned())
}
fn identity(row:&Value,name:&str)->bool{
    let token=name.rsplit('/').next().unwrap_or("");
    valid_name(name)&&row["tap"]=="homebrew/cask"&&row["token"]==token
        &&row["full_token"].as_str().is_none_or(|s|s==token||s==format!("homebrew/cask/{token}"))
}
pub fn recipe(row:&Value,name:&str,target:&str)->Option<(String,String)>{
    let app=artifact_app(&row["artifacts"])?;
    if !identity(row,name)||!version(target)||row["version"]!=target||row["deprecated"]!=false||row["disabled"]!=false
        ||row["auto_updates"].as_bool()==Some(true)||!(row["auto_updates"].is_null()||row["auto_updates"]==false)
        ||row["pinned"].as_bool()==Some(true)||!empty(&row["container"])||!empty(&row["conflicts_with"])
        ||!empty(&row["url_specs"])||!(row["caveats"].is_null()||row["caveats"]=="")
        ||!row["depends_on"].as_object().is_some_and(|m|m.keys().all(|k|matches!(k.as_str(),"macos"|"arch")))
        ||!artifacts(&row["artifacts"],&app){return None}
    let url=url::Url::parse(row["url"].as_str()?).ok()?;
    if url.scheme()!="https"||url.host().is_none()||!url.username().is_empty()||url.password().is_some()||url.fragment().is_some(){return None}
    let hash=row["sha256"].as_str()?.to_owned();if !patch::flatpak_commit(&hash){return None}
    // Exclude mutable installed/outdated/download statistics. Unknown artifact
    // types above fail closed; digest captures all install-relevant API fields.
    let keys=["token","full_token","tap","version","sha256","url","url_specs","artifacts","depends_on","conflicts_with","container","auto_updates","deprecated","disabled","caveats","ruby_source_checksum","variations"];
    let selected:BTreeMap<_,_>=keys.into_iter().map(|k|(k,&row[k])).collect();
    let bytes=serde_json::to_vec(&selected).ok()?;
    Some((hash,format!("{:x}",Sha256::digest(bytes))))
}
fn old_tab(tab:&Value,definition:&Value,name:&str,installed:&str)->bool{
    let Some(app)=artifact_app(&tab["uninstall_artifacts"])else{return false};
    if !valid_name(name){return false}
    tab["source"]["tap"]=="homebrew/cask"&&tab["source"]["version"]==installed
        &&(tab["loaded_from_api"]==true||tab["loaded_from_internal_api"]==true)
        &&tab["installed_on_request"]==true&&tab["uninstall_flight_blocks"]==false
        &&tab.get("runtime_dependencies").is_some_and(empty)
        &&tab.get("uninstall_artifacts").is_some_and(|x|artifacts(x,&app))
        &&definition.as_object().is_some_and(|_|definition["token"].as_str().is_none_or(|s|s==name.rsplit('/').next().unwrap_or(""))
            &&definition["tap"].as_str().is_none_or(|s|s=="homebrew/cask")
            &&definition["version"].as_str().is_none_or(|s|s==installed)
            &&definition.get("artifacts").is_none_or(|a|artifact_app(a).as_deref()==Some(app.as_str()))
            &&definition["uninstall_flight_blocks"].as_bool()!=Some(true))
}
fn regular(p:&Path)->bool{std::fs::symlink_metadata(p).is_ok_and(|m|m.is_file()&&!m.file_type().is_symlink())}
fn directory(p:&Path)->bool{std::fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&!m.file_type().is_symlink())}
fn read_json(p:&Path)->Option<Value>{
    if !regular(p)||std::fs::metadata(p).ok()?.len()>2*1024*1024{return None}
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}
fn receipt(prefix:&Path,name:&str,installed:&str)->Option<String>{
    if !native_name(name)||!version(installed){return None}
    let token=name.rsplit('/').next()?;
    let root=prefix.join("Caskroom").join(token).join(".metadata");
    if !directory(&prefix.join("Caskroom"))||!directory(&prefix.join("Caskroom").join(token))||!directory(&root){return None}
    let tab=read_json(&root.join("INSTALL_RECEIPT.json"))?;
    let config=read_json(&root.join("config.json"))?;
    if !config.as_object().is_some_and(|m|m.keys().all(|k|matches!(k.as_str(),"default"|"env"|"explicit"))){return None}
    for k in ["default","env","explicit"]{
        if let Some(v)=config.get(k){if !v.as_object().is_some_and(|m|m.get("appdir").is_none_or(|p|p=="/Applications")){return None}}
    }
    let version_dir=root.join(installed);if !directory(&version_dir){return None}
    let mut entries=std::fs::read_dir(version_dir).ok()?;
    let timestamp=entries.next()?.ok()?.path();if entries.next().is_some()||!directory(&timestamp){return None}
    let casks=timestamp.join("Casks");if !directory(&casks){return None}
    let mut rows=std::fs::read_dir(&casks).ok()?;
    let path=rows.next()?.ok()?.path();
    if rows.next().is_some()||path!=casks.join(format!("{token}.json")){return None}
    let def=read_json(&path)?;
    if !old_tab(&tab,&def,name,installed){return None}
    artifact_app(&tab["uninstall_artifacts"])
}
#[derive(Debug,Clone,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence{pub bundle_id:String,pub team_id:String}
pub fn valid_evidence(e:&Evidence)->bool{
    !e.bundle_id.is_empty()&&e.bundle_id.len()<=200&&e.bundle_id.contains('.')
        &&e.bundle_id.bytes().all(|b|b.is_ascii_alphanumeric()||b".-".contains(&b))
        &&e.team_id.len()==10&&e.team_id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())
}
async fn output(exe:&str,args:&[&str],secs:u64)->Option<std::process::Output>{
    let o=timeout(Duration::from_secs(secs),Command::new(exe).args(args).env_clear().env("PATH","/usr/bin:/bin:/usr/sbin:/sbin").env("LC_ALL","C")
        .stdin(Stdio::null()).kill_on_drop(true).output()).await.ok()?.ok()?;
    (o.status.success()&&o.stdout.len()<=4*1024*1024&&o.stderr.len()<=4*1024*1024).then_some(o)
}
async fn text(exe:&str,args:&[&str])->Option<String>{Some(String::from_utf8(output(exe,args,8).await?.stdout).ok()?.trim().to_owned())}
fn signing_fields(s:&str)->Option<Evidence>{
    let mut id=None;let mut team=None;
    for l in s.lines(){if let Some(v)=l.strip_prefix("Identifier="){if id.replace(v).is_some(){return None}}if let Some(v)=l.strip_prefix("TeamIdentifier="){if team.replace(v).is_some(){return None}}}
    let e=Evidence{bundle_id:id?.into(),team_id:team?.into()};
    valid_evidence(&e).then_some(e)
}
fn local_app(name:&str,installed:&str)->Option<String>{
    let scope=super::homebrew::native_scope()?;
    receipt(Path::new(scope.prefix()),name,installed)
}
pub async fn app_evidence(name:&str,installed:&str,verify:bool)->Option<Evidence>{
    if !cfg!(target_os="macos")||!native_name(name)||!version(installed){return None}
    let path=PathBuf::from("/Applications").join(local_app(name,installed)?);
    if !directory(&path)||path.canonicalize().ok()?!=path{return None}
    let app=path.to_str()?;let contents=path.join("Contents");if !directory(&contents){return None}
    let plist=contents.join("Info.plist");if !regular(&plist){return None}let plist=plist.to_str()?;
    let v=text("/usr/bin/plutil",&["-extract","CFBundleShortVersionString","raw","-o","-",plist]).await?;
    if v!=installed{return None}
    let id=text("/usr/bin/plutil",&["-extract","CFBundleIdentifier","raw","-o","-",plist]).await?;
    let o=output("/usr/bin/codesign",&["-d","--verbose=4",app],8).await?;
    let signer=signing_fields(&String::from_utf8(o.stderr).ok()?)?;
    if signer.bundle_id!=id{return None}
    if verify{
        let requirement="anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists";
        output("/usr/bin/codesign",&["--verify","--deep","--strict","-R",requirement,app],60).await?;
    }
    Some(signer)
}
pub async fn writable(name:&str,installed:&str)->bool{
    let Some(app)=local_app(name,installed)else{return false};let path=PathBuf::from("/Applications").join(app);
    let Some(uid)=text("/usr/bin/id",&["-u"]).await.and_then(|s|s.parse::<u32>().ok())else{return false};
    #[cfg(unix)]{use std::os::unix::fs::MetadataExt;if uid==0||!std::fs::metadata(&path).is_ok_and(|m|m.uid()==uid){return false}}
    output("/bin/test",&["-w","/Applications"],5).await.is_some()&&output("/bin/test",&["-w",path.to_str().unwrap_or("")],5).await.is_some()
}
pub(super) async fn enrich(scope:Scope,raw:&Value,s:&mut Snapshot){
    if scope.arch!=std::env::consts::ARCH{return}
    let Some(rows)=raw["casks"].as_array()else{return};
    for row in rows{
        let Some(token)=row["token"].as_str()else{continue};
        let name=format!("{}:homebrew/cask/{token}",scope.arch);
        if !native_name(&name)||!identity(row,&name){continue}
        let Some(installed)=row["installed"].as_str().filter(|v|version(v))else{continue};
        let Some(app)=receipt(Path::new(scope.prefix()),&name,installed)else{continue};
        let Some(e)=app_evidence(&name,installed,false).await else{continue};
        s.packages.push(Package{source:APP.into(),name:name.clone(),version:installed.into(),source_package:None,source_version:None,cask_identity:Some(e.clone())});
        s.cask_evidence.insert(name.clone(),e.clone());
        let Some(a)=s.available.iter_mut().find(|a|a.source==CASK&&a.name==name)else{continue};
        if !upgrade(&name,installed,&a.target)||artifact_app(&row["artifacts"]).as_deref()!=Some(app.as_str())||!writable(&name,installed).await{continue}
        let Some((sha256,recipe_sha256))=recipe(row,&name,&a.target)else{continue};
        let pin=Pin{sha256,recipe_sha256,bundle_id:e.bundle_id,team_id:e.team_id};
        if !valid_pin(&pin){continue}
        a.source=APP.into();a.cask_pin=Some(pin.clone());
        s.safe.push(Update{source:PatchSource::HomebrewCask,name:name.clone(),installed:installed.into(),target:a.target.clone(),rpm_pin:None,cask_pin:Some(pin)});
    }
    s.cask_native_ok=s.updates_ok;
    s.packages.sort_by(|a,b|(&a.source,&a.name,&a.version).cmp(&(&b.source,&b.name,&b.version)));
}
pub fn signer_matches(e:&Evidence,p:&Pin)->bool{e.bundle_id==p.bundle_id&&e.team_id==p.team_id}
pub fn exact_after(before:&Snapshot,after:&Snapshot,u:&Update)->bool{
    let others=|s:&Snapshot|s.packages.iter().filter(|p|p.name!=u.name||!matches!(p.source.as_str(),CASK|APP))
        .map(|p|(p.source.clone(),p.name.clone(),p.version.clone(),p.cask_identity.clone())).collect::<Vec<_>>();
    let exact=|s:&Snapshot,source:&str|s.packages.iter().filter(|p|p.name==u.name&&p.source==source).map(|p|p.version.clone()).collect::<Vec<_>>()==vec![u.target.clone()];
    others(before)==others(after)&&exact(after,CASK)&&exact(after,APP)
        &&u.cask_pin.as_ref().zip(after.cask_evidence.get(&u.name)).is_some_and(|(p,e)|signer_matches(e,p))
}
// NSWorkspace sees the GUI session including translocated app bundles; ps
// catches helpers and paths in other sessions. Either unknown => no upgrade.
fn processes_match(ps:&str,app:&str)->bool{
    let app=app.to_ascii_lowercase();
    ps.lines().any(|l|{let l=l.trim().to_ascii_lowercase();l.contains(&format!("/{app}/"))||l.ends_with(&format!("/{app}"))||l==app||l==app.trim_end_matches(".app")})
}
const WORKSPACE:&str=r#"ObjC.import('AppKit');var a=$.NSWorkspace.sharedWorkspace.runningApplications;var r=[];for(var i=0;i<a.count;i++){var p=a.objectAtIndex(i);var id='',path='';try{id=ObjC.unwrap(p.bundleIdentifier)||''}catch(e){};try{path=ObjC.unwrap(p.bundleURL.path)||''}catch(e){};r.push([id,path]);}JSON.stringify(r)"#;
pub async fn idle(name:&str,installed:&str,pin:&Pin)->bool{
    let Some(app)=local_app(name,installed)else{return false};
    bundle_idle(&app,&pin.bundle_id).await
}
pub(super) async fn bundle_idle(app:&str,bundle:&str)->bool{
    let Some(ps)=text("/bin/ps",&["-ww","-axo","comm="]).await else{return false};
    if ps.is_empty()||processes_match(&ps,app){return false}
    let Some(t)=text("/usr/bin/osascript",&["-l","JavaScript","-e",WORKSPACE]).await else{return false};
    let Ok(rows)=serde_json::from_str::<Vec<[String;2]>>(&t)else{return false};
    !rows.is_empty()&&!rows.iter().any(|r|r[0].eq_ignore_ascii_case(bundle)||processes_match(&r[1],app))
}
pub fn verify_archive(path:&Path,expected:&str)->bool{
    use std::io::Read;
    if !patch::flatpak_commit(expected)||!path.is_absolute(){return false}
    let Ok(mut file)=std::fs::File::open(path)else{return false};
    let Ok(m)=file.metadata()else{return false};
    if !m.is_file()||m.len()==0||m.len()>4*1024*1024*1024{return false}
    let mut hash=Sha256::new();let mut buf=vec![0;1024*1024];let mut total=0u64;
    loop{let Ok(n)=file.read(&mut buf)else{return false};if n==0{break}total+=n as u64;if total>m.len(){return false}hash.update(&buf[..n]);}
    total==m.len()&&format!("{:x}",hash.finalize())==expected
}
#[cfg(test)]mod tests{
    use super::*;use serde_json::json;
    fn name()->String{format!("{}:homebrew/cask/joplin",std::env::consts::ARCH)}
    fn row()->Value{json!({"token":"joplin","full_token":"joplin","tap":"homebrew/cask","version":"3.4.5","sha256":"a".repeat(64),"url":"https://example.org/Joplin.dmg","url_specs":{},"artifacts":[{"app":["Joplin.app"],"target":"/Applications/Joplin.app"},{"zap":[{"trash":["~/Library/Application Support/Joplin"]}]}],"depends_on":{"macos":{">=":["12"]}},"conflicts_with":null,"container":null,"auto_updates":false,"deprecated":false,"disabled":false,"caveats":null})}
    #[test]fn only_app_recipe(){
        let mut r=row();let pin=recipe(&r,&name(),"3.4.5").unwrap();
        r["url"]=json!("https://example.org/other.dmg");assert_ne!(recipe(&r,&name(),"3.4.5").unwrap(),pin);
        for (k,v) in [("auto_updates",json!(true)),("sha256",json!("no_check")),("depends_on",json!({"formula":["openssl"]})),("url_specs",json!({"cookies":{}})),("artifacts",json!([{"pkg":["Joplin.pkg"]}])),("artifacts",json!([{"app":["Joplin.app"]},{"uninstall":[{"quit":"com.example"}]}])),("artifacts",json!([{"app":["Joplin.app"],"target":"/tmp/Joplin.app"}])),("artifacts",json!([{"app":["Joplin.app"]},{"postflight":null}])),("tap",json!("other/tap"))]{let mut r=row();r[k]=v;assert!(recipe(&r,&name(),"3.4.5").is_none(),"{k} {r}")}
        assert!(upgrade(&name(),"3.4.9","3.4.10"));assert!(!upgrade(&name(),"3.4.10","3.4.9"));assert!(!upgrade(&name(),"3.4","3.4.0"));assert!(!version("latest"));assert!(!version("3,12"));
    }
    #[test]fn arbitrary_official_app_only_recipe(){
        let mut r=row();r["token"]=json!("new-vendor-app");r["full_token"]=json!("new-vendor-app");
        r["artifacts"]=json!([{"app":["New Vendor.app"],"target":"/Applications/New Vendor.app"}]);
        let name=format!("{}:homebrew/cask/new-vendor-app",std::env::consts::ARCH);
        assert!(legacy_app_name(&name).is_none());assert!(recipe(&r,&name,"3.4.5").is_some());
        for v in [json!([{"app":["../Escape.app"]}]),json!([{"app":["/Applications/Escape.app"]}]),json!([{"app":["New Vendor.app"]},{"app":["Extra.app"]}]),json!([{"app":["New Vendor.app"],"target":"/tmp/New Vendor.app"}]),json!([{"app":["New Vendor.app"]},{"postflight":null}])]{let mut bad=r.clone();bad["artifacts"]=v;assert!(recipe(&bad,&name,"3.4.5").is_none());}
        assert!(!valid_name("aarch64:homebrew/cask/--force"));
        assert!(!valid_name("aarch64:homebrew/cask/../new-vendor-app"));
        assert!(!valid_name("aarch64:third/party/new-vendor-app"));
    }
    #[test]fn installed_receipt_and_signature(){
        let mut tab=json!({"source":{"tap":"homebrew/cask","version":"3.4.5"},"installed_on_request":true,"loaded_from_api":true,"uninstall_flight_blocks":false,"uninstall_artifacts":[{"app":["Joplin.app"],"target":"/Applications/Joplin.app"}],"runtime_dependencies":[]});
        assert!(old_tab(&tab,&row(),&name(),"3.4.5"));tab["uninstall_flight_blocks"]=json!(true);assert!(!old_tab(&tab,&row(),&name(),"3.4.5"));
        assert!(signing_fields("Identifier=net.cozic.joplin-desktop\nTeamIdentifier=AB12345678").is_some());
        assert!(signing_fields("Identifier=net.cozic.joplin-desktop\nTeamIdentifier=not set").is_none());
        assert!(processes_match("/Applications/Joplin.app/Contents/MacOS/Joplin\n/usr/bin/ps","Joplin.app"));
        assert!(processes_match("/private/var/AppTranslocation/x/d/Joplin.app/Contents/MacOS/Joplin","Joplin.app"));
        assert!(!processes_match("/usr/bin/ps\n/Applications/Other.app/Contents/MacOS/other","Joplin.app"));
        let f=tempfile::NamedTempFile::new().unwrap();std::fs::write(f.path(),b"abc").unwrap();assert!(verify_archive(f.path(),&format!("{:x}",Sha256::digest(b"abc"))));assert!(!verify_archive(f.path(),&"a".repeat(64)));
    }
    #[cfg(target_os="macos")]
    #[tokio::test]async fn native_process_path(){
        let dir=tempfile::tempdir().unwrap();let executable=dir.path().join("Joplin.app/Contents/MacOS/Joplin");std::fs::create_dir_all(executable.parent().unwrap()).unwrap();std::fs::copy("/bin/sleep",&executable).unwrap();
        let mut child=Command::new(&executable).arg("30").kill_on_drop(true).spawn().unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let ps=text("/bin/ps",&["-ww","-axo","comm="]).await.unwrap();assert!(processes_match(&ps,"Joplin.app"),"native process path not recognized");
        child.kill().await.unwrap();
    }
}

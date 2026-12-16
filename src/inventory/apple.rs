//! Exact Apple Software Update catalogue and independently observed versions.
//! In-major macOS and Safari updates remain ordinary candidates. Major macOS
//! offers are separate, exact, and require a current local compatibility choice.
use super::{add,candidate,run,status,Inventory};
use std::collections::{BTreeMap,BTreeSet};

pub fn version_parts(v:&str)->Option<Vec<u32>>{
    if v.len()>32{return None}
    let mut parts=v.split('.').map(|s| {
        if s.is_empty()||s.len()>5||!s.bytes().all(|c|c.is_ascii_digit())||(s.len()>1&&s.starts_with('0')){return None}
        s.parse::<u32>().ok()
    }).collect::<Option<Vec<_>>>()?;
    if !(2..=4).contains(&parts.len()){return None}
    while parts.len()<4{parts.push(0)}
    Some(parts)
}
pub fn build_valid(b:&str)->bool{
    let n=b.bytes().take_while(|c|c.is_ascii_digit()).count();
    (2..=3).contains(&n)&&b.len()>n+1&&b.len()<=16
        &&b.as_bytes()[n].is_ascii_uppercase()&&b.as_bytes()[n+1..].iter().all(u8::is_ascii_digit)
}
pub fn os_parts(v:&str)->Option<(&str,&str)>{
    let (version,build)=v.split_once('@')?;
    version_parts(version)?;build_valid(build).then_some((version,build))
}
pub fn installed_valid(name:&str,v:&str)->bool{
    match name{"macOS"=>os_parts(v).is_some(),"Safari"=>version_parts(v).is_some(),_=>false}
}
pub fn upgrade(name:&str,old:&str,new:&str)->bool{
    match name{
        "macOS"=>{let Some((o,_))=os_parts(old)else{return false};let Some((n,_))=os_parts(new)else{return false};
            let o=version_parts(o).unwrap();let n=version_parts(n).unwrap();o[0]==n[0]&&n>o},
        "Safari"=>match (version_parts(old),version_parts(new)){(Some(o),Some(n))=>n>o,_=>false},
        _=>false
    }
}
pub const MAJOR_REVIEW:&str="apple_major_review";
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MajorPreference{pub major:u32,pub keep_current:bool}
pub fn major(v:&str)->Option<u32>{Some(version_parts(os_parts(v)?.0)?[0])}
pub fn major_upgrade(name:&str,old:&str,new:&str)->bool{
    name=="macOS"&&matches!((major(old),major(new)),(Some(o),Some(n)) if o>0&&n>o)
}
pub fn current_major(i:&Inventory)->Option<u32>{
    if i.platform!=crate::Platform::Macos||!i.sources.iter().any(|s|s.source=="apple"&&s.state=="ok"){return None}
    let mut rows=i.packages.iter().filter(|p|p.source=="apple"&&p.name=="macOS");
    let row=rows.next()?;if rows.next().is_some(){return None}
    let major=major(&row.version)?;
    (major>0&&version_parts(&i.os_version).is_some_and(|parts|parts[0]==major)).then_some(major)
}
pub fn valid_preference(i:&Inventory)->bool{
    i.macos_major_policy.as_ref().is_none_or(|p|crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,9))&&current_major(i)==Some(p.major))
}
pub fn allows_major(i:&Inventory)->bool{
    valid_preference(i)&&i.macos_major_policy.as_ref().is_some_and(|p|!p.keep_current)
}
pub fn major_candidates(i:&Inventory)->Vec<crate::patch::Update>{
    use crate::patch::{self,PatchSource,Update};
    if !allows_major(i)||!patch::supported_source(i,PatchSource::Apple){return vec![]}
    let Some(old)=i.packages.iter().find(|p|p.source=="apple"&&p.name=="macOS").map(|p|p.version.as_str())else{return vec![]};
    let mut counts=BTreeMap::<&str,usize>::new();
    for a in i.available.iter().filter(|a|a.source==MAJOR_REVIEW&&a.name=="macOS"&&a.cask_pin.is_none()&&major_upgrade("macOS",old,&a.target)){
        *counts.entry(&a.target).or_default()+=1;
    }
    counts.into_iter().filter(|(_,n)|*n==1).map(|(target,_)|Update{source:PatchSource::Apple,name:"macOS".into(),installed:old.into(),target:target.into(),rpm_pin:None,cask_pin:None}).collect()
}
pub fn has_major_offer(i:&Inventory)->bool{
    let Some(current)=current_major(i)else{return false};
    i.available.iter().any(|a|a.source==MAJOR_REVIEW&&a.name=="macOS"&&major(&a.target).is_some_and(|v|v>current))
}
pub async fn local_major()->Option<u32>{
    if !cfg!(target_os="macos"){return None}
    let installed=installed_versions().await;major(installed.get("macOS")?)
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Offer{pub label:String,pub title:String,pub version:String,pub restart:bool,pub action_known:bool}
fn safe_label(label:&str)->bool{
    crate::valid_text(label,240)&&!label.starts_with('-')&&label.chars().all(|c|c.is_ascii_alphanumeric()||" ._+-()".contains(c))
}
/// Apple's current list prints Label followed by a comma-separated Title /
/// Version / Size / Recommended / optional Action record. Never infer a
/// candidate from the label alone or silently accept a partial listing.
pub fn parse_list(raw:&str)->Option<Vec<Offer>>{
    if raw.len()>1024*1024{return None}
    let mut rows=Vec::new();let mut pending=None;let mut labels=BTreeSet::new();let mut none=false;
    for line in raw.lines(){
        let l=line.trim();
        if l=="No new software available."||l=="No new software available"{none=true;continue}
        if let Some(label)=l.strip_prefix("* Label: "){
            if pending.is_some()||!crate::valid_text(label,240)||label.starts_with('-')||!labels.insert(label.to_owned())||rows.len()>=256{return None}
            pending=Some(label.to_owned());continue
        }
        if l.starts_with("Title: "){
            let label=pending.take()?;
            let mut fields=BTreeMap::new();
            for entry in l.trim_end_matches(',').split(", "){
                let (k,v)=entry.split_once(": ")?;
                if !crate::valid_text(v.trim(),240)||fields.insert(k,v.trim()).is_some(){return None}
            }
            let title=fields.get("Title")?.to_string();let version=fields.get("Version")?.to_string();
            let action=fields.get("Action").copied();
            let action_known=matches!(action,None|Some("restart"))&&fields.keys().all(|k|matches!(*k,"Title"|"Version"|"Size"|"Recommended"|"Action"));
            rows.push(Offer{label,title,version,restart:action==Some("restart"),action_known});
            continue
        }
        if l.starts_with('*')||l.starts_with("Label:")||pending.is_some(){return None}
        // Ignore tool banners and known progress lines; an unexpected error
        // is not an authoritative empty catalogue.
        if l.is_empty()||matches!(l,"Software Update Tool"|"Finding available software"|"Software Update found the following new or updated software:"){continue}
        if l.contains("error")||l.contains("Error")||l.contains("failed")||l.contains("Failed"){return None}
        // New formats may be shown for review only after parser support.
        return None
    }
    if pending.is_some()||none&&!rows.is_empty()||!none&&rows.is_empty(){return None}
    Some(rows)
}
impl Offer{
    pub fn exact(&self)->Option<(&'static str,String)>{
        if !self.action_known||!safe_label(&self.label){return None}
        version_parts(&self.version)?;
        if self.title=="Safari"&&!self.restart&&self.label.starts_with("Safari")&&self.label.ends_with(&format!("-{}",self.version)){
            return Some(("Safari",self.version.clone()))
        }
        if !self.title.starts_with("macOS ")||!self.restart{return None}
        let (prefix,build)=self.label.rsplit_once('-')?;
        if prefix!=self.title||!self.title.ends_with(&format!(" {}",self.version))||!build_valid(build){return None}
        Some(("macOS",format!("{}@{}",self.version,build)))
    }
}
async fn installed_versions()->BTreeMap<&'static str,String>{
    let mut result=BTreeMap::new();
    if let (Ok((0,version)),Ok((0,build)))=(run("/usr/bin/sw_vers",&["-productVersion"],5).await,run("/usr/bin/sw_vers",&["-buildVersion"],5).await){
        let v=format!("{}@{}",version.trim(),build.trim());
        if installed_valid("macOS",&v){result.insert("macOS",v);}
    }
    // Read the system's Safari bundle, not user-supplied lookalike packages.
    // On recent releases /Applications/Safari.app may link to the sealed
    // cryptex. Do not execute anything inside the bundle.
    for path in ["/Applications/Safari.app/Contents/Info.plist","/System/Applications/Safari.app/Contents/Info.plist"]{
        #[cfg(unix)]{
            use std::os::unix::fs::MetadataExt;
            if !std::fs::metadata(path).is_ok_and(|m|m.is_file()&&m.uid()==0&&m.mode()&0o022==0){continue}
        }
        if let Ok((0,v))=run("/usr/bin/plutil",&["-extract","CFBundleShortVersionString","raw","-o","-",path],5).await{
            if installed_valid("Safari",v.trim()){result.insert("Safari",v.trim().to_owned());break}
        }
    }
    result
}
pub async fn catalogue()->Result<Vec<Offer>,String>{
    if !cfg!(target_os="macos"){return Err("Apple Software Update is macOS only".into())}
    match run("/usr/sbin/softwareupdate",&["--list"],180).await{
        Ok((0,t))=>parse_list(&t).ok_or("Unrecognized or incomplete Apple Software Update list".into()),
        _=>Err("Apple Software Update query failed".into())
    }
}
/// Select a unique exact native label for each update; reject ambiguous
/// alternative versions/labels rather than silently choose one.
pub fn select(plan:&crate::patch::Plan,offers:&[Offer],installed:&BTreeMap<&str,String>,allow_major:bool)->Option<Vec<String>>{
    use crate::patch::{valid_plan,PatchSource};
    if !valid_plan(plan)||(!allow_major&&crate::patch::is_major_plan(plan))||plan.updates.iter().any(|u|u.source!=PatchSource::Apple){return None}
    let mut labels=Vec::new();
    for u in &plan.updates{
        if installed.get(u.name.as_str())!=Some(&u.installed){return None}
        let matches=offers.iter().filter(|o|o.exact().is_some_and(|(n,v)|n==u.name&&v==u.target)).collect::<Vec<_>>();
        if matches.len()!=1||!safe_label(&matches[0].label){return None}
        labels.push(matches[0].label.clone());
    }
    Some(labels)
}
pub async fn resolve(plan:&crate::patch::Plan,allow_major:bool)->Result<Vec<String>,String>{
    let installed=installed_versions().await;
    let offers=catalogue().await?;
    select(plan,&offers,&installed,allow_major).ok_or("Apple installed state or exact offered version changed; no installation started".into())
}
pub async fn collect_installed(i:&mut Inventory){
    let installed=installed_versions().await;
    for (name,v) in &installed{add(i,"apple",name,v)}
    status(i,"apple",if installed.contains_key("macOS"){"ok"}else{"unavailable"},"Installed macOS version/build and system Safari version");
}
pub async fn collect_updates(i:&mut Inventory){
    let installed:BTreeMap<String,String>=i.packages.iter().filter(|p|p.source=="apple").map(|p|(p.name.clone(),p.version.clone())).collect();
    let offers=match catalogue().await{Ok(v)=>v,Err(_)=>{status(i,"apple_updates","unavailable","Apple Software Update list failed or format not recognized");return}};
    let mut exact=BTreeMap::<&str,Vec<String>>::new();let mut major_offers=BTreeMap::<String,Vec<Offer>>::new();
    for o in offers{
        // Catalogue rows must remain distinguishable from actionable exact
        // products. Never mark disappearance of a label as installation.
        if let Some((name,v))=o.exact(){
            if installed.get(name).is_some_and(|old|major_upgrade(name,old,&v)){
                major_offers.entry(v).or_default().push(o);
                continue
            }
            if installed.get(name).is_some_and(|old|upgrade(name,old,&v)){
                exact.entry(name).or_default().push(v);
                continue
            }
        }
        candidate(i,"apple_catalog",&o.label,&o.version);
    }
    for (v,offers) in major_offers{
        if offers.len()==1{candidate(i,MAJOR_REVIEW,"macOS",&v)}else{for o in offers{candidate(i,"apple_catalog",&o.label,&o.version)}}
    }
    for (name,vs) in exact{
        if vs.len()==1{candidate(i,"apple",name,&vs[0])}
        else{for v in vs{candidate(i,"apple_catalog",name,&v)}}
    }
    status(i,"apple_updates","ok","Apple catalogue; ordinary in-major macOS/Safari and separate exact major upgrade review");
    status(i,"apple_native","ok","Interactive native Software Update, no automatic restart option");
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::patch::{Plan,PatchSource,Update};
    const SAMPLE:&str="Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: Safari18.6SonomaAuto-18.6\n\tTitle: Safari, Version: 18.6, Size: 192000KiB, Recommended: YES,\n* Label: macOS Sonoma 14.7.7-23H723\n\tTitle: macOS Sonoma 14.7.7, Version: 14.7.7, Size: 1500000KiB, Recommended: YES, Action: restart,\n* Label: macOS Sequoia 15.6-24G84\n\tTitle: macOS Sequoia 15.6, Version: 15.6, Size: 10000000KiB, Recommended: YES, Action: restart,\n* Label: Command Line Tools for Xcode-16.2\n\tTitle: Command Line Tools for Xcode, Version: 16.2, Size: 800000KiB, Recommended: YES,\n";
    fn plan()->Plan{Plan{updates:vec![Update{source:PatchSource::Apple,name:"macOS".into(),installed:"14.7.2@23H311".into(),target:"14.7.7@23H723".into(),rpm_pin:None,cask_pin:None}]}}
    #[test]fn real_shapes(){
        let rows=parse_list(SAMPLE).unwrap();assert_eq!(rows.len(),4);
        assert_eq!(rows[0].exact(),Some(("Safari","18.6".into())));
        assert_eq!(rows[1].exact(),Some(("macOS","14.7.7@23H723".into())));
        assert!(rows[3].exact().is_none());assert!(!upgrade("macOS","14.7.2@23H311","15.6@24G84"));
        assert!(parse_list("Software Update Tool\nFinding available software\nNo new software available.").unwrap().is_empty());
        for v in [SAMPLE.replace("Version: 14.7.7, ",""),SAMPLE.replace("Safari18.6SonomaAuto-18.6","--all"),SAMPLE.replace("Command Line Tools for Xcode-16.2","Safari18.6SonomaAuto-18.6"),format!("{SAMPLE}Error: failed"),"Software Update Tool\n".into()]{assert!(parse_list(&v).is_none(),"{v}")}
        assert!(parse_list(&SAMPLE.replace("Action: restart","Action: shutdown")).unwrap()[1].exact().is_none());
    }
    #[test]fn major_requires_separate_plan_and_permission(){
        let mut p=plan();p.updates[0].target="15.6@24G84".into();
        let rows=parse_list(SAMPLE).unwrap();let installed=BTreeMap::from([("macOS","14.7.2@23H311".into())]);
        assert!(crate::patch::is_major_plan(&p));
        assert!(crate::patch::valid_plan(&p));
        assert!(select(&p,&rows,&installed,false).is_none());
        assert_eq!(select(&p,&rows,&installed,true),Some(vec!["macOS Sequoia 15.6-24G84".into()]));
        let mut duplicate=rows.clone();duplicate.push(rows[2].clone());assert!(select(&p,&duplicate,&installed,true).is_none());
        let mut mixed=p.clone();mixed.updates.push(Update{source:PatchSource::Apple,name:"Safari".into(),installed:"18.2".into(),target:"18.6".into(),rpm_pin:None,cask_pin:None});assert!(!crate::patch::valid_plan(&mixed));
        p.updates[0].target="15.6@24G85".into();assert!(select(&p,&rows,&installed,true).is_none());
        assert!(major_upgrade("macOS","15.7.2@24G311","26.2@25C100"));
        assert!(!major_upgrade("macOS","26.2@25C100","15.7.2@24G311"));
    }
    #[test]fn golden_gate_minor_offer(){
        let sample="Software Update Tool\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS Golden Gate 27.3-26C100\n\tTitle: macOS Golden Gate 27.3, Version: 27.3, Size: 1000000KiB, Recommended: YES, Action: restart,\n";
        let rows=parse_list(sample).unwrap();
        assert_eq!(rows[0].exact(),Some(("macOS","27.3@26C100".into())));
        assert!(upgrade("macOS","27.2.1@26B131","27.3@26C100"));
        assert!(!major_upgrade("macOS","27.2.1@26B131","27.3@26C100"));
    }
    #[test]fn compare_exact_label(){
        let rows=parse_list(SAMPLE).unwrap();let mut installed=BTreeMap::from([("macOS","14.7.2@23H311".into())]);
        assert_eq!(select(&plan(),&rows,&installed,false),Some(vec!["macOS Sonoma 14.7.7-23H723".into()]));
        let mut bad=rows.clone();bad.push(rows[1].clone());assert!(select(&plan(),&bad,&installed,false).is_none());
        installed.insert("macOS","14.7.3@23H417".into());assert!(select(&plan(),&rows,&installed,false).is_none());
        let mut p=plan();p.updates[0].target="14.7.7@23H724".into();assert!(select(&p,&rows,&installed,false).is_none());
    }
}

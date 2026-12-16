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
pub const CLT:&str="Command Line Tools for Xcode";
// Apple documents the CLTools_Executables receipt, e.g.
// 26.1.0.0.1.1760670222. Accept this known receipt format only; do not
// compare its timestamp or SDK version to the catalogue marketing version.
fn clt_version(v:&str)->Option<String>{
    let parts=version_parts(v)?;
    if parts[3]!=0{return None}
    Some(if parts[2]==0{format!("{}.{}",parts[0],parts[1])}else{format!("{}.{}.{}",parts[0],parts[1],parts[2])})
}
#[cfg(any(target_os="macos",test))]
fn clt_receipt(raw:&str)->Option<String>{
    let mut ids=raw.lines().filter_map(|l|l.strip_prefix("package-id: "));
    if ids.next()!=Some("com.apple.pkg.CLTools_Executables")||ids.next().is_some(){return None}
    let mut versions=raw.lines().filter_map(|l|l.strip_prefix("version: "));
    let v=versions.next()?;if versions.next().is_some(){return None}
    let parts=v.split('.').collect::<Vec<_>>();
    if parts.len()==6&&parts[3]=="0"&&parts[4]=="1"&&parts[5].len()==10&&parts[5].bytes().all(|c|c.is_ascii_digit()){
        return clt_version(&parts[..3].join("."))
    }
    clt_version(v)
}
pub fn installed_valid(name:&str,v:&str)->bool{
    match name{"macOS"=>os_parts(v).is_some(),"Safari"=>version_parts(v).is_some(),CLT=>clt_version(v).as_deref()==Some(v),_=>false}
}
pub fn upgrade(name:&str,old:&str,new:&str)->bool{
    match name{
        "macOS"=>{let Some((o,_))=os_parts(old)else{return false};let Some((n,_))=os_parts(new)else{return false};
            let o=version_parts(o).unwrap();let n=version_parts(n).unwrap();o[0]==n[0]&&n>o},
        "Safari"|CLT=>installed_valid(name,old)&&installed_valid(name,new)&&matches!((version_parts(old),version_parts(new)),(Some(o),Some(n)) if n>o),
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
    crate::valid_text(label,240)&&!label.starts_with('-')&&label.chars().all(|c|c.is_ascii_alphanumeric()||" ._+-()".contains(c)||c=='\u{a0}')
}
/// Apple uses U+00A0 in some product names. Normalize only this known
/// separator for comparisons; never rewrite the actual native install label.
fn comparison_text(s:&str)->String{s.replace('\u{a0}'," ")}
/// Display-only product attribution for unrecognized catalogue entries.
pub fn review_product(label:&str)->Option<&'static str>{
    let label=comparison_text(label);
    if label=="macOS"||label.starts_with("macOS "){Some("macOS")}
    else if label==CLT||label.starts_with(&format!("{CLT} "))||label.starts_with(&format!("{CLT}-")){Some(CLT)}
    else if label.strip_prefix("Safari").is_some_and(|s|s.is_empty()||s.starts_with(' ')||s.starts_with('-')||s.as_bytes().first().is_some_and(u8::is_ascii_digit)){Some("Safari")}
    else{None}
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
        let label=comparison_text(&self.label);
        let title=comparison_text(&self.title);
        if title=="Safari"&&!self.restart&&label.starts_with("Safari")&&label.ends_with(&format!("-{}",self.version)){
            return Some(("Safari",self.version.clone()))
        }
        // CLT is a separate Apple product, not an arbitrary catalogue label.
        // Match both known exact label shapes and the matching title/version.
        if !self.restart&&(title==CLT||title==format!("{CLT} {}",self.version)){
            let short=format!("{CLT}-{}",self.version);
            let long=format!("{CLT} {}-{}",self.version,self.version);
            if label==short||label==long{return Some((CLT,clt_version(&self.version)?))}
            return None
        }
        let (prefix,build)=label.rsplit_once('-')?;
        let suffix=format!(" {}",self.version);
        let product=prefix.strip_suffix(&suffix)?;
        // Apple sometimes uses a bare product Title (macOS) instead of
        // repeating the full Label prefix. Require an exact version suffix,
        // known macOS product, valid build, and a consistent title.
        // Absent Action is supported; an unrecognized action is still rejected.
        if !(product=="macOS"||product.starts_with("macOS "))||!build_valid(build){return None}
        if !(title==prefix||title==product||title=="macOS"){return None}
        Some(("macOS",format!("{}@{}",self.version,build)))
    }
}
async fn installed_versions()->BTreeMap<&'static str,String>{installed_with_clt_status().await.0}
async fn installed_with_clt_status()->(BTreeMap<&'static str,String>,&'static str){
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
    // A receipt without the installed executable can survive manual deletion.
    // Send only a bounded reason code, not the receipt contents or local paths.
    #[cfg(target_os="macos")]
    let clt_status={
        use std::os::unix::fs::MetadataExt;
        match std::fs::metadata("/Library/Developer/CommandLineTools/usr/bin/clang"){
            Ok(m) if m.is_file()&&m.uid()==0&&m.mode()&0o022==0=>{
                match run("/usr/sbin/pkgutil",&["--pkg-info","com.apple.pkg.CLTools_Executables"],5).await{
                    Ok((0,raw))=>match clt_receipt(&raw){
                        Some(v)=>{result.insert(CLT,v);"verified"},
                        None=>"receipt_format_unrecognized",
                    },
                    Ok(_)=>"receipt_query_nonzero",
                    Err(e) if e=="timeout"=>"receipt_query_timeout",
                    Err(_)=>"receipt_query_failed",
                }
            },
            Ok(_)=>"executable_untrusted",
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>"executable_missing",
            Err(_)=>"executable_unreadable",
        }
    };
    #[cfg(not(target_os="macos"))]
    let clt_status="not_supported";
    (result,clt_status)
}
pub async fn catalogue()->Result<Vec<Offer>,String>{
    if !cfg!(target_os="macos"){return Err("Apple Software Update is macOS only".into())}
    match run("/usr/sbin/softwareupdate",&["--list"],180).await{
        Ok((0,t))=>parse_list(&t).ok_or("Unrecognized or incomplete Apple Software Update list".into()),
        Ok(_)=>Err("Apple Software Update returned nonzero status".into()),
        Err(e) if e=="timeout"=>Err("Apple Software Update query timed out".into()),
        Err(_)=>Err("Apple Software Update query failed".into())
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
    let (installed,clt_status)=installed_with_clt_status().await;
    for (name,v) in &installed{add(i,"apple",name,v)}
    status(i,"apple",if installed.contains_key("macOS"){"ok"}else{"unavailable"},"Installed macOS version/build and system Safari version");
    status(i,"apple_clt",if clt_status=="verified"{"ok"}else{"unavailable"},clt_status);
}
pub async fn collect_updates(i:&mut Inventory){
    let offers=match catalogue().await{Ok(v)=>v,Err(reason)=>{status(i,"apple_updates","unavailable",&reason);return}};
    collect_offers(i,offers);
}
fn collect_offers(i:&mut Inventory,offers:Vec<Offer>){
    let mut installed=BTreeMap::<String,Option<String>>::new();
    for p in i.packages.iter().filter(|p|p.source=="apple"){
        installed.entry(p.name.clone()).and_modify(|v|*v=None).or_insert(Some(p.version.clone()));
    }
    let mut unknown=0;let mut no_installed=0;let mut not_newer=0;
    let mut exact=BTreeMap::<&str,Vec<String>>::new();let mut major_offers=BTreeMap::<String,Vec<Offer>>::new();
    for o in offers{
        // Catalogue rows must remain distinguishable from actionable exact
        // products. Never mark disappearance of a label as installation.
        if let Some((name,v))=o.exact(){
            let old=installed.get(name).and_then(Option::as_deref);
            if old.is_some_and(|old|major_upgrade(name,old,&v)){
                major_offers.entry(v).or_default().push(o);
                continue
            }
            if old.is_some_and(|old|upgrade(name,old,&v)){
                exact.entry(name).or_default().push(v);
                continue
            }
            if old.is_none(){no_installed+=1}else{not_newer+=1}
        }else{unknown+=1}
        candidate(i,"apple_catalog",&o.label,&o.version);
    }
    for (v,offers) in major_offers{
        if offers.len()==1{candidate(i,MAJOR_REVIEW,"macOS",&v)}else{for o in offers{candidate(i,"apple_catalog",&o.label,&o.version)}}
    }
    for (name,vs) in exact{
        if vs.len()==1{candidate(i,"apple",name,&vs[0])}
        else{for v in vs{candidate(i,"apple_catalog",name,&v)}}
    }
    status(i,"apple_updates","ok",&format!("Apple catalogue; review only: unrecognized identity/action={unknown}, missing/ambiguous installed version={no_installed}, not newer={not_newer}"));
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
        assert_eq!(rows[3].exact(),Some((CLT,"16.2".into())));assert!(!upgrade("macOS","14.7.2@23H311","15.6@24G84"));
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
    #[test]fn compact_macos_and_clt_catalogue(){
        // Reproduces the two labels reported by the operator. Title/Action
        // variants are fixtures, not a claim about the original raw output.
        let raw="Software Update Tool\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS 27.3-26C62\n Title: macOS, Version: 27.3, Size: 100KiB, Recommended: YES,\n* Label: Command Line Tools for Xcode 27.3-27.3\n Title: Command Line Tools for Xcode 27.3, Version: 27.3, Size: 100KiB, Recommended: YES,\n";
        let offers=parse_list(raw).unwrap();
        assert_eq!(offers[0].exact(),Some(("macOS","27.3@26C62".into())));
        assert_eq!(offers[1].exact(),Some((CLT,"27.3".into())));
        let receipt="package-id: com.apple.pkg.CLTools_Executables\nversion: 27.2.0.0.1.1760670222\n";
        assert_eq!(clt_receipt(receipt).as_deref(),Some("27.2"));
        assert!(clt_receipt(&receipt.replace("CLTools_Executables","Other")).is_none());
        assert!(clt_receipt(&receipt.replace("0.1.1760670222","2.1.1760670222")).is_none());
        let installed:BTreeMap<&str,String>=BTreeMap::from([("macOS","27.2.1@26B131".into()),(CLT,"27.2".into())]);
        let mut i:Inventory=serde_json::from_value(serde_json::json!({"protocol":1,"agent_version":"0.8.36","platform":"macos","hostname":"pilot","os_version":"27.2.1","arch":"aarch64","packages":[],"available":[],"sources":[],"reboot_required":false})).unwrap();
        for (name,v) in &installed{add(&mut i,"apple",name,v);}
        status(&mut i,"apple","ok","fixture");
        collect_offers(&mut i,offers.clone());
        let plan=crate::patch::available_plan(&i);
        assert_eq!(plan.updates.len(),2);
        assert!(crate::patch::valid_plan(&plan));
        assert_eq!(select(&plan,&offers,&installed,false).unwrap().len(),2);
        i.agent_version="0.8.34".into();
        assert_eq!(crate::patch::available_plan(&i).updates.len(),1);
        assert!(!crate::patch::matches_inventory(&plan,&i));
        for raw in [raw.replace("macOS 27.3-26C62","macOS 27.4-26C62"),raw.replace("Title: macOS,","Title: Other,"),raw.replace("Recommended: YES,","Recommended: YES, Action: shutdown,"),raw.replace("macOS 27.3-26C62","macOS 27.3-INVALID")]{
            assert!(parse_list(&raw).unwrap()[0].exact().is_none());
        }
        let mut duplicate=offers.clone();duplicate.push(offers[0].clone());
        assert!(select(&plan,&duplicate,&installed,false).is_none());
        let mut unknown=installed.clone();unknown.remove(CLT);
        assert!(select(&plan,&offers,&unknown,false).is_none());
    }
    #[test]fn observed_nbsp_label_keeps_original_native_argument(){
        // Exact label from the 16 Dec device snapshot. Title/Action are
        // representative fixtures because the old agent did not transmit them.
        let raw="Software Update Tool\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS\u{a0}27.3-26C62\n Title: macOS\u{a0}27.3, Version: 27.3, Size: 100KiB, Recommended: YES, Action: restart,\n* Label: Command Line Tools for Xcode 27.3-27.3\n Title: Command Line Tools for Xcode 27.3, Version: 27.3, Size: 100KiB, Recommended: YES,\n";
        let offers=parse_list(raw).unwrap();
        assert_eq!(offers[0].exact(),Some(("macOS","27.3@26C62".into())));
        assert_eq!(review_product(&offers[0].label),Some("macOS"));
        assert_eq!(review_product(&offers[1].label),Some(CLT));
        assert_eq!(review_product("Unknown Apple offer"),None);
        let mut i:Inventory=serde_json::from_value(serde_json::json!({"protocol":1,"agent_version":"0.8.37","platform":"macos","hostname":"pilot","os_version":"27.2.1","arch":"aarch64","packages":[],"available":[],"sources":[],"reboot_required":false})).unwrap();
        let installed=BTreeMap::from([("macOS","27.2.1@26B131".to_owned()),("Safari","27.2".to_owned())]);
        for (name,v) in &installed{add(&mut i,"apple",name,v);}
        status(&mut i,"apple","ok","fixture");
        collect_offers(&mut i,offers.clone());
        let plan=crate::patch::available_plan(&i);
        assert_eq!(plan.updates.len(),1);
        assert_eq!(plan.updates[0].target,"27.3@26C62");
        assert!(!crate::patch::is_major_plan(&plan));
        assert_eq!(select(&plan,&offers,&installed,false),Some(vec!["macOS\u{a0}27.3-26C62".into()]));
        assert!(i.available.iter().any(|a|a.source=="apple_catalog"&&a.name=="Command Line Tools for Xcode 27.3-27.3"));
        for bad in [raw.replace("macOS\u{a0}27.3-26C62","macOS\u{200b}27.3-26C62"),raw.replace("macOS\u{a0}27.3-26C62","macOS; 27.3-26C62"),raw.replace("Action: restart","Action: shutdown")]{
            assert!(parse_list(&bad).unwrap()[0].exact().is_none());
        }
        let mut ambiguous=offers.clone();
        let mut alternate=offers[0].clone();alternate.label=alternate.label.replace('\u{a0}'," ");
        ambiguous.push(alternate);
        assert!(select(&plan,&ambiguous,&installed,false).is_none());
        i.available.clear();i.sources.retain(|s|s.source=="apple");
        collect_offers(&mut i,ambiguous);
        assert!(crate::patch::available_plan(&i).updates.is_empty());
    }
    #[test]fn compare_exact_label(){
        let rows=parse_list(SAMPLE).unwrap();let mut installed=BTreeMap::from([("macOS","14.7.2@23H311".into())]);
        assert_eq!(select(&plan(),&rows,&installed,false),Some(vec!["macOS Sonoma 14.7.7-23H723".into()]));
        let mut bad=rows.clone();bad.push(rows[1].clone());assert!(select(&plan(),&bad,&installed,false).is_none());
        installed.insert("macOS","14.7.3@23H417".into());assert!(select(&plan(),&rows,&installed,false).is_none());
        let mut p=plan();p.updates[0].target="14.7.7@23H724".into();assert!(select(&p,&rows,&installed,false).is_none());
    }
}

//! Supplemental local NVD applicability index. Deliberately review-only:
//! no asset identifiers leave the server; no candidate or patch is generated.
use super::*;
use std::cmp::Ordering;

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS nvd_app_match(cve TEXT NOT NULL,vendor TEXT NOT NULL,product TEXT NOT NULL,criteria TEXT NOT NULL,PRIMARY KEY(cve,criteria));
        CREATE INDEX IF NOT EXISTS nvd_app_product ON nvd_app_match(vendor,product);
        CREATE TABLE IF NOT EXISTS nvd_app_generation(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL);
        INSERT OR IGNORE INTO nvd_app_generation VALUES(1,0);")
}
// A new marker forces a one-time backfill without dropping the existing index.
pub(super) const INDEX_PREFIX:&str="app4:";
fn parsed(m:&Value)->Option<Vec<&str>>{
    let cpe=m["criteria"].as_str()?;let p:Vec<_>=cpe.split(':').collect();
    if p.len()!=13||p[..2]!=["cpe","2.3"]||!matches!(p[2],"a"|"o")||cpe.contains('\\')||!p[3..5].iter().all(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"_.-".contains(&b)))||![6,7,8,9,11,12].iter().all(|n|matches!(p[*n],"*"|"-"))||!matches!(p[10],"*"|"-"|"macos"|"mac_os_x"|"os_x"|"linux"){return None}
    // NVD uses a not-applicable version "-" for a macOS presence
    // prerequisite (e.g. CVE-2025-1398). Never interpret "-" as a
    // vulnerable product wildcard or as permission to ignore a range.
    let os_presence=p[5]=="-"&&m["vulnerable"]==false&&mac_os(&p);
    if p[5]!="*"&&!os_presence&&numeric(p[5]).is_none(){return None}
    let bounds=["versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding"];
    if bounds.iter().any(|k|m.get(*k).is_some_and(|v|os_presence||v.as_str().and_then(numeric).is_none())){return None}
    if m.get(bounds[0]).is_some()&&m.get(bounds[1]).is_some()||m.get(bounds[2]).is_some()&&m.get(bounds[3]).is_some(){return None}
    Some(p)
}
fn mac_os(p:&[&str])->bool{p[2]=="o"&&p[3]=="apple"&&matches!(p[4],"macos"|"mac_os_x"|"os_x")}
fn known_prerequisite(m:&Value)->bool{m["vulnerable"]==false&&parsed(m).is_some_and(|p|mac_os(&p))}
// OR alternatives and AND configurations with independently checkable macOS
// prerequisites. Never flatten unknown requirements or negated conditions.
fn simple_criteria(configurations:&[Value])->Vec<(String,String,Value)>{
    let mut out=Vec::new();
    for config in configurations{
        let Some(nodes)=config["nodes"].as_array()else{continue};
        if config["negate"]==true||nodes.is_empty(){continue}
        let and=config["operator"]=="AND";
        if !(and||config["operator"]=="OR"||config["operator"].is_null()&&nodes.len()==1){continue}
        if and&&nodes.len()<2{continue}
        let groups=nodes.iter().map(|n|{
            if n["operator"]!="OR"||n["negate"]==true||n.get("children").is_some(){None}else{n["cpeMatch"].as_array().filter(|v|!v.is_empty())}
        }).collect::<Vec<_>>();
        for (index,group) in groups.iter().enumerate(){
            let Some(matches)=group else{continue};
            let mut required:Vec<Vec<Value>>=Vec::new();
            if and{
                let mut supported=true;
                for (j,other) in groups.iter().enumerate(){if j!=index{
                    if let Some(other)=other.as_ref().filter(|g|g.iter().all(known_prerequisite)){required.push((*other).to_vec())}else{supported=false;break}
                }}
                if !supported{continue}
            }
            for m in *matches{
                if m["vulnerable"]!=true{continue}
                let Some(p)=parsed(m)else{continue};
                if p[2]!="a"&&!mac_os(&p)&&!(p[3]=="linux"&&p[4]=="linux_kernel"){continue}
                if p[5]=="*"&&!["versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding"].iter().any(|k|m.get(*k).is_some()){continue}
                let mut m=m.clone();if and{m["requires_macos"]=json!(required)}
                out.push((p[3].to_owned(),p[4].to_owned(),m));
            }
        }
    }
    out
}
// NVD has carried the CVE Program's structured "affected" records since
// June 2026. They are distinct from NVD CPE enrichment. Use only the
// originating source, exact product identity and explicitly supported scope.
fn mac_scope(s:&str)->bool{
    matches!(normalized(s).as_str(),"macos"|"mac_os"|"mac_os_x"|"os_x"|"osx"|"mac"|"darwin")
}
fn affected_version_rule(v:&Value)->bool{
    let Some(start)=v["version"].as_str().filter(|v|numeric(v).is_some())else{return false};
    if !matches!(v["status"].as_str(),Some("affected"|"unaffected"|"unknown"|"fixed"))||
        v.get("changes").is_some_and(|c|!c.as_array().is_some_and(|a|a.is_empty())){return false}
    let lt=v.get("lessThan");let le=v.get("lessThanOrEqual");
    if lt.is_some()&&le.is_some(){return false}
    if let Some(end)=lt.or(le){
        // No guessed RPM/custom ordering or arbitrary textual inequalities.
        if v["versionType"]!="semver"&&v["versionType"]!="numeric"{return false}
        let Some(end)=end.as_str().filter(|v|numeric(v).is_some())else{return false};
        return compare(start,end).is_some_and(|o|o==Ordering::Less||le.is_some()&&o==Ordering::Equal);
    }
    true
}
fn affected_criteria(source:Option<&str>,records:&[Value])->Vec<(String,String,Value)>{
    let Some(source)=source.filter(|s|valid_text(s,200))else{return vec![]};
    let mut out=Vec::new();
    for record in records{
        if !record["source"].as_str().is_some_and(|s|s.eq_ignore_ascii_case(source)){continue}
        let Some(products)=record["affectedData"].as_array()else{continue};
        for p in products{
            let Some(vendor)=p["vendor"].as_str().filter(|v|valid_text(v,200))else{continue};
            let Some(product)=p["product"].as_str().filter(|v|valid_text(v,200))else{continue};
            let vendor=normalized(vendor);let product=normalized(product);
            if vendor.is_empty()||product.is_empty()||matches!(vendor.as_str(),"n_a"|"unknown")||matches!(product.as_str(),"n_a"|"unknown"){continue}
            // A Windows/Linux-only affected item cannot cross into macOS.
            // If platform is omitted, accept only an explicitly Mac-named
            // product. Generic ecosystem/libraries and components are not
            // inferred to be an installed application.
            let mac=match p.get("platforms"){
                Some(v)=>v.as_array().is_some_and(|a|a.iter().any(|s|s.as_str().is_some_and(mac_scope))),
                None=>product.ends_with("_for_mac")||product.ends_with("_for_macos"),
            };
            if !mac||["packageName","packageURL","collectionURL","modules","programRoutines","repo"].iter().any(|k|p.get(k).is_some_and(|v|!v.is_null()&&v.as_array().is_none_or(|a|!a.is_empty()))){continue}
            let Some(rules)=p["versions"].as_array().filter(|v|!v.is_empty()&&v.len()<=256&&v.iter().all(affected_version_rule))else{continue};
            let prefix=format!("{vendor}_");let key=product.strip_prefix(prefix.as_str()).unwrap_or(&product);
            let mut keys=BTreeSet::from([product.as_str(),key]);
            // Same vendor/product literal identity; Mac suffix is retained or
            // removed only because that scope is explicitly present.
            for k in [product.as_str(),key]{for suffix in ["_for_mac","_for_macos"]{if let Some(stripped)=k.strip_suffix(suffix){keys.insert(stripped);}}}
            let evidence=json!({"kind":"cna_affected","source":source,"vendor":vendor,"product":product,"versions":rules});
            for key in keys.into_iter().filter(|k|!k.is_empty()){let mut row=evidence.clone();row["key"]=json!(key);out.push((vendor.clone(),key.into(),row));}
        }
    }
    out
}
fn affected_status(m:&Value,version:&str,exact_only:bool)->Option<&'static str>{
    let mut affected=false;let mut unknown=false;let mut unaffected=false;
    for rule in m["versions"].as_array()?{
        let start=rule["version"].as_str()?;
        let Some(cmp)=compare(version,start)else{continue};
        let end=rule["lessThan"].as_str().or_else(||rule["lessThanOrEqual"].as_str());
        let matched=if let Some(end)=end{
            !exact_only&&cmp!=Ordering::Less&&compare(version,end).is_some_and(|o|o==Ordering::Less||rule.get("lessThanOrEqual").is_some()&&o==Ordering::Equal)
        }else{cmp==Ordering::Equal};
        if matched{match rule["status"].as_str(){Some("affected")=>affected=true,Some("unknown")=>unknown=true,Some("unaffected"|"fixed")=>unaffected=true,_=>{}}}
    }
    // Never use defaultStatus to infer an unlisted version. Conflicting
    // explicit rules do not produce a positive finding.
    if unaffected{Some("unaffected")}else if affected&&!unknown{Some("affected")}else if affected||unknown{Some("unknown")}else{None}
}
pub(super) fn replace(c:&Connection,id:&str,status:&str,configs:&[Value],source:Option<&str>,affected:&[Value])->rusqlite::Result<()>{
    c.prepare_cached("DELETE FROM nvd_app_match WHERE cve=?1")?.execute([id])?;
    if status.eq_ignore_ascii_case("Rejected"){return Ok(())}
    let mut q=c.prepare_cached("INSERT OR IGNORE INTO nvd_app_match VALUES(?1,?2,?3,?4)")?;
    for (vendor,product,m) in simple_criteria(configs).into_iter().chain(affected_criteria(source,affected)){q.execute(params![id,vendor,product,m.to_string()])?;}
    Ok(())
}
pub(super) fn numeric(v:&str)->Option<Vec<u64>>{
    if v.is_empty()||v.len()>80{return None}
    let mut n=v.split('.').map(|s|if s.is_empty()||!s.bytes().all(|b|b.is_ascii_digit()){None}else{s.parse().ok()}).collect::<Option<Vec<u64>>>()?;
    if n.len()>8{return None}while n.len()>1&&n.last()==Some(&0){n.pop();}Some(n)
}
pub(super) fn compare(a:&str,b:&str)->Option<Ordering>{Some(numeric(a)?.cmp(&numeric(b)?))}
fn applicable(m:&Value,version:&str,platform:Platform)->bool{
    let Some(cpe)=m["criteria"].as_str()else{return false};let p:Vec<_>=cpe.split(':').collect();
    if p.len()!=13||numeric(version).is_none()||mac_os(&p)&&platform!=Platform::Macos||p[2]=="o"&&p[3]=="linux"&&platform!=Platform::Linux{return false}
    let target_matches=match platform{Platform::Macos=>matches!(p[10],"*"|"-"|"macos"|"mac_os_x"|"os_x"),Platform::Linux=>matches!(p[10],"*"|"-"|"linux")};
    if !target_matches{return false}
    if p[5]!="*"&&!(p[5]=="-"&&m["vulnerable"]==false&&mac_os(&p))&&compare(version,p[5])!=Some(Ordering::Equal){return false}
    for (key,direction,inclusive) in [("versionStartIncluding",Ordering::Greater,true),("versionStartExcluding",Ordering::Greater,false),("versionEndIncluding",Ordering::Less,true),("versionEndExcluding",Ordering::Less,false)]{
        if let Some(v)=m.get(key){if !v.as_str().and_then(|b|compare(version,b)).is_some_and(|o|o==direction||inclusive&&o==Ordering::Equal){return false}}
    }true
}
// Explicit aliases, never fuzzy matching a display name to an arbitrary CPE.
// Linux upstream versions are only leads: distro backports may already fix them.
pub(super) fn mac_identity(id:&str)->Option<(&'static str,&'static str)>{
    Some(match id.to_ascii_lowercase().as_str(){
        "com.google.chrome"=>("google","chrome"),
        "org.mozilla.firefox"=>("mozilla","firefox"),
        "org.mozilla.thunderbird"=>("mozilla","thunderbird"),
        "com.microsoft.edgemac"=>("microsoft","edge"),
        "com.microsoft.vscode"=>("microsoft","visual_studio_code"),
        "us.zoom.xos"=>("zoom","zoom"),
        "org.videolan.vlc"=>("videolan","vlc_media_player"),
        "com.adobe.reader"=>("adobe","acrobat_reader"),
        "com.microsoft.word"|"com.microsoft.excel"|"com.microsoft.powerpoint"|"com.microsoft.outlook"|"com.microsoft.onenote.mac"=>("microsoft","365_apps"),
        "com.apple.safari"=>("apple","safari"),"com.apple.dt.xcode"=>("apple","xcode"),
        "com.microsoft.teams"|"com.microsoft.teams2"=>("microsoft","teams"),
        "com.microsoft.onedrive"=>("microsoft","onedrive"),"com.apple.itunes"=>("apple","itunes"),
        "org.libreoffice.script"=>("libreoffice","libreoffice"),"com.operasoftware.opera"=>("opera","opera_browser"),
        "com.brave.browser"=>("brave","brave"),"com.docker.docker"=>("docker","desktop"),
        _=>return None,
    })
}
pub(super) fn rpm_identity(name:&str)->Option<(&'static str,&'static str)>{
    Some(match name{
        "firefox"=>("mozilla","firefox"),"thunderbird"=>("mozilla","thunderbird"),
        "google-chrome-stable"=>("google","chrome"),"chromium"=>("google","chromium"),
        "openssl"=>("openssl","openssl"),"curl"=>("haxx","curl"),"openssh"=>("openbsd","openssh"),
        "kernel"=>("linux","linux_kernel"),"glibc"=>("gnu","glibc"),"sudo"=>("sudo_project","sudo"),
        "systemd"=>("systemd_project","systemd"),"nginx"=>("nginx","nginx"),
        "httpd"=>("apache","http_server"),"libxml2"=>("xmlsoft","libxml2"),
        "libarchive"=>("libarchive","libarchive"),"sqlite"=>("sqlite","sqlite"),
        "git"=>("git-scm","git"),"python3"=>("python","python"),
        "vim"=>("vim","vim"),"zlib"=>("zlib","zlib"),"libpng"=>("libpng","libpng"),
        "expat"=>("libexpat_project","libexpat"),"ffmpeg"=>("ffmpeg","ffmpeg"),
        "vlc"=>("videolan","vlc_media_player"),"nodejs"=>("nodejs","node.js"),
        "openvpn"=>("openvpn","openvpn"),"krb5"=>("mit","kerberos_5"),
        "bind"=>("isc","bind"),"samba"=>("samba","samba"),"rsync"=>("samba","rsync"),
        _=>return None,
    })
}
pub(super) fn rpm_upstream(evr:&str)->Option<&str>{
    let (_,v)=evr.split_once(':')?;let (v,_)=v.rsplit_once('-')?;numeric(v)?;Some(v)
}
#[derive(Clone,PartialEq,Eq,PartialOrd,Ord)]
struct Product{vendor:String,product:String,name:String,version:String,observed:String,exact_build:Option<String>}
fn product(vendor:&str,product:&str,name:&str,version:&str,observed:&str,exact_build:Option<String>)->Product{
    Product{vendor:vendor.into(),product:product.into(),name:name.into(),version:version.into(),observed:observed.into(),exact_build}
}
fn normalized(v:&str)->String{v.to_ascii_lowercase().split(|c:char|!c.is_ascii_alphanumeric()).filter(|s|!s.is_empty()).collect::<Vec<_>>().join("_")}
fn mac_candidates(a:&isec_update_center::inventory::macos_apps::Application)->BTreeSet<(String,String)>{
    let mut out=BTreeSet::new();let Some(id)=a.bundle_id.as_deref()else{return out};
    // Canonical desktop product identities, separate from the server.
    // The pilot showed both non-reverse-DNS IDs and vendor product names
    // that differ from the display name in the macOS inventory.
    if matches!(id.to_ascii_lowercase().as_str(),"mattermost.desktop"|"com.mattermost.desktop"){
        for key in ["mattermost_desktop","desktop","mattermost_desktop_app","desktop_app"]{out.insert(("mattermost".into(),key.into()));}
        return out
    }
    // Historical KES Mac bundle/display metadata. Match the precise observed
    // vendor identity as well; do not map arbitrary Kaspersky-labelled apps
    // or a consumer product from a different bundle. Review-only aliases to
    // the published CPE/CNA names, not an advisory or version exception.
    if id.eq_ignore_ascii_case("com.kaspersky.kav")&&a.name.eq_ignore_ascii_case("Kaspersky Anti-Virus For Mac")
        &&a.signer.as_deref().is_some_and(|s|s.starts_with("Developer ID Application: Kaspersky Lab Switzerland GmbH (")){
        for key in ["endpoint_security","kaspersky_endpoint_security","endpoint_security_for_mac","kaspersky_endpoint_security_for_mac","endpoint_security_for_macos","kaspersky_endpoint_security_for_macos"]{out.insert(("kaspersky".into(),key.into()));}
    }
    if let Some((v,p))=mac_identity(id){out.insert((v.into(),p.into()));}
    // Exact catalog keys, not fuzzy matches: signed reverse-domain identity
    // and normalized product name (with/without vendor prefix and Mac suffix).
    let id=id.to_ascii_lowercase();let parts=id.split('.').collect::<Vec<_>>();
    if parts.len()>=3&&matches!(parts[0],"com"|"org"|"net"|"io"){
        let vendor=normalized(parts[1]);let name=normalized(&a.name);
        if !vendor.is_empty(){
            for n in [name.as_str(),name.strip_suffix("_for_mac").unwrap_or(&name),name.strip_suffix("_for_macos").unwrap_or(&name)]{
                let prefix=format!("{vendor}_");
                for key in [n,n.strip_prefix(prefix.as_str()).unwrap_or(n)]{if !key.is_empty(){
                    out.insert((vendor.clone(),key.into()));
                    if !key.ends_with("_for_mac")&&!key.ends_with("_for_macos"){
                        out.insert((vendor.clone(),format!("{key}_for_mac")));out.insert((vendor.clone(),format!("{key}_for_macos")));
                    }
                }}
            }
        }
    }
    if parts.len()>=3&&matches!(parts[0],"com"|"org"|"net"|"io"){
        let vendor=normalized(parts[1]);
        // Signed bundle identifier provides an additional exact product key.
        let leaf=normalized(parts[parts.len()-1]);
        if !vendor.is_empty()&&leaf.len()>2{out.insert((vendor,leaf));}
    }
    if let Some(signer)=a.signer.as_deref(){
        // Codesign authority is metadata, not trusted installation proof.
        // Match only the normalized full organization and exact display name.
        let signer=signer.strip_prefix("Developer ID Application: ").or_else(||signer.strip_prefix("Apple Development: ")).unwrap_or(signer);
        let signer=signer.split_once(" (").map(|x|x.0).unwrap_or(signer);
        let vendor=normalized(signer);let name=normalized(&a.name);
        if !vendor.is_empty()&&!name.is_empty(){
            let prefix=format!("{vendor}_");
            out.insert((vendor.clone(),name.clone()));
            if let Some(key)=name.strip_prefix(prefix.as_str()).filter(|k|!k.is_empty()){out.insert((vendor,key.into()));}
        }
    }
    out
}
pub(super) fn apple_version<'a>(i:&'a Inventory,name:&str)->Option<&'a str>{
    let mut found=i.packages.iter().filter(|p|p.source=="apple"&&p.name==name);let p=found.next()?;
    if found.next().is_some()||!isec_update_center::inventory::apple::installed_valid(name,&p.version){return None}Some(&p.version)
}
fn products(i:&Inventory)->(BTreeSet<Product>,BTreeSet<String>){
    let mut out=BTreeSet::new();let mut names=BTreeSet::new();
    if i.platform==Platform::Macos{
        for p in i.packages.iter().filter(|p|p.source=="apple"){
            let (version,aliases):(&str,&[&str])=match p.name.as_str(){"macOS"=>(p.version.split('@').next().unwrap_or(""),&["macos","mac_os_x","os_x"]),"Safari"=>(p.version.as_str(),&["safari"]),_=>continue};
            names.insert(p.name.clone());if apple_version(i,&p.name).is_none()||numeric(version).is_none(){continue}
            for alias in aliases{out.insert(product("apple",alias,&p.name,version,&p.version,None));}
        }
        for a in &i.mac_apps{
            names.insert(a.name.clone());
            if a.signature!=isec_update_center::inventory::macos_apps::Signature::SignedMetadata{continue}
            let Some(v)=a.observed_version().filter(|v|numeric(v).is_some())else{continue};
            // Do not substitute an unrelated build for a marketing version in
            // ranges. A full numeric build or concatenation is an exact-only lead.
            let exact_build=a.build_version.as_deref().filter(|b|*b!=v&&numeric(b).is_some()).and_then(|b|{
                if b.starts_with(&format!("{v}.")){Some(b.to_owned())}else if !b.contains('.')&&a.short_version.as_deref()==Some(v){Some(format!("{v}.{b}"))}else{None}
            });
            for (vendor,key) in mac_candidates(a){out.insert(product(&vendor,&key,&a.name,v,v,exact_build.clone()));}
        }
    }else if i.distro_id.as_deref()==Some("fedora"){
        for p in i.packages.iter().filter(|p|p.source=="rpm"){
            names.insert(p.name.clone());
            let name=p.name.rsplit_once('.').map(|x|x.0).unwrap_or(&p.name);
            let Some(v)=rpm_upstream(&p.version)else{continue};
            if let Some((vendor,key))=p.source_package.as_deref().and_then(rpm_identity).or_else(||rpm_identity(name)){
                out.insert(product(vendor,key,&p.name,v,&p.version,None));
            }else{
                let key=normalized(p.source_package.as_deref().unwrap_or(name));
                if !key.is_empty(){out.insert(product(&key,&key,&p.name,v,&p.version,None));}
            }
        }
    }
    (out,names)
}
fn priority(score:Option<f64>)->&'static str{match score{Some(v) if v>=9.0=>"critical",Some(v) if v>=7.0=>"high",Some(v) if v>=4.0=>"medium",Some(v) if v>0.0=>"low",_=>"unknown"}}
fn prerequisites(m:&Value,i:&Inventory)->bool{
    let Some(groups)=m["requires_macos"].as_array()else{return true};
    if i.platform!=Platform::Macos{return false}
    let Some(os)=apple_version(i,"macOS").and_then(|v|v.split('@').next()).filter(|v|numeric(v).is_some())else{return false};
    groups.iter().all(|g|g.as_array().is_some_and(|g|g.iter().any(|r|known_prerequisite(r)&&applicable(r,os,i.platform))))
}
fn lookup(path:&std::path::Path,i:&Inventory,products:&BTreeSet<Product>)->Result<(Vec<Value>,usize,usize,usize,bool,BTreeSet<String>,BTreeSet<(String,String)>),Box<dyn std::error::Error+Send+Sync>>{
    let mut c=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(std::time::Duration::from_secs(3))?;
    let tx=c.transaction()?;
    let years:usize=tx.query_row("SELECT COUNT(DISTINCT substr(source,6)) FROM risk_meta WHERE source LIKE 'app2:2%' OR source LIKE 'app3:2%' OR source LIKE 'app4:2%'",[],|r|r.get(0))?;
    let affected_years:usize=tx.query_row("SELECT COUNT(DISTINCT substr(source,6)) FROM risk_meta WHERE source LIKE 'app3:2%' OR source LIKE 'app4:2%'",[],|r|r.get(0))?;
    let scope_years:usize=tx.query_row("SELECT COUNT(*) FROM risk_meta WHERE source LIKE 'app4:2%'",[],|r|r.get(0))?;
    let ready:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM risk_meta WHERE source LIKE 'app:%' OR source LIKE 'app2:%' OR source LIKE 'app3:%' OR source LIKE 'app4:%')",[],|r|r.get(0))?;
    let mut q=tx.prepare("SELECT m.cve,m.criteria,n.score FROM nvd_app_match m JOIN nvd n ON n.cve=m.cve WHERE m.vendor=?1 AND m.product=?2 AND n.status!='Rejected'")?;
    let mut out=BTreeMap::new();let mut cna=BTreeMap::<_,Value>::new();let mut cna_unaffected=BTreeSet::new();let mut mapped=BTreeSet::new();let mut catalog=BTreeSet::new();
    // Read each CPE product once even when many RPM subpackages share it.
    let mut grouped:BTreeMap<(&str,&str),Vec<&Product>>=BTreeMap::new();
    for p in products{grouped.entry((&p.vendor,&p.product)).or_default().push(p);}
    for ((vendor,product),ps) in grouped{
        let mut rows=q.query(params![vendor,product])?;let mut has_catalog=false;
        while let Some(r)=rows.next()?{
            let id:String=r.get(0)?;let criteria:Value=serde_json::from_str(&r.get::<_,String>(1)?)?;
            let score:Option<f64>=r.get(2)?;
            if criteria["kind"]=="cna_affected"{
                if i.platform!=Platform::Macos{continue}
                has_catalog=true;
                for p in &ps{
                    mapped.insert(p.name.clone());
                    // Prefer a separately observed exact build only for
                    // explicit exact-version CNA rows, never for a range.
                    let build=p.exact_build.as_deref().and_then(|b|affected_status(&criteria,b,true).map(|s|(b,s)));
                    let Some((version,status))=build.or_else(||affected_status(&criteria,&p.version,false).map(|s|(p.version.as_str(),s)))else{continue};
                    let key=(id.clone(),p.name.clone(),p.observed.clone());
                    if status=="unaffected"{cna_unaffected.insert(key);continue}
                    if !matches!(status,"affected"|"unknown"){continue}
                    let finding=json!({"cve":id,"priority":priority(score),"source_package":p.name,"source_version":p.observed,
                        "fixed_source_version":Value::Null,"binaries":[p.name],"state":"reported_needs_review","vendor":"nvd",
                        "evidence":"nvd_cna_affected_review","affected_source":criteria["source"],"affected_status":status,"upstream_version":version});
                    cna.entry(key).and_modify(|previous|{if status=="unknown"{*previous=finding.clone()}}).or_insert(finding);
                }
                continue
            }
            has_catalog=true;
            for p in &ps{mapped.insert(p.name.clone());}
            if !prerequisites(&criteria,i){continue}
            for p in &ps{
                let version=if applicable(&criteria,&p.version,i.platform){p.version.as_str()}else if let Some(build)=p.exact_build.as_deref().filter(|b|parsed(&criteria).is_some_and(|c|c[5]!="*"&&compare(b,c[5])==Some(Ordering::Equal))&&applicable(&criteria,b,i.platform)){build}else{continue};
                let key=(id.clone(),p.name.clone(),p.observed.clone());
                out.entry(key).or_insert_with(||json!({"cve":id,"priority":priority(score),"source_package":p.name,"source_version":p.observed,
                    "fixed_source_version":Value::Null,"binaries":[p.name],"state":"reported_needs_review","vendor":"nvd",
                    "evidence":"nvd_applicability_review","cpe":criteria["criteria"],"upstream_version":version}));
            }
        }
        if has_catalog&&i.platform==Platform::Macos{catalog.insert((vendor.to_owned(),product.to_owned()));}
    }
    for (key,finding) in cna{if !cna_unaffected.contains(&key){out.insert(key,finding);}}
    Ok((out.into_values().collect(),years,affected_years,scope_years,ready,mapped,catalog))
}
pub(super) fn is_review(v:&Value)->bool{matches!(v["evidence"].as_str(),Some("nvd_applicability_review"|"nvd_cna_affected_review"|"kaspersky_advisory_review"|"bdu_applicability_review"))}
pub(super) fn merge(path:&std::path::Path,i:&Inventory,mut base:Value)->Value{
    let (products,names)=products(i);let total=names.len();
    let (supplemental,years,affected_years,scope_years,state,mapped,catalog)=match lookup(path,i,&products){
        Ok((rows,years,affected_years,scope_years,ready,mapped,catalog))=>(rows,years,affected_years,scope_years,if ready{"partial"}else{"index_pending"},mapped,catalog),
        Err(_)=>(vec![],0,0,0,"feed_unavailable",BTreeSet::new(),BTreeSet::new()),
    };
    let unmapped=names.difference(&mapped).take(100).cloned().collect::<Vec<_>>();
    base["supplemental"]=json!({"status":state,"nvd_years":years,"affected_years":affected_years,"scope_years":scope_years,"cna_matches":supplemental.iter().filter(|v|v["evidence"]=="nvd_cna_affected_review").count(),"inventory_records":total,"mapped_records":mapped.len(),"unmapped_records":total.saturating_sub(mapped.len()),"unmapped_examples":unmapped,"nvd_matches":supplemental.len(),"coverage":"exact_catalog_identities_numeric_cpe_macos_prerequisites_and_cna_affected"});
    if i.platform==Platform::Macos{
        use isec_update_center::inventory::macos_apps::{Origin,Scope,Signature};
        // Built-in system applications share the OS servicing lifecycle.
        // Do not call them separately NVD-unmapped third-party apps, nor
        // claim every component is covered by Apple. Preserve any exact
        // supplemental findings that were actually found for them.
        let (mut system_components,mut standalone,mut recognized)=(0usize,0usize,0usize);
        let mut coverage=Vec::new();
        for a in &i.mac_apps{
            if a.scope==Scope::System&&a.origin==Origin::System&&a.signature==Signature::SignedMetadata
                &&a.signer.as_deref()==Some("macOS Software Signing"){
                system_components+=1;continue
            }
            standalone+=1;
            let keys=mac_candidates(a);
            let coverage_state=if a.signature!=Signature::SignedMetadata{"signature_unavailable"}
            else if keys.is_empty(){"identity_unavailable"}
            else if a.observed_version().and_then(numeric).is_none(){"version_unsupported"}
            else if state!="partial"{"index_unavailable"}
            else if keys.iter().any(|k|catalog.contains(k)){recognized+=1;"catalog_match"}
            else{"no_catalog_match"};
            if coverage.len()<100{
                coverage.push(json!({"name":a.name,"version":a.observed_version(),"bundle_id":a.bundle_id,"state":coverage_state}));
            }
        }
        base["supplemental"]["system_components"]=json!(system_components);
        base["supplemental"]["standalone_apps"]=json!(standalone);
        base["supplemental"]["standalone_mapped"]=json!(recognized);
        base["supplemental"]["app_coverage"]=json!(coverage);
    }
    if supplemental.is_empty(){
        // If a valid inventory has been evaluated against at least some NVD
        // data, expose partial coverage even when Apple/DNF has no snapshot.
        if state=="partial"&&!mapped.is_empty()&&base["items"].as_array().is_some_and(|v|v.is_empty())&&!matches!(base["status"].as_str(),Some("ok"|"partial"|"stale")){
            base["primary_status"]=base["status"].clone();base["status"]=json!("partial");
            for key in ["total","cve_count","critical","high","review_cves","review_total"]{base[key]=json!(0);}
        }
        return base
    }
    let mut items=base["items"].as_array().cloned().unwrap_or_default();
    let mut keys=items.iter().map(|x|(x["cve"].as_str().unwrap_or("").to_owned(),x["source_package"].as_str().unwrap_or("").to_owned(),x["source_version"].as_str().unwrap_or("").to_owned())).collect::<BTreeSet<_>>();
    for v in supplemental{
        let key=(v["cve"].as_str().unwrap_or("").to_owned(),v["source_package"].as_str().unwrap_or("").to_owned(),v["source_version"].as_str().unwrap_or("").to_owned());
        if keys.insert(key){items.push(v)}
    }
    let ids=|pred:fn(&Value)->bool|items.iter().filter(|v|pred(v)).filter_map(|v|v["cve"].as_str()).collect::<BTreeSet<_>>().len();
    base["primary_status"]=base["status"].clone();
    if base["status"]!="stale"{base["status"]=json!("partial")}
    base["total"]=json!(items.len());base["cve_count"]=json!(ids(|_|true));
    base["critical"]=json!(ids(|v|v["priority"]=="critical"));base["high"]=json!(ids(|v|v["priority"]=="high"));
    let review=ids(|v|is_review(v)||matches!(v["state"].as_str(),Some("reported_needs_review"|"vendor_investigating")));
    base["review_cves"]=json!(review);base["review_total"]=json!(review);base["truncated"]=json!(false);base["items"]=json!(items);
    base
}
#[cfg(test)]mod tests{
    use super::*;
    fn config(m:Value)->Vec<Value>{vec![json!({"nodes":[{"operator":"OR","negate":false,"cpeMatch":[m]}]})]}
    #[test]fn numeric_ranges_and_platform(){
        let m=json!({"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:macos:*:*","versionStartIncluding":"120.0","versionEndExcluding":"121.0.2"});
        assert_eq!(simple_criteria(&config(m.clone())).len(),1);
        assert!(applicable(&m,"120.0.9",Platform::Macos));assert!(!applicable(&m,"121.0.2",Platform::Macos));
        assert!(!applicable(&m,"120.0.9",Platform::Linux));assert!(!applicable(&m,"119.9",Platform::Macos));
        assert!(!applicable(&m,"120.0-beta",Platform::Macos));
    }
    #[test]fn macos_presence_only_prerequisite(){
        let mut m=json!({"vulnerable":false,"criteria":"cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"});
        assert!(known_prerequisite(&m));assert!(applicable(&m,"27.2.1",Platform::Macos));
        assert!(!applicable(&m,"27.2.1",Platform::Linux));
        m["versionEndExcluding"]=json!("28");assert!(!known_prerequisite(&m));
        m.as_object_mut().unwrap().remove("versionEndExcluding");m["vulnerable"]=json!(true);assert!(parsed(&m).is_none());
    }
    #[test]fn reject_complex_and_unbounded(){
        let m=json!({"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"});
        assert!(simple_criteria(&config(m.clone())).is_empty());
        let mut m=m;m["versionEndExcluding"]=json!("123");let mut c=config(m);
        c[0]["operator"]=json!("AND");assert!(simple_criteria(&c).is_empty());
    }
    #[test]fn replace_is_transactional_and_rejection_removes_matches(){
        let c=Connection::open_in_memory().unwrap();initialize(&c).unwrap();
        let m=json!({"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*","versionEndExcluding":"123"});
        replace(&c,"CVE-2025-1234","Analyzed",&config(m),None,&[]).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM nvd_app_match",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        replace(&c,"CVE-2025-1234","Rejected",&[],None,&[]).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM nvd_app_match",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
}

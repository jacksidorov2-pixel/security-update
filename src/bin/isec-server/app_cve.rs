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
// Only uncomplicated OR alternatives, not AND prerequisites, negation,
// edition-specific or escaped CPEs. Unsupported conditions are coverage gaps.
fn simple_criteria(configurations:&[Value])->Vec<(String,String,Value)>{
    let mut out=Vec::new();
    for config in configurations{
        let Some(nodes)=config["nodes"].as_array()else{continue};
        if config["negate"]==true||!(config["operator"]=="OR"||config["operator"].is_null()&&nodes.len()==1){continue}
        for node in nodes{
            if node["operator"]!="OR"||node["negate"]==true||node.get("children").is_some(){continue}
            let Some(matches)=node["cpeMatch"].as_array()else{continue};
            for m in matches{
                if m["vulnerable"]!=true{continue}
                let Some(cpe)=m["criteria"].as_str()else{continue};
                let p:Vec<_>=cpe.split(':').collect();
                if p.len()!=13||p[..2]!=["cpe","2.3"]||!(p[2]=="a"||p[2]=="o"&&p[3]=="linux"&&p[4]=="linux_kernel")||cpe.contains('\\')||!p[3..5].iter().all(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"_.-".contains(&b)))||![6,7,8,9,11,12].iter().all(|n|p[*n]=="*")||!matches!(p[10],"*"|"macos"|"mac_os_x"|"linux"){continue}
                if p[5]!="*"&&numeric(p[5]).is_none(){continue}
                let bounds=["versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding"];
                if bounds.iter().any(|k|m.get(*k).is_some_and(|v|v.as_str().and_then(numeric).is_none())){continue}
                if p[5]=="*"&&!bounds.iter().any(|k|m.get(*k).is_some()){continue}
                if m.get(bounds[0]).is_some()&&m.get(bounds[1]).is_some()||m.get(bounds[2]).is_some()&&m.get(bounds[3]).is_some(){continue}
                out.push((p[3].to_owned(),p[4].to_owned(),m.clone()));
            }
        }
    }
    out
}
pub(super) fn replace(c:&Connection,id:&str,status:&str,configs:&[Value])->rusqlite::Result<()>{
    c.execute("DELETE FROM nvd_app_match WHERE cve=?1",[id])?;
    if status.eq_ignore_ascii_case("Rejected"){return Ok(())}
    let mut q=c.prepare("INSERT OR IGNORE INTO nvd_app_match VALUES(?1,?2,?3,?4)")?;
    for (vendor,product,m) in simple_criteria(configs){q.execute(params![id,vendor,product,m.to_string()])?;}
    Ok(())
}
fn numeric(v:&str)->Option<Vec<u64>>{
    if v.is_empty()||v.len()>80{return None}
    let mut n=v.split('.').map(|s|if s.is_empty()||!s.bytes().all(|b|b.is_ascii_digit()){None}else{s.parse().ok()}).collect::<Option<Vec<u64>>>()?;
    if n.len()>8{return None}while n.len()>1&&n.last()==Some(&0){n.pop();}Some(n)
}
fn compare(a:&str,b:&str)->Option<Ordering>{Some(numeric(a)?.cmp(&numeric(b)?))}
fn applicable(m:&Value,version:&str,platform:Platform)->bool{
    let Some(cpe)=m["criteria"].as_str()else{return false};let p:Vec<_>=cpe.split(':').collect();
    if p.len()!=13||numeric(version).is_none(){return false}
    let target_matches=match platform{Platform::Macos=>matches!(p[10],"*"|"macos"|"mac_os_x"),Platform::Linux=>matches!(p[10],"*"|"linux")};
    if !target_matches{return false}
    if p[5]!="*"&&compare(version,p[5])!=Some(Ordering::Equal){return false}
    for (key,direction,inclusive) in [("versionStartIncluding",Ordering::Greater,true),("versionStartExcluding",Ordering::Greater,false),("versionEndIncluding",Ordering::Less,true),("versionEndExcluding",Ordering::Less,false)]{
        if let Some(v)=m.get(key){if !v.as_str().and_then(|b|compare(version,b)).is_some_and(|o|o==direction||inclusive&&o==Ordering::Equal){return false}}
    }true
}
// Explicit aliases, never fuzzy matching a display name to an arbitrary CPE.
// Linux upstream versions are only leads: distro backports may already fix them.
fn mac_identity(id:&str)->Option<(&'static str,&'static str)>{
    Some(match id{
        "com.google.Chrome"=>("google","chrome"),
        "org.mozilla.firefox"=>("mozilla","firefox"),
        "org.mozilla.thunderbird"=>("mozilla","thunderbird"),
        "com.microsoft.edgemac"=>("microsoft","edge"),
        "com.microsoft.VSCode"=>("microsoft","visual_studio_code"),
        "us.zoom.xos"=>("zoom","zoom"),
        "org.videolan.vlc"=>("videolan","vlc_media_player"),
        "com.adobe.Reader"=>("adobe","acrobat_reader"),
        "com.microsoft.Word"|"com.microsoft.Excel"|"com.microsoft.Powerpoint"|"com.microsoft.Outlook"|"com.microsoft.onenote.mac"=>("microsoft","365_apps"),
        _=>return None,
    })
}
fn rpm_identity(name:&str)->Option<(&'static str,&'static str)>{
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
fn rpm_upstream(evr:&str)->Option<&str>{
    let (_,v)=evr.split_once(':')?;let (v,_)=v.rsplit_once('-')?;numeric(v)?;Some(v)
}
#[derive(Clone,PartialEq,Eq,PartialOrd,Ord)]
struct Product{vendor:&'static str,product:&'static str,name:String,version:String,observed:String}
fn products(i:&Inventory)->(BTreeSet<Product>,usize,usize){
    let mut out=BTreeSet::new();let(mut total,mut mapped)=(0,0);
    if i.platform==Platform::Macos{
        for a in &i.mac_apps{
            total+=1;
            let Some((vendor,product))=a.bundle_id.as_deref().and_then(mac_identity)else{continue};
            let Some(v)=a.observed_version().filter(|v|numeric(v).is_some())else{continue};
            if a.signature!=isec_update_center::inventory::macos_apps::Signature::SignedMetadata{continue}
            mapped+=1;
            out.insert(Product{vendor,product,name:a.name.clone(),version:v.into(),observed:v.into()});
        }
    }else if i.distro_id.as_deref()==Some("fedora"){
        for p in i.packages.iter().filter(|p|p.source=="rpm"){
            total+=1;
            let name=p.name.rsplit_once('.').map(|x|x.0).unwrap_or(&p.name);
            let Some((vendor,product))=p.source_package.as_deref().and_then(rpm_identity).or_else(||rpm_identity(name))else{continue};
            let Some(v)=rpm_upstream(&p.version)else{continue};
            mapped+=1;
            out.insert(Product{vendor,product,name:p.name.clone(),version:v.into(),observed:p.version.clone()});
        }
    }
    (out,total,mapped)
}
fn priority(score:Option<f64>)->&'static str{match score{Some(v) if v>=9.0=>"critical",Some(v) if v>=7.0=>"high",Some(v) if v>=4.0=>"medium",Some(v) if v>0.0=>"low",_=>"unknown"}}
fn lookup(path:&std::path::Path,i:&Inventory,products:&BTreeSet<Product>)->Result<(Vec<Value>,usize),Box<dyn std::error::Error+Send+Sync>>{
    let mut c=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(std::time::Duration::from_secs(3))?;
    let tx=c.transaction()?;
    let years:usize=tx.query_row("SELECT COUNT(*) FROM risk_meta WHERE source LIKE 'app:2%'",[],|r|r.get(0))?;
    let mut q=tx.prepare("SELECT m.cve,m.criteria,n.score FROM nvd_app_match m JOIN nvd n ON n.cve=m.cve WHERE m.vendor=?1 AND m.product=?2 AND n.status!='Rejected'")?;
    let mut out=BTreeMap::new();
    for p in products{
        let mut rows=q.query(params![p.vendor,p.product])?;
        while let Some(r)=rows.next()?{
            let id:String=r.get(0)?;let criteria:Value=serde_json::from_str(&r.get::<_,String>(1)?)?;
            if !applicable(&criteria,&p.version,i.platform){continue}
            let score:Option<f64>=r.get(2)?;
            let key=(id.clone(),p.name.clone(),p.observed.clone());
            out.entry(key).or_insert_with(||json!({"cve":id,"priority":priority(score),"source_package":p.name,"source_version":p.observed,
                "fixed_source_version":Value::Null,"binaries":[p.name],"state":"reported_needs_review","vendor":"nvd",
                "evidence":"nvd_applicability_review","cpe":criteria["criteria"],"upstream_version":p.version}));
        }
    }
    Ok((out.into_values().collect(),years))
}
// Vendor bulletin has a database-date condition, not a pure product version.
// Keep a review finding unless future inventory can independently verify it.
fn kaspersky(i:&Inventory)->Vec<Value>{
    let mut found=BTreeSet::new();
    if i.platform==Platform::Macos{
        for a in &i.mac_apps{
            if !(a.name.eq_ignore_ascii_case("Kaspersky Endpoint Security")||a.name.eq_ignore_ascii_case("Kaspersky Endpoint Security for Mac")){continue}
            if !a.bundle_id.as_deref().is_some_and(|v|v.to_ascii_lowercase().starts_with("com.kaspersky."))&&!a.signer.as_deref().is_some_and(|v|v.to_ascii_lowercase().contains("kaspersky")){continue}
            let known=["12.0.0.325","12.1.0.553","12.2.0.694"];
            let combined=a.short_version.as_deref().zip(a.build_version.as_deref()).map(|(s,b)|format!("{s}.{b}"));
            let v=a.build_version.as_deref().filter(|v|known.contains(v)).or_else(||a.short_version.as_deref().filter(|v|known.contains(v))).or_else(||combined.as_deref().filter(|v|known.contains(v)));
            if let Some(v)=v{found.insert((a.name.clone(),v.to_owned()));}
        }
    }else{
        for p in i.packages.iter().filter(|p|p.source=="rpm"||p.source=="apt"){
            if p.name=="kesl"||p.source=="rpm"&&p.name.rsplit_once('.').is_some_and(|(n,_)|n=="kesl"){
                found.insert((p.name.clone(),p.version.clone()));
            }
        }
    }
    found.into_iter().map(|(name,v)|json!({"cve":"CVE-2025-64984","priority":"medium","source_package":name,"source_version":v,"fixed_source_version":Value::Null,"binaries":[name],
        "state":"reported_needs_review","vendor":"kaspersky","evidence":"kaspersky_advisory_review","advisory_url":"https://support.kaspersky.com/vulnerability/list-of-advisories/12430#181125",
        "detail":"Vendor bulletin 2025-11-18: antivirus database release date and applicable build must be verified; no patch is authorized."})).collect()
}
pub(super) fn is_review(v:&Value)->bool{matches!(v["evidence"].as_str(),Some("nvd_applicability_review"|"kaspersky_advisory_review"))}
pub(super) fn merge(path:&std::path::Path,i:&Inventory,mut base:Value)->Value{
    let (products,total,mapped)=products(i);
    let mut supplemental=kaspersky(i);
    let vendor_matches=supplemental.len();
    let (state,years,nvd_matches)=match lookup(path,i,&products){
        Ok((rows,years))=>{let n=rows.len();supplemental.extend(rows);("partial",years,n)},
        Err(_)=>("feed_unavailable",0,0),
    };
    base["supplemental"]=json!({"status":state,"nvd_years":years,"inventory_records":total,"mapped_records":mapped,"unmapped_records":total.saturating_sub(mapped),"nvd_matches":nvd_matches,"kaspersky_matches":vendor_matches,"coverage":"explicit_product_aliases_and_simple_numeric_cpe_only"});
    if supplemental.is_empty(){return base}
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
    #[test]fn reject_complex_and_unbounded(){
        let m=json!({"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"});
        assert!(simple_criteria(&config(m.clone())).is_empty());
        let mut m=m;m["versionEndExcluding"]=json!("123");let mut c=config(m);
        c[0]["operator"]=json!("AND");assert!(simple_criteria(&c).is_empty());
    }
    #[test]fn replace_is_transactional_and_rejection_removes_matches(){
        let c=Connection::open_in_memory().unwrap();initialize(&c).unwrap();
        let m=json!({"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*","versionEndExcluding":"123"});
        replace(&c,"CVE-2025-1234","Analyzed",&config(m)).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM nvd_app_match",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        replace(&c,"CVE-2025-1234","Rejected",&[]).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM nvd_app_match",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
}

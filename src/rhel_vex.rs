//! Central Red Hat Product Security CSAF VEX snapshot. This is intentionally
//! a product/component review feed, not a proof of affected installed bytes or
//! an approval authority. Exact native DNF advisories remain independent.
use crate::{Inventory,now,patch,vendor_evidence,vulnerability::{Error,SyncState}};
use rusqlite::{Connection,OpenFlags,params};
use serde::Deserialize;
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},io::{BufReader,Read,Write},path::{Path,PathBuf},time::Duration};
pub const BASE:&str="https://security.access.redhat.com/data/csaf/v2/vex/";
const MAX_DOWNLOAD:u64=1024*1024*1024;
const MAX_DECOMPRESSED:u64=64*1024*1024*1024;
// The 2026-11-29 verified vendor snapshot contains documents up to 166,269,141 bytes.
// Keep a bounded record limit, and stream only the schema fields used below.
const MAX_RECORD:u64=256*1024*1024;
const MAX_ROWS:usize=5_000_000;
const STALE:i64=10*86400;
const MAX_DOCS:usize=150_000;
const MAX_MATCHES:usize=50_000;
pub fn cache_path(db:&Path)->PathBuf{let mut n=db.as_os_str().to_os_string();n.push(".rhel-vex.sqlite");PathBuf::from(n)}
pub fn major(i:&Inventory)->Option<&str>{
    if i.platform!=crate::Platform::Linux||i.distro_id.as_deref()!=Some("rhel"){return None}
    i.distro_version.as_deref()?.split('.').next().filter(|v|matches!(*v,"8"|"9"|"10"))
}
pub fn ordinary_release(evr:&str,major:&str)->bool{
    if !patch::rpm_evr(evr){return false}
    let marker=format!(".el{major}");let Some((_,release))=evr.rsplit_once('-')else{return false};
    let Some((_,rest))=release.split_once(&marker)else{return false};
    rest.is_empty()||rest.starts_with('.')||rest.starts_with('_')
}
fn component_name(s:&str)->bool{patch::rpm_name(&format!("{s}.noarch"))}
// Do not match EUS, SAP, AUS, OpenShift, module streams, or other products.
fn base_product(cpe:&str)->Option<&'static str>{
    match cpe{"cpe:/o:redhat:enterprise_linux:8"=>Some("8"),"cpe:/o:redhat:enterprise_linux:9"=>Some("9"),"cpe:/o:redhat:enterprise_linux:10"=>Some("10"),_=>None}
}
fn priority(s:&str)->&'static str{match s.trim().to_ascii_lowercase().as_str(){"critical"=>"critical","important"=>"high","moderate"=>"medium","low"=>"low",_=>"unknown"}}
#[derive(Debug,Clone,PartialEq,Eq,PartialOrd,Ord)]struct Row{major:String,component:String,arch:String,cve:String,priority:String,state:String}
// Deserialize just the fields used for RHEL review. Unknown CSAF fields
// (including large descriptions, fixes, references and product metadata) are
// consumed without building a serde_json::Value DOM or an entire raw buffer.
#[derive(Deserialize)]
struct VexDocument{
    document:Document,
    #[serde(default)] product_tree:ProductTree,
    #[serde(default)] vulnerabilities:Vec<Vulnerability>,
}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Document{category:String,csaf_version:String,publisher:Publisher,tracking:Tracking,aggregate_severity:Severity}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Publisher{name:String,namespace:String}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Tracking{id:String}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Severity{text:String}
#[derive(Default,Deserialize)]
#[serde(default)]
struct ProductTree{branches:Vec<Branch>,relationships:Vec<Relationship>}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Branch{category:String,product:Option<Product>,branches:Vec<Branch>}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Product{product_id:String,product_identification_helper:Identification}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Identification{cpe:Option<String>,purl:Option<String>}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Relationship{category:String,product_reference:String,relates_to_product_reference:String,full_product_name:ProductId}
#[derive(Default,Deserialize)]
#[serde(default)]
struct ProductId{product_id:String}
#[derive(Default,Deserialize)]
#[serde(default)]
struct Vulnerability{cve:String,product_status:ProductStatus}
#[derive(Default,Deserialize)]
#[serde(default)]
struct ProductStatus{known_affected:Vec<String>,under_investigation:Vec<String>,fixed:Vec<String>,known_not_affected:Vec<String>}

// Only unversioned Red Hat RPM PURLs from the product tree are accepted.
// A source RPM name is not assumed to be a binary name. Any qualifier other
// than architecture is excluded.
fn component(p:&Product)->Option<(&str,&str)>{
    let purl=p.product_identification_helper.purl.as_deref()?.strip_prefix("pkg:rpm/redhat/")?;
    let (name,arch)=purl.split_once("?arch=")?;
    if !component_name(name)||!matches!(arch,"src"|"noarch"|"x86_64"|"aarch64"|"ppc64le"|"s390x"|"i686"){return None}
    Some((name,arch))
}
fn branches<'a>(nodes:&'a [Branch],products:&mut BTreeMap<&'a str,&'static str>,components:&mut BTreeMap<&'a str,(&'a str,&'a str)>,depth:u8)->Result<(),Error>{
    if depth>20{return Err("VEX branch depth exceeded".into())}
    for node in nodes{
        if let Some(p)=&node.product{
            let id=p.product_id.as_str();
            if !id.is_empty(){
                if node.category=="product_name"{
                    if let Some(v)=p.product_identification_helper.cpe.as_deref().and_then(base_product){products.insert(id,v);}
                }else if node.category=="product_version"{
                    if let Some(v)=component(p){components.insert(id,v);}
                }
            }
        }
        branches(&node.branches,products,components,depth+1)?;
    }Ok(())
}
fn parse<R:Read>(raw:R,expected:&str)->Result<Vec<Row>,Error>{
    let doc:VexDocument=serde_json::from_reader(BufReader::with_capacity(64*1024,raw))?;
    let d=&doc.document;
    if d.category!="csaf_vex"||d.csaf_version!="2.0"||d.publisher.name!="Red Hat Product Security"||d.publisher.namespace!="https://www.redhat.com"{return Err("unexpected Red Hat VEX document schema/publisher".into())}
    let id=d.tracking.id.as_str();
    if !vendor_evidence::cve(id){return Err("invalid VEX CVE ID".into())}
    // Check the tracking ID even if the document has zero relevant RHEL rows.
    if id!=expected{return Err("VEX filename/CVE mismatch".into())}
    let sev=priority(&d.aggregate_severity.text);
    let mut products=BTreeMap::new();let mut components=BTreeMap::new();
    branches(&doc.product_tree.branches,&mut products,&mut components,0)?;
    let mut relations=BTreeMap::new();
    for r in &doc.product_tree.relationships{
        if r.category!="default_component_of"||r.full_product_name.product_id.is_empty(){continue}
        if let (Some(major),Some((name,arch)))=(products.get(r.relates_to_product_reference.as_str()).copied(),components.get(r.product_reference.as_str()).copied()){
            relations.insert(r.full_product_name.product_id.as_str(),(major,name,arch));
        }
    }
    let mut out=BTreeSet::new();
    for v in &doc.vulnerabilities{
        if v.cve!=id{continue}
        let ps=&v.product_status;
        // An explicitly fixed/not-affected related product excludes a finding
        // for the same product/component/architecture.
        let excluded:BTreeSet<_>=ps.fixed.iter().chain(&ps.known_not_affected).filter_map(|p|relations.get(p.as_str()).copied()).collect();
        for (refs,state) in [(&ps.known_affected,"reported_needs_review"),(&ps.under_investigation,"vendor_investigating")]{
            for idref in refs{
                let Some(&(major,name,arch))=relations.get(idref.as_str())else{continue};
                if excluded.contains(&(major,name,arch)){continue}
                out.insert(Row{major:major.into(),component:name.into(),arch:arch.into(),cve:id.into(),priority:sev.into(),state:state.into()});
                if out.len()>MAX_ROWS{return Err("VEX document row limit exceeded".into())}
            }
        }
    }
    Ok(out.into_iter().collect())
}
fn init(c:&Connection)->Result<(),Error>{c.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE metadata(fetched_at INTEGER NOT NULL,rows INTEGER NOT NULL,documents INTEGER NOT NULL,snapshot TEXT NOT NULL); CREATE TABLE entries(major TEXT NOT NULL,component TEXT NOT NULL,arch TEXT NOT NULL,cve TEXT NOT NULL,priority TEXT NOT NULL,state TEXT NOT NULL,PRIMARY KEY(major,component,arch,cve,state)) WITHOUT ROWID;")?;Ok(())}
fn snapshot_name(s:&str)->bool{
    let Some(d)=s.strip_prefix("csaf_vex_").and_then(|v|v.strip_suffix(".tar.zst"))else{return false};let b=d.as_bytes();b.len()==10&&b[4]==b'-'&&b[7]==b'-'&&b.iter().enumerate().all(|(i,b)|i==4||i==7||b.is_ascii_digit())
}
/// Stream the official archive. No extracted paths or unbounded document list.
fn import<R:Read>(reader:R,path:&Path,snapshot:&str)->Result<usize,Error>{
    let mut c=Connection::open(path)?;init(&c)?;let tx=c.transaction()?;let mut archive=tar::Archive::new(reader.take(MAX_DECOMPRESSED+1));
    let mut n=0usize;let mut docs=0usize;let mut ids=BTreeSet::new();
    {let mut q=tx.prepare("INSERT OR IGNORE INTO entries VALUES(?1,?2,?3,?4,?5,?6)")?;
    for e in archive.entries()?{let mut e=e?;if !e.header().entry_type().is_file(){continue}
        let path=e.path()?;let Some(name)=path.file_name().and_then(|v|v.to_str()).map(str::to_owned)else{continue};
        let lower=name.to_ascii_lowercase();let Some(cve)=lower.strip_suffix(".json").filter(|v|v.starts_with("cve-")).map(str::to_ascii_uppercase)else{continue};
        if !vendor_evidence::cve(&cve){return Err(format!("invalid VEX archive filename: {}",name.escape_debug().take(120).collect::<String>()).into())}
        if !ids.insert(cve.clone()){return Err(format!("duplicate VEX archive record: {cve}").into())}
        if e.size()>MAX_RECORD{return Err(format!("oversized VEX archive record: {cve}, {} bytes (limit {MAX_RECORD})",e.size()).into())}
        docs+=1;if docs>MAX_DOCS{return Err("VEX document count limit exceeded".into())}
        for row in parse(&mut e,&cve).map_err(|e|format!("VEX document {cve}: {e}"))?{
            n+=q.execute(params![row.major,row.component,row.arch,row.cve,row.priority,row.state])?;
            if n>MAX_ROWS{return Err("VEX row limit exceeded".into())}
        }
    }}
    let mut decoder=archive.into_inner();std::io::copy(&mut decoder,&mut std::io::sink())?;if decoder.limit()==0{return Err("VEX decompressed size limit exceeded".into())}
    if docs==0||n==0{return Err("empty/no supported RHEL VEX data".into())}
    tx.execute("INSERT INTO metadata VALUES(?1,?2,?3,?4)",params![now(),n as i64,docs as i64,snapshot])?;tx.commit()?;Ok(n)
}
pub fn import_archive(file:&Path,path:&Path,snapshot:&str)->Result<usize,Error>{
    if !snapshot_time(snapshot).is_some_and(|t|t<=now()+86400){return Err("invalid VEX snapshot name".into())}
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));let temp=tempfile::NamedTempFile::new_in(parent)?;
    let f=std::fs::File::open(file)?;if f.metadata()?.len()>MAX_DOWNLOAD{return Err("VEX archive too large".into())}
    let n=import(zstd::stream::read::Decoder::new(f)?,temp.path(),snapshot)?;
    temp.as_file().sync_all()?;temp.persist(path).map_err(|e|e.error)?;println!("Red Hat VEX snapshot {snapshot}: {n} component/CVE records");Ok(n)
}
fn read(path:&Path)->Result<Connection,rusqlite::Error>{Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)}
fn meta(path:&Path)->Result<(i64,i64,i64,String),rusqlite::Error>{read(path)?.query_row("SELECT fetched_at,rows,documents,snapshot FROM metadata",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))}
// UTC day conversion without locale or a new time dependency; reject invalid dates.
fn snapshot_time(name:&str)->Option<i64>{
    if !snapshot_name(name){return None}let d=&name[9..19];let y:i64=d[0..4].parse().ok()?;let m:usize=d[5..7].parse().ok()?;let day:i64=d[8..10].parse().ok()?;
    if !(1970..=2100).contains(&y)||!(1..=12).contains(&m){return None}let leap=|y:i64|y%4==0&&(y%100!=0||y%400==0);let months=[31,if leap(y){29}else{28},31,30,31,30,31,31,30,31,30,31];
    if day<1||day>months[m-1]{return None}let years=(1970..y).map(|a|if leap(a){366}else{365}).sum::<i64>();Some((years+months[..m-1].iter().sum::<i64>()+day-1)*86400)
}
pub fn metadata(path:&Path)->Value{meta(path).map(|(t,n,d,s)|{let published=snapshot_time(&s);json!({"checked_at":t,"rows":n,"documents":d,"snapshot":s,"source_at":published,"fresh":published.is_some_and(|p|p<=now()+86400&&now().saturating_sub(p)<=STALE)})}).unwrap_or(Value::Null)}
async fn bounded_text(client:&reqwest::Client,url:&str,max:usize)->Result<String,Error>{
    let mut r=client.get(url).send().await?.error_for_status()?;let mut out=Vec::new();while let Some(chunk)=r.chunk().await?{if out.len()+chunk.len()>max{return Err("VEX metadata too large".into())}out.extend_from_slice(&chunk)}Ok(String::from_utf8(out)?)
}
async fn refresh_inner(path:PathBuf,state:&SyncState)->Result<usize,Error>{
    let client=reqwest::Client::builder().connect_timeout(Duration::from_secs(30)).timeout(Duration::from_secs(3600)).redirect(reqwest::redirect::Policy::none()).build()?;
    let name=bounded_text(&client,&format!("{BASE}archive_latest.txt"),256).await?.trim().to_owned();
    let time=snapshot_time(&name).filter(|t|*t<=now()+86400).ok_or("invalid Red Hat VEX archive pointer")?;
    if let Ok((_,n,_,current))=meta(&path){if current==name{return Ok(n as usize)}if snapshot_time(&current).is_some_and(|t|t>time){return Err("VEX archive rollback rejected".into())}}
    let checksum=bounded_text(&client,&format!("{BASE}{name}.sha256"),1024).await?;let parts:Vec<_>=checksum.split_whitespace().collect();
    if parts.len()!=2||parts[0].len()!=64||!parts[0].bytes().all(|b|b.is_ascii_hexdigit())||parts[1].trim_start_matches('*')!=name{return Err("invalid VEX checksum file".into())}
    let mut r=client.get(format!("{BASE}{name}")).send().await?.error_for_status()?;let total=r.content_length();if total.is_some_and(|n|n>MAX_DOWNLOAD){return Err("VEX archive too large".into())}
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));let mut archive=tempfile::NamedTempFile::new_in(parent)?;let mut hash=Sha256::new();let mut size=0u64;
    while let Some(chunk)=r.chunk().await?{size+=chunk.len() as u64;if size>MAX_DOWNLOAD{return Err("VEX archive too large".into())}hash.update(&chunk);archive.write_all(&chunk)?;state.progress(size,total)}
    if format!("{:x}",hash.finalize())!=parts[0].to_ascii_lowercase(){return Err("VEX archive SHA-256 mismatch".into())}
    state.importing();archive.as_file().sync_all()?;
    tokio::task::spawn_blocking(move||import_archive(archive.path(),&path,&name)).await?
}
pub async fn refresh(path:PathBuf,state:&SyncState)->Result<usize,Error>{state.start();let r=refresh_inner(path,state).await;state.done(&r);r}
// Caller decides when an enrolled RHEL workstation exists; manual requests
// always work. Check pointer daily; unchanged weekly archives are not redownloaded.
pub async fn maintain(path:PathBuf,state:SyncState,needed:impl Fn()->bool+Send+'static){
    let mut checked=0;loop{
        let queued=state.status()["phase"]=="queued";
        let due=if state.status()["phase"]=="error"{3600}else{state.interval_hours()*3600};
        if queued||(needed()||meta(&path).is_ok())&&now().saturating_sub(checked)>=due{
            checked=now();if let Err(e)=refresh(path.clone(),&state).await{eprintln!("Red Hat VEX sync failed; retaining previous snapshot: {e}")}
        }else if meta(&path).is_ok(){state.mark_ready_if_idle()}
        state.wait().await;
    }
}
/// Agent source identity is local RPM metadata, not an attestation; findings
/// are deliberately only review candidates, never a package approval source.
fn findings(path:&Path,i:&Inventory)->Result<Vec<Value>,Error>{
    let release=major(i).ok_or("unsupported release")?;let c=read(path)?;
    let mut out=BTreeMap::<(String,String,String),Value>::new();
    let mut q=c.prepare("SELECT cve,priority,state,arch FROM entries WHERE major=?1 AND component=?2")?;
    for p in i.packages.iter().filter(|p|p.source=="rpm"){
        let Some(source)=p.source_package.as_deref().filter(|s|component_name(s))else{continue};let Some((binary,arch))=p.name.rsplit_once('.')else{continue};
        if !patch::rpm_name(&p.name)||!ordinary_release(&p.version,release){continue}
        for (component,is_source) in [(source,true),(binary,false)]{
            let mut rows=q.query(params![release,component])?;
            while let Some(r)=rows.next()?{let id:String=r.get(0)?;let priority:String=r.get(1)?;let state:String=r.get(2)?;let a:String=r.get(3)?;
                if !(is_source&&a=="src"||!is_source&&a==arch){continue}
                let key=(id.clone(),p.name.clone(),p.version.clone());
                let item=json!({"cve":id,"priority":priority,"source_package":component,"source_version":p.version,"fixed_source_version":null,"binaries":[p.name],"state":state,"vendor":"rhel","evidence":"redhat_vex","component_scope":if is_source{"source"}else{"binary"}});
                out.entry(key).and_modify(|old|if old["state"]=="vendor_investigating"&&state=="reported_needs_review"{*old=item.clone()}).or_insert(item);
                if out.len()>MAX_MATCHES{return Err("VEX match limit exceeded".into())}
            }
        }
    }Ok(out.into_values().collect())
}
pub fn assess(path:&Path,i:&Inventory,limit:usize)->Value{
    let mut native=vendor_evidence::rpm_assess(i,usize::MAX);native["vendor"]=json!("rhel");native["native_status"]=native["status"].clone();let m=metadata(path);
    native["central_feed"]=m.clone();native["central_status"]=json!(if m.is_null(){"feed_unavailable"}else if m["fresh"]!=true{"stale"}else{"ready"});
    if !crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,7,5))||!patch::source_verified(i,patch::PatchSource::Rpm)||!i.sources.iter().any(|s|s.source=="rpm_vendor_identity"&&s.state=="ok"){
        native["central_status"]=json!("agent_upgrade_required");if let Some(items)=native["items"].as_array_mut(){items.truncate(limit)}return native
    }
    if m.is_null(){if let Some(items)=native["items"].as_array_mut(){items.truncate(limit)}return native}
    let central=match findings(path,i){Ok(v)=>v,Err(e)=>{eprintln!("RHEL VEX assessment: {e}");native["central_status"]=json!("feed_unavailable");if let Some(items)=native["items"].as_array_mut(){items.truncate(limit)}return native}};
    let mut items=native["items"].as_array().cloned().unwrap_or_default();let native_keys:BTreeSet<_>=items.iter().filter_map(|v|Some((v["cve"].as_str()?.to_owned(),v["binaries"].get(0)?.as_str()?.to_owned()))).collect();
    for v in central{let key=(v["cve"].as_str().unwrap_or("").to_owned(),v["binaries"][0].as_str().unwrap_or("").to_owned());if !native_keys.contains(&key){items.push(v)}}
    let mut cves=BTreeSet::new();let mut critical=BTreeSet::new();let mut high=BTreeSet::new();let mut review=BTreeSet::new();let mut investigating=BTreeSet::new();
    for v in &items{let id=v["cve"].as_str().unwrap_or("");cves.insert(id);if v["priority"]=="critical"{critical.insert(id);}else if v["priority"]=="high"{high.insert(id);}if v["state"]=="reported_needs_review"{review.insert(id);}else if v["state"]=="vendor_investigating"{investigating.insert(id);}}
    let review_total=review.union(&investigating).count();let (total,cve_count,critical,high,review,investigating)=(items.len(),cves.len(),critical.len(),high.len(),review.len(),investigating.len());items.truncate(limit);
    native["status"]=json!(if native["status"]=="stale"||m["fresh"]!=true{"stale"}else{"partial"});native["coverage"]=json!("native_advisories_and_central_vex_review");native["total"]=json!(total);native["cve_count"]=json!(cve_count);native["critical"]=json!(critical);native["high"]=json!(high);native["review_cves"]=json!(review);native["investigating_cves"]=json!(investigating);native["review_total"]=json!(review_total);native["items"]=json!(items);native
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn archive_pointer(){assert_eq!(snapshot_time("csaf_vex_1970-01-01.tar.zst"),Some(0));assert_eq!(snapshot_time("csaf_vex_2026-02-29.tar.zst"),None);assert!(!snapshot_name("../csaf_vex_2026-12-01.tar.zst"));}
}

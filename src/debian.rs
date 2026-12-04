//! Official Debian Security Tracker: source package and suite-specific ranges.
//! This is an assessment feed, not an instruction to install packages.
use crate::{Inventory,now,patch,vulnerability::{Error,SyncState}};
use rusqlite::{Connection,OpenFlags,params};
use serde::Deserialize;
use serde_json::{Value,json};
use std::{cmp::Ordering,collections::{BTreeMap,BTreeSet},io::{Read,Write},path::{Path,PathBuf},time::Duration};

pub const URL:&str="https://security-tracker.debian.org/tracker/data/json";
const MAX_BYTES:u64=256*1024*1024;
const MAX_ROWS:usize=2_000_000;
const STALE:i64=48*3600;
const SUITES:[&str;3]=["bullseye","bookworm","trixie"];
fn suite(i:&Inventory)->Option<&'static str>{
    if i.platform!=crate::Platform::Linux||i.distro_id.as_deref()!=Some("debian"){return None}
    match i.distro_version.as_deref(){Some("11")=>Some("bullseye"),Some("12")=>Some("bookworm"),Some("13")=>Some("trixie"),_=>None}
}
pub fn cache_path(db:&Path)->PathBuf{
    let mut name=db.as_os_str().to_os_string();name.push(".debian-tracker.sqlite");PathBuf::from(name)
}
#[derive(Deserialize)]struct Issue{
    #[serde(default)]releases:BTreeMap<String,Release>,
}
#[derive(Deserialize)]struct Release{
    status:String,
    #[serde(default)]fixed_version:Option<String>,
    #[serde(default)]urgency:Option<String>,
}
fn source_name(name:&str)->bool{
    name.len()<=200&&patch::package_name(&format!("{name}:all"))
}
fn cve(id:&str)->bool{
    let Some((year,n))=id.strip_prefix("CVE-").and_then(|v|v.split_once('-'))else{return false};
    year.len()==4&&(4..=20).contains(&n.len())&&year.bytes().chain(n.bytes()).all(|b|b.is_ascii_digit())
}
fn priority(urgency:Option<&str>)->&'static str{
    match urgency{Some("high")=>"high",Some("medium")=>"medium",Some("low")=>"low",Some("unimportant")=>"negligible",_=>"unknown"}
}
fn import<R:Read>(reader:R,path:&Path)->Result<usize,Error>{
    // Stream the top-level source package map: only one source's CVEs are
    // resident at a time; the database is never modified in place.
    let mut c=Connection::open(path)?;
    c.execute_batch("PRAGMA journal_mode=DELETE;
        CREATE TABLE metadata(fetched_at INTEGER NOT NULL,rows INTEGER NOT NULL);
        CREATE TABLE suites(suite TEXT PRIMARY KEY);
        CREATE TABLE entries(suite TEXT NOT NULL,source TEXT NOT NULL,cve TEXT NOT NULL,priority TEXT NOT NULL,fixed TEXT,state TEXT NOT NULL,PRIMARY KEY(suite,source,cve)) WITHOUT ROWID;")?;
    let tx=c.transaction()?;
    struct Visitor<'a>{tx:&'a Connection}
    impl<'de> serde::de::Visitor<'de> for Visitor<'_>{
        type Value=usize;
        fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("Debian source package security tracker map")}
        fn visit_map<M:serde::de::MapAccess<'de>>(self,mut map:M)->Result<usize,M::Error>{
            use serde::de::Error as _;
            let mut rows=0;let mut suites=BTreeSet::new();
            let mut insert=self.tx.prepare("INSERT INTO entries VALUES(?1,?2,?3,?4,?5,?6)").map_err(M::Error::custom)?;
            while let Some((name,issues))=map.next_entry::<String,BTreeMap<String,Issue>>()?{
                if !source_name(&name){continue}
                for (id,issue) in issues{
                    if !cve(&id){continue}
                    for (suite,r) in issue.releases{
                        if !SUITES.contains(&suite.as_str()){continue}
                        suites.insert(suite.clone());
                        // "0" explicitly means not affected. Undetermined,
                        // unsupported and malformed statuses are not findings.
                        if r.fixed_version.as_deref()==Some("0")||r.urgency.as_deref()==Some("unimportant"){continue}
                        let fixed=r.fixed_version.as_deref().filter(|v|patch::debian_cmp(v,v)==Some(Ordering::Equal));
                        let (fixed,state)=match r.status.as_str(){
                            "resolved" if fixed.is_some()=>(fixed,"affected_version"),
                            "open"=>(fixed,"reported_needs_review"),
                            _=>continue
                        };
                        insert.execute(params![suite,name,id,priority(r.urgency.as_deref()),fixed,state]).map_err(M::Error::custom)?;
                        rows+=1;if rows>MAX_ROWS{return Err(M::Error::custom("Debian row limit exceeded"))}
                    }
                }
            }
            if rows==0||suites.is_empty(){return Err(M::Error::custom("empty Debian tracker feed"))}
            for suite in suites{self.tx.execute("INSERT INTO suites VALUES(?1)",[suite]).map_err(M::Error::custom)?;}
            Ok(rows)
        }
    }
    let mut bounded=reader.take(MAX_BYTES+1);
    let mut de=serde_json::Deserializer::from_reader(std::io::BufReader::new(&mut bounded));
    let n=serde::Deserializer::deserialize_map(&mut de,Visitor{tx:&tx})?;
    de.end()?;drop(de);
    if bounded.limit()==0{return Err("Debian feed exceeds size limit".into())}
    tx.execute("INSERT INTO metadata VALUES(?1,?2)",params![now(),n as i64])?;tx.commit()?;Ok(n)
}
pub fn import_json(file:&Path,path:&Path)->Result<usize,Error>{
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let target=tempfile::NamedTempFile::new_in(parent)?;
    let n=import(std::fs::File::open(file)?,target.path())?;
    target.as_file().sync_all()?;target.persist(path).map_err(|e|e.error)?;
    println!("Debian Security Tracker refreshed: {n} suite/source/CVE records");Ok(n)
}
fn read(path:&Path)->Result<Connection,rusqlite::Error>{Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)}
fn updated(c:&Connection)->Result<i64,rusqlite::Error>{c.query_row("SELECT fetched_at FROM metadata",[],|r|r.get(0))}
pub fn metadata(path:&Path)->Value{
    (||->Result<Value,rusqlite::Error>{let c=read(path)?;let t=updated(&c)?;let n:i64=c.query_row("SELECT rows FROM metadata",[],|r|r.get(0))?;Ok(json!({"checked_at":t,"rows":n,"fresh":now().saturating_sub(t)<=STALE}))})().unwrap_or(Value::Null)
}
async fn refresh_inner(path:PathBuf,state:&SyncState)->Result<usize,Error>{
    let client=reqwest::Client::builder().connect_timeout(Duration::from_secs(30)).timeout(Duration::from_secs(600))
        .redirect(reqwest::redirect::Policy::none()).build()?;
    let mut resp=client.get(URL).send().await?.error_for_status()?;
    let total=resp.content_length();if total.is_some_and(|n|n>MAX_BYTES){return Err("Debian feed exceeds size limit".into())}
    state.progress(0,total);
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut file=tempfile::NamedTempFile::new_in(parent)?;let mut size=0u64;
    while let Some(chunk)=resp.chunk().await?{
        size+=chunk.len() as u64;if size>MAX_BYTES{return Err("Debian feed exceeds size limit".into())}
        file.write_all(&chunk)?;state.progress(size,total);
    }
    file.as_file().sync_all()?;state.importing();
    tokio::task::spawn_blocking(move||import_json(file.path(),&path)).await?
}
pub async fn refresh(path:PathBuf,state:&SyncState)->Result<usize,Error>{
    state.start();let r=refresh_inner(path,state).await;state.done(&r);r
}
pub async fn maintain(path:PathBuf,state:SyncState){
    loop{
        let age=read(&path).and_then(|c|updated(&c)).map(|t|now().saturating_sub(t)).unwrap_or(i64::MAX);
        if state.status()["phase"]=="queued"||age>=state.interval_hours()*3600{
            if let Err(e)=refresh(path.clone(),&state).await{eprintln!("Debian tracker sync failed; retaining previous cache: {e}")}
        }else{state.mark_ready_if_idle()}
        state.wait().await;
    }
}
const SCOPE:&str="Debian standard APT source versions; backports and third-party package provenance require review; manual CVE approval only for qualifying APT evidence; policies remain Ubuntu-only";
pub fn assess(path:&Path,i:&Inventory,limit:usize)->Value{
    let result=(||->Result<Value,Error>{
        let Some(suite)=suite(i)else{return Ok(json!({"status":"release_not_covered","items":[]}))};
        if !patch::inventory_verified(i){return Ok(json!({"status":"incomplete_inventory","items":[]}))}
        if !path.is_file(){return Ok(json!({"status":"feed_unavailable","items":[]}))}
        let c=read(path)?;let fetched_at=updated(&c)?;
        let exists:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM suites WHERE suite=?1)",[suite],|r|r.get(0))?;
        if !exists{return Ok(json!({"status":"release_not_covered","fetched_at":fetched_at,"items":[]}))}
        let mut sources=BTreeMap::<(&str,&str),Vec<&str>>::new();let mut excluded=0;
        for p in i.packages.iter().filter(|p|p.source=="apt"){
            let (Some(name),Some(v))=(p.source_package.as_deref(),p.source_version.as_deref())else{return Ok(json!({"status":"incomplete_inventory","items":[]}))};
            if !source_name(name)||patch::debian_cmp(v,v).is_none(){return Ok(json!({"status":"incomplete_inventory","items":[]}))}
            if v.contains("~bpo")||v.contains("+bpo"){excluded+=1;continue}
            sources.entry((name,v)).or_default().push(&p.name);
        }
        if sources.is_empty(){return Ok(json!({"status":"incomplete_inventory","items":[]}))}
        let mut q=c.prepare("SELECT cve,priority,fixed,state FROM entries WHERE suite=?1 AND source=?2")?;
        let mut items=Vec::new();let mut cves=BTreeSet::new();let mut high=BTreeSet::new();let mut total=0usize;
        for ((name,version),binaries) in sources{
            let mut rows=q.query(params![suite,name])?;
            while let Some(row)=rows.next()?{
                let id:String=row.get(0)?;let p:String=row.get(1)?;let fixed:Option<String>=row.get(2)?;let state:String=row.get(3)?;
                if fixed.as_deref().is_some_and(|v|patch::debian_cmp(version,v)!=Some(Ordering::Less)){continue}
                total+=1;cves.insert(id.clone());if p=="high"{high.insert(id.clone());}
                if items.len()<limit{items.push(json!({"cve":id,"priority":p,"source_package":name,"source_version":version,"fixed_source_version":fixed,"binaries":binaries,"state":state,"vendor":"debian"}))}
            }
        }
        Ok(json!({"status":if now().saturating_sub(fetched_at)>STALE{"stale"}else{"ok"},"fetched_at":fetched_at,"critical":0,"high":high.len(),"total":total,"cve_count":cves.len(),"items":items,"release":suite,"excluded_backports":excluded}))
    })();
    let mut a=result.unwrap_or_else(|e|{eprintln!("Debian tracker assessment: {e}");json!({"status":"feed_unavailable","items":[]})});
    a["vendor"]=json!("debian");a["scope"]=json!(SCOPE);a
}

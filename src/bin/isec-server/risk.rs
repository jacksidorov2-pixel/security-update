//! Public exploit/severity enrichment. The separate local database has no
//! asset data. Never use these scores to declare a package vulnerable or
//! automatically approve an update; the vendor-specific index owns that.
use super::*;
use flate2::read::GzDecoder;
use serde::Serialize;
use serde::de::{DeserializeSeed,Visitor,MapAccess,SeqAccess,IgnoredAny,Error as DeError};
use tokio::io::AsyncWriteExt;
use std::{io::{Read,BufRead,BufReader},path::{Path as FsPath,PathBuf},time::Duration};
const KEV_URL:&str="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const KEV_MIRROR:&str="https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
const EPSS_URL:&str="https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const EDB_URL:&str="https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv";
const EDB_KALI:&str="https://gitlab.com/kalilinux/packages/exploitdb/-/raw/kali/master/files_exploits.csv";
const NVD_BASE:&str="https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-";
const DAY:i64=86400;
const MAX_NVD:u64=1024*1024*1024;
type ErrBox=Box<dyn std::error::Error+Send+Sync>;
type R<T>=Result<T,ErrBox>;

pub(super) fn cache_path(db:&FsPath)->PathBuf{let mut p=db.as_os_str().to_os_string();p.push(".risk.sqlite");PathBuf::from(p)}
pub(super) fn open(path:&FsPath)->R<Connection>{
    let c=Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(10))?;
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
    CREATE TABLE IF NOT EXISTS risk_meta(source TEXT PRIMARY KEY,checked_at INTEGER NOT NULL,source_date TEXT,records INTEGER NOT NULL,digest TEXT);
    CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY,date_added TEXT NOT NULL,due_date TEXT NOT NULL,ransomware TEXT,triage TEXT);
    CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY,score REAL NOT NULL,percentile REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS nvd(cve TEXT PRIMARY KEY,year INTEGER NOT NULL,score REAL,version TEXT,vector TEXT,source TEXT,metric_type TEXT,modified TEXT NOT NULL,status TEXT NOT NULL,seen_at INTEGER NOT NULL);")?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS exploitdb(cve TEXT NOT NULL,edb_id INTEGER NOT NULL,verified INTEGER NOT NULL,PRIMARY KEY(cve,edb_id));
    CREATE TABLE IF NOT EXISTS nvd_exploit_refs(cve TEXT PRIMARY KEY,tagged INTEGER NOT NULL);")?;
    app_cve::initialize(&c)?;
    Ok(c)
}
pub(super) fn read(path:&FsPath)->R<Connection>{
    let c=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;c.busy_timeout(Duration::from_secs(3))?;Ok(c)
}
#[derive(Clone,Debug,Serialize)]struct Meta{checked_at:i64,source_date:Option<String>,records:i64,digest:Option<String>}
fn metas(c:&Connection)->R<BTreeMap<String,Meta>>{
    let mut q=c.prepare("SELECT source,checked_at,source_date,records,digest FROM risk_meta")?;
    let rows=q.query_map([],|r|Ok((r.get(0)?,Meta{checked_at:r.get(1)?,source_date:r.get(2)?,records:r.get(3)?,digest:r.get(4)?})))?.collect::<Result<BTreeMap<_,_>,_>>()?;Ok(rows)
}
pub(super) fn metadata(c:&Connection,source:&str,date:Option<&str>,records:usize,digest:Option<&str>)->R<()>{
    c.execute("INSERT INTO risk_meta(source,checked_at,source_date,records,digest) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(source) DO UPDATE SET checked_at=excluded.checked_at,source_date=excluded.source_date,records=excluded.records,digest=excluded.digest",params![source,now(),date,records,digest])?;Ok(())
}
pub(super) fn cve_year(s:&str)->Option<u32>{
    let rest=s.strip_prefix("CVE-")?;let (year,n)=rest.split_once('-')?;
    if year.len()!=4||!(4..=19).contains(&n.len())||!year.bytes().all(|c|c.is_ascii_digit())||!n.bytes().all(|c|c.is_ascii_digit()){return None}
    let year:u32=year.parse().ok()?;(1999..=2099).contains(&year).then_some(year)
}
fn leap(y:i64)->bool{y%4==0&&(y%100!=0||y%400==0)}
pub(super) fn date_epoch(s:&str)->Option<i64>{
    let mut parts=s.split('-');let y:i64=parts.next()?.parse().ok()?;let m:usize=parts.next()?.parse().ok()?;let d:i64=parts.next()?.parse().ok()?;
    if parts.next().is_some()||s.len()!=10||!(1970..=2100).contains(&y)||!(1..=12).contains(&m){return None}
    let months=[31,if leap(y){29}else{28},31,30,31,30,31,31,30,31,30,31];
    if !(1..=months[m-1]).contains(&d){return None}
    Some(((1970..y).map(|v|if leap(v){366}else{365}).sum::<i64>()+months[..m-1].iter().sum::<i64>()+d-1)*DAY)
}
fn epss_date(value:&str)->Option<&str>{
    let date=value.get(..10)?;date_epoch(date)?;
    if value.len()==10{return Some(date)}
    let time=value.get(10..)?.strip_prefix('T')?.strip_suffix('Z')?;
    let (hms,fraction)=time.split_once('.').map_or((time,None),|(a,b)|(a,Some(b)));
    let fields:Vec<_>=hms.split(':').collect();
    if fields.len()!=3||fields.iter().any(|v|v.len()!=2||!v.bytes().all(|b|b.is_ascii_digit()))||
        fields[0].parse::<u8>().ok()?>23||fields[1].parse::<u8>().ok()?>59||fields[2].parse::<u8>().ok()?>59||
        fraction.is_some_and(|v|v.is_empty()||v.len()>9||!v.bytes().all(|b|b.is_ascii_digit())){return None}
    Some(date)
}
fn current_year()->u32{
    let mut days=now().max(0)/DAY;let mut year=1970i64;while year<2099{let n=if leap(year){366}else{365};if days<n{break}days-=n;year+=1;}year as u32
}
fn checked(meta:Option<&Meta>,max:i64)->bool{meta.is_some_and(|m|now().saturating_sub(m.checked_at)<=max)}
fn finite(v:f64,limit:f64)->bool{v.is_finite()&&(0.0..=limit).contains(&v)}
pub(super) fn bounded_file(path:&FsPath,limit:u64)->R<std::fs::File>{
    let f=std::fs::File::open(path)?;let m=f.metadata()?;if !m.is_file()||m.len()>limit{return Err("risk source file is not a bounded regular file".into())}Ok(f)
}
#[derive(Deserialize)]#[serde(rename_all="camelCase")]
struct KevFeed{date_released:String,count:usize,vulnerabilities:Vec<KevRecord>}
#[derive(Clone,Deserialize,Serialize)]#[serde(rename_all="camelCase")]
struct KevRecord{#[serde(rename="cveID")]cve_id:String,date_added:String,due_date:String,#[serde(default)]known_ransomware_campaign_use:Option<String>,#[serde(default)]forensic_triage:Option<String>}
pub(super) fn import_kev(path:&FsPath,source:&FsPath)->R<usize>{
    let feed:KevFeed=serde_json::from_reader(BufReader::new(bounded_file(source,16*1024*1024)?))?;
    let n=feed.vulnerabilities.len();
    if n==0||n>100_000||n!=feed.count||feed.date_released.get(..10).and_then(date_epoch).is_none(){return Err("invalid or incomplete KEV catalog".into())}
    let mut c=open(path)?;let tx=c.transaction()?;
    if metas(&tx)?.get("kev").and_then(|m|m.source_date.as_ref()).is_some_and(|d|d>&feed.date_released){return Err("older KEV feed rejected".into())}
    tx.execute("DELETE FROM kev",[])?;
    {let mut q=tx.prepare("INSERT INTO kev VALUES(?1,?2,?3,?4,?5)")?;
    for v in feed.vulnerabilities{
        if cve_year(&v.cve_id).is_none()||date_epoch(&v.date_added).is_none()||date_epoch(&v.due_date).is_none()||v.known_ransomware_campaign_use.as_deref().is_some_and(|s|!matches!(s,"Known"|"Unknown"))||v.forensic_triage.as_ref().is_some_and(|s|s.len()>32){return Err("invalid KEV entry".into())}
        q.execute(params![v.cve_id,v.date_added,v.due_date,v.known_ransomware_campaign_use,v.forensic_triage])?;
    }}
    metadata(&tx,"kev",Some(&feed.date_released),n,None)?;tx.commit()?;Ok(n)
}
/// Read a gzip CSV with a strict size cap, bounded lines and daily model date.
pub(super) fn import_epss(path:&FsPath,source:&FsPath)->R<usize>{
    let file=bounded_file(source,64*1024*1024)?;let dec=GzDecoder::new(file);
    let mut reader=BufReader::new(dec.take(128*1024*1024+1));let mut line=String::new();let mut size=0usize;let mut date=None;let mut header=false;let mut n=0usize;
    let mut c=open(path)?;let tx=c.transaction()?;tx.execute("DELETE FROM epss",[])?;
    {let mut q=tx.prepare("INSERT INTO epss VALUES(?1,?2,?3)")?;
    loop{
        line.clear();let k=reader.read_line(&mut line)?;if k==0{break}size+=k;if size>128*1024*1024||k>2048{return Err("EPSS CSV exceeds bounds".into())}
        let row=line.trim();
        if !header&&row.starts_with('#'){
            date=row.split(',').find_map(|x|x.trim().strip_prefix("score_date:")).and_then(epss_date).map(str::to_owned);
            continue
        }
        if !header{if row!="cve,epss,percentile"{return Err("unexpected EPSS CSV header".into())}header=true;continue}
        let cols:Vec<_>=row.split(',').collect();if cols.len()!=3||cve_year(cols[0]).is_none(){return Err("invalid EPSS CSV row".into())}
        let score:f64=cols[1].parse()?;let percentile:f64=cols[2].parse()?;
        if !finite(score,1.0)||!finite(percentile,1.0)||n>=1_500_000{return Err("invalid EPSS score or count".into())}
        q.execute(params![cols[0],score,percentile])?;n+=1;
    }}
    let date=date.ok_or("EPSS score date not present")?;
    if !header||n==0||date_epoch(&date).is_none_or(|t|t>now()+DAY){return Err("invalid EPSS daily file".into())}
    if metas(&tx)?.get("epss").and_then(|m|m.source_date.as_ref()).is_some_and(|d|d>&date){return Err("older EPSS file rejected".into())}
    metadata(&tx,"epss",Some(&date),n,None)?;tx.commit()?;Ok(n)
}
/// Only the public catalog CSV is imported, never paths, titles, URLs or exploit code.
pub(super) fn import_exploitdb(path:&FsPath,source:&FsPath)->R<usize>{
    let mut file=bounded_file(source,64*1024*1024)?;
    let mut sha=Sha256::new();let mut buf=[0u8;65536];loop{let n=file.read(&mut buf)?;if n==0{break}sha.update(&buf[..n]);}let digest=release::hex(&sha.finalize());
    use std::io::Seek;
    file.rewind()?;
    let mut c=open(path)?;let tx=c.transaction()?;
    let old=metas(&tx)?.get("exploitdb").cloned();
    if let Some(m)=old.as_ref().filter(|m|m.digest.as_deref()==Some(digest.as_str())&&m.records>=30_000&&tx.query_row("SELECT COUNT(*) FROM exploitdb",[],|r|r.get::<_,i64>(0)).unwrap_or(0)>=1000){
        metadata(&tx,"exploitdb",m.source_date.as_deref(),m.records as usize,Some(&digest))?;let n=m.records as usize;tx.commit()?;return Ok(n)
    }
    let mut csv=csv::ReaderBuilder::new().flexible(false).from_reader(BufReader::new(file));
    let headers=csv.headers()?.clone();
    let col=|name:&str|->R<usize>{let mut a=headers.iter().enumerate().filter(|(_,v)|*v==name);let i=a.next().ok_or("Exploit-DB CSV column missing")?.0;if a.next().is_some(){return Err("duplicate Exploit-DB CSV column".into())}Ok(i)};
    let (id,verified,codes,date)=(col("id")?,col("verified")?,col("codes")?,col("date_published")?);
    // The upstream CSV can contain multiple rows with the same EDB-ID.
    // Equal facts are deduplicated; conflicting CVE sets/verification flags
    // are preserved as review-only (never promote all links to verified).
    let mut seen=BTreeMap::<u32,(BTreeSet<String>,bool,bool)>::new();let mut newest=None::<String>;let mut links=0usize;let mut rows=0usize;let mut duplicate_rows=0usize;
    for row in csv.records(){
        let row=row?;rows+=1;if row.as_slice().len()>256*1024||rows>200_000{return Err("Exploit-DB CSV row/count exceeds limit".into())}
        let n:u32=row[id].parse()?;if n==0{return Err("invalid zero Exploit-DB id".into())}
        let verified=match &row[verified]{"1"=>true,"0"|""=>false,_=>return Err("invalid Exploit-DB verification marker".into())};
        let stamp=&row[date];if date_epoch(stamp).is_some()&&newest.as_deref().is_none_or(|d|stamp>d){newest=Some(stamp.to_owned());}
        let ids:BTreeSet<_>=row[codes].split(';').map(str::trim).filter(|v|cve_year(v).is_some()).map(str::to_owned).collect();
        if ids.len()>256{return Err("Exploit-DB CVE list exceeds limit".into())}
        match seen.entry(n){
            std::collections::btree_map::Entry::Vacant(e)=>{e.insert((ids,verified,false));}
            std::collections::btree_map::Entry::Occupied(mut e)=>{
                duplicate_rows+=1;let (old,flag,conflict)=e.get_mut();
                if *old!=ids||*flag!=verified{*conflict=true;old.extend(ids);}
                if old.len()>256{return Err("Exploit-DB aggregate CVE list exceeds limit".into())}
            }
        }
    }
    tx.execute("DELETE FROM exploitdb",[])?;
    let mut conflicting_ids=0usize;
    {let mut q=tx.prepare("INSERT INTO exploitdb VALUES(?1,?2,?3)")?;
    for (n,(ids,verified,conflict)) in &seen{
        if *conflict{conflicting_ids+=1}
        for cve in ids{q.execute(params![cve,n,*verified&&!*conflict])?;links+=1;}
    }}
    println!("Exploit-DB metadata: {rows} rows, {duplicate_rows} duplicate rows, {conflicting_ids} conflicting IDs (review only)");
    let n=seen.len();
    if old.as_ref().and_then(|m|m.source_date.as_deref()).zip(newest.as_deref()).is_some_and(|(old,new)|new<old){return Err("older Exploit-DB catalog rejected".into())}
    if n<30_000||links<1_000||newest.is_none()||old.as_ref().is_some_and(|m|m.records>=1000&&(n as i64)<m.records*8/10){return Err("incomplete Exploit-DB catalog".into())}
    metadata(&tx,"exploitdb",newest.as_deref(),n,Some(&digest))?;tx.commit()?;Ok(n)
}
// Deserialize the large yearly array one record at a time. The transaction
// rolls back on malformed JSON, count, size or digest, preserving the old feed.
struct NvdRecords<F>(F);
impl<'de,F:FnMut(NvdItem)->R<()>> DeserializeSeed<'de> for NvdRecords<F>{
    type Value=usize;
    fn deserialize<D:serde::Deserializer<'de>>(self,d:D)->Result<usize,D::Error>{d.deserialize_seq(self)}
}
impl<'de,F:FnMut(NvdItem)->R<()>> Visitor<'de> for NvdRecords<F>{
    type Value=usize;
    fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("NVD vulnerability records")}
    fn visit_seq<A:SeqAccess<'de>>(mut self,mut a:A)->Result<usize,A::Error>{
        let mut n=0;while let Some(v)=a.next_element()?{n+=1;if n>200_000{return Err(A::Error::custom("NVD feed count exceeds limit"))}(self.0)(v).map_err(A::Error::custom)?;}Ok(n)
    }
}
struct NvdFeed<F>(F);
impl<'de,F:FnMut(NvdItem)->R<()>> DeserializeSeed<'de> for NvdFeed<F>{
    type Value=usize;
    fn deserialize<D:serde::Deserializer<'de>>(self,d:D)->Result<usize,D::Error>{d.deserialize_map(self)}
}
impl<'de,F:FnMut(NvdItem)->R<()>> Visitor<'de> for NvdFeed<F>{
    type Value=usize;
    fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("NVD feed object")}
    fn visit_map<A:MapAccess<'de>>(mut self,mut a:A)->Result<usize,A::Error>{
        let mut n=None;while let Some(k)=a.next_key::<String>()?{if k=="vulnerabilities"{
            if n.is_some(){return Err(A::Error::custom("duplicate vulnerabilities array"))}n=Some(a.next_value_seed(NvdRecords(&mut self.0))?);
        }else{a.next_value::<IgnoredAny>()?;}}n.filter(|n|*n>0).ok_or_else(||A::Error::custom("empty NVD feed"))
    }
}
#[derive(Deserialize)]struct NvdItem{cve:NvdCve}
#[derive(Deserialize)]struct NvdRef{#[serde(default)]tags:Vec<String>}
#[derive(Deserialize)]#[serde(rename_all="camelCase")]
struct NvdCve{id:String,last_modified:String,vuln_status:String,#[serde(default)]source_identifier:Option<String>,#[serde(default)]affected:Vec<Value>,#[serde(default)]metrics:NvdMetrics,#[serde(default)]configurations:Vec<Value>,#[serde(default)]references:Vec<NvdRef>}
#[derive(Default,Deserialize)]#[serde(rename_all="camelCase")]
struct NvdMetrics{#[serde(default,rename="cvssMetricV40")]cvss_metric_v40:Vec<Metric>,#[serde(default,rename="cvssMetricV31")]cvss_metric_v31:Vec<Metric>,#[serde(default,rename="cvssMetricV30")]cvss_metric_v30:Vec<Metric>,#[serde(default,rename="cvssMetricV2")]cvss_metric_v2:Vec<Metric>}
#[derive(Deserialize)]#[serde(rename_all="camelCase")]
struct Metric{source:String,#[serde(rename="type")]kind:String,cvss_data:MetricData}
#[derive(Deserialize)]#[serde(rename_all="camelCase")]
struct MetricData{version:String,vector_string:String,base_score:f64}
fn choose_metric(m:&NvdMetrics)->Option<&Metric>{
    for (v,metrics) in [("4.0",&m.cvss_metric_v40),("3.1",&m.cvss_metric_v31),("3.0",&m.cvss_metric_v30),("2.0",&m.cvss_metric_v2)]{
        let best=metrics.iter().filter(|x|x.cvss_data.version==v&&finite(x.cvss_data.base_score,10.0)&&valid_text(&x.cvss_data.vector_string,512)&&valid_text(&x.source,200)&&matches!(x.kind.as_str(),"Primary"|"Secondary")).max_by(|a,b|{
            let weight=|m:&Metric|if m.source.eq_ignore_ascii_case("nvd@nist.gov")&&m.kind=="Primary"{3}else if m.kind=="Primary"{2}else if m.source.eq_ignore_ascii_case("nvd@nist.gov"){1}else{0};
            weight(a).cmp(&weight(b)).then(a.cvss_data.base_score.total_cmp(&b.cvss_data.base_score)).then(a.source.cmp(&b.source))
        });if best.is_some(){return best}
    }None
}
struct NvdMeta{date:String,size:u64,gz_size:u64,sha:String}
fn nvd_meta(source:&FsPath)->R<NvdMeta>{
    let mut input=String::new();bounded_file(source,8192)?.read_to_string(&mut input)?;
    let fields:BTreeMap<_,_>=input.lines().filter_map(|line|line.split_once(':').map(|(k,v)|(k.trim(),v.trim()))).collect();
    let date=fields.get("lastModifiedDate").ok_or("NVD META date missing")?.to_string();
    let size:u64=fields.get("size").ok_or("NVD META size missing")?.parse()?;
    let gz_size:u64=fields.get("gzSize").ok_or("NVD META gzSize missing")?.parse()?;
    let sha=fields.get("sha256").ok_or("NVD META hash missing")?.to_ascii_lowercase();
    if !valid_text(&date,100)||date.get(..10).and_then(date_epoch).is_none()||size==0||size>MAX_NVD||gz_size==0||gz_size>128*1024*1024||release::unhex::<32>(&sha).is_none(){return Err("invalid NVD META data".into())}
    Ok(NvdMeta{date,size,gz_size,sha})
}
struct DigestReader<T>{inner:T,hash:Sha256,n:u64,max:u64}
impl<T:Read> Read for DigestReader<T>{
    fn read(&mut self,buf:&mut[u8])->std::io::Result<usize>{let n=self.inner.read(buf)?;self.n+=n as u64;if self.n>self.max{return Err(std::io::Error::other("NVD JSON exceeds advertised size"))}self.hash.update(&buf[..n]);Ok(n)}
}
fn nvd_label(label:&str)->Option<Option<u32>>{if label=="modified"{Some(None)}else{let y=label.parse::<u32>().ok()?;(2002..=current_year()).contains(&y).then_some(Some(y))}}
pub(super) fn import_nvd(path:&FsPath,label:&str,gz:&FsPath,meta_path:&FsPath)->R<usize>{
    let year=nvd_label(label).ok_or("invalid NVD feed label")?;let meta=nvd_meta(meta_path)?;
    let file=bounded_file(gz,128*1024*1024)?;if file.metadata()?.len()!=meta.gz_size{return Err("NVD compressed length mismatch".into())}
    let mut reader=BufReader::with_capacity(128*1024,DigestReader{inner:GzDecoder::new(file),hash:Sha256::new(),n:0,max:meta.size});
    let mut seen=BTreeSet::new();let mut c=open(path)?;let tx=c.transaction()?;
    let n={let mut q=tx.prepare("INSERT INTO nvd(cve,year,score,version,vector,source,metric_type,modified,status,seen_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(cve) DO UPDATE SET score=excluded.score,version=excluded.version,vector=excluded.vector,source=excluded.source,metric_type=excluded.metric_type,modified=excluded.modified,status=excluded.status,seen_at=excluded.seen_at WHERE excluded.modified>=nvd.modified")?;
        let mut de=serde_json::Deserializer::from_reader(&mut reader);
        let n=NvdFeed(|v:NvdItem|->R<()>{
            let v=v.cve;let y=cve_year(&v.id).ok_or("invalid NVD CVE")?.max(2002);
            if year.is_some_and(|expected|expected!=y)||!seen.insert(v.id.clone())||!valid_text(&v.last_modified,100)||v.last_modified.get(..10).and_then(date_epoch).is_none()||!valid_text(&v.vuln_status,100){return Err("incorrect or duplicate NVD record".into())}
            let metric=if v.vuln_status.eq_ignore_ascii_case("Rejected"){None}else{choose_metric(&v.metrics)};
            let changed=q.execute(params![v.id,y,metric.map(|m|m.cvss_data.base_score),metric.map(|m|m.cvss_data.version.as_str()),metric.map(|m|m.cvss_data.vector_string.as_str()),metric.map(|m|m.source.as_str()),metric.map(|m|m.kind.as_str()),v.last_modified,v.vuln_status,now()])?;
            if changed>0{
                app_cve::replace(&tx,&v.id,&v.vuln_status,&v.configurations,v.source_identifier.as_deref(),&v.affected)?;
                let tagged=if v.vuln_status.eq_ignore_ascii_case("Rejected"){0}else{v.references.iter().filter(|r|r.tags.iter().any(|t|t=="Exploit")).count()};
                tx.execute("INSERT INTO nvd_exploit_refs VALUES(?1,?2) ON CONFLICT(cve) DO UPDATE SET tagged=excluded.tagged",params![v.id,tagged])?;
            }Ok(())
        }).deserialize(&mut de)?;de.end()?;n};
    let hash=reader.into_inner();if hash.n!=meta.size||release::hex(&hash.hash.finalize())!=meta.sha{return Err("NVD uncompressed size or SHA-256 mismatch".into())}
    metadata(&tx,&format!("nvd:{label}"),Some(&meta.date),n,Some(&meta.sha))?;
    metadata(&tx,&format!("{}{label}",app_cve::INDEX_PREFIX),Some(&meta.date),n,Some(&meta.sha))?;
    tx.execute("UPDATE nvd_app_generation SET revision=revision+1 WHERE id=1",[])?;tx.commit()?;Ok(n)
}
#[derive(Clone)]pub(super) struct StateHandle{pub path:PathBuf,enabled:bool,queued:Arc<Mutex<BTreeSet<String>>>,activity:Arc<Mutex<BTreeMap<String,Value>>>,intervals:Arc<Mutex<BTreeMap<String,i64>>>,wake:Arc<tokio::sync::Notify>,writer:Arc<tokio::sync::Mutex<()>>,pub exploit_epss_threshold:f64}
const SOURCES:[&str;5]=["kev","epss","nvd:modified","exploitdb","nvd:annual"];
impl StateHandle{
    pub(super) fn new(path:PathBuf,enabled:bool)->Self{Self{path,enabled,queued:Default::default(),activity:Default::default(),intervals:Arc::new(Mutex::new(BTreeMap::from([("kev".into(),DAY),("epss".into(),DAY),("nvd:modified".into(),6*3600),("nvd:annual".into(),7*DAY),("exploitdb".into(),DAY)]))),wake:Arc::new(tokio::sync::Notify::new()),writer:Default::default(),exploit_epss_threshold:0.20}}
    pub(super) fn set_interval(&self,source:&str,seconds:i64){if let Ok(mut m)=self.intervals.lock(){m.insert(source.to_owned(),seconds);}self.wake.notify_waiters()}
    fn interval(&self,source:&str)->i64{self.intervals.lock().ok().and_then(|m|m.get(source).copied()).unwrap_or(DAY)}
    fn change(&self,source:&str,feed:&str,phase:&str,error:Option<String>){if let Ok(mut a)=self.activity.lock(){let previous=a.get(source).cloned().unwrap_or(Value::Null);let attempt_at=if phase=="downloading"{json!(now())}else{previous["attempt_at"].clone()};a.insert(source.to_owned(),json!({"phase":phase,"feed":feed,"error":error,"at":now(),"attempt_at":attempt_at}));}}
    pub(super) fn request(&self)->bool{self.request_many(&SOURCES[..4])}
    pub(super) fn request_one(&self,source:&str)->bool{if !SOURCES.contains(&source){return false}self.request_many(&[source])}
    fn request_many(&self,sources:&[&str])->bool{
        if !self.enabled{return false}let Ok(mut q)=self.queued.lock()else{return false};
        // A request made while a source is downloading remains queued, and is
        // consumed on the next pass. At most one extra request per source.
        let mut added=false;for source in sources{added|=q.insert((*source).to_owned());}
        drop(q);if added{self.wake.notify_waiters()}added
    }
    fn take_request(&self,key:&str)->bool{self.queued.lock().map(|mut q|q.remove(key)).unwrap_or(false)}
    fn progress(&self,key:&str,downloaded:u64,total:Option<u64>){if let Ok(mut a)=self.activity.lock(){if let Some(row)=a.get_mut(key){row["downloaded"]=json!(downloaded);row["total"]=json!(total);}}}

    pub(super) fn status(&self)->Value{
        let m=read(&self.path).and_then(|c|metas(&c)).unwrap_or_default();
        let activity=self.activity.lock().map(|a|a.clone()).unwrap_or_default();let queued=self.queued.lock().map(|q|q.clone()).unwrap_or_default();
        let years=(2002..=current_year()).filter(|y|m.contains_key(&format!("nvd:{y}"))).count();
        let indexed=(2002..=current_year()).filter(|y|m.contains_key(&format!("{}{y}",app_cve::INDEX_PREFIX))).count();
        let sources=["kev","epss","nvd:modified","exploitdb"].into_iter().map(|key|{
            let current=m.get(key);let phase=activity.get(key).cloned().unwrap_or(json!({"phase":if !self.enabled{"disabled"}else if current.is_some(){"ready"}else{"pending"}}));
            (key.to_owned(),json!({"metadata":current,"activity":phase,"queued":queued.contains(key),"interval_hours":self.interval(key)/3600,"fresh":if key=="epss"{epss_fresh(current)}else if key=="nvd:modified"{checked(current,7*DAY)}else{checked(current,3*DAY)}}))
        }).collect::<BTreeMap<_,_>>();
        let annual=m.iter().filter(|(k,_)|k.starts_with("nvd:")&&k.as_str()!="nvd:modified").map(|(k,v)|(k.clone(),v)).collect::<BTreeMap<_,_>>();
        json!({"enabled":self.enabled,"exploit_epss_threshold":self.exploit_epss_threshold,"queued":!queued.is_empty(),"queued_sources":queued,"sources":sources,"annual_interval_hours":self.interval("nvd:annual")/3600,"nvd_years_loaded":years,"nvd_years_indexed":indexed,"nvd_years_total":current_year()-2002+1,"annual_activity":activity.get("nvd:annual"),"years":annual})
    }
}
fn epss_fresh(meta:Option<&Meta>)->bool{checked(meta,3*DAY)&&meta.and_then(|m|m.source_date.as_deref()).and_then(date_epoch).is_some_and(|t|now().saturating_sub(t)<=3*DAY)}
fn client()->R<reqwest::Client>{
    Ok(reqwest::Client::builder().connect_timeout(Duration::from_secs(15)).read_timeout(Duration::from_secs(60)).timeout(Duration::from_secs(900)).redirect(reqwest::redirect::Policy::custom(|a|{
        let u=a.url();let allowed=u.host_str().is_some_and(|h|matches!(h,"www.cisa.gov"|"cisa.gov"|"raw.githubusercontent.com"|"epss.empiricalsecurity.com"|"epss.cyentia.com"|"epss.cyentia.com.s3.amazonaws.com"|"epss.empiricalsecurity.com.s3.amazonaws.com"|"nvd.nist.gov"|"www.nvd.nist.gov"|"gitlab.com")||h.ends_with(".empiricalsecurity.com")||h.ends_with(".cyentia.com"));
        let edb=a.previous().first().is_some_and(|p|p.as_str()==EDB_URL||p.as_str()==EDB_KALI);
        if a.previous().len()<5&&(!edb||u.as_str()==EDB_URL||u.as_str()==EDB_KALI)&&(edb||u.host_str()!=Some("gitlab.com"))&&u.scheme()=="https"&&allowed&&u.username().is_empty()&&u.password().is_none()&&u.port_or_known_default()==Some(443){a.follow()}else{a.error("untrusted public feed redirect")}
    })).build()?)
}
async fn download(state:&StateHandle,activity:&str,client:&reqwest::Client,url:&str,limit:u64)->R<tempfile::NamedTempFile>{
    let mut response=client.get(url).header("User-Agent",concat!("ISEC-Update-Center/",env!("CARGO_PKG_VERSION"))).send().await?.error_for_status()?;
    if response.content_length().is_some_and(|n|n>limit){return Err("public feed exceeds download limit".into())}
    // Place temp archives beside the service's configured temp directory,
    // never trust URLs or filenames from feed contents.
    let f=tempfile::NamedTempFile::new()?;let mut writer=tokio::fs::File::from_std(f.reopen()?);let mut size=0u64;
    let total=response.content_length();let mut last=std::time::Instant::now();state.progress(activity,0,total);
    while let Some(chunk)=response.chunk().await?{size+=chunk.len() as u64;if size>limit{return Err("public feed exceeds download limit".into())}writer.write_all(&chunk).await?;if last.elapsed()>=Duration::from_secs(1){state.progress(activity,size,total);last=std::time::Instant::now();}}
    writer.flush().await?;state.progress(activity,size,total);Ok(f)
}
async fn sync_kind(state:&StateHandle,client:&reqwest::Client,key:&str,activity:&str)->R<usize>{
    let path=state.path.clone();
    if key=="kev"||key=="epss"{
        let f=if key=="kev"{match download(state,activity,client,KEV_URL,16*1024*1024).await{Ok(f)=>f,Err(_)=>download(state,activity,client,KEV_MIRROR,16*1024*1024).await?}}else{download(state,activity,client,EPSS_URL,64*1024*1024).await?};
        state.change(activity,key,"importing",None);let _writer=state.writer.lock().await;
        let kev=key=="kev";return tokio::task::spawn_blocking(move||if kev{import_kev(&path,f.path())}else{import_epss(&path,f.path())}).await?
    }
    if key=="exploitdb"{
        let f=match download(state,activity,client,EDB_URL,64*1024*1024).await{Ok(f)=>f,Err(_)=>download(state,activity,client,EDB_KALI,64*1024*1024).await?};
        state.change(activity,key,"importing",None);let _writer=state.writer.lock().await;
        return tokio::task::spawn_blocking(move||import_exploitdb(&path,f.path())).await?
    }
    let label=key.strip_prefix("nvd:").ok_or("unknown risk source")?.to_owned();
    nvd_label(&label).ok_or("invalid NVD year")?;
    let base=format!("{NVD_BASE}{label}");
    let meta_file=download(state,activity,client,&format!("{base}.meta"),8192).await?;
    let meta=nvd_meta(meta_file.path())?;
    let all=read(&path).and_then(|c|metas(&c)).unwrap_or_default();
    let old=all.get(key).cloned().filter(|_|all.get(&format!("{}{label}",app_cve::INDEX_PREFIX)).and_then(|m|m.digest.as_deref())==Some(meta.sha.as_str()));
    if let Some(old)=old.filter(|o|o.digest.as_deref()==Some(meta.sha.as_str())){
        let _writer=state.writer.lock().await;let key=key.to_owned();return tokio::task::spawn_blocking(move||{let c=open(&path)?;metadata(&c,&key,Some(&meta.date),old.records as usize,Some(&meta.sha))?;Ok(old.records as usize)}).await?
    }
    let gz=download(state,activity,client,&format!("{base}.json.gz"),meta.gz_size).await?;
    state.change(activity,key,"importing",None);let _writer=state.writer.lock().await;
    tokio::task::spawn_blocking(move||import_nvd(&path,&label,gz.path(),meta_file.path())).await?
}

pub(super) async fn sync_now(path:PathBuf,key:&str)->R<usize>{
    if !matches!(key,"kev"|"epss"|"nvd:modified"|"exploitdb")&&key.strip_prefix("nvd:").and_then(nvd_label).is_none(){return Err("unknown public risk source".into())}
    let state=StateHandle::new(path,true);let client=client()?;sync_kind(&state,&client,key,key).await
}
async fn sync_one(state:&StateHandle,client:&reqwest::Client,key:&str,activity_key:&str){
    state.change(activity_key,key,"downloading",None);
    match sync_kind(state,client,key,activity_key).await{
        Ok(n)=>{state.change(activity_key,key,"ready",None);println!("ISEC risk feed {key}: {n} records checked");},
        Err(e)=>{let message=e.to_string().chars().take(240).collect::<String>();state.change(activity_key,key,"error",Some(message.clone()));eprintln!("ISEC risk feed {key}: {message}; prior cache retained");}
    }
}
async fn periodic(state:&StateHandle,client:&reqwest::Client,key:&str){
    let mut attempted=None;
    loop{
        let force=state.take_request(key);let m=read(&state.path).and_then(|c|metas(&c)).unwrap_or_default();
        let needs_index=key=="nvd:modified"&&!m.contains_key(&format!("{}modified",app_cve::INDEX_PREFIX));
        if (force||!checked(m.get(key),state.interval(key))||needs_index)&&(force||attempted.is_none_or(|t|now()-t>=3600)){
            attempted=Some(now());sync_one(state,client,key,key).await;
        }
        tokio::select!{_=tokio::time::sleep(Duration::from_secs(3))=>{},_=state.wake.notified()=>{}}
    }
}
async fn annual(state:&StateHandle,client:&reqwest::Client){
    let mut attempts=BTreeMap::<String,i64>::new();
    loop{
        let force=state.take_request("nvd:annual");let m=read(&state.path).and_then(|c|metas(&c)).unwrap_or_default();
        let years:Vec<_>=(2002..=current_year()).rev().map(|y|format!("nvd:{y}")).collect();
        let eligible=|k:&String|force||attempts.get(k).is_none_or(|t|now()-t>=3600);
        let next=years.iter().find(|k|(!m.contains_key(*k)||!m.contains_key(&format!("{}{}",app_cve::INDEX_PREFIX,k.trim_start_matches("nvd:"))))&&eligible(k)).or_else(||years.iter().filter(|k|eligible(k)).filter(|k|force||!checked(m.get(*k),state.interval("nvd:annual"))).min_by_key(|k|m.get(*k).map(|v|v.checked_at).unwrap_or(0)));
        if let Some(key)=next{attempts.insert(key.clone(),now());sync_one(state,client,key,"nvd:annual").await;continue}
        tokio::select!{_=tokio::time::sleep(Duration::from_secs(3))=>{},_=state.wake.notified()=>{}}
    }
}
pub(super) async fn maintain(state:StateHandle){
    let Ok(client)=client()else{eprintln!("risk sync HTTP client initialization failed");return};
    // Independent downloads, a single local database writer, no minute-long
    // sleep between historical files. Failed endpoints still back off an hour.
    tokio::join!(periodic(&state,&client,"kev"),periodic(&state,&client,"epss"),periodic(&state,&client,"nvd:modified"),periodic(&state,&client,"exploitdb"),annual(&state,&client));
}

#[derive(Clone,Debug,Serialize)]pub(super) struct Cvss{score:f64,version:String,vector:String,source:String,metric_type:String,modified:String}
#[derive(Clone,Debug,Serialize)]pub(super) struct Epss{score:f64,percentile:f64,score_date:Option<String>}
#[derive(Clone,Debug,Serialize)]pub(super) struct Kev{date_added:String,due_date:String,ransomware:Option<String>,triage:Option<String>}
#[derive(Clone,Debug,Default)]pub(super) struct Info{cvss:Option<Cvss>,epss:Option<Epss>,kev:Option<Kev>,kev_fresh:bool,epss_fresh:bool,cvss_fresh:bool,nvd_covered:bool,exploit:ExploitInfo}
#[derive(Clone,Debug,Default)]struct ExploitInfo{verified_id:Option<i64>,review_id:Option<i64>,edb_checked:Option<i64>,edb_fresh:bool,nvd_tagged:Option<i64>,nvd_checked:Option<i64>,nvd_fresh:bool}
impl ExploitInfo{
    fn status(&self)->&'static str{
        if self.verified_id.is_some(){"present"}else if self.review_id.is_some()||self.nvd_tagged.is_some_and(|n|n>0){"review"}else if self.edb_fresh{"not_found"}else{"unknown"}
    }
}
pub(super) fn lookup(path:&FsPath,ids:&BTreeSet<String>)->BTreeMap<String,Info>{
    let mut result=BTreeMap::new();let Ok(mut c)=read(path)else{return result};let Ok(tx)=c.transaction()else{return result};let Ok(meta)=metas(&tx)else{return result};
    let kev_fresh=checked(meta.get("kev"),3*DAY);let ef=epss_fresh(meta.get("epss"));
    
    let date=meta.get("epss").and_then(|m|m.source_date.clone());
    // One prepared lookup per CVE, with indexed subqueries. Select NULL
    // columns for old databases instead of losing previously cached scores.
    let has_table=|name:&str|tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",[name],|r|r.get::<_,bool>(0)).unwrap_or(false);
    let edb=has_table("exploitdb");let refs=has_table("nvd_exploit_refs");
    let catalog_sql=if edb{"(SELECT MIN(edb_id) FROM exploitdb WHERE cve=x.id AND verified=1),(SELECT MIN(edb_id) FROM exploitdb WHERE cve=x.id AND verified=0)"}else{"NULL,NULL"};
    let refs_sql=if refs{"(SELECT tagged FROM nvd_exploit_refs WHERE cve=x.id)"}else{"NULL"};
    let sql=format!("SELECT n.score,n.version,n.vector,n.source,n.metric_type,n.modified,n.seen_at,e.score,e.percentile,k.date_added,k.due_date,k.ransomware,k.triage,n.status,{catalog_sql},{refs_sql} FROM (SELECT ?1 AS id) x LEFT JOIN nvd n ON n.cve=x.id LEFT JOIN epss e ON e.cve=x.id LEFT JOIN kev k ON k.cve=x.id");
    let Ok(mut q)=tx.prepare(&sql)else{return result};
    let edb_checked=meta.get("exploitdb").map(|m|m.checked_at);let edb_fresh=edb&&checked(meta.get("exploitdb"),3*DAY);
    for id in ids{
        let annual=cve_year(id).and_then(|y|meta.get(&format!("nvd:{}",y.max(2002))));
        let covered=annual.is_some();
        let row=q.query_row([id],|r|{
            let score:Option<f64>=r.get(0)?;let seen:Option<i64>=r.get(6)?;
            let cvss=if let Some(score)=score{Some(Cvss{score,version:r.get(1)?,vector:r.get(2)?,source:r.get(3)?,metric_type:r.get(4)?,modified:r.get(5)?})}else{None};
            let epss=if let Some(score)=r.get::<_,Option<f64>>(7)?{Some(Epss{score,percentile:r.get(8)?,score_date:date.clone()})}else{None};
            let kev=if let Some(date_added)=r.get::<_,Option<String>>(9)?{Some(Kev{date_added,due_date:r.get(10)?,ransomware:r.get(11)?,triage:r.get(12)?})}else{None};
            let cvss_fresh=checked(annual,7*DAY)||seen.is_some_and(|t|now().saturating_sub(t)<=7*DAY);
            let rejected=r.get::<_,Option<String>>(13)?.is_some_and(|s|s.eq_ignore_ascii_case("Rejected"));
            Ok(Info{cvss,epss,kev,kev_fresh,epss_fresh:ef,cvss_fresh,nvd_covered:(covered||seen.is_some())&&cvss_fresh,exploit:if rejected{ExploitInfo::default()}else{ExploitInfo{verified_id:r.get(14)?,review_id:r.get(15)?,edb_checked,edb_fresh,nvd_tagged:r.get(16)?,nvd_checked:seen,nvd_fresh:cvss_fresh}}})
        });
        if let Ok(v)=row{result.insert(id.clone(),v);}
    }result
}
// UI-only cache. Approval/policy code continues to use the uncached lookup.
// WAL metadata is included because feed imports commit without changing the
// main database file immediately. A short TTL also bounds freshness changes
// caused by the passage of time, and failed/partial lookups are never cached
// as evidence of absent scores.
const DISPLAY_TTL:Duration=Duration::from_secs(60);
const DISPLAY_MAX:usize=100_000;
pub(super) type DisplayStamp=(std::time::SystemTime,u64,Option<(std::time::SystemTime,u64)>);
pub(super) fn display_stamp(path:&FsPath)->Option<DisplayStamp>{
    let m=std::fs::metadata(path).ok()?;
    let mut wal=path.as_os_str().to_os_string();wal.push("-wal");
    let w=std::fs::metadata(PathBuf::from(wal)).ok().and_then(|m|Some((m.modified().ok()?,m.len())));
    Some((m.modified().ok()?,m.len(),w))
}
struct DisplayCache{path:PathBuf,stamp:DisplayStamp,at:std::time::Instant,rows:BTreeMap<String,Info>}
static DISPLAY_CACHE:std::sync::OnceLock<Mutex<Option<DisplayCache>>>=std::sync::OnceLock::new();
pub(super) fn display_lookup(path:&FsPath,ids:&BTreeSet<String>)->BTreeMap<String,Info>{
    if ids.is_empty(){return BTreeMap::new()}
    if ids.len()>DISPLAY_MAX{return lookup(path,ids)}
    let Some(stamp)=display_stamp(path)else{return lookup(path,ids)};
    let cache=DISPLAY_CACHE.get_or_init(||Mutex::new(None));
    let mut result=BTreeMap::new();
    if let Ok(mut guard)=cache.lock(){
        if !guard.as_ref().is_some_and(|c|c.path==path&&c.stamp==stamp&&c.at.elapsed()<DISPLAY_TTL){
            *guard=Some(DisplayCache{path:path.to_path_buf(),stamp,at:std::time::Instant::now(),rows:BTreeMap::new()});
        }
        if let Some(c)=guard.as_ref(){for id in ids{if let Some(row)=c.rows.get(id){result.insert(id.clone(),row.clone());}}}
    }
    let missing:BTreeSet<_>=ids.iter().filter(|id|!result.contains_key(*id)).cloned().collect();
    if missing.is_empty(){return result}
    let fetched=lookup(path,&missing);
    // Do not mix generations when an import commits during the lookup.
    if display_stamp(path)!=Some(stamp){return lookup(path,ids)}
    if fetched.len()==missing.len(){if let Ok(mut guard)=cache.lock(){
        if let Some(c)=guard.as_mut().filter(|c|c.path==path&&c.stamp==stamp&&c.at.elapsed()<DISPLAY_TTL){
            if c.rows.len().saturating_add(fetched.len())>DISPLAY_MAX{c.rows.clear();}
            c.rows.extend(fetched.iter().map(|(id,row)|(id.clone(),row.clone())));
        }
    }}
    result.extend(fetched);result
}
pub(super) fn app_generation(path:&FsPath)->Option<i64>{
    let c=read(path).ok()?;
    c.query_row("SELECT revision FROM nvd_app_generation WHERE id=1",[],|r|r.get(0)).ok()
}
pub(super) fn priority_rank(p:&str)->u8{match p{"p1"=>4,"p2"=>3,"p3"=>2,"p4"=>1,_=>0}}
pub(super) fn describe(info:Option<&Info>,vendor:&str,threshold:f64)->Value{
    let empty=Info::default();let i=info.unwrap_or(&empty);let cvss=i.cvss.as_ref().map(|x|x.score);
    // Stale exploit probabilities are displayed, never used to demote or
    // elevate a finding. Known exploitation remains a meaningful last-known fact.
    let ep=i.epss.as_ref().filter(|_|i.epss_fresh).map(|x|x.score);
    let (priority,reason)=if i.kev.is_some(){("p1","kev")}
    else if vendor=="critical"{("p1","vendor_critical")}
    else if cvss.is_some_and(|v|v>=9.0)&&ep.is_some_and(|v|v>=0.20){("p1","cvss_and_epss")}
    else if i.exploit.verified_id.is_some()&&ep.is_some_and(|v|v>=threshold){("p1","exploit_and_epss")}
    else if vendor=="high"{("p2","vendor_high")}
    else if cvss.is_some_and(|v|v>=9.0){("p2","cvss_critical")}
    else if i.exploit.verified_id.is_some(){("p2","public_exploit")}
    else if ep.is_some_and(|v|v>=0.10){("p2","epss_high")}
    else if vendor=="medium"||cvss.is_some_and(|v|v>=4.0){("p3","medium_or_cvss")}
    else if matches!(vendor,"low"|"negligible")||cvss.is_some(){("p4","low_or_cvss")}
    else{("unknown","insufficient_data")};
    json!({"priority":priority,"reason":reason,"cvss":i.cvss,"cvss_status":if i.cvss.is_some(){if i.cvss_fresh{"fresh"}else{"stale"}}else if i.nvd_covered{"not_scored"}else{"not_loaded"},
        "epss":i.epss,"epss_status":if i.epss.is_some(){if i.epss_fresh{"fresh"}else{"stale"}}else if i.epss_fresh{"not_scored"}else{"not_loaded"},
        "kev":if i.kev.is_some(){Some(true)}else if i.kev_fresh{Some(false)}else{None},"kev_details":i.kev,"kev_status":if i.kev_fresh{"fresh"}else if i.kev.is_some(){"stale"}else{"not_loaded"},
        "public_exploit":{"status":i.exploit.status(),"verified_edb_id":i.exploit.verified_id,"review_edb_id":i.exploit.review_id,"edb_checked_at":i.exploit.edb_checked,"edb_fresh":i.exploit.edb_fresh,"nvd_tagged_references":i.exploit.nvd_tagged,"nvd_checked_at":i.exploit.nvd_checked,"nvd_fresh":i.exploit.nvd_fresh,
            "high_epss":ep.is_some_and(|v|v>=threshold),"epss_threshold":threshold,"combined":i.exploit.verified_id.is_some()&&ep.is_some_and(|v|v>=threshold)}})
}
pub(super) fn enrich_assessment(path:&FsPath,assessment:&mut Value,threshold:f64){
    let Some(items)=assessment["items"].as_array_mut()else{return};
    let ids=items.iter().filter_map(|x|x["cve"].as_str().map(str::to_owned)).collect();
    let info=display_lookup(path,&ids);
    for v in items{let risk=describe(v["cve"].as_str().and_then(|id|info.get(id)),v["priority"].as_str().unwrap_or("unknown"),threshold);v["risk"]=risk;}
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn display_cache_matches_lookup_and_respects_subsets(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("risk.sqlite");
        let c=open(&path).unwrap();
        let a="CVE-2026-1234".to_owned();let b="CVE-2026-2345".to_owned();
        c.execute("INSERT INTO epss(cve,score,percentile) VALUES (?1,0.2,0.8)",[&a]).unwrap();
        let ids=BTreeSet::from([a.clone(),b]);
        let direct=lookup(&path,&ids);let cached=display_lookup(&path,&ids);
        assert_eq!(direct.len(),2);assert_eq!(cached.len(),2);
        for id in &ids{assert_eq!(describe(direct.get(id),"high",0.2),describe(cached.get(id),"high",0.2));}
        let subset=display_lookup(&path,&BTreeSet::from([a.clone()]));
        assert_eq!(subset.len(),1);assert!(subset.contains_key(&a));
        c.execute("UPDATE epss SET score=0.4 WHERE cve=?1",[&a]).unwrap();
        let fresh=display_lookup(&path,&BTreeSet::from([a.clone()]));
        assert_eq!(fresh[&a].epss.as_ref().unwrap().score,0.4);
    }
    #[test]fn epss_timestamp(){assert_eq!(epss_date("2026-12-02T12:00:21Z"),Some("2026-12-02"));assert_eq!(epss_date("2026-12-02"),Some("2026-12-02"));assert_eq!(epss_date("2026-12-02T12:00:21.123Z"),Some("2026-12-02"));assert!(epss_date("2026-12-02T99:00:00Z").is_none());assert!(epss_date("2026-02-30T12:00:00Z").is_none());}
    #[test]fn exploit_priority_and_old_cache(){
        let mut i=Info{exploit:ExploitInfo{verified_id:Some(42),..Default::default()},..Default::default()};
        assert_eq!(describe(Some(&i),"low",0.2)["priority"],"p2");
        i.epss=Some(Epss{score:0.21,percentile:0.9,score_date:None});i.epss_fresh=true;
        assert_eq!(describe(Some(&i),"low",0.2)["reason"],"exploit_and_epss");
        assert_eq!(describe(Some(&i),"low",0.3)["priority"],"p2");
        i.exploit=ExploitInfo{review_id:Some(42),..Default::default()};
        assert_eq!(describe(Some(&i),"low",0.2)["public_exploit"]["status"],"review");
        assert_eq!(describe(Some(&i),"low",0.2)["reason"],"epss_high");
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("risk.sqlite");
        let c=open(&path).unwrap();
        c.execute_batch("DROP TABLE exploitdb; DROP TABLE nvd_exploit_refs; INSERT INTO kev VALUES('CVE-2025-1000','2025-01-01','2025-02-01',NULL,NULL);").unwrap();drop(c);
        let ids=BTreeSet::from(["CVE-2025-1000".to_owned()]);
        let info=lookup(&path,&ids);
        assert!(info["CVE-2025-1000"].kev.is_some());
        assert_eq!(describe(info.get("CVE-2025-1000"),"low",0.2)["public_exploit"]["status"],"unknown");
    }
    #[test]fn dates_and_cves(){assert_eq!(date_epoch("1970-01-01"),Some(0));assert!(date_epoch("2024-02-29").is_some());assert!(date_epoch("2025-02-29").is_none());assert_eq!(cve_year("CVE-2025-0001"),Some(2025));assert!(cve_year("CVE-2025-1").is_none());}
    #[test]fn risk_is_advisory_and_missing_is_unknown(){
        let d=describe(None,"high",0.2);assert_eq!(d["priority"],"p2");assert!(d["kev"].is_null());assert!(d["cvss"].is_null());
        let i=Info{epss:Some(Epss{score:0.9,percentile:0.99,score_date:None}),..Default::default()};
        assert_eq!(describe(Some(&i),"low",0.2)["priority"],"p4");
        let i=Info{epss_fresh:true,..i};assert_eq!(describe(Some(&i),"low",0.2)["priority"],"p2");
        let i=Info{kev:Some(Kev{date_added:"2025-01-01".into(),due_date:"2025-02-01".into(),ransomware:None,triage:None}),..Default::default()};assert_eq!(describe(Some(&i),"low",0.2)["priority"],"p1");
    }
}

//! Official FSTEC vulnerability export. BDU evidence never authorizes patches.
//! The optional TLS exception applies only to this fixed public URL.
use super::*;
use quick_xml::{Reader,Writer,events::Event};
use serde::Serialize;
use std::{io::{Read,BufReader,Seek},path::Path as FsPath,time::Duration};
pub(super) const URL:&str="https://bdu.fstec.ru/files/documents/vulxml.zip";
pub(super) const MAX_ZIP:u64=128*1024*1024;
const MAX_XML:u64=1024*1024*1024;
type R<T>=Result<T,Box<dyn std::error::Error+Send+Sync>>;
pub(super) fn insecure()->bool{std::env::var("ISEC_BDU_TLS_INSECURE").map(|v|v=="1"||v=="true").unwrap_or(true)}
pub(super) fn client()->R<reqwest::Client>{
    Ok(reqwest::Client::builder().connect_timeout(Duration::from_secs(15)).read_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(300)).redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(insecure()).build()?)
}
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS bdu_records(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,updated TEXT,record_json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS bdu_cves(cve TEXT NOT NULL,bdu_id TEXT NOT NULL,PRIMARY KEY(cve,bdu_id));
        CREATE INDEX IF NOT EXISTS bdu_cves_id ON bdu_cves(bdu_id);")
}
#[derive(Default,Deserialize,Serialize)]
struct Software{#[serde(default)]name:String,#[serde(default)]vendor:String,#[serde(default)]version:String,#[serde(default)]platform:String,#[serde(default)]bducpe:String}
#[derive(Default,Deserialize,Serialize)]
struct SoftwareList{#[serde(default)]soft:Vec<Software>}
#[derive(Default,Deserialize,Serialize)]
struct Identifier{#[serde(rename="@type",default)]kind:String,#[serde(rename="$text",default)]value:String}
#[derive(Default,Deserialize,Serialize)]
struct Identifiers{#[serde(default)]identifier:Vec<Identifier>}
#[derive(Default,Deserialize,Serialize)]
struct Vector{#[serde(rename="@score",default)]score:String,#[serde(rename="$text",default)]value:String}
#[derive(Default,Deserialize,Serialize)]
struct Score{#[serde(default)]vector:Option<Vector>}
#[derive(Deserialize,Serialize)]
struct Record{
    identifier:String,name:String,#[serde(default)]description:String,
    #[serde(default)]vulnerable_software:SoftwareList,#[serde(default)]identifiers:Identifiers,
    #[serde(default)]identify_date:String,#[serde(default)]publication_date:String,#[serde(default)]last_upd_date:String,
    #[serde(default)]cvss:Score,#[serde(default)]cvss3:Score,#[serde(default)]cvss4:Score,
    #[serde(default)]severity:String,#[serde(default)]solution:String,#[serde(default)]vul_status:String,
    #[serde(default)]exploit_status:String,#[serde(default)]fix_status:String,#[serde(default)]vul_state:String,
    #[serde(default)]vul_incident:String,#[serde(default)]vul_elimination:String,#[serde(default)]sources:String,
}
fn valid_id(id:&str)->bool{
    let Some((y,n))=id.strip_prefix("BDU:").and_then(|s|s.split_once('-'))else{return false};
    y.len()==4&&(5..=9).contains(&n.len())&&y.bytes().all(|b|b.is_ascii_digit())&&n.bytes().all(|b|b.is_ascii_digit())
}
fn iso_date(s:&str)->Option<String>{
    let mut p=s.split('.');let d=p.next()?;let m=p.next()?;let y=p.next()?;
    if p.next().is_some()||d.len()!=2||m.len()!=2||y.len()!=4{return None}
    let s=format!("{y}-{m}-{d}");super::risk::date_epoch(&s)?;Some(s)
}
fn parse<Rd:std::io::BufRead,F:FnMut(Record)->R<()>>(input:Rd,mut save:F,min:usize)->R<usize>{
    let mut reader=Reader::from_reader(input);
    let mut buf=Vec::new();let mut record=Writer::new(Vec::new());
    let mut depth=0usize;let mut total=0usize;let mut declared=None;let mut closed=false;
    loop{
        let event=reader.read_event_into(&mut buf)?;
        if reader.buffer_position()>MAX_XML{return Err("BDU XML exceeds limit".into())}
        match &event{
            Event::DocType(_)=>return Err("BDU XML DTD is forbidden".into()),
            Event::Start(e)=>{
                if depth==0{
                    if closed||declared.is_some()||e.name().as_ref()!=b"vulnerabilities"{return Err("unexpected BDU root".into())}
                    for a in e.attributes(){let a=a?;if a.key.as_ref()==b"count"{declared=Some(std::str::from_utf8(&a.value)?.parse::<usize>()?);}}
                    if declared.is_none_or(|n|n<min||n>500_000){return Err("BDU archive count exceeds bounds".into())}
                }else if depth==1{
                    if e.name().as_ref()!=b"vul"{return Err("unexpected BDU record".into())}
                    record=Writer::new(Vec::new());
                }
                depth+=1;if depth>40{return Err("BDU XML nesting exceeds limit".into())}
                if depth>=2{record.write_event(event.borrow())?;}
            },
            Event::End(e)=>{
                if depth==0{return Err("unbalanced BDU XML".into())}
                if depth>=2{record.write_event(event.borrow())?;}
                if depth==2{
                    if e.name().as_ref()!=b"vul"{return Err("invalid BDU closing record".into())}
                    let raw=std::mem::replace(&mut record,Writer::new(Vec::new())).into_inner();
                    if raw.len()>8*1024*1024{return Err("BDU record exceeds limit".into())}
                    let r:Record=quick_xml::de::from_reader(raw.as_slice())?;
                    if !valid_id(&r.identifier)||r.name.trim().is_empty()||r.vulnerable_software.soft.len()>10000||r.identifiers.identifier.len()>1000{return Err("invalid BDU record fields".into())}
                    save(r)?;total+=1;
                    if declared.is_none_or(|n|total>n){return Err("BDU record count mismatch".into())}
                }else if depth==1{
                    if e.name().as_ref()!=b"vulnerabilities"{return Err("invalid BDU root close".into())}closed=true;
                }depth-=1;
            },
            Event::Eof=>break,
            Event::Empty(_) if depth<2=>return Err("unexpected empty BDU element".into()),
            Event::Text(t) if depth<2=>{if !t.as_ref().iter().all(|b|b.is_ascii_whitespace()){return Err("unexpected BDU root text".into())}},
            Event::Decl(_) if depth==0&&!closed&&declared.is_none()=>{},
            Event::Comment(_)=>{},
            _ if depth>=2=>{record.write_event(event.borrow())?;},
            _=>return Err("unexpected BDU XML content".into())
        }
        if record.get_ref().len()>8*1024*1024{return Err("BDU record exceeds limit".into())}
        buf.clear();
    }
    if !closed||depth!=0||declared!=Some(total)||total<min{return Err("truncated/incomplete BDU XML".into())}
    Ok(total)
}
pub(super) fn import(path:&FsPath,source:&FsPath)->R<usize>{import_min(path,source,10_000)}
fn import_min(path:&FsPath,source:&FsPath,min:usize)->R<usize>{
    let mut file=super::risk::bounded_file(source,MAX_ZIP)?;
    let mut h=Sha256::new();let mut bytes=[0u8;65536];loop{let n=file.read(&mut bytes)?;if n==0{break}h.update(&bytes[..n]);}
    let digest=release::hex(&h.finalize());file.rewind()?;
    let mut c=super::risk::open(path)?;let tx=c.transaction()?;
    let old:Option<(i64,Option<String>,Option<String>)>=tx.query_row("SELECT records,digest,source_date FROM risk_meta WHERE source='bdu'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    if let Some((n,Some(hash),date))=&old{
        if hash==&digest&&*n>=min as i64&&tx.query_row("SELECT COUNT(*) FROM bdu_records",[],|r|r.get::<_,i64>(0))?==*n{
            super::risk::metadata(&tx,"bdu",date.as_deref(),*n as usize,Some(&digest))?;tx.commit()?;return Ok(*n as usize)
        }
    }
    let mut zip=zip::ZipArchive::new(file)?;
    if zip.len()>32{return Err("BDU ZIP has too many members".into())}
    let mut xml=None;
    for i in 0..zip.len(){let e=zip.by_index(i)?;if e.is_file()&&e.name().to_ascii_lowercase().ends_with(".xml"){
        if xml.replace(i).is_some(){return Err("multiple XML members in BDU ZIP".into())}
    }}
    let entry=zip.by_index(xml.ok_or("no BDU XML member")?)?;
    if !entry.is_file()||!entry.name().to_ascii_lowercase().ends_with(".xml")||entry.size()==0||entry.size()>MAX_XML{return Err("invalid BDU ZIP member".into())}
    tx.execute_batch("DELETE FROM bdu_cves; DELETE FROM bdu_records;")?;
    let mut newest=None::<String>;
    let n={
        let mut insert=tx.prepare("INSERT INTO bdu_records VALUES(?1,?2,?3,?4,?5)")?;
        let mut link=tx.prepare("INSERT OR IGNORE INTO bdu_cves VALUES(?1,?2)")?;
        parse(BufReader::new(entry.take(MAX_XML+1)),|r|{
            let date=iso_date(&r.last_upd_date);
            if let Some(d)=date.as_ref(){if newest.as_ref().is_none_or(|v|d>v){newest=Some(d.clone());}}
            insert.execute(params![r.identifier,r.name,r.description,date,serde_json::to_string(&r)?])?;
            for i in r.identifiers.identifier.iter().filter(|i|i.kind=="CVE"){
                let id=i.value.trim();
                if super::risk::cve_year(id).is_some(){link.execute(params![id,r.identifier])?;}
            }
            Ok(())
        },min)?
    };
    if old.as_ref().is_some_and(|(count,_,date)|(n as i64)<count*8/10||date.as_ref().zip(newest.as_ref()).is_some_and(|(o,new)|new<o)){return Err("older or incomplete BDU export".into())}
    super::risk::metadata(&tx,"bdu",newest.as_deref(),n,Some(&digest))?;tx.commit()?;Ok(n)
}
// Exact CVE joins only; don't treat BDU's non-public exploit status as PoC evidence.
#[derive(Clone,Debug,Serialize)]pub(super) struct Link{pub id:String,pub title:String,pub updated:Option<String>}
pub(super) fn lookup(c:&Connection,ids:&BTreeSet<String>)->BTreeMap<String,Vec<Link>>{
    let mut out=BTreeMap::new();
    let Ok(mut q)=c.prepare("SELECT b.id,b.title,b.updated FROM bdu_cves x JOIN bdu_records b ON b.id=x.bdu_id WHERE x.cve=?1 ORDER BY b.id LIMIT 50")else{return out};
    for id in ids{if let Ok(rows)=q.query_map([id],|r|Ok(Link{id:r.get(0)?,title:r.get(1)?,updated:r.get(2)?})){if let Ok(v)=rows.collect::<Result<Vec<_>,_>>(){if !v.is_empty(){out.insert(id.clone(),v);}}}}
    out
}
#[derive(Deserialize)]pub(super) struct Filter{#[serde(default)]q:String,#[serde(default)]offset:usize}
pub(super) async fn catalog(State(s):State<App>,h:HeaderMap,axum::extract::Query(f):axum::extract::Query<Filter>)->Api{
    admin(&s,&h)?;
    if f.q.len()>200||f.offset>500_000{return Err(bad("invalid BDU query"))}
    let path=s.risk.path.clone();
    let v=tokio::task::spawn_blocking(move||->R<Value>{
        let c=super::risk::read(&path)?;
        let q=f.q.trim();
        let term=format!("%{}%",q.replace('!',"!!").replace('%',"!%").replace('_',"!_"));
        let predicate="(b.id LIKE ?1 ESCAPE '!' OR b.title LIKE ?1 ESCAPE '!' OR EXISTS(SELECT 1 FROM bdu_cves x WHERE x.bdu_id=b.id AND x.cve LIKE ?1 ESCAPE '!'))";
        let total:i64=c.query_row(&format!("SELECT COUNT(*) FROM bdu_records b WHERE {predicate}"),[&term],|r|r.get(0))?;
        let mut stmt=c.prepare(&format!("SELECT b.id,b.title,b.updated,(SELECT group_concat(cve, ', ') FROM bdu_cves x WHERE x.bdu_id=b.id) FROM bdu_records b WHERE {predicate} ORDER BY b.id DESC LIMIT 50 OFFSET ?2"))?;
        let items=stmt.query_map(params![term,f.offset],|r|Ok(json!({"id":r.get::<_,String>(0)?,"title":r.get::<_,String>(1)?,"updated":r.get::<_,Option<String>>(2)?,"cves":r.get::<_,Option<String>>(3)?})))?.collect::<Result<Vec<_>,_>>()?;
        Ok(json!({"total":total,"items":items}))
    }).await.map_err(|_|bad("BDU catalog unavailable"))?.map_err(|_|bad("BDU catalog not yet available"))?;
    Ok(Json(v))
}

pub(super) async fn detail(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    admin(&s,&h)?;if !valid_id(&id){return Err(missing())}
    let path=s.risk.path.clone();
    let v=tokio::task::spawn_blocking(move||->R<Option<Value>>{
        let c=super::risk::read(&path)?;
        let r:Option<String>=c.query_row("SELECT record_json FROM bdu_records WHERE id=?1",[id],|r|r.get(0)).optional()?;
        Ok(r.map(|r|serde_json::from_str(&r)).transpose()?)
    }).await.map_err(|_|bad("BDU catalog unavailable"))?.map_err(|_|bad("BDU catalog unavailable"))?.ok_or_else(missing)?;
    Ok(Json(v))
}

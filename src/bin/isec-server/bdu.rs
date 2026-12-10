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
        CREATE INDEX IF NOT EXISTS bdu_cves_id ON bdu_cves(bdu_id);
        CREATE TABLE IF NOT EXISTS bdu_app_index(vendor TEXT NOT NULL,product TEXT NOT NULL,part TEXT NOT NULL,bdu_id TEXT NOT NULL,scope TEXT NOT NULL,version TEXT NOT NULL,cpe_version TEXT NOT NULL,PRIMARY KEY(vendor,product,part,bdu_id,scope,version,cpe_version));
        CREATE TABLE IF NOT EXISTS bdu_app_meta(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS bdu_cvss(id TEXT PRIMARY KEY,cve TEXT,score REAL NOT NULL,version TEXT NOT NULL,vector TEXT NOT NULL,updated TEXT);
        CREATE INDEX IF NOT EXISTS bdu_cvss_cve ON bdu_cvss(cve);
        CREATE TABLE IF NOT EXISTS bdu_cvss_meta(id INTEGER PRIMARY KEY CHECK(id=1),digest TEXT NOT NULL);")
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
pub(super) fn valid_id(id:&str)->bool{
    let Some((y,n))=id.strip_prefix("BDU:").and_then(|s|s.split_once('-'))else{return false};
    y.len()==4&&(5..=9).contains(&n.len())&&y.bytes().all(|b|b.is_ascii_digit())&&n.bytes().all(|b|b.is_ascii_digit())
}
fn iso_date(s:&str)->Option<String>{
    let mut p=s.split('.');let d=p.next()?;let m=p.next()?;let y=p.next()?;
    if p.next().is_some()||d.len()!=2||m.len()!=2||y.len()!=4{return None}
    let s=format!("{y}-{m}-{d}");super::risk::date_epoch(&s)?;Some(s)
}
// Store published base scores, not guessed scores from severity labels.
// Prefer the newest supported version; a missing/invalid newer metric
// does not hide a valid older one. The vector is source evidence, not recalculated.
fn metric(r:&Record)->Option<(f64,&'static str,&str)>{
    for (field,versions) in [(&r.cvss4,&["4.0"][..]),(&r.cvss3,&["3.1","3.0"][..]),(&r.cvss,&["2.0"][..])]{
        let Some(v)=field.vector.as_ref()else{continue};
        let Ok(score)=v.score.trim().replace(',',".").parse::<f64>()else{continue};
        if !score.is_finite()||!(0.0..=10.0).contains(&score){continue}
        let vector=v.value.trim();
        if vector.is_empty()||vector.len()>512||!vector.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b':'|b'/'|b'.'|b'-'|b'_'|b'(' |b')')){continue}
        for &version in versions{
            if vector.starts_with(&format!("CVSS:{version}/"))||(version=="2.0"&&(vector.starts_with("AV:")||vector.starts_with("(AV:"))){
                return Some((score,version,vector))
            }
        }
    }
    None
}
fn single_cve(r:&Record)->Option<&str>{
    let mut ids=BTreeSet::new();
    for i in &r.identifiers.identifier{
        if i.kind=="CVE"{
            let id=i.value.trim();risk::cve_year(id)?;ids.insert(id);
        }
    }
    if ids.len()==1{ids.into_iter().next()}else{None}
}
fn withdrawn(r:&Record)->bool{
    let status=format!("{} {}",r.vul_status,r.vul_state).to_lowercase();
    ["отозван","отклон","ошибоч","не подтверж","не является уязвимостью","reject","withdraw"].iter().any(|x|status.contains(*x))
}
fn save_score(put:&mut rusqlite::Statement<'_>,r:&Record,date:Option<&str>)->R<usize>{
    if withdrawn(r){return Ok(0)}
    let Some((score,version,vector))=metric(r)else{return Ok(0)};
    Ok(put.execute(params![r.identifier,single_cve(r),score,version,vector,date])?)
}
const SCORE_PUT:&str="INSERT INTO bdu_cvss(id,cve,score,version,vector,updated) VALUES(?1,?2,?3,?4,?5,?6)";
fn score_ready(c:&Connection,digest:&str)->R<bool>{
    Ok(c.query_row("SELECT digest FROM bdu_cvss_meta WHERE id=1",[],|r|r.get::<_,String>(0)).optional()?.as_deref()==Some(digest))
}
fn score_mark(c:&Connection,digest:&str)->R<()>{
    c.execute("INSERT INTO bdu_cvss_meta VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET digest=excluded.digest",[digest])?;Ok(())
}
// Upgrade locally, once per snapshot; normal imports populate this index
// during the XML pass, without rereading the entire JSON catalogue.
fn score_backfill(c:&Connection,digest:&str)->R<usize>{
    if score_ready(c,digest)?{return Ok(0)}
    c.execute("DELETE FROM bdu_cvss",[])?;
    let mut q=c.prepare("SELECT record_json,updated FROM bdu_records")?;
    let mut rows=q.query([])?;let mut put=c.prepare(SCORE_PUT)?;let mut n=0;
    while let Some(row)=rows.next()?{
        let r:Record=serde_json::from_str(&row.get::<_,String>(0)?)?;
        let date:Option<String>=row.get(1)?;n+=save_score(&mut put,&r,date.as_deref())?;
    }
    score_mark(c,digest)?;Ok(n)
}
#[derive(Clone,Debug)]
pub(super) struct IndexedScore{pub id:String,pub score:f64,pub version:String,pub vector:String,pub updated:Option<String>}
pub(super) fn scores(c:&Connection,ids:&BTreeSet<String>)->BTreeMap<String,IndexedScore>{
    let mut out=BTreeMap::new();
    // Read only a complete index for the current snapshot.
    let ready=c.query_row("SELECT EXISTS(SELECT 1 FROM bdu_cvss_meta m JOIN risk_meta r ON r.source='bdu' AND r.digest=m.digest WHERE m.id=1)",[],|r|r.get::<_,bool>(0)).unwrap_or(false);
    if !ready{return out}
    let Ok(mut by_cve)=c.prepare("SELECT id,score,version,vector,updated FROM bdu_cvss WHERE cve=?1 ORDER BY version DESC,score DESC,updated DESC,id LIMIT 1")else{return out};
    let Ok(mut by_id)=c.prepare("SELECT id,score,version,vector,updated FROM bdu_cvss WHERE id=?1")else{return out};
    for id in ids{
        let q=if valid_id(id){&mut by_id}else{&mut by_cve};
        if let Ok(v)=q.query_row([id],|r|Ok(IndexedScore{id:r.get(0)?,score:r.get(1)?,version:r.get(2)?,vector:r.get(3)?,updated:r.get(4)?})){
            out.insert(id.clone(),v);
        }
    }
    out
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
            super::risk::metadata(&tx,"bdu",date.as_deref(),*n as usize,Some(&digest))?;index(&tx,&digest)?;score_backfill(&tx,&digest)?;tx.commit()?;return Ok(*n as usize)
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
    tx.execute_batch("DELETE FROM bdu_cves; DELETE FROM bdu_records; DELETE FROM bdu_cvss;")?;
    let mut newest=None::<String>;
    let n={
        let mut insert=tx.prepare("INSERT INTO bdu_records VALUES(?1,?2,?3,?4,?5)")?;
        let mut link=tx.prepare("INSERT OR IGNORE INTO bdu_cves VALUES(?1,?2)")?;
        let mut put_score=tx.prepare(SCORE_PUT)?;
        parse(BufReader::new(entry.take(MAX_XML+1)),|r|{
            let date=iso_date(&r.last_upd_date);
            if let Some(d)=date.as_ref(){if newest.as_ref().is_none_or(|v|d>v){newest=Some(d.clone());}}
            insert.execute(params![r.identifier,r.name,r.description,date,serde_json::to_string(&r)?])?;
            save_score(&mut put_score,&r,date.as_deref())?;
            for i in r.identifiers.identifier.iter().filter(|i|i.kind=="CVE"){
                let id=i.value.trim();
                if super::risk::cve_year(id).is_some(){link.execute(params![id,r.identifier])?;}
            }
            Ok(())
        },min)?
    };
    if old.as_ref().is_some_and(|(count,_,date)|(n as i64)<count*8/10||date.as_ref().zip(newest.as_ref()).is_some_and(|(o,new)|new<o)){return Err("older or incomplete BDU export".into())}
    super::risk::metadata(&tx,"bdu",newest.as_deref(),n,Some(&digest))?;index(&tx,&digest)?;score_mark(&tx,&digest)?;tx.commit()?;Ok(n)
}
// The independent index deliberately contains only BDU records with no
// published CVE identifier. Linked records remain exact enrichment, not
// additional findings. A malformed CVE identifier is not an independent ID.
fn scope(s:&str)->Option<&'static str>{
    match s.trim().to_lowercase().as_str(){
        ""|"*"|"-"|"не указана"=>Some("*"),
        "linux"|"gnu/linux"=>Some("linux"),
        "macos"|"mac os"|"mac os x"|"os x"|"mac_os_x"|"os_x"=>Some("macos"),
        _=>None,
    }
}
fn version_bounds(v:&str)->Option<(Option<(&str,bool)>,Option<(&str,bool)>)>{
    use app_cve::numeric;
    let v=v.trim();
    if numeric(v).is_some(){return Some((Some((v,true)),Some((v,true))))}
    // Accept only explicit numeric rules. A bare "до" has an ambiguous
    // boundary; exclude equality. No wildcard, build suffix or guessed range.
    for (prefix,inc) in [("<=",true),("<",false),("до ",false)]{
        if let Some(raw)=v.strip_prefix(prefix){
            let raw=raw.trim();
            let (end,inc)=if prefix=="до "{if let Some(e)=raw.strip_suffix(" включительно"){(e.trim(),true)}else if let Some(e)=raw.strip_suffix(" (не включая)"){(e.trim(),false)}else{(raw,inc)}}else{(raw,inc)};
            numeric(end)?;return Some((None,Some((end,inc))))
        }
    }
    if let Some((lo,hi))=v.strip_prefix("от ").and_then(|v|v.split_once(" до ")){
        let (hi,inc)=if let Some(e)=hi.strip_suffix(" включительно"){(e.trim(),true)}else{(hi.trim(),false)};
        let lo=lo.trim();if app_cve::compare(lo,hi)?!=std::cmp::Ordering::Less{return None}
        return Some((Some((lo,true)),Some((hi,inc))))
    }
    None
}
fn matches_version(observed:&str,rule:&str,cpe:&str)->bool{
    use std::cmp::Ordering::*;
    if cpe!="*"&&app_cve::compare(observed,cpe)!=Some(Equal){return false}
    let Some((lo,hi))=version_bounds(rule)else{return false};
    lo.is_none_or(|(v,inc)|app_cve::compare(observed,v).is_some_and(|o|o==Greater||inc&&o==Equal))
        &&hi.is_none_or(|(v,inc)|app_cve::compare(observed,v).is_some_and(|o|o==Less||inc&&o==Equal))
}
// The BDU identifier vocabulary differs from NVD CPE. These are exact
// publisher keys verified in the official export, not fuzzy name matching.
// Keep server/client and consumer/enterprise product variants distinct.
fn bdu_identity<'a>(vendor:&'a str,product:&'a str)->(&'a str,&'a str){
    match (vendor,product){
        ("google_inc","google_chrome")=>("google","chrome"),
        ("mozilla_corp."|"mozilla_corp","firefox")=>("mozilla","firefox"),
        ("the_openbsd_project","openssh_server")=>("openbsd","openssh_server"),
        ("opera_software_asa","opera")=>("opera","opera_browser"),
        ("python_software_foundation","python")=>("python","python"),
        ("the_document_foundation","libreoffice")=>("libreoffice","libreoffice"),
        ("microsoft_corp"|"microsoft_corp.","onedrive")=>("microsoft","onedrive"),
        ("сообщество_свободного_программного_обеспечения","linux")=>("linux","linux_kernel"),
        ("сообщество_свободного_программного_обеспечения","debian_gnu\\/linux")=>("debian","debian_linux"),
        _=>(vendor,product),
    }
}
fn software_rule(s:&Software)->Option<(String,String,String,&'static str,String,String)>{
    let cpe=s.bducpe.trim().to_lowercase();
    let p=cpe.split(':').collect::<Vec<_>>();
    if p.len()!=13||p[0]!="bducpe"||p[1]!="1.0"||!matches!(p[2],"a"|"o"){return None}
    let key=|s:&str|!s.is_empty()&&s.len()<=150&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'));
    let (vendor,product)=bdu_identity(p[3],p[4]);
    if !key(vendor)||!key(product)||[6,7,8,9,11,12].iter().any(|&n|!matches!(p[n],"*"|"-")){return None}
    let target=scope(p[10])?;let platform=scope(&s.platform)?;
    if target!="*"&&platform!="*"&&target!=platform{return None}
    let platform=if target!="*"{target}else{platform};
    if p[5]!="*"&&app_cve::numeric(p[5]).is_none(){return None}
    let version=s.version.trim().to_lowercase();
    let version=if version.is_empty()&&p[5]!="*"{p[5].to_owned()}else{version};
    version_bounds(&version)?;
    Some((vendor.into(),product.into(),p[2].into(),platform,version,p[5].into()))
}
fn index(c:&Connection,digest:&str)->R<usize>{
    if c.query_row("SELECT digest FROM bdu_app_meta WHERE id=1",[],|r|r.get::<_,String>(0)).optional()?.as_deref()==Some(digest){return Ok(0)}
    c.execute("DELETE FROM bdu_app_index",[])?;
    let mut q=c.prepare("SELECT b.record_json FROM bdu_records b WHERE NOT EXISTS(SELECT 1 FROM bdu_cves x WHERE x.bdu_id=b.id)")?;
    let mut rows=q.query([])?;
    let mut put=c.prepare("INSERT OR IGNORE INTO bdu_app_index VALUES(?1,?2,?3,?4,?5,?6,?7)")?;
    let mut n=0;
    while let Some(row)=rows.next()?{
        let r:Record=serde_json::from_str(&row.get::<_,String>(0)?)?;
        if r.identifiers.identifier.iter().any(|v|v.kind.trim().eq_ignore_ascii_case("CVE")||v.value.trim().to_ascii_uppercase().starts_with("CVE-")){continue}
        if withdrawn(&r){continue}
        for sw in &r.vulnerable_software.soft{
            if let Some((vendor,product,part,scope,version,cpe_version))=software_rule(sw){
                n+=put.execute(params![vendor,product,part,r.identifier,scope,version,cpe_version])?;
            }
        }
    }
    c.execute("INSERT INTO bdu_app_meta VALUES(1,1,?1) ON CONFLICT(id) DO UPDATE SET revision=revision+1,digest=excluded.digest",[digest])?;
    Ok(n)
}
pub(super) fn backfill(path:&FsPath)->R<usize>{
    if !path.exists(){return Ok(0)}
    let mut c=risk::open(path)?;
    let tx=c.transaction()?;
    let digest=tx.query_row("SELECT digest FROM risk_meta WHERE source='bdu'",[],|r|r.get::<_,Option<String>>(0)).optional()?.flatten();
    let n=if let Some(digest)=digest{let n=index(&tx,&digest)?;score_backfill(&tx,&digest)?;n}else{0};
    tx.commit()?;Ok(n)
}
pub(super) fn generation(c:&Connection)->Option<i64>{
    c.query_row("SELECT revision FROM bdu_app_meta WHERE id=1",[],|r|r.get(0)).ok()
}
#[derive(PartialEq,Eq,PartialOrd,Ord)]
struct Observed{vendor:String,product:String,part:&'static str,name:String,version:String,observed:String}
// Homebrew core inventory carries the full tap and architecture. Do not
// guess identities from Cask tokens, third-party taps or arbitrary names.
fn brew_identity(name:&str,raw:&str)->Option<(&'static str,&'static str)>{
    let (arch,formula)=name.split_once(':')?;
    if !matches!(arch,"aarch64"|"x86_64"){return None}
    let formula=formula.strip_prefix("homebrew/core/")?;
    let (base,branch)=formula.split_once('@').map(|(a,b)|(a,Some(b))).unwrap_or((formula,None));
    if let Some(branch)=branch{
        app_cve::numeric(branch)?;
        if raw!=branch&&!raw.starts_with(&format!("{branch}.")){return None}
    }
    let alias=match base{
        "python"=>"python3","node"=>"nodejs",
        "openssl"|"curl"|"git"|"ffmpeg"|"nginx"|"httpd"|"vim"|"sqlite"|"libxml2"|"libarchive"|"zlib"|"libpng"|"expat"|"openvpn"|"rsync"|"bind"=>base,
        _=>return None,
    };
    app_cve::rpm_identity(alias)
}
fn observed(i:&Inventory)->BTreeSet<Observed>{
    use app_cve::{numeric,mac_identity,rpm_identity,rpm_upstream,apple_version};
    let mut out=BTreeSet::new();
    let mut add=|vendor:&str,product:&str,part:&'static str,name:&str,v:&str,raw:&str|{
        if numeric(v).is_some(){out.insert(Observed{vendor:vendor.into(),product:product.into(),part,name:name.into(),version:v.into(),observed:raw.into()});}
    };
    if i.platform==Platform::Macos{
        for name in ["macOS","Safari"]{
            if let Some(raw)=apple_version(i,name){
                if name=="macOS"{for product in ["macos","mac_os_x","os_x"]{add("apple",product,"o",name,raw.split('@').next().unwrap_or(""),raw);}}
                else{add("apple","safari","a",name,raw,raw);}
            }
        }
        for a in &i.mac_apps{
            if a.signature!=isec_update_center::inventory::macos_apps::Signature::SignedMetadata{continue}
            let Some(v)=a.observed_version()else{continue};
            let Some(id)=a.bundle_id.as_deref()else{continue};
            if let Some((vendor,product))=mac_identity(id){add(vendor,product,"a",&a.name,v,v);}
            // Reuse only the explicit Mattermost and KES aliases from NVD,
            // not generic name-derived candidates or vendor-specific advisories.
            if matches!(id.to_ascii_lowercase().as_str(),"mattermost.desktop"|"com.mattermost.desktop"){
                for product in ["mattermost_desktop","desktop","mattermost_desktop_app","desktop_app"]{add("mattermost",product,"a",&a.name,v,v);}
            }
            if id.eq_ignore_ascii_case("com.kaspersky.kav")&&a.name.eq_ignore_ascii_case("Kaspersky Anti-Virus For Mac")&&a.signer.as_deref().is_some_and(|s|s.starts_with("Developer ID Application: Kaspersky Lab Switzerland GmbH (")){
                for product in ["endpoint_security_for_mac","kaspersky_endpoint_security_for_mac","endpoint_security_for_macos","kaspersky_endpoint_security_for_macos"]{add("kaspersky",product,"a",&a.name,v,v);}
            }
        }
        for p in &i.packages{
            if !matches!(p.source.as_str(),"homebrew_formula"|"homebrew_keg"){continue}
            // A Homebrew revision is not an upstream version. Keep the
            // complete observed receipt in the finding, compare only its
            // unambiguous numeric upstream version.
            let v=p.version.rsplit_once('_').filter(|(_,r)|!r.is_empty()&&r.bytes().all(|b|b.is_ascii_digit())).map(|(v,_)|v).unwrap_or(&p.version);
            if let Some((vendor,product))=brew_identity(&p.name,v){add(vendor,product,"a",&p.name,v,&p.version);}
        }
    }else{
        if i.distro_id.as_deref()==Some("debian"){
            if let Some(v)=i.distro_version.as_deref(){add("debian","debian_linux","o","Debian GNU/Linux",v,v);}
        }
        for p in &i.packages{
            let (name,v)=match p.source.as_str(){
                "rpm"=>(p.name.rsplit_once('.').map(|x|x.0).unwrap_or(&p.name),rpm_upstream(&p.version)),
                "apt"=>{
                    let raw=p.source_version.as_deref().unwrap_or(&p.version);
                    let raw=raw.split_once(':').map(|x|x.1).unwrap_or(raw);
                    (p.name.split(':').next().unwrap_or(&p.name),Some(raw.rsplit_once('-').map(|x|x.0).unwrap_or(raw)))
                },
                _=>continue,
            };
            let Some(v)=v else{continue};
            let alias=p.source_package.as_deref().unwrap_or(name);
            if name=="openssh-server"{add("openbsd","openssh_server","a",&p.name,v,&p.version);}
            if p.source=="apt"&&alias=="linux"&&name.starts_with("linux-image-"){
                add("linux","linux_kernel","o",&p.name,v,&p.version);continue
            }
            let Some((vendor,product))=rpm_identity(alias).or_else(||rpm_identity(name)).or_else(||match alias{"apache2"=>Some(("apache","http_server")),"openssh-server"|"openssh-client"=>Some(("openbsd","openssh")),_=>None})else{continue};
            if product=="linux_kernel"&&!matches!(name,"kernel"|"kernel-core"){continue}
            add(vendor,product,if product=="linux_kernel"{"o"}else{"a"},&p.name,v,&p.version);
        }
    }
    out
}
fn findings(path:&FsPath,i:&Inventory)->R<Option<Vec<Value>>>{
    let mut c=risk::read(path)?;let tx=c.transaction()?;
    if generation(&tx).is_none(){return Ok(None)}
    let mut q=tx.prepare("SELECT bdu_id,version,cpe_version FROM bdu_app_index WHERE vendor=?1 AND product=?2 AND part=?3 AND scope IN ('*',?4)")?;
    let mut out=BTreeMap::new();
    let platform=if i.platform==Platform::Macos{"macos"}else{"linux"};
    for o in observed(i){
        let rows=q.query_map(params![o.vendor,o.product,o.part,platform],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?;
        for row in rows{
            let (id,rule,cpe)=row?;
            if !matches_version(&o.version,&rule,&cpe){continue}
            let key=(id.clone(),o.name.clone(),o.observed.clone());
            out.entry(key).or_insert_with(||json!({"cve":id,"identifier_kind":"bdu","vendor":"bdu","evidence":"bdu_applicability_review","state":"reported_needs_review","priority":"unknown","source_package":o.name,"source_version":o.observed,"upstream_version":o.version,"bdu_version_rule":rule,"binaries":[o.name],"fixed_source_version":null}));
        }
    }
    Ok(Some(out.into_values().collect()))
}
pub(super) fn merge(path:&FsPath,i:&Inventory,mut base:Value)->Value{
    let extra=match findings(path,i){
        Ok(Some(v))=>v,
        Ok(None)=>{base["bdu_assessment"]=json!({"status":"index_pending","matches":0});return base},
        Err(_)=>{base["bdu_assessment"]=json!({"status":"feed_unavailable","matches":0});return base},
    };
    let count=extra.iter().filter_map(|x|x["cve"].as_str()).collect::<BTreeSet<_>>().len();
    base["bdu_assessment"]=json!({"status":"partial","matches":count});
    base["bdu_count"]=json!(count);
    if extra.is_empty(){return base}
    let mut items=base["items"].as_array().cloned().unwrap_or_default();
    items.extend(extra);
    // Keep an authoritative vendor result intact: BDU cannot override it
    // or disable previously proven native fixes.
    if !matches!(base["status"].as_str(),Some("ok"|"partial"|"stale")){
        base["primary_status"]=base["status"].clone();base["status"]=json!("partial");
    }
    let n=items.iter().filter(|v|v["identifier_kind"]=="bdu").count() as u64;
    let cves=base["cve_count"].as_u64().unwrap_or(0);
    let primary_total=base["total"].as_u64().unwrap_or(0);
    let primary_review=base["review_total"].as_u64().unwrap_or_else(||base["review_cves"].as_u64().unwrap_or(0));
    base["total"]=json!(primary_total+n);
    base["cve_count"]=json!(cves);
    base["vulnerability_count"]=json!(cves+count as u64);
    base["review_total"]=json!(primary_review+count as u64);
    base["items"]=json!(items);base
}
// Exact CVE joins only; don't treat BDU's non-public exploit status as PoC evidence.
#[derive(Clone,Debug,Serialize)]pub(super) struct Link{pub id:String,pub title:String,pub updated:Option<String>}
pub(super) fn lookup(c:&Connection,ids:&BTreeSet<String>)->BTreeMap<String,Vec<Link>>{
    let mut out=BTreeMap::new();
    let Ok(mut q)=c.prepare("SELECT b.id,b.title,b.updated FROM bdu_cves x JOIN bdu_records b ON b.id=x.bdu_id WHERE x.cve=?1 UNION SELECT id,title,updated FROM bdu_records WHERE id=?1 ORDER BY 1 LIMIT 50")else{return out};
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

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn cvss_local_migration_and_provenance(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("risk.sqlite");
        let c=risk::open(&path).unwrap();
        let make=|id:&str,links:&str,metrics:&str,status:&str|->Record{
            quick_xml::de::from_str(&format!("<vul><identifier>{id}</identifier><name>fixture</name><identifiers>{links}</identifiers>{metrics}<vul_status>{status}</vul_status></vul>")).unwrap()
        };
        let single="<identifier type=\"CVE\">CVE-2025-1010</identifier>";
        let v3="<cvss3><vector score=\"8.8\">CVSS:3.1/AV:N</vector></cvss3>";
        let v4="<cvss4><vector score=\"9.5\">CVSS:4.0/AV:N</vector></cvss4>";
        let rows=[
            make("BDU:2025-00001",single,v3,""),
            make("BDU:2025-00002",single,v4,""),
            make("BDU:2025-00003","<identifier type=\"CVE\">CVE-2025-1011</identifier><identifier type=\"CVE\">CVE-2025-1012</identifier>",v4,""),
            make("BDU:2025-00004","","<cvss3><vector score=\"0.0\">CVSS:3.0/AV:L</vector></cvss3>",""),
            make("BDU:2025-00005","","<cvss3><vector score=\"NaN\">CVSS:3.1/AV:N</vector></cvss3><cvss><vector score=\"6.5\">AV:N/AC:L</vector></cvss>",""),
            make("BDU:2025-00006","",v4,"Отозвана"),
            make("BDU:2025-00007","<identifier type=\"CVE\">CVE-2025-1013</identifier>",v4,""),
            make("BDU:2025-00008","<identifier type=\"CVE\">CVE-2025-1014</identifier><identifier type=\"CVE\">invalid</identifier>",v4,""),
            make("BDU:2025-00009","","<cvss3><vector score=\"10.1\">CVSS:3.1/AV:N</vector></cvss3>",""),
        ];
        for r in &rows{c.execute("INSERT INTO bdu_records VALUES(?1,?2,?3,?4,?5)",params![r.identifier,r.name,r.description,"2025-01-01",serde_json::to_string(r).unwrap()]).unwrap();}
        risk::metadata(&c,"bdu",Some("2025-01-01"),rows.len(),Some("fixture")).unwrap();
        assert_eq!(score_backfill(&c,"fixture").unwrap(),7);
        assert_eq!(score_backfill(&c,"fixture").unwrap(),0);
        c.execute("INSERT INTO nvd VALUES('CVE-2025-1013',2025,NULL,NULL,NULL,NULL,NULL,'2025-01-01','Rejected',0)",[]).unwrap();
        let ids=BTreeSet::from(["CVE-2025-1010","CVE-2025-1011","CVE-2025-1012","CVE-2025-1013","CVE-2025-1014","BDU:2025-00004","BDU:2025-00005","BDU:2025-00006","BDU:2025-00009"].map(str::to_owned));
        let info=risk::lookup(&path,&ids);
        let x=|id:&str|risk::describe(info.get(id),"unknown",0.2);
        assert_eq!(x("CVE-2025-1010")["cvss"]["bdu_id"],"BDU:2025-00002");
        assert_eq!(x("CVE-2025-1010")["cvss_origin"],"bdu");
        assert_eq!(x("CVE-2025-1010")["cvss_status"],"fresh");
        assert_eq!(x("CVE-2025-1010")["priority"],"p2");
        assert_eq!(x("BDU:2025-00004")["cvss"]["score"],0.0);
        assert_eq!(x("BDU:2025-00005")["cvss"]["version"],"2.0");
        for id in ["CVE-2025-1011","CVE-2025-1012","CVE-2025-1013","CVE-2025-1014","BDU:2025-00006","BDU:2025-00009"]{assert!(x(id)["cvss"].is_null(),"{id}");}
        c.execute("UPDATE risk_meta SET checked_at=0 WHERE source='bdu'",[]).unwrap();
        let info=risk::lookup(&path,&ids);
        let x=risk::describe(info.get("CVE-2025-1010"),"unknown",0.2);
        assert_eq!(x["cvss_status"],"stale");assert_eq!(x["priority"],"unknown");
        c.execute("INSERT INTO nvd VALUES('CVE-2025-1010',2025,2.0,'3.1','CVSS:3.1/AV:N','nvd@nist.gov','Primary','2025-01-01','Analyzed',0)",[]).unwrap();
        let info=risk::lookup(&path,&ids);
        let x=risk::describe(info.get("CVE-2025-1010"),"unknown",0.2);
        assert_eq!(x["cvss"]["score"],2.0);assert_eq!(x["cvss_origin"],"nvd");
    }
    #[test]fn conservative_rules(){
        assert!(matches_version("1.2","до 1.3","*"));
        assert!(!matches_version("1.3","до 1.3","*"));
        assert!(matches_version("1.3","до 1.3 включительно","*"));
        assert!(matches_version("1.2","от 1.1 до 1.3","*"));
        assert!(!matches_version("1.0","от 1.1 до 1.3","*"));
        assert!(!matches_version("1.0","1.*","*"));
        assert!(!matches_version("1.0","до 2.0","1.5"));
        assert!(!matches_version("1.0beta","до 2.0","*"));
        let sw=|cpe:&str,platform:&str|Software{bducpe:cpe.into(),platform:platform.into(),version:"1.2".into(),..Default::default()};
        assert!(software_rule(&sw("bducpe:1.0:a:mozilla:firefox:*:*:*:*:*:macos:*:*","macOS")).is_some());
        let chrome=software_rule(&sw("bducpe:1.0:a:google_inc:google_chrome:*:*:*:*:*:*:*:*","Не указана")).unwrap();
        assert_eq!((&*chrome.0,&*chrome.1,chrome.3),("google","chrome","*"));
        let linux=software_rule(&sw("bducpe:1.0:o:сообщество_свободного_программного_обеспечения:linux:*:*:*:*:*:*:*:*","Не указана")).unwrap();
        assert_eq!((&*linux.0,&*linux.1,&*linux.2),("linux","linux_kernel","o"));
        let onedrive=software_rule(&sw("bducpe:1.0:a:microsoft_corp:onedrive:*:*:*:*:*:macos:*:*","MacOS")).unwrap();
        assert_eq!((&*onedrive.0,&*onedrive.1),("microsoft","onedrive"));
        let server=software_rule(&sw("bducpe:1.0:a:the_openbsd_project:openssh_server:*:*:*:*:*:*:*:*","Не указана")).unwrap();
        assert_eq!((&*server.0,&*server.1),("openbsd","openssh_server"));
        assert!(software_rule(&sw("bducpe:1.0:a:the_openbsd_project:openssh_server:*:*:*:*:*:*:*:*","64-bit")).is_none());
        assert!(software_rule(&sw("bducpe:1.0:a:mozilla:firefox:*:*:*:*:*:linux:*:*","macOS")).is_none());
        assert!(software_rule(&sw("bducpe:1.0:a:mozilla:firefox:*:*:*:*:*:windows:*:*","")).is_none());
        assert!(software_rule(&sw("bducpe:1.0:a:mozilla:firefox:*:*:*:*:*:*:x86:*","")).is_none());
    }
    #[test]fn homebrew_identity_is_tap_and_branch_scoped(){
        assert_eq!(brew_identity("aarch64:homebrew/core/openssl@3","3.4.1"),Some(("openssl","openssl")));
        assert_eq!(brew_identity("x86_64:homebrew/core/python@3.12","3.12.2"),Some(("python","python")));
        assert_eq!(brew_identity("aarch64:homebrew/core/openssl@3","1.1.1"),None);
        assert_eq!(brew_identity("aarch64:third-party/core/openssl","3.4.1"),None);
        assert_eq!(brew_identity("aarch64:homebrew/cask/google-chrome","120.0"),None);
    }
    #[test]fn mac_and_rpm_identity(){
        let mut i:Inventory=serde_json::from_value(json!({"protocol":1,"agent_version":"0.8.15","platform":"macos","hostname":"fixture","os_version":"27.2.1","arch":"aarch64","packages":[],"available":[],"sources":[],"reboot_required":false,
          "mac_apps":[{"name":"Firefox","scope":"global","relative_path":"Firefox.app","bundle_id":"org.mozilla.firefox","short_version":"120.0.1","signature":"signed_metadata","origin":"unattributed","store_receipt":false},
          {"name":"Firefox clone","scope":"global","relative_path":"Firefox clone.app","bundle_id":"org.mozilla.firefox","short_version":"120.0.1","signature":"ad_hoc","origin":"unattributed","store_receipt":false}]})).expect("fixture");
        let p=observed(&i);assert_eq!(p.len(),1);let x=p.iter().next().unwrap();assert_eq!((&*x.vendor,&*x.product,&*x.version),("mozilla","firefox","120.0.1"));
        i.platform=Platform::Linux;i.packages=serde_json::from_value(json!([{"source":"rpm","name":"firefox.x86_64","version":"0:120.0.1-1.fc43","source_package":"firefox"},{"source":"rpm","name":"unknown.x86_64","version":"0:1.0-1.fc43"},{"source":"rpm","name":"openssh-clients.x86_64","version":"0:8.1-1.fc43","source_package":"openssh"},{"source":"rpm","name":"openssh-server.x86_64","version":"0:8.1-1.fc43","source_package":"openssh"}])).unwrap();
        let p=observed(&i);assert!(p.iter().any(|x|x.vendor=="mozilla"&&x.product=="firefox"&&x.version=="120.0.1"));
        assert_eq!(p.iter().filter(|x|x.product=="openssh_server").map(|x|x.name.as_str()).collect::<Vec<_>>(),vec!["openssh-server.x86_64"]);
        assert!(!p.iter().any(|x|x.name=="unknown.x86_64"));
    }
}

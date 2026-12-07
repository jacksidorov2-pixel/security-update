//! Central Apple Support security release index. Published fixes are NOT an
//! affected-version range. Report only scoped, potential matches; never
//! attribute exact builds, hardware or an automatic patch to a bulletin.
use crate::{inventory::apple::{os_parts,version_parts},now,patch::{self,PatchSource},vendor_evidence,Inventory,Platform,vulnerability::{Error,SyncState}};
use rusqlite::{params,Connection,OpenFlags};
use scraper::{ElementRef,Html,Selector};
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},path::{Path,PathBuf},time::Duration};

const INDEX:&str="https://support.apple.com/en-us/100100";
const HOST:&str="https://support.apple.com/en-us/";
const MAX_PAGE:usize=8*1024*1024;
const MAX_DOCS:usize=250;
const MAX_ROWS:usize=150_000;
const STALE:i64=72*3600;
const SCOPE:&str="Apple security release bulletins in the current public index; version-based potential matches, not proven affected ranges or build-level attestation; macOS and system Safari only";

#[derive(Clone,Debug,PartialEq,Eq)]
struct Advisory{article:String,title:String,product:String,fixed:String,scopes:BTreeSet<u32>}
#[derive(Clone,Debug,PartialEq,Eq,PartialOrd,Ord)]
struct Row{major:u32,product:String,cve:String,fixed:String,article:String}
fn selector(s:&str)->Selector{Selector::parse(s).expect("static CSS selector")}
fn norm(s:&str)->String{s.split_whitespace().collect::<Vec<_>>().join(" ")}
fn compact(s:&str)->String{s.chars().filter(|c|!c.is_whitespace()).collect()}
fn content(e:ElementRef<'_>)->String{norm(&e.text().collect::<String>())}
fn normalized_version(v:&str)->Option<String>{
    let s=if v.contains('.') {v.to_owned()}else{format!("{v}.0")};
    version_parts(&s)?;Some(s)
}
fn major(v:&str)->Option<u32>{Some(version_parts(v)?[0])}
fn name_major(s:&str)->Option<u32>{Some(match s{
    "macOS Big Sur"=>11,"macOS Monterey"=>12,"macOS Ventura"=>13,"macOS Sonoma"=>14,
    "macOS Sequoia"=>15,"macOS Tahoe"=>26,"macOS Golden Gate"=>27,_=>return None,
})}
fn safari_scopes(s:&str)->Option<BTreeSet<u32>>{
    let mut set=BTreeSet::new();
    for name in s.replace(", and ",", ").replace(" and ",", ").split(','){
        set.insert(name_major(name.trim())?);
    }
    (!set.is_empty()).then_some(set)
}
fn article_id(href:&str)->Option<&str>{
    let id=href.strip_prefix(HOST).or_else(||href.strip_prefix("/en-us/"))?;
    (id.len()==6&&id.bytes().all(|b|b.is_ascii_digit())&&id!="100100").then_some(id)
}
fn release_title(title:&str)->Option<(String,String)>{
    if let Some(v)=title.strip_prefix("Safari "){return Some(("Safari".into(),normalized_version(v)?))}
    let (name,v)=title.rsplit_once(' ')?;
    let v=normalized_version(v)?;
    if !name.starts_with("macOS ")||name_major(name)!=major(&v){return None}
    Some(("macOS".into(),v))
}
fn parse_index(raw:&str)->Result<Vec<Advisory>,Error>{
    if raw.len()>MAX_PAGE{return Err("Apple index too large".into())}
    let doc=Html::parse_document(raw);
    if !doc.select(&selector("h1")).any(|e|content(e)=="Apple security releases"){return Err("unexpected Apple security release index title".into())}
    let mut items=BTreeMap::new();
    for tr in doc.select(&selector("tr")){
        let cells=tr.select(&selector("td")).collect::<Vec<_>>();if cells.len()<2{continue}
        let Some(link)=cells[0].select(&selector("a")).next()else{continue};
        let title=content(link);
        let Some((product,fixed))=release_title(&title)else{continue};
        // Only ordinary versioned advisories, not Rapid Security Responses,
        // unrelated products, no-CVE releases or arbitrary links.
        let Some(article)=link.value().attr("href").and_then(article_id)else{return Err("unexpected Apple advisory URL".into())};
        let scopes=if product=="macOS"{BTreeSet::from([major(&fixed).unwrap()])}else{
            // A Safari release is not universal across macOS branches.
            // New/qualified availability wording is outside this pilot.
            let Some(scopes)=safari_scopes(&content(cells[1]))else{continue};scopes
        };
        let row=Advisory{article:article.into(),title,product,fixed,scopes};
        if let Some(old)=items.insert(article.to_owned(),row.clone()){if old!=row{return Err("conflicting Apple index article".into())}}
    }
    let items=items.into_values().collect::<Vec<_>>();
    if items.len()>MAX_DOCS||!items.iter().any(|a|a.product=="macOS")||!items.iter().any(|a|a.product=="Safari"){
        return Err("Apple release index missing macOS or Safari advisories or too large".into())
    }
    Ok(items)
}
fn cves(text:&str)->BTreeSet<String>{
    // Apple uses CVE-NNNN-NNNN: contributor or "CVE-..., CVE-...".
    // Never harvest unrelated navigation, prose or arbitrary URLs.
    let mut out=BTreeSet::new();
    for token in text.split(|c:char|!c.is_ascii_alphanumeric()&&c!='-'){
        if vendor_evidence::cve(token){out.insert(token.to_owned());}
    }
    out
}
fn parse_article(raw:&str,a:&Advisory)->Result<BTreeSet<Row>,Error>{
    if raw.len()>MAX_PAGE{return Err("Apple advisory too large".into())}
    let doc=Html::parse_document(raw);
    let expected=format!("About the security content of {}",a.title);
    if !doc.select(&selector("h1")).any(|e|compact(&content(e))==compact(&expected)){
        let observed=doc.select(&selector("h1")).next().map(content).unwrap_or_else(||"[no h1]".into());
        let observed:String=observed.chars().filter(|c|!c.is_control()).take(120).collect();
        return Err(format!("Apple article {} title mismatch (expected {}; observed {})",a.article,expected,observed).into())
    }
    let mut active=false;
    let mut saw_release=false;
    let mut rows=BTreeSet::new();
    let mut scopes=a.scopes.clone();
    // Walk content in document order; CVE entries must occur under the
    // requested release heading, not a related release or footer.
    for e in doc.select(&selector("h2, h3, h4, p, li")){
        let text=content(e);
        match e.value().name(){
            "h2"=>{active=compact(&text)==compact(&a.title);if active{saw_release=true;scopes=a.scopes.clone()}},
            "h3"|"h4" if active=>{scopes=a.scopes.clone()},
            "p"|"li" if active=>{
                if let Some(available)=text.strip_prefix("Available for:"){
                    if a.product=="Safari"{scopes=safari_scopes(available.trim()).map(|s|s.intersection(&a.scopes).copied().collect()).unwrap_or_default()}
                    continue
                }
                if !text.starts_with("CVE-"){continue}
                // Multiple CVE lines inside one block are valid; deduplicate.
                for cve in cves(&text){for m in &scopes{
                    rows.insert(Row{major:*m,product:a.product.clone(),cve:cve.clone(),fixed:a.fixed.clone(),article:a.article.clone()});
                }}
            },
            _=>{}
        }
    }
    if !saw_release{return Err(format!("Apple article {} release section missing",a.article).into())}
    if rows.len()>MAX_ROWS{return Err("too many Apple advisory entries".into())}
    // Linked releases can have non-CVE fixes; keep empty coverage but do not
    // claim a whole snapshot without positive rows from both products.
    Ok(rows)
}
pub fn cache_path(db:&Path)->PathBuf{let mut n=db.as_os_str().to_os_string();n.push(".apple-advisories.sqlite");PathBuf::from(n)}
fn read(path:&Path)->rusqlite::Result<Connection>{Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)}
fn snapshot_meta(c:&Connection)->rusqlite::Result<(i64,usize,usize)>{c.query_row("SELECT checked_at,records,documents FROM metadata",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))}
fn fresh(t:i64)->bool{t>0&&t<=now()+300&&now().saturating_sub(t)<=STALE}
pub fn metadata(path:&Path)->Value{
    (||->rusqlite::Result<Value>{let c=read(path)?;let(t,n,d)=snapshot_meta(&c)?;Ok(json!({"checked_at":t,"records":n,"documents":d,"fresh":fresh(t),"scope":SCOPE}))})().unwrap_or(Value::Null)
}
fn save(path:&Path,items:&[Advisory],rows:&BTreeSet<Row>)->Result<usize,Error>{
    if items.is_empty()||rows.len()>MAX_ROWS||!rows.iter().any(|r|r.product=="macOS")||!rows.iter().any(|r|r.product=="Safari"){return Err("incomplete or oversized Apple snapshot".into())}
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let file=tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut c=Connection::open(file.path())?;
        c.execute_batch("CREATE TABLE metadata(checked_at INTEGER NOT NULL,records INTEGER NOT NULL,documents INTEGER NOT NULL);
        CREATE TABLE coverage(major INTEGER NOT NULL,product TEXT NOT NULL,PRIMARY KEY(major,product)) WITHOUT ROWID;
        CREATE TABLE entries(major INTEGER NOT NULL,product TEXT NOT NULL,cve TEXT NOT NULL,fixed TEXT NOT NULL,article TEXT NOT NULL,PRIMARY KEY(major,product,cve,fixed,article)) WITHOUT ROWID;")?;
        let tx=c.transaction()?;
        {let mut q=tx.prepare("INSERT OR IGNORE INTO coverage VALUES(?1,?2)")?;
        for a in items{for m in &a.scopes{q.execute(params![m,a.product])?;}}}
        {let mut q=tx.prepare("INSERT INTO entries VALUES(?1,?2,?3,?4,?5)")?;
        for r in rows{q.execute(params![r.major,r.product,r.cve,r.fixed,r.article])?;}}
        tx.execute("INSERT INTO metadata VALUES(?1,?2,?3)",params![now(),rows.len(),items.len()])?;
        tx.commit()?;
    }
    file.as_file().sync_all()?;file.persist(path).map_err(|e|e.error)?;
    println!("Apple Security Advisories refreshed: {} scoped CVE records from {} articles",rows.len(),items.len());
    Ok(rows.len())
}
fn bounded_file(path:&Path)->Result<String,Error>{
    let f=std::fs::File::open(path)?;
    if f.metadata()?.len()>MAX_PAGE as u64{return Err("Apple input exceeds page size limit".into())}
    use std::io::Read;let mut buf=Vec::new();f.take(MAX_PAGE as u64+1).read_to_end(&mut buf)?;
    if buf.len()>MAX_PAGE{return Err("Apple input exceeds page size limit".into())}
    Ok(String::from_utf8(buf)?)
}
/// Offline replay of official page shapes for testing, same parser as HTTPS.
pub fn import_dir(dir:&Path,path:&Path)->Result<usize,Error>{
    let items=parse_index(&bounded_file(&dir.join("index.html"))?)?;
    let mut rows=BTreeSet::new();
    for a in &items{rows.extend(parse_article(&bounded_file(&dir.join(format!("{}.html",a.article)))?,a)?);if rows.len()>MAX_ROWS{return Err("Apple snapshot row limit".into())}}
    save(path,&items,&rows)
}
fn client()->Result<reqwest::Client,Error>{
    Ok(reqwest::Client::builder().connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(35))
        .redirect(reqwest::redirect::Policy::none()).user_agent("ISEC-Update-Center/Apple-Security").build()?)
}
async fn fetch(client:&reqwest::Client,url:&str)->Result<String,Error>{
    let mut response=client.get(url).header("Accept","text/html").send().await.map_err(|_|"Apple HTTPS request failed")?;
    if !response.status().is_success(){return Err(format!("Apple HTTP {}",response.status().as_u16()).into())}
    if response.content_length().is_some_and(|n|n>MAX_PAGE as u64){return Err("Apple response exceeds page limit".into())}
    let mut buf=Vec::new();
    while let Some(c)=response.chunk().await.map_err(|_|"Apple HTTPS response failed")?{
        if buf.len()+c.len()>MAX_PAGE{return Err("Apple response exceeds page limit".into())}buf.extend_from_slice(&c)
    }
    Ok(String::from_utf8(buf)?)
}
async fn fetch_article(client:reqwest::Client,a:Advisory)->Result<(usize,BTreeSet<Row>),Error>{
    // Apple can serve an error/placeholder in one English region while the
    // same numbered advisory is still available in another. Never follow a
    // redirect or accept a different article ID, product, version or heading.
    // Any failure in all locales still aborts publication of the snapshot.
    let mut first_error=None;
    for host in [HOST,"https://support.apple.com/en-euro/","https://support.apple.com/en-gb/","https://support.apple.com/en-ca/"]{
        let result=async{
            let raw=fetch(&client,&format!("{host}{}",a.article)).await?;
            let size=raw.len();Ok::<_,Error>((size,parse_article(&raw,&a)?))
        }.await;
        match result{
            Ok(found)=>{if host!=HOST{eprintln!("Apple article {} verified using official alternate English region",a.article)}return Ok(found)},
            Err(e)=>{if first_error.is_none(){first_error=Some(e)}}
        }
    }
    Err(first_error.unwrap_or_else(||"Apple advisory unavailable in all English regions".into()))
}
async fn refresh_inner(path:PathBuf,state:&SyncState)->Result<usize,Error>{
    let client=client()?;
    let raw=fetch(&client,INDEX).await?;
    let items=parse_index(&raw)?;let mut bytes=raw.len() as u64;
    let mut rows=BTreeSet::new();
    // Rolling window: a slow locale fallback no longer blocks the other
    // slots in a batch. Preserve the same four-request concurrency cap.
    let mut jobs=tokio::task::JoinSet::new();let mut pending=items.iter();
    for a in pending.by_ref().take(4){jobs.spawn(fetch_article(client.clone(),a.clone()));}
    while let Some(result)=jobs.join_next().await{
        let(size,found)=result??;bytes+=size as u64;state.progress(bytes,None);
        rows.extend(found);if rows.len()>MAX_ROWS{return Err("Apple snapshot row limit".into())}
        if let Some(a)=pending.next(){jobs.spawn(fetch_article(client.clone(),a.clone()));}
    }
    state.importing();
    tokio::task::spawn_blocking(move||save(&path,&items,&rows)).await?
}
pub async fn refresh(path:PathBuf,state:&SyncState)->Result<usize,Error>{
    state.start();
    let result=match tokio::time::timeout(Duration::from_secs(480),refresh_inner(path,state)).await{
        Ok(r)=>r,Err(_)=>Err("Apple synchronization timeout".into())
    };
    state.done(&result);result
}
pub async fn maintain(path:PathBuf,state:SyncState,needed:impl Fn()->bool+Send+'static){
    loop{
        let at=metadata(&path)["checked_at"].as_i64().unwrap_or(0);
        let activity=state.status();
        let attempted=activity["attempt_at"].as_i64().unwrap_or(0);
        if activity["phase"]=="queued"||needed()&&now().saturating_sub(at)>=state.interval_hours()*3600&&now().saturating_sub(attempted)>=3600{
            if let Err(e)=refresh(path.clone(),&state).await{eprintln!("Apple security advisory sync failed; retaining previous snapshot: {e}")}
        }else if at>0{state.mark_ready_if_idle()}
        tokio::select!{_=state.wait()=>{},_=tokio::time::sleep(Duration::from_secs(30))=>{}}
    }
}
/// Probe live HTML for both products without publishing an incomplete cache.
pub async fn probe()->Result<(),Error>{
    let client=client()?;let items=parse_index(&fetch(&client,INDEX).await?)?;
    for product in ["macOS","Safari"]{
        // Prefer most recent numeric versions. Skip linked releases with no CVEs.
        let mut docs=items.iter().filter(|a|a.product==product).cloned().collect::<Vec<_>>();
        docs.sort_by_key(|a|std::cmp::Reverse(version_parts(&a.fixed).unwrap()));
        let mut found=false;
        for a in docs.into_iter().take(5){
            let article=a.article.clone();let (_,rows)=fetch_article(client.clone(),a).await?;
            if !rows.is_empty(){println!("PASS: Apple live {product} advisory {article}, {} scoped rows",rows.len());found=true;break}
        }
        if !found{return Err(format!("Apple live {product} advisory CVEs missing").into())}
    }Ok(())
}
fn installed<'a>(i:&'a Inventory,name:&str)->Option<&'a str>{
    let mut packages=i.packages.iter().filter(|p|p.source=="apple"&&p.name==name);
    let p=packages.next()?;
    if packages.next().is_some()||!crate::inventory::apple::installed_valid(name,&p.version){return None}
    Some(&p.version)
}
pub fn assess(path:&Path,i:&Inventory,limit:usize)->Value{
    let base=|status:&str|json!({"status":status,"vendor":"apple","coverage":SCOPE,"items":[]});
    if i.platform!=Platform::Macos{return base("unsupported")}
    if !crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,8,0)){return base("agent_upgrade_required")}
    if !patch::source_verified(i,PatchSource::Apple){return base("incomplete_inventory")}
    let Some(os)=installed(i,"macOS")else{return base("incomplete_inventory")};
    let (os_version,build)=os_parts(os).unwrap();
    // Exact build is shown, never lexically ordered against a version-only advisory.
    let m=major(os_version).unwrap();let safari=installed(i,"Safari");
    let result=(||->Result<Value,Error>{
        let c=read(path)?;let(at,_,_)=snapshot_meta(&c)?;
        let covered=|product:&str|->rusqlite::Result<bool>{c.query_row("SELECT EXISTS(SELECT 1 FROM coverage WHERE major=?1 AND product=?2)",params![m,product],|r|r.get(0))};
        let mac_covered=covered("macOS")?;let safari_covered=covered("Safari")?;
        if !mac_covered&&!(safari_covered&&safari.is_some()){
            return Ok(json!({"status":"release_not_covered","vendor":"apple","fetched_at":at,"coverage":SCOPE,"items":[]}))
        }
        let mut q=c.prepare("SELECT product,cve,fixed,article FROM entries WHERE major=?1")?;
        let rows=q.query_map([m],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?;
        // Deduplicate repeated entries by earliest known fix *within* the OS
        // branch and product. Never transfer an OS fix across major releases.
        let mut latest=BTreeMap::<String,(Vec<u32>,String)>::new();
        let mut fixes=BTreeMap::<(String,String),(Vec<u32>,String,String)>::new();
        for row in rows{
            let(product,id,fixed,article)=row?;
            let Some(v)=version_parts(&fixed)else{return Err("invalid cached Apple fix".into())};
            if !vendor_evidence::cve(&id)||article_id(&format!("{HOST}{article}")).is_none()||!matches!(product.as_str(),"macOS"|"Safari")||product=="macOS"&&v[0]!=m{return Err("invalid cached Apple advisory".into())}
            latest.entry(product.clone()).and_modify(|f|{if v>f.0{*f=(v.clone(),fixed.clone())}}).or_insert((v.clone(),fixed.clone()));
            fixes.entry((product,id)).and_modify(|f|{if v<f.0{*f=(v.clone(),fixed.clone(),article.clone())}}).or_insert((v,fixed,article));
        }
        let mut items=Vec::new();let mut unique=BTreeSet::new();
        for ((product,id),(version,fixed,article)) in fixes{
            let Some(current)=(if product=="macOS"{Some(os_version)}else{safari})else{continue};
            if version_parts(current).is_none_or(|v|v>=version){continue}
            unique.insert(id.clone());
            items.push(json!({"vendor":"apple","cve":id,"source_package":product,"source_version":if product=="macOS"{os}else{current},
                "fixed_source_version":fixed,"binaries":[product],"priority":"unknown","state":"reported_needs_review",
                "evidence":"apple_security_advisory","advisory_id":article}));
        }
        let total=items.len();items.truncate(limit);
        Ok(json!({"status":if fresh(at){"partial"}else{"stale"},"vendor":"apple","coverage":SCOPE,"fetched_at":at,
            "release":m,"os_version":os_version,"os_build":build,"safari_version":safari,"macos_covered":mac_covered,"safari_covered":safari_covered&&safari.is_some(),
            "latest_macos_fix":latest.get("macOS").map(|v|&v.1),"latest_safari_fix":latest.get("Safari").map(|v|&v.1),
            "macos_at_or_after_latest_fix":latest.get("macOS").is_some_and(|v|version_parts(os_version).is_some_and(|current|current>=v.0)),
            "safari_at_or_after_latest_fix":safari.is_some_and(|s|latest.get("Safari").is_some_and(|v|version_parts(s).is_some_and(|current|current>=v.0))),
            "total":total,"cve_count":unique.len(),"review_cves":unique.len(),"review_total":unique.len(),
            "critical":Value::Null,"high":Value::Null,"truncated":items.len()<total,"items":items}))
    })();
    result.unwrap_or_else(|_|base("feed_unavailable"))
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn exact_index_and_scope(){
        assert_eq!(release_title("macOS Golden Gate 27"),Some(("macOS".into(),"27.0".into())));
        assert!(release_title("macOS Sonoma 15.2").is_none());
        assert!(release_title("macOS Sonoma 14.7.2 (a)").is_none());
        assert!(article_id("https://evil.example/en-us/123456").is_none());
        assert!(article_id("https://support.apple.com/en-us/123456?x=1").is_none());
        assert_eq!(safari_scopes("macOS Sonoma and macOS Sequoia"),Some(BTreeSet::from([14,15])));
        assert!(safari_scopes("macOS Sonoma and later").is_none());
    }
    #[test]fn block_scope_and_heading(){
        let a=Advisory{article:"123456".into(),title:"Safari 18.6".into(),product:"Safari".into(),fixed:"18.6".into(),scopes:BTreeSet::from([13,14])};
        let raw=r#"<h1>About the security content of Safari 18.6</h1><h2>Safari 18.6</h2><h3>WebKit</h3><p>Available for: macOS Sonoma</p><p>CVE-2025-12345: Example</p><p>CVE-2025-12345: Duplicate</p><h2>Other release</h2><p>CVE-2025-99999</p>"#;
        let rows=parse_article(raw,&a).unwrap();assert_eq!(rows.len(),1);assert_eq!(rows.iter().next().unwrap().major,14);
        assert!(parse_article(&raw.replace("Safari 18.6","Safari 18.5"),&a).is_err());
        assert_eq!(parse_article(&raw.replace("content of Safari 18.6","content of Safari18.6"),&a).unwrap(),rows);
    }
}

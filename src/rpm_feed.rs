//! Central repository updateinfo snapshots, scoped to distributor, release and
//! base architecture. Advisory-level references are review evidence, not
//! exact affected ranges, installed-package attestation, or patch authority.
use crate::{Inventory,Platform,now,patch,vendor_evidence::{self as ve,RpmAdvisory},vulnerability::{Error,SyncState}};
use rusqlite::{Connection,OpenFlags,params,OptionalExtension};
use serde::Deserialize;
use serde_json::{Value,json};
use sha2::{Digest,Sha256,Sha512};
use std::{cmp::Ordering,collections::{BTreeMap,BTreeSet},io::Read,path::{Path,PathBuf},time::Duration};

const MAX_XML:usize=128*1024*1024;
const MAX_REPOMD:usize=1024*1024;
const MAX_DOWNLOAD:usize=32*1024*1024;
const MAX_ROWS:usize=300_000;
const STALE:i64=48*3600;

#[derive(Clone,Debug,PartialEq,Eq,PartialOrd,Ord)]
pub struct Scope{pub vendor:String,pub release:String,pub arch:String}
impl Scope{
    fn key(&self)->String{format!("{}/{}/{}",self.vendor,self.release,self.arch)}
    fn repositories(&self)->Vec<(&'static str,String)>{
        let r=&self.release;let a=&self.arch;
        match self.vendor.as_str(){
            "fedora"=>vec![("updates",format!("https://dl.fedoraproject.org/pub/fedora/linux/updates/{r}/Everything/{a}/"))],
            "rocky"|"almalinux"=>{
                let base=if self.vendor=="rocky"{"https://download.rockylinux.org/pub/rocky"}else{"https://repo.almalinux.org/almalinux"};
                [("baseos","BaseOS"),("appstream","AppStream")].iter().map(|(id,dir)|(*id,format!("{base}/{r}/{dir}/{a}/os/"))).collect()
            },_=>vec![]
        }
    }
}
pub fn scope(i:&Inventory)->Option<Scope>{
    if i.platform!=Platform::Linux||!matches!(i.arch.as_str(),"x86_64"|"aarch64"){return None}
    scope_parts(i.distro_id.as_deref()?,i.distro_version.as_deref()?,&i.arch)
}
pub fn scope_parts(vendor:&str,version:&str,arch:&str)->Option<Scope>{
    if !matches!(arch,"x86_64"|"aarch64"){return None}
    let release=version.split('.').next()?;
    match vendor{
        "fedora" if version==release&&release.len()==2&&release.bytes().all(|b|b.is_ascii_digit())&&release.parse::<u8>().ok()? >= 40=>{},
        "almalinux"|"rocky" if matches!(release,"8"|"9"|"10")&&version.split('.').all(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit()))=>{},
        _=>return None
    }
    Some(Scope{vendor:vendor.into(),release:release.into(),arch:arch.into()})
}
pub fn ordinary_release(evr:&str,vendor:&str,release:&str)->bool{
    if !patch::rpm_evr(evr){return false}
    let marker=format!(".{}{release}",if vendor=="fedora"{"fc"}else{"el"});
    let Some((_,r))=evr.rsplit_once('-')else{return false};
    let Some((_,rest))=r.split_once(&marker)else{return false};
    (rest.is_empty()||rest.starts_with('.')||rest.starts_with('_'))&&!r.contains("module")
}
pub fn vendor_tag(vendor:&str,tag:&str)->bool{
    match vendor{
        "fedora"=>tag=="Fedora Project",
        "almalinux"=>matches!(tag,"AlmaLinux"|"AlmaLinux OS Foundation"),
        "rocky"=>matches!(tag,"Rocky Enterprise Software Foundation"|"Rocky Linux"),
        _=>false
    }
}
pub fn cache_path(db:&Path)->PathBuf{let mut n=db.as_os_str().to_os_string();n.push(".rpm-updateinfo.sqlite");PathBuf::from(n)}

#[derive(Deserialize)]struct Repomd{#[serde(rename="data",default)]data:Vec<RepoData>}
#[derive(Deserialize)]
struct RepoData {
    #[serde(rename="@type")]
    kind: String,
    checksum: Checksum,
    location: Location,
    size: Option<u64>,
    #[serde(rename="open-size")]
    open_size: Option<u64>,
    #[serde(rename="open-checksum")]
    open_checksum: Option<Checksum>,
}
#[derive(Deserialize)]struct Checksum{#[serde(rename="@type")]kind:String,#[serde(rename="$text")]value:String}
#[derive(Deserialize)]struct Location{#[serde(rename="@href")]href:String}
impl Checksum {
    fn valid(&self) -> bool {
        let width = match self.kind.as_str() {
            "sha256" => 64,
            "sha512" => 128,
            _ => return false,
        };
        let value = self.value.trim();
        value.len() == width && value.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn matches(&self, raw: &[u8]) -> bool {
        let sum = match self.kind.as_str() {
            "sha256" => format!("{:x}", Sha256::digest(raw)),
            "sha512" => format!("{:x}", Sha512::digest(raw)),
            _ => return false,
        };
        sum.eq_ignore_ascii_case(self.value.trim())
    }
}

fn manifest(raw:&[u8])->Result<RepoData,Error>{
    if raw.len() > MAX_REPOMD { return Err("repomd exceeds limit".into()) }
    let m:Repomd=quick_xml::de::from_reader(raw)?;
    let mut entries=m.data.into_iter().filter(|x|x.kind=="updateinfo");
    let e=entries.next().ok_or("repository has no updateinfo")?;
    if entries.next().is_some(){return Err("duplicate updateinfo metadata".into())}
    let name=e.location.href.strip_prefix("repodata/").ok_or("invalid metadata path")?;
    if name.is_empty()||name.len()>240||name.starts_with('.')||name.contains("..")||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))||
        !e.checksum.valid() || e.size.is_some_and(|s| s > MAX_DOWNLOAD as u64) ||
        e.open_size.is_some_and(|s| s > MAX_XML as u64) ||
        e.open_checksum.as_ref().is_some_and(|sum| !sum.valid()) {
        return Err("invalid updateinfo reference".into())
    }
    Ok(e)
}
fn unpack(raw:&[u8],e:&RepoData)->Result<Vec<u8>,Error>{
    if raw.len() > MAX_DOWNLOAD || e.size.is_some_and(|s| s != raw.len() as u64) {
        return Err("updateinfo size mismatch".into())
    }
    if !e.checksum.matches(raw) { return Err("updateinfo checksum mismatch".into()) }
    let name=&e.location.href;
    let input:Box<dyn Read+'_>=if name.ends_with(".gz"){Box::new(flate2::read::GzDecoder::new(raw))}
        else if name.ends_with(".xz"){Box::new(xz2::read::XzDecoder::new(raw))}
        else if name.ends_with(".zst"){Box::new(zstd::stream::read::Decoder::new(raw)?)}
        else if name.ends_with(".xml"){Box::new(raw)}
        else{return Err("unsupported updateinfo compression".into())};
    // Stop at one byte beyond the smaller bound. Neither the network nor an
    // advertised open-size can increase the decompression budget.
    let limit = e.open_size.unwrap_or(MAX_XML as u64).min(MAX_XML as u64);
    let mut out = Vec::new();
    input.take(limit + 1).read_to_end(&mut out)?;
    if out.len() > MAX_XML { return Err("unpacked updateinfo exceeds limit".into()) }
    if e.open_size.is_some_and(|s| s != out.len() as u64) {
        return Err("unpacked updateinfo size mismatch".into())
    }
    if e.open_checksum.as_ref().is_some_and(|sum| !sum.matches(&out)) {
        return Err("unpacked updateinfo checksum mismatch".into())
    }
    Ok(out)
}
#[derive(Deserialize)]struct Updates{#[serde(rename="update")]updates:Vec<Update>}
#[derive(Deserialize)]struct Update{
    #[serde(rename="@type",default)]kind:String,
    #[serde(rename="@status",default)]status:String,
    id:String,#[serde(default)]severity:String,references:Option<References>,pkglist:Option<PkgList>
}
#[derive(Deserialize)]struct References{#[serde(rename="reference",default)]rows:Vec<Reference>}
#[derive(Deserialize)]struct Reference{
    #[serde(rename="@type")]kind:String,#[serde(rename="@id",default)]id:String,
    #[serde(rename="@title",default)]title:String,#[serde(rename="@href",default)]href:String
}
// Fedora Bodhi updateinfo can publish CVEs as leading identifiers in
// Red Hat Bugzilla titles rather than type="cve" references. Accept only
// an explicit CVE at the beginning of a vendor-linked bug title. Do not
// search arbitrary body text or follow third-party URLs. A title explicitly
// restricted to another Fedora release is not evidence for this scope.
fn reference_cves(r:Reference,scope:&Scope)->Vec<String>{
    if r.kind=="cve"&&ve::cve(&r.id){return vec![r.id]}
    if scope.vendor!="fedora"||r.kind!="bugzilla"||r.id.is_empty()||r.id.len()>16||!r.id.bytes().all(|b|b.is_ascii_digit()){
        return vec![]
    }
    let valid_href=r.href==format!("https://bugzilla.redhat.com/show_bug.cgi?id={}",r.id)
        ||r.href==format!("https://bugzilla.redhat.com/{}",r.id);
    if !valid_href{return vec![]}
    if let Some((_,tail))=r.title.rsplit_once("[fedora-"){
        if let Some((tag,_))=tail.split_once(']'){
            if tag!="all"&&tag!=scope.release{return vec![]}
        }
    }
    // A sequence of leading CVE identifiers separated by commas, spaces or
    // slashes is allowed. Stop after the first non-CVE token.
    let mut ids=Vec::new();
    for token in r.title.trim_start().split(|c:char|c.is_ascii_whitespace()||matches!(c,','|'/'|':'|';')){
        if token.is_empty(){continue}
        if !ve::cve(token){break}
        ids.push(token.to_owned());if ids.len()>=32{break}
    }
    ids
}
#[derive(Deserialize)]struct PkgList{#[serde(rename="collection",default)]collections:Vec<Collection>}
#[derive(Deserialize)]struct Collection{module:Option<serde::de::IgnoredAny>,#[serde(rename="package",default)]packages:Vec<Rpm>}
#[derive(Deserialize)]struct Rpm{#[serde(rename="@name")]name:String,#[serde(rename="@arch")]arch:String,#[serde(rename="@epoch",default)]epoch:String,#[serde(rename="@version")]version:String,#[serde(rename="@release")]release:String}

// One observation per reference before package filtering. A reference can
// resolve to several IDs or repeat an ID already provided by another link.
#[derive(Default, serde::Serialize, Deserialize)]
struct ReferenceCounts {
    direct: usize,
    bugzilla: usize,
    unrecognized: usize,
}

// Count each update exactly once by its first exclusion or acceptance.
// Package exclusions use a separate unit and only cover eligible updates.
#[derive(Default, serde::Serialize, Deserialize)]
struct ImportReport {
    repository: String,
    // Older snapshots have no reference breakdown. Preserve that distinction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    references: Option<ReferenceCounts>,
    updates: usize,
    non_security: usize,
    wrong_vendor_or_status: usize,
    no_supported_cve: usize,
    no_eligible_package: usize,
    accepted: usize,
    modular_packages: usize,
    wrong_arch: usize,
    invalid_package_or_release: usize,
    records: usize,
}

#[derive(Default)]
struct Snapshot {
    rows: BTreeSet<RpmAdvisory>,
    reports: Vec<ImportReport>,
}

fn parse(raw:&[u8],scope:&Scope,repo:&str)->Result<Snapshot,Error>{
    let mut reader=quick_xml::Reader::from_reader(raw);
    loop{use quick_xml::events::Event;match reader.read_event()?{
        Event::Start(e) if e.local_name().as_ref()==b"updates"=>break,
        Event::Decl(_)|Event::Comment(_)=>{},
        Event::Text(t) if t.as_ref().iter().all(|b|b.is_ascii_whitespace())=>{},
        _=>return Err("unexpected updateinfo document root".into())
    }}
    let doc:Updates=quick_xml::de::from_reader(raw)?;
    let prefix=match scope.vendor.as_str(){"fedora"=>"FEDORA-","rocky"=>"RLSA-","almalinux"=>"ALSA-",_=>return Err("unsupported vendor".into())};
    let mut out=BTreeSet::new();
    let mut references = ReferenceCounts::default();
    let mut report = ImportReport {
        repository: repo.to_owned(),
        updates: doc.updates.len(),
        ..Default::default()
    };
    for a in doc.updates{
        if a.kind != "security" {
            report.non_security += 1;
            continue;
        }
        if !a.id.starts_with(prefix) || !matches!(a.status.as_str(), "stable" | "final") {
            report.wrong_vendor_or_status += 1;
            continue;
        }
        let sev=match a.severity.trim().to_ascii_lowercase().as_str(){"critical"=>"critical","important"|"high"=>"high","moderate"|"medium"=>"medium","low"=>"low",_=>"unknown"};
        let mut cves = BTreeSet::new();
        for link in a.references.into_iter().flat_map(|x| x.rows) {
            let bugzilla = link.kind == "bugzilla";
            let ids = reference_cves(link, scope);
            if ids.is_empty() {
                references.unrecognized += 1;
            } else if bugzilla {
                references.bugzilla += 1;
            } else {
                references.direct += 1;
            }
            cves.extend(ids);
        }
        if cves.is_empty() {
            report.no_supported_cve += 1;
            continue;
        }
        let mut eligible = false;
        for c in a.pkglist.into_iter().flat_map(|x|x.collections){
            if c.module.is_some() {
                report.modular_packages += c.packages.len();
                continue;
            }
            for p in c.packages{
                if !matches!(p.arch.as_str(),"noarch"|"i686")&&p.arch!=scope.arch||p.arch=="i686"&&scope.arch!="x86_64" {
                    report.wrong_arch += 1;
                    continue;
                }
                let name=format!("{}.{}",p.name,p.arch);
                let Some(fixed)=patch::normalize_evr(&format!("{}:{}-{}",if p.epoch.is_empty(){"0"}else{&p.epoch},p.version,p.release))else{
                    report.invalid_package_or_release += 1;
                    continue;
                };
                if !patch::rpm_name(&name)||!ordinary_release(&fixed,&scope.vendor,&scope.release){
                    report.invalid_package_or_release += 1;
                    continue;
                }
                // An advisory can be eligible even when its rows are duplicates.
                eligible = true;
                for id in &cves{
                    out.insert(RpmAdvisory{cve:id.clone(),name:name.clone(),fixed:fixed.clone(),severity:sev.into(),repo:repo.into()});
                    if out.len()>MAX_ROWS{return Err("updateinfo row limit exceeded".into())}
                }
            }
        }
        if eligible {
            report.accepted += 1;
        } else {
            report.no_eligible_package += 1;
        }
    }
    report.references = Some(references);
    report.records = out.len();
    Ok(Snapshot { rows: out, reports: vec![report] })
}
async fn download(client:&reqwest::Client,url:&str,max:usize,state:&SyncState)->Result<Vec<u8>,Error>{
    let mut response=client.get(url).send().await?.error_for_status()?;
    let total=response.content_length();if total.is_some_and(|n|n>max as u64){return Err("repository response too large".into())}
    let mut data=Vec::new();
    while let Some(chunk)=response.chunk().await?{
        if chunk.len()>max.saturating_sub(data.len()){return Err("repository response too large".into())}
        data.extend_from_slice(&chunk);state.progress(data.len() as u64,total);
    }Ok(data)
}
async fn fetch(scope:Scope,state:&SyncState)->Result<Snapshot,Error>{
    // Fixed official HTTPS origins. Never follow redirects to arbitrary
    // endpoints, and never fetch paths supplied by an inventory.
    let client=reqwest::Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(240)).build()?;
    let mut snapshot = Snapshot::default();
    for (repo,base) in scope.repositories(){
        let raw=download(&client,&format!("{base}repodata/repomd.xml"),MAX_REPOMD,state).await?;
        let e=manifest(&raw)?;
        let compressed=download(&client,&format!("{base}{}",e.location.href),MAX_DOWNLOAD,state).await?;
        let s=scope.clone();
        let data=tokio::task::spawn_blocking(move||{let xml=unpack(&compressed,&e)?;parse(&xml,&s,repo)}).await??;
        snapshot.rows.extend(data.rows);
        snapshot.reports.extend(data.reports);
        if snapshot.rows.len()>MAX_ROWS{return Err("scope row limit exceeded".into())}
    }
    if snapshot.rows.is_empty(){return Err("no supported security advisory rows in scope".into())}Ok(snapshot)
}
fn open(path:&Path)->rusqlite::Result<Connection>{
    let c=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;c.busy_timeout(Duration::from_secs(5))?;Ok(c)
}
fn save(path:&Path,scope:&Scope,snapshot:&Snapshot)->Result<usize,Error>{
    let rows = &snapshot.rows;
    if rows.is_empty() { return Err("empty RPM snapshot".into()); }
    let reports = serde_json::to_string(&snapshot.reports)?;
    let mut c=Connection::open(path)?;c.busy_timeout(Duration::from_secs(5))?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS scopes(scope TEXT PRIMARY KEY,checked_at INTEGER NOT NULL,records INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS entries(scope TEXT NOT NULL,name TEXT NOT NULL,cve TEXT NOT NULL,fixed TEXT NOT NULL,severity TEXT NOT NULL,repo TEXT NOT NULL,PRIMARY KEY(scope,name,cve,fixed,severity,repo)) WITHOUT ROWID;")?;
    let key=scope.key();let tx=c.transaction()?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS rpm_import_audit(
        scope TEXT PRIMARY KEY, checked_at INTEGER NOT NULL,
        records INTEGER NOT NULL, reports TEXT NOT NULL
    );")?;
    tx.execute("DELETE FROM entries WHERE scope=?1",[&key])?;
    {let mut q=tx.prepare("INSERT INTO entries VALUES(?1,?2,?3,?4,?5,?6)")?;
        for r in rows{q.execute(params![key,r.name,r.cve,r.fixed,r.severity,r.repo])?;}}
    let checked = now();
    tx.execute("INSERT OR REPLACE INTO scopes VALUES(?1,?2,?3)",params![key,checked,rows.len()])?;
    tx.execute("INSERT OR REPLACE INTO rpm_import_audit(scope,checked_at,records,reports)
                VALUES(?1,?2,?3,?4)",params![key,checked,rows.len(),reports])?;
    tx.commit()?;Ok(rows.len())
}
fn scope_meta(c: &Connection, scope: &Scope) -> Option<(i64, usize)> {
    c.query_row("SELECT checked_at,records FROM scopes WHERE scope=?1",
        [scope.key()], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten()
}

// The first SELECT pins the snapshot. Keep it until the last package lookup,
// even when the importer replaces this scope between two SELECTs.
fn read_scope<'a>(c: &'a mut Connection, scope: &Scope)
    -> Option<(rusqlite::Transaction<'a>, (i64, usize))>
{
    let tx = c.transaction().ok()?;
    let meta = scope_meta(&tx, scope)?;
    Some((tx, meta))
}
pub fn metadata(path:&Path)->Value{
    let result=(||->rusqlite::Result<Vec<Value>>{
        let c = open(path)?;
        // A cache created by an older server has no audit table. Never
        // replace unknown historical counts with zeros or force a resync.
        let mut q = c.prepare(
            "SELECT s.scope,s.checked_at,s.records,a.reports FROM scopes s
             LEFT JOIN rpm_import_audit a ON a.scope=s.scope
             AND a.checked_at=s.checked_at AND a.records=s.records ORDER BY s.scope"
        ).or_else(|_| c.prepare("SELECT scope,checked_at,records,NULL FROM scopes ORDER BY scope"))?;
        let rows = q.query_map([], |r| {
            let checked: i64 = r.get(1)?;
            let records: usize = r.get(2)?;
            let reports = r.get::<_,Option<String>>(3)?
                .and_then(|s| serde_json::from_str::<Vec<ImportReport>>(&s).ok())
                .filter(|v| !v.is_empty() && v.iter().try_fold(0usize, |n,x| n.checked_add(x.records)) == Some(records));
            Ok(json!({"scope":r.get::<_,String>(0)?, "checked_at":checked,
                "records":records, "fresh":now().saturating_sub(checked)<=STALE,
                "import_reports":reports}))
        })?.collect::<Result<Vec<_>,_>>()?;
        Ok(rows)
    })();
    let Ok(scopes)=result else{return Value::Null};if scopes.is_empty(){return Value::Null}
    json!({"checked_at":scopes.iter().filter_map(|s|s["checked_at"].as_i64()).min(),"records":scopes.iter().filter_map(|s|s["records"].as_u64()).sum::<u64>(),"fresh":scopes.iter().all(|s|s["fresh"]==true),"scopes":scopes})
}
pub async fn maintain(path:PathBuf,state:SyncState,needed:impl Fn()->BTreeSet<Scope>+Send+'static){
    let mut attempted=BTreeMap::<Scope,i64>::new();
    loop{
        let queued=state.status()["phase"]=="queued";
        let scopes=needed();attempted.retain(|s,_|scopes.contains(s));
        let due=scopes.into_iter().filter(|s|{
            if queued{return true}
            let prev=open(&path).ok().and_then(|c|scope_meta(&c,s)).map(|(at,_)|at).unwrap_or(0);
            now().saturating_sub(prev)>=state.interval_hours()*3600&&now().saturating_sub(*attempted.get(s).unwrap_or(&0))>=3600
        }).take(24).collect::<Vec<_>>();
        if !due.is_empty()||queued{
            state.start();let mut records=0;let mut errors=Vec::new();
            for s in due{
                attempted.insert(s.clone(),now());
                let result=match fetch(s.clone(),&state).await{
                    Ok(rows)=>{state.importing();let p=path.clone();let scope=s.clone();
                        match tokio::task::spawn_blocking(move||save(&p,&scope,&rows)).await{Ok(result)=>result,Err(e)=>Err(e.into())}}
                    Err(e)=>Err(e)
                };
                match result{Ok(n)=>records+=n,Err(e)=>{eprintln!("RPM feed {}: {e}",s.key());errors.push(format!("{}: {}",s.key(),e));}}
            }
            let result:Result<usize,Error>=if !errors.is_empty(){Err(errors.join("; ").into())}else if records==0&&metadata(&path).is_null(){Err("No supported enrolled RPM scopes or no security metadata".into())}else{Ok(records)};
            state.done(&result);
        }else if !metadata(&path).is_null(){state.mark_ready_if_idle()}
        tokio::select!{_=state.wait()=>{},_=tokio::time::sleep(Duration::from_secs(60))=>{}}
    }
}
fn findings(tx:&rusqlite::Transaction<'_>,i:&Inventory,scope:&Scope)->Result<Vec<Value>,Error>{
    let mut q=tx.prepare("SELECT cve,fixed,severity,repo FROM entries WHERE scope=?1 AND name=?2")?;
    // Every distinct installed EVR is relevant to assessment (including
    // install-only kernels). This does not make multi-version updates eligible.
    let mut installed=BTreeMap::new();
    for p in i.packages.iter().filter(|p|p.source=="rpm"){installed.entry((p.name.as_str(),p.version.as_str())).or_insert(p);}
    let mut out=Vec::new();
    for ((name,_),p) in installed{
        if !p.source_package.as_ref().is_some_and(|s|patch::rpm_name(&format!("{s}.noarch")))||!ordinary_release(&p.version,&scope.vendor,&scope.release){continue}
        // All packages in an advisory may not be vulnerable to every CVE.
        // Select the earliest known fix for this exact binary / architecture.
        let mut fixes=BTreeMap::<String,(String,String,String)>::new();
        let mut rows=q.query(params![scope.key(),name])?;
        while let Some(r)=rows.next()?{let id:String=r.get(0)?;let fixed:String=r.get(1)?;let severity:String=r.get(2)?;let repo:String=r.get(3)?;
            fixes.entry(id).and_modify(|old|if patch::rpm_cmp(&fixed,&old.0)==Some(Ordering::Less){*old=(fixed.clone(),severity.clone(),repo.clone())}).or_insert((fixed,severity,repo));}
        for (id,(fixed,severity,repo)) in fixes{
            if patch::rpm_cmp(&p.version,&fixed)!=Some(Ordering::Less){continue}
            out.push(json!({"cve":id,"priority":severity,"source_package":name,"source_version":p.version,"fixed_source_version":fixed,"binaries":[name],"state":"reported_needs_review","vendor":scope.vendor,"repository":repo,"evidence":"central_rpm_updateinfo"}));
            if out.len()>50_000{return Err("repository review match limit exceeded".into())}
        }
    }Ok(out)
}
pub fn assess(path:&Path,i:&Inventory,limit:usize)->Value{
    let mut a=ve::rpm_assess(i,usize::MAX);a["native_status"]=a["status"].clone();
    let finish=|mut v:Value|{if let Some(items)=v["items"].as_array_mut(){items.truncate(limit)}v};
    let Some(scope)=scope(i)else{a["central_status"]=json!("unsupported");return finish(a)};
    let mut cache = open(path).ok();
    let snapshot = cache.as_mut().and_then(|c| read_scope(c, &scope));
    let meta = snapshot.as_ref().map(|(_, meta)| *meta);
    a["central_feed"]=meta.map(|(at,n)|json!({"scope":scope.key(),"checked_at":at,"records":n,"fresh":now().saturating_sub(at)<=STALE})).unwrap_or(Value::Null);
    a["central_status"]=json!(if meta.is_none(){"feed_unavailable"}else if a["central_feed"]["fresh"]==true{"ready"}else{"stale"});
    if !crate::release::version(&i.agent_version).is_some_and(|v|v>=(0,7,6))||!patch::source_verified(i,patch::PatchSource::Rpm)||!i.sources.iter().any(|s|s.source=="rpm_vendor_identity"&&s.state=="ok"){a["central_status"]=json!("agent_upgrade_required");return finish(a)}
    let Some((tx, _)) = snapshot else { return finish(a) };
    let result = findings(&tx, i, &scope);
    drop(tx);
    let central=match result{Ok(v)=>v,Err(e)=>{eprintln!("RPM assessment {}: {e}",scope.key());a["central_status"]=json!("feed_unavailable");return finish(a)}};
    let mut items=a["items"].as_array().cloned().unwrap_or_default();
    let keys=items.iter().filter_map(|x|Some((x["cve"].as_str()?.to_owned(),x["binaries"].get(0)?.as_str()?.to_owned(),x["source_version"].as_str()?.to_owned()))).collect::<BTreeSet<_>>();
    for v in central{let key=(v["cve"].as_str().unwrap_or("").to_owned(),v["binaries"][0].as_str().unwrap_or("").to_owned(),v["source_version"].as_str().unwrap_or("").to_owned());if !keys.contains(&key){items.push(v)}}
    let(mut all,mut critical,mut high,mut review)=(BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new());
    for x in &items{let id=x["cve"].as_str().unwrap_or("");all.insert(id);if x["priority"]=="critical"{critical.insert(id);}else if x["priority"]=="high"{high.insert(id);}if x["evidence"]=="central_rpm_updateinfo"{review.insert(id);}}
    a["status"]=json!(if a["status"]=="stale"||a["central_status"]=="stale"{"stale"}else{"partial"});a["coverage"]=json!("native_and_central_repository_advisories");a["total"]=json!(items.len());a["cve_count"]=json!(all.len());a["critical"]=json!(critical.len());a["high"]=json!(high.len());a["review_cves"]=json!(review.len());a["review_total"]=json!(review.len());a["items"]=json!(items);finish(a)
}
#[cfg(test)]mod tests{
    use super::*;
    #[tokio::test]
    #[ignore="requires direct HTTPS access to upstream repositories"]
    async fn live_vendor_repositories(){
        let state=SyncState::new(true);
        let scope=|vendor:&str,release:&str|Scope{vendor:vendor.into(),release:release.into(),arch:"x86_64".into()};
        let (fedora,almalinux,rocky)=tokio::join!(fetch(scope("fedora","44"),&state),fetch(scope("almalinux","9"),&state),fetch(scope("rocky","9"),&state));
        let mut errors=Vec::new();
        for (vendor,r) in [("fedora",fedora),("almalinux",almalinux),("rocky",rocky)]{
            match r{Ok(snapshot)=>println!("{vendor}: {} security advisory entries",snapshot.rows.len()),Err(e)=>{eprintln!("{vendor}: {e}");errors.push(format!("{vendor}: {e}"));}}
        }
        assert!(errors.is_empty(),"{}",errors.join("; "));
    }
    #[test]fn fedora_bugzilla_title_scope(){
        let s=Scope{vendor:"fedora".into(),release:"44".into(),arch:"x86_64".into()};
        let r=|title:&str,href:&str|Reference{kind:"bugzilla".into(),id:"2543327".into(),title:title.into(),href:href.into()};
        let href="https://bugzilla.redhat.com/show_bug.cgi?id=2543327";
        assert_eq!(reference_cves(r("CVE-2026-68911 demo: fix [fedora-all]",href),&s),vec!["CVE-2026-68911"]);
        assert_eq!(reference_cves(r("CVE-2026-68911, CVE-2026-68912 demo [fedora-44]",href),&s).len(),2);
        assert!(reference_cves(r("CVE-2026-68911 demo [fedora-43]",href),&s).is_empty());
        assert!(reference_cves(r("Unrelated mention CVE-2026-68911",href),&s).is_empty());
        assert!(reference_cves(r("CVE-2026-68911 fake","https://example.invalid/2543327"),&s).is_empty());
        let xml=br#"<updates><update type="security" status="stable"><id>FEDORA-2026-test</id><severity>Moderate</severity><references><reference type="bugzilla" id="2543327" href="https://bugzilla.redhat.com/show_bug.cgi?id=2543327" title="CVE-2026-68911 demo: fix [fedora-all]"/></references><pkglist><collection><package name="demo" arch="noarch" epoch="0" version="2" release="1.fc44"/></collection></pkglist></update></updates>"#;
        let entries=parse(xml,&s,"updates").unwrap();assert_eq!(entries.rows.len(),1);assert_eq!(entries.rows.iter().next().unwrap().cve,"CVE-2026-68911");
    }
    #[test]
    fn import_audit_counts_updates_separately_from_rows_and_rolls_back() {
        let scope = Scope { vendor: "fedora".into(), release: "43".into(), arch: "x86_64".into() };
        let good = r#"<update type="security" status="stable"><id>FEDORA-fixture</id>
            <references><reference type="cve" id="CVE-2026-1234"/></references>
            <pkglist><collection><package name="demo" arch="x86_64" epoch="0" version="2" release="1.fc43"/></collection></pkglist>
            </update>"#;
        let other_arch = good.replace("x86_64", "aarch64");
        let xml = format!(r#"<updates>{good}{good}{other_arch}
            <update type="bugfix" status="stable"><id>FEDORA-other</id></update>
            <update type="security" status="testing"><id>FEDORA-pending</id></update>
            <update type="security" status="stable"><id>FEDORA-unlinked</id></update>
            </updates>"#);
        let snapshot = parse(xml.as_bytes(), &scope, "updates").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite");
        assert_eq!(save(&path, &scope, &snapshot).unwrap(), 1);
        let before = metadata(&path);
        assert_eq!(before["scopes"][0]["import_reports"], json!([{
            "repository":"updates", "references":{"direct":3,"bugzilla":0,"unrecognized":0}, "updates":6, "non_security":1, "wrong_vendor_or_status":1,
            "no_supported_cve":1, "no_eligible_package":1, "accepted":2,
            "modular_packages":0, "wrong_arch":1, "invalid_package_or_release":0, "records":1
        }]));
        // Fail the final write after the entries have been replaced.
        let c = Connection::open(&path).unwrap();
        c.execute_batch("CREATE TRIGGER fail_report BEFORE INSERT ON rpm_import_audit
                         BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        let changed = format!("<updates>{}</updates>", good.replace("1234", "5678"));
        let newer = parse(changed.as_bytes(), &scope, "updates").unwrap();
        assert!(save(&path, &scope, &newer).is_err());
        assert_eq!(metadata(&path), before);
        let id: String = c.query_row("SELECT cve FROM entries", [], |r| r.get(0)).unwrap();
        assert_eq!(id, "CVE-2026-1234");
        c.execute_batch("DROP TRIGGER fail_report; UPDATE scopes SET checked_at=checked_at-1;").unwrap();
        assert!(metadata(&path)["scopes"][0]["import_reports"].is_null());
        c.execute_batch("DROP TABLE rpm_import_audit;").unwrap();
        let legacy = metadata(&path);
        assert_eq!(legacy["records"], 1);
        assert!(legacy["scopes"][0]["import_reports"].is_null());
        save(&path, &scope, &newer).unwrap();
        assert_eq!(metadata(&path)["scopes"][0]["import_reports"][0]["accepted"], 1);
    }

    #[test]
    fn offline_assessment_keeps_one_snapshot_across_scope_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("concurrent.sqlite");
        let scope = scope_parts("fedora", "43", "x86_64").unwrap();
        // WAL lets a second connection commit after the reader pins metadata.
        // No sleeps or production journal-mode changes are required.
        let reader = Connection::open(&path).unwrap();
        let mode: String = reader.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        drop(reader);
        let xml = r#"<updates><update type="security" status="stable"><id>FEDORA-fixture</id>
            <references><reference type="cve" id="CVE-2026-1234"/></references>
            <pkglist><collection>
                <package name="kernel-core" arch="x86_64" epoch="0" version="6" release="3.fc43"/>
                <package name="demo" arch="i686" epoch="1" version="2" release="1.fc43"/>
            </collection></pkglist></update></updates>"#;
        let inventory: Inventory = serde_json::from_value(json!({
            "protocol":1, "agent_version":"0.8.35", "platform":"linux", "hostname":"offline",
            "os_version":"Fedora 43", "arch":"x86_64", "distro_id":"fedora", "distro_version":"43",
            "native_rpm":true, "available":[], "sources":[
                {"source":"rpm","state":"ok","detail":"fixture"},
                {"source":"rpm_vendor_identity","state":"ok","detail":"fixture"}
            ], "packages":[
                {"source":"rpm","name":"kernel-core.x86_64","source_package":"kernel","version":"0:6-1.fc43"},
                {"source":"rpm","name":"kernel-core.x86_64","source_package":"kernel","version":"0:6-2.fc43"},
                {"source":"rpm","name":"kernel-core.x86_64","source_package":"kernel","version":"0:6-3.fc43"},
                {"source":"rpm","name":"demo.i686","source_package":"demo","version":"0:9-1.fc43"},
                {"source":"rpm","name":"demo.x86_64","source_package":"demo","version":"0:9-1.fc43"}
            ]
        })).unwrap();
        let first = parse(xml.as_bytes(), &scope, "updates").unwrap();
        assert_eq!(save(&path, &scope, &first).unwrap(), 2);
        let mut reader = open(&path).unwrap();
        let (tx, (_, count)) = read_scope(&mut reader, &scope).unwrap();
        assert_eq!(count, 2);

        let replacement = xml.replace("1234", "5678").replace("i686", "aarch64");
        let second = parse(replacement.as_bytes(), &scope, "updates").unwrap();
        assert_eq!(save(&path, &scope, &second).unwrap(), 1);
        let old = findings(&tx, &inventory, &scope).unwrap();
        drop(tx);
        assert_eq!(old.len(), 3);
        assert!(old.iter().all(|v| v["cve"] == "CVE-2026-1234"));
        let pairs = old.iter().map(|v| (
            v["binaries"][0].as_str().unwrap(), v["source_version"].as_str().unwrap()
        )).collect::<BTreeSet<_>>();
        assert_eq!(pairs, BTreeSet::from([
            ("demo.i686", "0:9-1.fc43"), ("kernel-core.x86_64", "0:6-1.fc43"),
            ("kernel-core.x86_64", "0:6-2.fc43"),
        ]));

        let next = assess(&path, &inventory, 10);
        assert_eq!(next["central_feed"]["records"], 1);
        assert_eq!(next["central_status"], "ready");
        assert_eq!(next["cve_count"], 1);
        assert_eq!(next["items"].as_array().unwrap().len(), 2);
        for item in next["items"].as_array().unwrap() {
            assert_eq!(item["cve"], "CVE-2026-5678");
            assert_eq!(item["binaries"][0], "kernel-core.x86_64");
            assert_eq!(item["state"], "reported_needs_review");
        }
    }

    #[test]
    fn fedora_43_published_reference_set() {
        let xml = include_str!("../tests/fixtures/fedora43-libpng.xml");
        let scope = Scope { vendor: "fedora".into(), release: "43".into(), arch: "x86_64".into() };
        let snapshot = parse(xml.as_bytes(), &scope, "updates").unwrap();
        // Independent expectations from Fedora Update System, not XML output.
        let expected = BTreeSet::from([
            ("CVE-2025-64506", "2:1.6.51-1.fc43"),
            ("CVE-2025-64720", "2:1.6.51-1.fc43"),
            ("CVE-2025-65018", "2:1.6.51-1.fc43"),
            ("CVE-2025-66293", "2:1.6.53-1.fc43"),
        ]);
        let actual = snapshot.rows.iter().map(|r| {
            assert_eq!(r.name, "libpng.x86_64");
            (r.cve.as_str(), r.fixed.as_str())
        }).collect::<BTreeSet<_>>();
        assert_eq!(actual, expected);
        assert_eq!(snapshot.rows.len(), 4);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reference.sqlite");
        save(&path, &scope, &snapshot).unwrap();
        let meta = metadata(&path);
        let report = &meta["scopes"][0]["import_reports"][0];
        assert_eq!(report["accepted"], 2);
        assert_eq!(report["references"], json!({"direct":0, "bugzilla":4, "unrecognized":0}));

        // Additional synthetic duplicate and a cross-release reference.
        let extra = xml.replacen("<references>", r#"<references>
            <reference type="cve" id="CVE-2025-64720"/>
            <reference type="bugzilla" id="100" href="https://bugzilla.redhat.com/100" title="CVE-2025-11111 demo [fedora-44]"/>"#, 1);
        let mixed = parse(extra.as_bytes(), &scope, "updates").unwrap();
        assert!(mixed.rows == snapshot.rows);
        let counts = mixed.reports[0].references.as_ref().unwrap();
        assert_eq!((counts.direct, counts.bugzilla, counts.unrecognized), (1, 4, 1));
        // The previous server serialized reports without the new field.
        let mut legacy = report.clone();
        legacy.as_object_mut().unwrap().remove("references");
        let old: ImportReport = serde_json::from_value(legacy).unwrap();
        assert!(old.references.is_none());
        assert_eq!(old.records, 4);
    }

    #[test]
    fn fedora_43_repository_envelopes() {
        use std::io::Write;
        let xml = include_bytes!("../tests/fixtures/fedora43-libpng.xml").as_slice();
        let scope = Scope { vendor: "fedora".into(), release: "43".into(), arch: "x86_64".into() };
        let expected = parse(xml, &scope, "updates").unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(xml).unwrap();
        let mut xz = xz2::write::XzEncoder::new(Vec::new(), 1);
        xz.write_all(xml).unwrap();
        let open_sum = format!("{:X}", Sha512::digest(xml));
        for (suffix, raw) in [
            ("xml", xml.to_vec()), ("xml.gz", gz.finish().unwrap()),
            ("xml.xz", xz.finish().unwrap()), ("xml.zst", zstd::stream::encode_all(xml, 1).unwrap()),
        ] {
            let size = xml.len();
            let meta = format!(r#"<repomd xmlns="http://linux.duke.edu/metadata/repo">
                <data type="updateinfo"><checksum type="sha256">{:x}</checksum>
                <open-checksum type="sha512">{open_sum}</open-checksum>
                <location href="repodata/updateinfo.{suffix}"/>
                <size>{}</size><open-size>{size}</open-size></data></repomd>"#,
                Sha256::digest(&raw), raw.len());
            let read = |s: &str| unpack(&raw, &manifest(s.as_bytes())?);
            let decoded = read(&meta).unwrap();
            assert_eq!(decoded.as_slice(), xml);
            assert!(parse(&decoded, &scope, "updates").unwrap().rows == expected.rows);
            for n in [size - 1, size + 1, MAX_XML + 1] {
                assert!(read(&meta.replace(&format!("<open-size>{size}"), &format!("<open-size>{n}"))).is_err());
            }
            assert!(read(&meta.replace(&open_sum, &"0".repeat(128))).is_err());
            assert!(read(&meta.replace(&open_sum, "bad")).is_err());
            assert!(read(&meta.replace("sha512", "unsupported")).is_err());
            let mut damaged = raw.clone();
            damaged[0] ^= 1;
            assert!(unpack(&damaged, &manifest(meta.as_bytes()).unwrap()).is_err());
        }
    }

    // Trusted, independently obtained local mirror only. Do not contact a
    // repository, modify the live cache or log private inventory data.
    #[test]
    #[ignore = "requires a local Fedora 43 x86_64 updates repository snapshot"]
    fn fedora_43_local_repository() -> Result<(), Error> {
        fn bounded(path: &Path, max: usize) -> Result<Vec<u8>, Error> {
            let mut bytes = Vec::new();
            std::fs::File::open(path)?.take(max as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > max { return Err("repository file exceeds limit".into()) }
            Ok(bytes)
        }
        let root = PathBuf::from(std::env::var("ISEC_TEST_FEDORA43_ROOT")?).canonicalize()?;
        let dir = root.join("repodata");
        if !dir.is_dir() || dir.is_symlink() { return Err("invalid repodata directory".into()) }
        let md = dir.join("repomd.xml");
        if md.is_symlink() { return Err("invalid manifest file".into()) }
        let manifest_bytes = bounded(&md, MAX_REPOMD)?;
        let entry = manifest(&manifest_bytes)?;
        let file = root.join(&entry.location.href);
        if file.is_symlink() { return Err("invalid updateinfo file".into()) }
        let raw = bounded(&file, MAX_DOWNLOAD)?;
        let xml = unpack(&raw, &entry)?;
        let scope = Scope { vendor: "fedora".into(), release: "43".into(), arch: "x86_64".into() };
        let data = parse(&xml, &scope, "updates")?;
        if data.rows.is_empty() { return Err("no Fedora 43 security records".into()) }
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("audit.sqlite");
        save(&path, &scope, &data)?;
        println!("repomd_sha256={:x} updateinfo_sha256={:x} xml_sha256={:x} report={}",
            Sha256::digest(&manifest_bytes), Sha256::digest(&raw), Sha256::digest(&xml),
            metadata(&path)["scopes"][0]["import_reports"]);
        Ok(())
    }

    #[test]fn vendor_scope_and_checksum(){
        let s=Scope{vendor:"fedora".into(),release:"44".into(),arch:"x86_64".into()};
        let xml=br#"<updates><update type="security" status="stable"><id>FEDORA-2026-test</id><severity>Important</severity><references><reference type="cve" id="CVE-2026-1234"/></references><pkglist><collection><name>Fedora 44</name><package name="demo" arch="x86_64" epoch="0" version="2" release="1.fc44"/><package name="wrong" arch="noarch" epoch="0" version="2" release="1.fc43"/></collection><collection><module name="demo"/><package name="module" arch="x86_64" epoch="0" version="2" release="1.fc44"/></collection></pkglist></update></updates>"#;
        let entries=parse(xml,&s,"updates").unwrap();assert_eq!(entries.rows.len(),1);assert_eq!(entries.rows.iter().next().unwrap().name,"demo.x86_64");
        assert_eq!(entries.reports[0].modular_packages, 1);
        assert_eq!(entries.reports[0].invalid_package_or_release, 1);
        let sum=format!("{:x}",Sha256::digest(xml));let m=format!("<repomd xmlns='http://linux.duke.edu/metadata/repo'><data type='updateinfo'><checksum type='sha256'>{sum}</checksum><location href='repodata/test.xml'/><size>{}</size></data></repomd>",xml.len());
        let e=manifest(m.as_bytes()).unwrap();assert_eq!(unpack(xml,&e).unwrap(),xml);assert!(unpack(b"wrong",&e).is_err());
        assert!(manifest(m.replace("repodata/test.xml","repodata/../test.xml").as_bytes()).is_err());
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("cache.sqlite");assert_eq!(save(&path,&s,&entries).unwrap(),1);assert_eq!(metadata(&path)["records"],1);assert_eq!(scope_meta(&open(&path).unwrap(),&s).unwrap().1,1);
        let wrong=Scope{vendor:"rocky".into(),release:"9".into(),arch:"x86_64".into()};assert!(parse(xml,&wrong,"baseos").unwrap().rows.is_empty());assert!(scope_meta(&open(&path).unwrap(),&wrong).is_none());
    }
}

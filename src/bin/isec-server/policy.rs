//! Opt-in group policy evaluation. The agent protocol is unchanged: local
//! consent, network confirmation, exact plans, native authentication and
//! reports still apply. Policies can only create ordinary typed patch jobs.
use super::*;
use axum::extract::Query;
use isec_update_center::patch::{Plan,Update,PatchSource};
use serde::Serialize;

const PROTECTED:&[&str]=&["openvpn*","libopenvpn*","network-manager-openvpn*","wireguard*","libwireguard*","strongswan*","libstrongswan*","tailscale*","zerotier*","forticlient*","globalprotect*","anyconnect*","cisco*","zscaler*","kaspersky*","kesl*","klnagent*","staffcop*","searchinform*","scela*","wazuh*","falcon*","sentinelone*","docker*","containerd*","podman*","kubectl*","kube*","code","jetbrains*","python*","libpython*","nodejs*","npm","openjdk*","jdk*","golang*","rust*","cargo*","clang*","gcc*","g++*","llvm*","libllvm*"];
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Rule{auto_approve:bool,sla_hours:u32}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Rules{critical:Rule,high:Rule,medium:Rule,low:Rule}
impl Rules{
    fn get(&self,priority:&str)->Option<&Rule>{match priority{"critical"=>Some(&self.critical),"high"=>Some(&self.high),"medium"=>Some(&self.medium),"low"=>Some(&self.low),_=>None}}
    fn valid(&self)->bool{["critical","high","medium","low"].iter().all(|p|self.get(p).is_some_and(|r|(1..=8760).contains(&r.sla_hours)))}
}
fn defaults()->Rules{Rules{critical:Rule{auto_approve:true,sla_hours:24},high:Rule{auto_approve:true,sla_hours:72},medium:Rule{auto_approve:false,sla_hours:168},low:Rule{auto_approve:false,sla_hours:720}}}
#[derive(Clone)]struct Group{id:String,name:String,enabled:bool,revision:i64,rules:Rules,exclusions:Vec<String>}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(super) struct SaveGroup{id:Option<String>,revision:Option<i64>,name:String,enabled:bool,rules:Rules,exclusions:Vec<String>,device_ids:Vec<String>}
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS policy_groups(id TEXT PRIMARY KEY,name TEXT NOT NULL,enabled INTEGER NOT NULL,revision INTEGER NOT NULL,rules TEXT NOT NULL,exclusions TEXT NOT NULL,archived INTEGER NOT NULL DEFAULT 0,updated_at INTEGER NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS policy_group_name ON policy_groups(name COLLATE NOCASE) WHERE archived=0;
    CREATE TABLE IF NOT EXISTS policy_members(device_id TEXT PRIMARY KEY REFERENCES devices(id),group_id TEXT NOT NULL REFERENCES policy_groups(id),last_revision INTEGER,feed_key TEXT,policy_revision INTEGER,last_evaluated INTEGER,status TEXT NOT NULL DEFAULT 'pending',result TEXT NOT NULL DEFAULT '{}');
    CREATE INDEX IF NOT EXISTS policy_members_group ON policy_members(group_id);
    CREATE TABLE IF NOT EXISTS policy_jobs(assignment_id TEXT PRIMARY KEY REFERENCES patch_assignments(id),group_id TEXT NOT NULL REFERENCES policy_groups(id),group_name TEXT NOT NULL,exclusions TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS policy_attempts(device_id TEXT NOT NULL REFERENCES devices(id),source TEXT NOT NULL,name TEXT NOT NULL,installed TEXT NOT NULL,target TEXT NOT NULL,assignment_id TEXT NOT NULL REFERENCES policy_jobs(assignment_id),PRIMARY KEY(device_id,source,name,installed,target));
    CREATE INDEX IF NOT EXISTS policy_attempt_jobs ON policy_attempts(assignment_id);
    CREATE TABLE IF NOT EXISTS policy_findings(device_id TEXT NOT NULL REFERENCES devices(id),cve TEXT NOT NULL,priority TEXT NOT NULL,first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,resolved_at INTEGER,fixable INTEGER NOT NULL,excluded INTEGER NOT NULL,PRIMARY KEY(device_id,cve));
    CREATE INDEX IF NOT EXISTS policy_findings_active ON policy_findings(device_id,resolved_at,first_seen);")?;
    Ok(())
}
fn encode<T:Serialize>(v:&T)->Result<String,ApiError>{serde_json::to_string(v).map_err(|_|bad("invalid policy data"))}
fn read_group(c:&Connection,id:&str)->Result<Option<Group>,ApiError>{
    let raw:Option<(String,bool,i64,String,String)>=c.query_row("SELECT name,enabled,revision,rules,exclusions FROM policy_groups WHERE id=?1 AND archived=0",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    raw.map(|(name,enabled,revision,rules,exclusions)|Ok(Group{id:id.to_owned(),name,enabled,revision,rules:serde_json::from_str(&rules).map_err(|_|bad("stored policy rules invalid"))?,exclusions:serde_json::from_str(&exclusions).map_err(|_|bad("stored exclusions invalid"))?})).transpose()
}
fn valid_pattern(p:&str)->bool{
    let base=p.strip_suffix('*').unwrap_or(p);
    !base.is_empty()&&p.len()<=100&&base.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'|b'+'|b'_'))
}
fn excluded(name:&str,custom:&[String])->bool{
    let n=name.split(':').next().unwrap_or(name).to_ascii_lowercase();
    PROTECTED.iter().copied().chain(custom.iter().map(String::as_str)).any(|p|p.strip_suffix('*').map_or_else(||n==p,|prefix|n.starts_with(prefix)))
}
fn group_ids(c:&Connection)->Result<Vec<String>,ApiError>{
    let mut q=c.prepare("SELECT id FROM policy_groups WHERE archived=0 ORDER BY name,id")?;
    let rows=q.query_map([],|r|r.get(0))?.collect::<Result<Vec<_>,_>>()?;Ok(rows)
}
fn members(c:&Connection,id:&str)->Result<BTreeSet<String>,ApiError>{
    let mut q=c.prepare("SELECT device_id FROM policy_members WHERE group_id=?1")?;
    let rows=q.query_map([id],|r|r.get(0))?.collect::<Result<BTreeSet<_>,_>>()?;Ok(rows)
}
pub(super) fn is_policy_job(c:&Connection,job:&str)->Result<bool,ApiError>{
    Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM policy_jobs WHERE assignment_id=?1)",[job],|r|r.get(0))?)
}
/// Validate the entire expanded native plan against the frozen exclusions.
pub(super) fn check_dependencies(c:&Connection,id:&str,job:&str,plan:&Plan)->Result<(),ApiError>{
    let raw:Option<String>=c.query_row("SELECT exclusions FROM policy_jobs WHERE assignment_id=?1",[job],|r|r.get(0)).optional()?;
    let Some(raw)=raw else{return Ok(())};
    let patterns:Vec<String>=serde_json::from_str(&raw).map_err(|_|conflict("invalid frozen policy exclusions"))?;
    let inv:Option<String>=c.query_row("SELECT inventory_json FROM devices WHERE id=?1",[id],|r|r.get(0))?;
    let inv=inv.and_then(|v|serde_json::from_str::<Inventory>(&v).ok()).ok_or_else(||conflict("policy dependency inventory unavailable"))?;
    for u in &plan.updates{
        if excluded(&u.name,&patterns)||inv.packages.iter().any(|p|p.source==u.source.as_str()&&p.name==u.name&&p.source_package.as_ref().is_some_and(|n|excluded(n,&patterns))){
            return Err(conflict("required dependency is excluded by update policy; manual approval required"))
        }
    }
    Ok(())
}
fn cancel_pending(c:&Connection,id:&str)->Result<(),ApiError>{
    // Only unconsented policy jobs are cancelled. Unattempted versions may
    // be reconsidered under the newly saved policy; operator-cancelled and
    // failed jobs retain attempt records and are never silently retried.
    c.execute("DELETE FROM policy_attempts WHERE assignment_id IN (SELECT p.id FROM patch_assignments p JOIN policy_jobs j ON j.assignment_id=p.id WHERE j.group_id=?1 AND p.status='awaiting_user')",[id])?;
    c.execute("UPDATE patch_assignments SET status='cancelled',message='Policy changed or disabled before consent',updated_at=?2 WHERE status='awaiting_user' AND id IN (SELECT assignment_id FROM policy_jobs WHERE group_id=?1)",params![id,now()])?;
    Ok(())
}
pub(super) async fn save(State(s):State<App>,h:HeaderMap,Json(mut input):Json<SaveGroup>)->Api{
    admin(&s,&h)?;
    input.name=input.name.trim().to_owned();
    input.exclusions=input.exclusions.into_iter().map(|x|x.trim().to_ascii_lowercase()).collect::<BTreeSet<_>>().into_iter().collect();
    if !valid_text(&input.name,100)||!input.rules.valid()||input.exclusions.len()>100||!input.exclusions.iter().all(|p|valid_pattern(p))||input.device_ids.len()>5000||input.device_ids.iter().any(|v|Uuid::parse_str(v).is_err()){return Err(bad("invalid group, SLA, exclusions or device IDs"))}
    let mut c=db(&s)?;let tx=c.transaction()?;let id=input.id.clone().unwrap_or_else(||Uuid::new_v4().to_string());
    let old=read_group(&tx,&id)?;
    if input.id.is_some()&&old.as_ref().is_none_or(|g|Some(g.revision)!=input.revision){return Err(conflict("group changed or removed; refresh first"))}
    if input.id.is_none()&&input.revision.is_some(){return Err(bad("new group must not contain a revision"))}
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM policy_groups WHERE lower(name)=lower(?1) AND id<>?2 AND archived=0)",params![input.name,id],|r|r.get::<_,bool>(0))?{return Err(conflict("group name already exists"))}
    let ids:BTreeSet<_>=input.device_ids.into_iter().collect();
    for d in &ids{
        let valid:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved')",[d],|r|r.get(0))?;
        if !valid{return Err(conflict("group contains an unavailable or unapproved device"))}
        roles::require_workstation(&tx,d)?;
        let current:Option<String>=tx.query_row("SELECT group_id FROM policy_members WHERE device_id=?1",[d],|r|r.get(0)).optional()?;
        if current.as_ref().is_some_and(|v|v!=&id){return Err(conflict("device already in another group; remove it from that group first"))}
    }
    let revision=old.as_ref().map_or(1,|g|g.revision+1);
    if old.is_some(){cancel_pending(&tx,&id)?;}
    tx.execute("INSERT INTO policy_groups(id,name,enabled,revision,rules,exclusions,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(id) DO UPDATE SET name=excluded.name,enabled=excluded.enabled,revision=excluded.revision,rules=excluded.rules,exclusions=excluded.exclusions,updated_at=excluded.updated_at",params![id,input.name,input.enabled,revision,encode(&input.rules)?,encode(&input.exclusions)?,now()])?;
    tx.execute("DELETE FROM policy_members WHERE group_id=?1",[&id])?;
    for d in &ids{tx.execute("INSERT INTO policy_members(device_id,group_id) VALUES(?1,?2)",params![d,id])?;}
    audit(&tx,"admin","policy.save","",&format!("{id}: {}, enabled={}, members={}",input.name,input.enabled,ids.len()))?;
    tx.commit()?;Ok(Json(json!({"id":id,"revision":revision})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Revision{revision:i64}
pub(super) async fn archive(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(r):Json<Revision>)->Api{
    admin(&s,&h)?;let mut c=db(&s)?;let tx=c.transaction()?;
    let g=read_group(&tx,&id)?.ok_or_else(missing)?;if g.revision!=r.revision{return Err(conflict("group changed; refresh first"))}
    cancel_pending(&tx,&id)?;tx.execute("DELETE FROM policy_members WHERE group_id=?1",[&id])?;
    tx.execute("UPDATE policy_groups SET enabled=0,archived=1,revision=revision+1,updated_at=?2 WHERE id=?1",params![id,now()])?;
    audit(&tx,"admin","policy.archive","",&id)?;tx.commit()?;Ok(Json(json!({"ok":true})))
}
fn eligible_fixes(f:&registry::PolicyFinding,g:&Group)->(Vec<Update>,bool){
    if f.sources.iter().any(|n|excluded(n,&g.exclusions)){return (vec![],true)}
    let blocked=f.fixes.iter().any(|u|excluded(&u.name,&g.exclusions));
    (f.fixes.iter().filter(|u|u.source==PatchSource::Apt&&!excluded(&u.name,&g.exclusions)).cloned().collect(),blocked)
}
fn persist_findings(c:&Connection,d:&registry::PolicyDevice,g:&Group)->Result<(),ApiError>{
    let prior:Option<(Option<i64>,Option<String>,Option<i64>)>=c.query_row("SELECT last_revision,feed_key,policy_revision FROM policy_members WHERE device_id=?1",[&d.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    if prior==Some((Some(d.revision),d.feed_key.clone(),Some(g.revision))){return Ok(())}
    // An absence proves only "no longer matched" in the complete fresh index.
    // Mark all as resolved then reopen current rows, preserving first_seen
    // for rows that were active before this scan.
    let mut active=BTreeSet::<String>::new();
    {let mut q=c.prepare("SELECT cve FROM policy_findings WHERE device_id=?1 AND resolved_at IS NULL")?;
        for x in q.query_map([&d.id],|r|r.get(0))?{active.insert(x?);}}
    let t=now();
    for f in &d.findings{
        let (fixes,protected)=eligible_fixes(f,g);active.remove(&f.cve);
        c.execute("INSERT INTO policy_findings(device_id,cve,priority,first_seen,last_seen,fixable,excluded) VALUES(?1,?2,?3,?4,?4,?5,?6) ON CONFLICT(device_id,cve) DO UPDATE SET priority=excluded.priority,first_seen=CASE WHEN policy_findings.resolved_at IS NULL THEN policy_findings.first_seen ELSE excluded.first_seen END,last_seen=excluded.last_seen,resolved_at=NULL,fixable=excluded.fixable,excluded=excluded.excluded",params![d.id,f.cve,f.priority,t,!fixes.is_empty(),protected])?;
    }
    // Count only cessation of a match after a new inventory under the same feed and policy.
    // This is not a proof of successful patching (package removal is possible).
    if !active.is_empty()&&prior.as_ref().is_some_and(|(revision,feed,policy)|revision.is_some_and(|r|r!=d.revision)&&feed.is_some()&&feed==&d.feed_key&&*policy==Some(g.revision)){
        audit(c,"server","dashboard.policy.no_longer_matched",&d.id,&json!({"count":active.len()}).to_string())?;
    }
    for cve in active{c.execute("UPDATE policy_findings SET resolved_at=?3 WHERE device_id=?1 AND cve=?2 AND resolved_at IS NULL",params![d.id,cve,t])?;}
    c.execute("UPDATE policy_members SET last_revision=?2,feed_key=?3,policy_revision=?4 WHERE device_id=?1",params![d.id,d.revision,d.feed_key,g.revision])?;Ok(())
}
fn member_status(c:&Connection,id:&str,status:&str,result:&Value)->Result<(),ApiError>{
    c.execute("UPDATE policy_members SET last_evaluated=?2,status=?3,result=?4 WHERE device_id=?1",params![id,now(),status,encode(result)?])?;Ok(())
}
fn evaluate(s:&App,d:&registry::PolicyDevice,g:&Group)->Result<Value,ApiError>{
    let mut c=db(s)?;let tx=c.transaction()?;
    let Some(current)=read_group(&tx,&g.id)? else{return Ok(json!({"status":"changed"}))};
    let owner:Option<String>=tx.query_row("SELECT group_id FROM policy_members WHERE device_id=?1",[&d.id],|r|r.get(0)).optional()?;
    let rev:Option<(i64,Option<i64>)>=tx.query_row("SELECT inventory_revision,inventory_at FROM devices WHERE id=?1 AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved'",[&d.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if current.revision!=g.revision||owner.as_deref()!=Some(&g.id)||rev.as_ref().map(|r|r.0)!=Some(d.revision)||registry::policy_feed_key(s)!=d.feed_key{return Ok(json!({"status":"changed"}))}
    if d.status!="ok"||!rev.and_then(|r|r.1).is_some_and(|t|now().saturating_sub(t)<=isec_update_center::patch::MAX_INVENTORY_AGE){
        let status=if d.status=="ok"{"old_inventory"}else{d.status.as_str()};
        member_status(&tx,&d.id,status,&json!({"status":"unassessed"}))?;
        tx.commit()?;return Ok(json!({"status":"unassessed"}))
    }
    if !roles::workstation(&tx,&d.id)?{member_status(&tx,&d.id,"role_paused",&json!({"status":"role_paused"}))?;tx.commit()?;return Ok(json!({"status":"role_paused"}))}
    persist_findings(&tx,d,g)?;
    let mut candidates=BTreeMap::<(PatchSource,String),Update>::new();
    for f in &d.findings{
        if !g.rules.get(&f.priority).is_some_and(|r|r.auto_approve){continue}
        for u in eligible_fixes(f,g).0{candidates.insert((u.source,u.name.clone()),u);}
    }
    // A package version already offered by policy is never automatically
    // repeated after error, refusal, cancellation or incomplete verification.
    {let mut q=tx.prepare("SELECT source,name,installed,target FROM policy_attempts WHERE device_id=?1")?;
        for row in q.query_map([&d.id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?{
            let(source,name,installed,target)=row?;
            let key=(if source=="apt"{PatchSource::Apt}else{PatchSource::Snap},name);
            if candidates.get(&key).is_some_and(|u|u.installed==installed&&u.target==target){candidates.remove(&key);}
        }
    }
    if registry::policy_feed_key(s)!=d.feed_key{return Ok(json!({"status":"changed"}))}
    let result=if !g.enabled{json!({"status":"disabled","candidates":candidates.len()})}
    else if candidates.is_empty(){json!({"status":"no_candidates","candidates":0})}
    else{
        let plan=Plan{updates:candidates.into_values().collect()};
        // Verify latest inventory, normal safety constraints and conflicts in
        // this same transaction. No merging into existing consent scopes.
        let candidate_count=plan.updates.len();
        match patch_api::approve_in(&tx,&d.id,Some(plan.clone()),Some(d.revision),false,"policy"){
            Ok(v)=>{
                let job=v["id"].as_str().ok_or_else(||bad("policy assignment missing ID"))?;
                tx.execute("INSERT INTO policy_jobs(assignment_id,group_id,group_name,exclusions) VALUES(?1,?2,?3,?4)",params![job,g.id,g.name,encode(&g.exclusions)?])?;
                for u in &plan.updates{tx.execute("INSERT INTO policy_attempts(device_id,source,name,installed,target,assignment_id) VALUES(?1,?2,?3,?4,?5,?6)",params![d.id,u.source.as_str(),u.name,u.installed,u.target,job])?;}
                audit(&tx,"policy","policy.assign",&d.id,&format!("{}: {job}; {candidate_count} packages",g.id))?;
                json!({"status":"assigned","id":job,"candidates":candidate_count})
            },
            Err(e) if e.0==StatusCode::CONFLICT||e.0==StatusCode::BAD_REQUEST=>json!({"status":"blocked","reason":e.1,"candidates":candidate_count}),
            Err(e)=>return Err(e)
        }
    };
    member_status(&tx,&d.id,"ok",&result)?;tx.commit()?;Ok(result)
}
fn cycle(s:&App,only:Option<&str>)->Result<Value,ApiError>{
    let groups={let c=db(s)?;let ids=if let Some(id)=only{vec![id.to_owned()]}else{group_ids(&c)?};let mut out=Vec::new();for id in ids{if let Some(g)=read_group(&c,&id)?{out.push((members(&c,&id)?,g));}else if only.is_some(){return Err(missing())}}out};
    let ids=groups.iter().flat_map(|(m,_)|m.iter().cloned()).collect::<Vec<_>>();
    let groups_by_device:BTreeMap<_,_>=groups.iter().flat_map(|(m,g)|m.iter().map(move|id|(id.as_str(),g))).collect();
    // Bound the cloned assessment working set even for large fleets.
    let mut results=Vec::new();
    for batch in ids.chunks(32){
        let batch=batch.iter().cloned().collect::<BTreeSet<_>>();
        let data=registry::policy_devices(s,&batch)?;
        for d in data{if let Some(g)=groups_by_device.get(d.id.as_str()){let result=evaluate(s,&d,g)?;results.push(json!({"device_id":d.id,"result":result}));}}
    }
    Ok(json!({"devices":results,"evaluated_at":now()}))
}
pub(super) async fn maintain(s:App){
    loop{
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let copy=s.clone();
        if !matches!(tokio::task::spawn_blocking(move||cycle(&copy,None)).await,Ok(Ok(_))){eprintln!("policy evaluation failed; no unverified automatic update")}
    }
}
pub(super) async fn run(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    admin(&s,&h)?;Ok(Json(tokio::task::spawn_blocking(move||cycle(&s,Some(&id))).await.map_err(|_|bad("policy evaluation failed"))??))
}
fn sla_summary(c:&Connection,g:&Group)->Result<Value,ApiError>{
    let t=now();let mut result=serde_json::Map::new();
    for p in ["critical","high","medium","low","unknown"]{
        let due=g.rules.get(p).map(|r|t-i64::from(r.sla_hours)*3600);
        let (total,overdue,fixable,excluded_count):(i64,i64,i64,i64)=c.query_row("SELECT count(*),COALESCE(sum(CASE WHEN ?3 IS NOT NULL AND f.first_seen<=?3 THEN 1 ELSE 0 END),0),COALESCE(sum(f.fixable),0),COALESCE(sum(f.excluded),0) FROM policy_findings f JOIN policy_members m ON f.device_id=m.device_id JOIN devices d ON d.id=f.device_id WHERE m.group_id=?1 AND f.resolved_at IS NULL AND f.priority=?2 AND d.revoked=0",params![g.id,p,due],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        result.insert(p.to_owned(),json!({"total":total,"overdue":overdue,"fixable":fixable,"excluded":excluded_count}));
    }
    Ok(Value::Object(result))
}
pub(super) async fn list(State(s):State<App>,h:HeaderMap)->Api{
    admin(&s,&h)?;let c=db(&s)?;let mut groups=Vec::new();
    for id in group_ids(&c)?{let Some(g)=read_group(&c,&id)?else{continue};
        let mut q=c.prepare("SELECT m.device_id,d.label,m.last_evaluated,m.status,m.result,d.revoked,(SELECT json_object('id',p.id,'status',p.status,'message',p.message,'updated_at',p.updated_at) FROM patch_assignments p JOIN policy_jobs j ON j.assignment_id=p.id WHERE p.device_id=m.device_id AND j.group_id=m.group_id ORDER BY p.created_at DESC,p.rowid DESC LIMIT 1) FROM policy_members m JOIN devices d ON d.id=m.device_id WHERE m.group_id=?1 ORDER BY d.label,d.id")?;
        let rows=q.query_map([&id],|r|Ok(json!({"device_id":r.get::<_,String>(0)?,"label":r.get::<_,String>(1)?,"last_evaluated":r.get::<_,Option<i64>>(2)?,"status":r.get::<_,String>(3)?,"result":parse_value(Some(r.get(4)?)),"revoked":r.get::<_,bool>(5)?,"latest_job":parse_value(r.get(6)?)})))?.collect::<Result<Vec<_>,_>>()?;
        groups.push(json!({"id":id,"name":g.name,"revision":g.revision,"enabled":g.enabled,"rules":g.rules,"exclusions":g.exclusions,"members":rows,"sla":sla_summary(&c,&g)?}));
    }
    let mut q=c.prepare("SELECT d.id,d.label,d.platform,d.revoked,COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved'),m.group_id FROM devices d LEFT JOIN policy_members m ON m.device_id=d.id ORDER BY d.label,d.id")?;
    let devices=q.query_map([],|r|Ok(json!({"id":r.get::<_,String>(0)?,"label":r.get::<_,String>(1)?,"platform":r.get::<_,String>(2)?,"revoked":r.get::<_,bool>(3)?,"approval":r.get::<_,String>(4)?,"group_id":r.get::<_,Option<String>>(5)?})))?.collect::<Result<Vec<_>,_>>()?;
    let devices=devices.into_iter().map(|mut d|->Result<Value,ApiError>{let id=d["id"].as_str().unwrap_or("").to_owned();d["classification"]=roles::read(&c,&id)?;Ok(d)}).collect::<Result<Vec<_>,_>>()?;
    Ok(Json(json!({"groups":groups,"devices":devices,"default_rules":defaults(),"protected_patterns":PROTECTED,"interval_seconds":60})))
}
// Fleet overview is read-only: reuse the configured group SLA, never create
// deadlines or approve a patch. Disabled automation still has SLA tracking.
pub(super) fn dashboard_sla_impl(c:&Connection,feed:Option<&str>,t:i64)->Result<Value,ApiError>{dashboard_sla_scoped(c,feed,t,&dashboard_scope::Scope::default())}
fn dashboard_sla_scoped(c:&Connection,feed:Option<&str>,t:i64,scope:&dashboard_scope::Scope)->Result<Value,ApiError>{
    let selected=scope.ids(c)?;
    let sql="WITH member AS (SELECT d.id,d.label,g.name,
      CASE WHEN m.status='ok' AND m.last_revision=d.inventory_revision AND m.policy_revision=g.revision
        AND m.feed_key=?1 AND d.inventory_at>=?2 AND m.last_evaluated>=?3
        AND COALESCE(dr.override_role,json_extract(dr.automatic_json,'$.role'))='workstation'
        AND COALESCE(json_extract(dr.automatic_json,'$.headless_inventory_only'),0)<>1 THEN 1 ELSE 0 END AS current,
      g.rules FROM policy_members m JOIN policy_groups g ON g.id=m.group_id
      JOIN devices d ON d.id=m.device_id LEFT JOIN device_roles dr ON dr.device_id=d.id
      WHERE g.archived=0 AND d.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved')='approved'),
      findings AS (SELECT m.id,m.label,m.name,m.current,f.cve,
        CASE WHEN f.priority IN ('critical','high','medium','low') THEN f.first_seen+3600*json_extract(m.rules,'$.'||f.priority||'.sla_hours') ELSE NULL END AS deadline
      FROM member m LEFT JOIN policy_findings f ON f.device_id=m.id AND f.resolved_at IS NULL)
      SELECT id,label,name,current,count(cve),
        COALESCE(sum(CASE WHEN deadline<=?4 THEN 1 ELSE 0 END),0),
        COALESCE(sum(CASE WHEN cve IS NOT NULL AND deadline IS NULL THEN 1 ELSE 0 END),0),
        min(CASE WHEN deadline<=?4 THEN deadline ELSE NULL END)
      FROM findings GROUP BY id,label,name,current";
    let mut q=c.prepare(sql)?;
    let mut members=0usize;let mut evaluated=0usize;let mut open=0i64;let mut overdue=0i64;let mut no_deadline=0i64;let mut historical=0i64;
    let mut late=Vec::<(i64,String,Value)>::new();
    let rows=q.query_map(params![feed,t-isec_update_center::patch::MAX_INVENTORY_AGE,t-300,t],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,bool>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,i64>(6)?,r.get::<_,Option<i64>>(7)?)))?;
    for row in rows{
        let(id,label,group,current,total,past,unknown,oldest)=row?;
        if !selected.contains(&id){continue}
        members+=1;
        if !current{historical+=total;continue}
        evaluated+=1;open+=total;overdue+=past;no_deadline+=unknown;
        if let Some(deadline)=oldest{late.push((deadline,id.clone(),json!({"device_id":id,"label":label,"group":group,"overdue_pairs":past,"oldest_deadline":deadline})));}
    }
    let overdue_devices=late.len();late.sort_by(|a,b|a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let approved=selected.len();
    Ok(json!({"scope":scope,"approved_devices":approved,"policy_members":members,"evaluated_members":evaluated,"unassessed_members":members-evaluated,"open_pairs":open,"overdue_pairs":overdue,"no_deadline_pairs":no_deadline,"historical_unassessed_pairs":historical,"overdue_devices":overdue_devices,"top_overdue":late.into_iter().take(8).map(|x|x.2).collect::<Vec<_>>(),"server_time":t}))
}
pub(super) async fn dashboard_sla(State(s):State<App>,h:HeaderMap,Query(scope):Query<dashboard_scope::Scope>)->Api{
    admin(&s,&h)?;scope.validate()?;
    Ok(Json(tokio::task::spawn_blocking(move||{let feed=registry::policy_feed_key(&s);let c=db(&s)?;dashboard_sla_scoped(&c,feed.as_deref(),now(),&scope)}).await.map_err(|_|bad("Dashboard SLA unavailable"))??))
}

#[derive(Deserialize)]pub(super) struct SlaFilter{#[serde(default)]offset:usize,#[serde(default)]overdue:bool}
pub(super) async fn sla(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Query(f):Query<SlaFilter>)->Api{
    admin(&s,&h)?;let c=db(&s)?;let g=read_group(&c,&id)?.ok_or_else(missing)?;
    let sql="SELECT f.device_id,d.label,f.cve,f.priority,f.first_seen,f.last_seen,f.fixable,f.excluded,m.status,CASE WHEN json_extract(?1,'$.'||f.priority||'.sla_hours') IS NOT NULL THEN f.first_seen+3600*json_extract(?1,'$.'||f.priority||'.sla_hours') ELSE NULL END AS deadline FROM policy_findings f JOIN policy_members m ON f.device_id=m.device_id JOIN devices d ON d.id=f.device_id WHERE m.group_id=?2 AND f.resolved_at IS NULL AND d.revoked=0";
    let rules=encode(&g.rules)?;let t=now();
    let total:i64=c.query_row(&format!("SELECT count(*) FROM ({sql}) WHERE (?3=0 OR deadline<=?4)"),params![rules,id,f.overdue,t],|r|r.get(0))?;
    let mut q=c.prepare(&format!("SELECT * FROM ({sql}) WHERE (?3=0 OR deadline<=?4) ORDER BY deadline IS NULL,deadline,cve,device_id LIMIT 100 OFFSET ?5"))?;
    let items=q.query_map(params![rules,id,f.overdue,t,f.offset.min(1_000_000)],|r|{let deadline:Option<i64>=r.get(9)?;Ok(json!({"device_id":r.get::<_,String>(0)?,"label":r.get::<_,String>(1)?,"cve":r.get::<_,String>(2)?,"priority":r.get::<_,String>(3)?,"first_seen":r.get::<_,i64>(4)?,"last_seen":r.get::<_,i64>(5)?,"fixable":r.get::<_,bool>(6)?,"excluded":r.get::<_,bool>(7)?,"assessment":r.get::<_,String>(8)?,"deadline":deadline,"overdue":deadline.is_some_and(|d|d<=t)}))})?.collect::<Result<Vec<_>,_>>()?;
    Ok(Json(json!({"total":total,"items":items,"offset":f.offset,"limit":100})))
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn patterns_are_literal_and_arch_independent(){
        assert!(excluded("openvpn:amd64",&[]));assert!(excluded("libpython3.14:amd64",&[]));assert!(!excluded("git:amd64",&[]));
        assert!(excluded("custom-client:arm64",&["custom-*".into()]));assert!(!excluded("customized",&["custom-*".into()]));
        assert!(!valid_pattern("*"));assert!(!valid_pattern("foo*bar"));assert!(!valid_pattern("foo;rm"));
    }
}

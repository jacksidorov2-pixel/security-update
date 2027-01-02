//! Persisted SOC observations and allowlisted audit projection.
//! Reads never produce events. Initial observation is a baseline, not history.
use super::*;
use axum::extract::Query;
const ACTIONS:&str="'device.enroll','device.auto_enroll','device.approve','device.revoke','device.revoke_compromised','device.restore','device.rebind_permit','device.rebind','device.archive','device.unarchive','device.delete','device.bulk_delete','device.hostname.changed','device.uuid.changed','device.role.change','device.role.detected','dashboard.offline','dashboard.online','dashboard.reboot_required','dashboard.reboot_cleared','dashboard.cve.observed','dashboard.policy.no_longer_matched','job.create','job.result','job.cancel','patch.approve','patch.extend','patch.defer','patch.claim','patch.result','patch.cancel','patch.apple.verified','patch.store.verified','release.approve','release.report','release.verified','release.version_mismatch','release.cancel','managed.remove.queue','managed.remove.claim','managed.remove.revoked_permit','managed.remove.revoked_claim','managed.remove.cancel','managed.remove.review','managed.remove.core_report','managed.remove.cleanup_report'";
const CATEGORY:&str="CASE WHEN a.action IN ('dashboard.cve.observed','dashboard.policy.no_longer_matched') THEN 'risk' WHEN a.action IN ('dashboard.offline','dashboard.online') THEN 'connection' WHEN a.action LIKE 'device.%' THEN 'device' WHEN a.action LIKE 'managed.remove.%' OR a.action LIKE 'release.%' THEN 'agent' ELSE 'updates' END";
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS dashboard_observed(device_id TEXT PRIMARY KEY REFERENCES devices(id),online INTEGER NOT NULL,reboot INTEGER);
        CREATE TABLE IF NOT EXISTS dashboard_cve_baseline(device_id TEXT PRIMARY KEY REFERENCES devices(id));
        CREATE TABLE IF NOT EXISTS dashboard_seen_cve(device_id TEXT NOT NULL REFERENCES devices(id),cve TEXT NOT NULL,PRIMARY KEY(device_id,cve));
        CREATE INDEX IF NOT EXISTS dashboard_audit_action ON audit(action,id);")
}
fn sample(c:&mut Connection,t:i64)->Result<(),ApiError>{
    let tx=c.transaction()?;
    let devices={let mut q=tx.prepare("SELECT d.id,d.last_seen,json_extract(p.summary_json,'$.reboot_required') FROM devices d LEFT JOIN device_inventory_summary p ON p.device_id=d.id WHERE d.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved')='approved'")?;
        let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<bool>>(2)?)))?.collect::<Result<Vec<_>,_>>()?;rows};
    for (id,last,reboot) in devices{
        let Some(last)=last else{continue};
        let online=t.saturating_sub(last)<=360;
        let prior:Option<(bool,Option<bool>)>=tx.query_row("SELECT online,reboot FROM dashboard_observed WHERE device_id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        // Unknown reboot observations never clear a previous known state.
        let known_reboot=reboot.or(prior.and_then(|p|p.1));
        if let Some((old,old_reboot))=prior{
            if online!=old{audit(&tx,"server",if online{"dashboard.online"}else{"dashboard.offline"},&id,"")?;}
            if let (Some(old),Some(new))=(old_reboot,reboot){if old!=new{audit(&tx,"server",if new{"dashboard.reboot_required"}else{"dashboard.reboot_cleared"},&id,"")?;}}
        }
        if prior!=Some((online,known_reboot)){tx.execute("INSERT INTO dashboard_observed(device_id,online,reboot) VALUES(?1,?2,?3) ON CONFLICT(device_id) DO UPDATE SET online=excluded.online,reboot=excluded.reboot",params![id,online,known_reboot])?;}
    }
    tx.commit()?;Ok(())
}
pub(super) async fn maintain(s:App){loop{
    let copy=s.clone();
    if !matches!(tokio::task::spawn_blocking(move||{let mut c=db(&copy)?;sample(&mut c,now())}).await,Ok(Ok(()))){eprintln!("dashboard observation failed")}
    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
}}
// Store first-seen confirmed IDs, not speculative removals or recurring
// discoveries after a feed outage. Revision and registration are rechecked
// inside the transaction. No new finding is inferred from a missing snapshot.
pub(super) fn observe_cves(s:&App,id:&str,revision:i64,ids:&BTreeSet<String>)->Result<(),ApiError>{
    let mut c=db(s)?;record_cves(&mut c,id,revision,ids)
}
fn record_cves(c:&mut Connection,id:&str,revision:i64,ids:&BTreeSet<String>)->Result<(),ApiError>{
    // Reserve the writer before reading the revision. Otherwise a concurrent
    // inventory commit can make SQLite reject the read-to-write upgrade with
    // SQLITE_BUSY_SNAPSHOT even when a busy timeout is configured.
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let valid=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND inventory_revision=?2 AND inventory_at>=?3 AND revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=devices.id),'approved')='approved')",params![id,revision,now()-86400],|r|r.get::<_,bool>(0))?;
    if !valid{return Ok(())}
    let baseline=tx.execute("INSERT OR IGNORE INTO dashboard_cve_baseline(device_id) VALUES(?1)",[id])?==1;
    let mut new=0usize;let mut examples=Vec::new();
    {let mut insert=tx.prepare_cached("INSERT OR IGNORE INTO dashboard_seen_cve(device_id,cve) VALUES(?1,?2)")?;
    for cve in ids{if insert.execute(params![id,cve])?==1{new+=1;if examples.len()<5{examples.push(cve.clone())}}}}
    if !baseline&&new>0{audit(&tx,"server","dashboard.cve.observed",id,&json!({"count":new,"examples":examples}).to_string())?;}
    tx.commit()?;Ok(())
}
#[derive(Deserialize)]pub(super) struct Filter{#[serde(default)]category:String,before:Option<i64>,#[serde(default="default_limit")]limit:usize}
fn default_limit()->usize{50}
fn safe_detail(action:&str,raw:&str)->Value{
    if matches!(action,"dashboard.cve.observed"|"dashboard.policy.no_longer_matched"){
        let v:Value=serde_json::from_str(raw).unwrap_or(Value::Null);
        let examples:Vec<_>=v["examples"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|id|id.starts_with("CVE-")&&id.len()<=32&&id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit()||b==b'-')).take(5).collect();
        return json!({"count":v["count"].as_u64(),"examples":examples});
    }
    let status=match action{"patch.result"|"patch.defer"|"patch.store.verified"=>raw.rsplit_once(": ").map(|(_,s)|s).unwrap_or(""),"job.result"|"release.report"=>raw,_=>""};
    if matches!(status,"succeeded"|"failed"|"manual_review"|"reboot_required"|"installed_pending_restart"|"cancelled"|"scanned"|"completed"|"awaiting_store"|"awaiting_user"|"awaiting_operator"|"running"|"declined"|"defer"|"later"|"refuse"|"deferred"|"ignored"){json!({"status":status})}else{json!({})}
}
fn list(c:&Connection,f:&Filter)->Result<Value,ApiError>{
    let limit=f.limit.clamp(1,100);
    let sql=format!("SELECT a.id,a.ts,a.action,a.device_id,d.label,d.revoked,{CATEGORY},a.detail FROM audit a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id<?1 AND a.action IN ({ACTIONS}) AND (?2='' OR ({CATEGORY})=?2) ORDER BY a.id DESC LIMIT ?3");
    let mut q=c.prepare(&sql)?;
    let mut rows=q.query_map(params![f.before.unwrap_or(i64::MAX),f.category,(limit+1) as i64],|r|{
        let action:String=r.get(2)?;let detail:String=r.get(7)?;
        Ok(json!({"id":r.get::<_,i64>(0)?,"ts":r.get::<_,i64>(1)?,"action":action,"device_id":r.get::<_,String>(3)?,"label":r.get::<_,Option<String>>(4)?,"revoked":r.get::<_,Option<bool>>(5)?,"category":r.get::<_,String>(6)?,"data":safe_detail(&action,&detail)}))
    })?.collect::<Result<Vec<_>,_>>()?;
    let more=rows.len()>limit;rows.truncate(limit);
    let next=if more{rows.last().and_then(|r|r["id"].as_i64())}else{None};
    Ok(json!({"events":rows,"next_before":next,"server_time":now()}))
}
pub(super) async fn events(State(s):State<App>,h:HeaderMap,Query(f):Query<Filter>)->Api{
    admin(&s,&h)?;
    if !matches!(f.category.as_str(),""|"risk"|"connection"|"device"|"agent"|"updates")||f.before.is_some_and(|v|v<=0)||f.limit==0||f.limit>100{return Err(bad("invalid dashboard event filters"))}
    Ok(Json(tokio::task::spawn_blocking(move||{let c=db(&s)?;list(&c,&f)}).await.map_err(|_|bad("Dashboard events unavailable"))??))
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->Connection{
        seed(Connection::open_in_memory().unwrap())
    }
    fn seed(c:Connection)->Connection{
        c.execute_batch("CREATE TABLE devices(id TEXT PRIMARY KEY,label TEXT,revoked INTEGER,last_seen INTEGER,inventory_revision INTEGER,inventory_at INTEGER);CREATE TABLE enrollments(device_id TEXT,state TEXT);CREATE TABLE device_inventory_summary(device_id TEXT,summary_json TEXT);CREATE TABLE audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,device_id TEXT,detail TEXT);").unwrap();
        initialize(&c).unwrap();
        c.execute("INSERT INTO devices VALUES('d','Device',0,?1,1,?1)",[now()]).unwrap();
        c.execute("INSERT INTO device_inventory_summary VALUES('d','{\"reboot_required\":false}')",[]).unwrap();c
    }
    #[test]
    fn baseline_transitions_and_unknown_reboot(){
        let mut c=fixture();let t=now();
        sample(&mut c,t).unwrap();
        assert_eq!(list(&c,&Filter{category:String::new(),before:None,limit:50}).unwrap()["events"],json!([]));
        c.execute("UPDATE devices SET last_seen=?1",[t-361]).unwrap();
        sample(&mut c,t).unwrap();sample(&mut c,t).unwrap();
        c.execute("UPDATE devices SET last_seen=?1",[t]).unwrap();
        c.execute("UPDATE device_inventory_summary SET summary_json='{\"reboot_required\":true}'",[]).unwrap();
        sample(&mut c,t).unwrap();
        c.execute("UPDATE device_inventory_summary SET summary_json='{}'",[]).unwrap();
        sample(&mut c,t).unwrap();
        c.execute("UPDATE device_inventory_summary SET summary_json='{\"reboot_required\":false}'",[]).unwrap();
        sample(&mut c,t).unwrap();
        let f=Filter{category:"connection".into(),before:None,limit:1};
        let first=list(&c,&f).unwrap();assert_eq!(first["events"][0]["action"],"dashboard.online");
        let second=list(&c,&Filter{before:first["next_before"].as_i64(),..f}).unwrap();
        assert_eq!(second["events"][0]["action"],"dashboard.offline");assert!(second["next_before"].is_null());
        let all=list(&c,&Filter{category:"updates".into(),before:None,limit:10}).unwrap();
        assert_eq!(all["events"].as_array().unwrap().len(),2);
        assert_eq!(all["events"][0]["action"],"dashboard.reboot_cleared");
    }
    #[test]
    fn cve_observation_rechecks_revision_after_concurrent_inventory() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("events.db");
        let writer = seed(Connection::open(&path).unwrap());
        writer.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
        let mut observer = Connection::open(&path).unwrap();
        // Signal contention on this connection only, without guessing which
        // thread runs first. Bound retries even if the test fails.
        static WAITING: AtomicBool = AtomicBool::new(false);
        observer.busy_handler(Some(|attempt| {
            WAITING.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(1));
            attempt < 5000
        })).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE; UPDATE devices SET inventory_revision=2 WHERE id='d';").unwrap();
        let worker = std::thread::spawn(move || {
            let ids = BTreeSet::from(["CVE-2025-1000".to_owned()]);
            record_cves(&mut observer, "d", 1, &ids).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !WAITING.load(Ordering::Acquire) && !worker.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        writer.execute_batch("COMMIT;").unwrap();
        worker.join().unwrap();
        assert!(WAITING.load(Ordering::Acquire));
        let count = |table: &str| writer.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get::<_,i64>(0)).unwrap();
        assert_eq!(count("dashboard_cve_baseline"), 0);
        assert_eq!(count("dashboard_seen_cve"), 0);

        let mut current = Connection::open(&path).unwrap();
        let ids = BTreeSet::from(["CVE-2025-1001".to_owned()]);
        record_cves(&mut current, "d", 2, &ids).unwrap();
        assert_eq!(count("dashboard_cve_baseline"), 1);
        assert_eq!(count("dashboard_seen_cve"), 1);
        assert_eq!(count("audit"), 0);
    }

    #[test]
    fn first_seen_cves_deduplicated_and_revision_guarded(){
        let mut c=fixture();
        let a=BTreeSet::from(["CVE-2025-1000".to_owned()]);
        record_cves(&mut c,"d",1,&a).unwrap();
        let b=BTreeSet::from(["CVE-2025-1000".to_owned(),"CVE-2025-1001".to_owned()]);
        record_cves(&mut c,"d",0,&b).unwrap();
        record_cves(&mut c,"d",1,&b).unwrap();record_cves(&mut c,"d",1,&b).unwrap();
        record_cves(&mut c,"d",1,&a).unwrap();record_cves(&mut c,"d",1,&b).unwrap();
        let page=list(&c,&Filter{category:"risk".into(),before:None,limit:50}).unwrap();
        assert_eq!(page["events"].as_array().unwrap().len(),1);
        assert_eq!(page["events"][0]["data"],json!({"count":1,"examples":["CVE-2025-1001"]}));
    }
    #[test]
    fn projected_details_are_allowlisted(){
        assert_eq!(safe_detail("patch.result","job: failed"),json!({"status":"failed"}));
        assert_eq!(safe_detail("patch.result","job: secret token"),json!({}));
        assert_eq!(safe_detail("release.approve","secret"),json!({}));
        assert_eq!(safe_detail("dashboard.cve.observed",r#"{"count":2,"examples":["CVE-2025-1000","<secret>"]}"#),json!({"count":2,"examples":["CVE-2025-1000"]}));
    }
}

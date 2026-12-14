//! Bounded historical observations, independent of dashboard visits.
//! Missing buckets are null, never interpolated or backfilled.
use super::*;
use axum::extract::Query;
const HOUR:i64=3600;
const DAY:i64=24*HOUR;
const RETENTION:i64=92*DAY;
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS dashboard_history(hour INTEGER PRIMARY KEY,observed_at INTEGER NOT NULL,risk TEXT NOT NULL,sla TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS dashboard_audit_time ON audit(ts,id);")
}
fn bucket(t:i64,step:i64)->i64{t.div_euclid(step)*step}
fn save(c:&Connection,t:i64,risk:&Value,sla:&Value)->Result<(),ApiError>{
    let risk=serde_json::to_string(risk).map_err(|_|bad("invalid risk history"))?;
    let sla=serde_json::to_string(sla).map_err(|_|bad("invalid SLA history"))?;
    c.execute("INSERT INTO dashboard_history(hour,observed_at,risk,sla) VALUES(?1,?2,?3,?4) ON CONFLICT(hour) DO UPDATE SET observed_at=excluded.observed_at,risk=excluded.risk,sla=excluded.sla WHERE excluded.observed_at>=dashboard_history.observed_at",params![bucket(t,HOUR),t,risk,sla])?;
    c.execute("DELETE FROM dashboard_history WHERE hour<?1",[bucket(t-RETENTION,HOUR)])?;Ok(())
}
fn sample(s:&App)->Result<(),ApiError>{
    let board=registry::dashboard_history_summary(s)?;
    let t=now();
    let feed=registry::policy_feed_key(s);
    let mut c=db(s)?;let tx=c.transaction()?;
    let sla=policy::dashboard_sla_impl(&tx,feed.as_deref(),t)?;
    // Store only counts, never labels, hostnames or credentials.
    let risk=board;
    let sla=json!({"policy_members":sla["policy_members"],"evaluated_members":sla["evaluated_members"],"open_pairs":sla["open_pairs"],"overdue_pairs":sla["overdue_pairs"],"no_deadline_pairs":sla["no_deadline_pairs"],"unassessed_members":sla["unassessed_members"]});
    save(&tx,t,&risk,&sla)?;tx.commit()?;Ok(())
}
pub(super) async fn maintain(s:App){loop{
    let copy=s.clone();
    if !matches!(tokio::task::spawn_blocking(move||sample(&copy)).await,Ok(Ok(()))){eprintln!("dashboard history observation failed")}
    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
}}
#[derive(Deserialize)]pub(super) struct Filter{#[serde(default="default_period")]period:String}
fn default_period()->String{"7d".into()}
fn period(p:&str)->Option<(i64,i64)>{match p{"24h"=>Some((24,HOUR)),"7d"=>Some((7,DAY)),"30d"=>Some((30,DAY)),"90d"=>Some((90,DAY)),_=>None}}
#[derive(Default)]struct Events{discovered:i64,no_longer_matched:i64,success:i64,failed:i64,review:i64,reboot:i64,other:i64,has_discovery:bool,has_cessation:bool,has_reports:bool}
fn add_event(e:&mut Events,action:&str,detail:&str){
    if matches!(action,"dashboard.cve.observed"|"dashboard.policy.no_longer_matched"){
        let n=serde_json::from_str::<Value>(detail).ok().and_then(|v|v["count"].as_i64()).filter(|n|*n>0).unwrap_or(0);
        if action=="dashboard.cve.observed"{e.has_discovery=true;e.discovered=e.discovered.saturating_add(n)}else{e.has_cessation=true;e.no_longer_matched=e.no_longer_matched.saturating_add(n)}
        return
    }
    e.has_reports=true;
    let status=if action=="patch.apple.verified"{"succeeded"}else{detail.rsplit_once(": ").map(|(_,status)|status).unwrap_or("")};
    match status{"succeeded"=>e.success+=1,"failed"=>e.failed+=1,"manual_review"=>e.review+=1,"reboot_required"|"installed_pending_restart"=>e.reboot+=1,_=>e.other+=1}
}
fn list(c:&Connection,p:&str,t:i64)->Result<Value,ApiError>{
    let (n,step)=period(p).ok_or_else(||bad("invalid history period"))?;
    let start=bucket(t,step)-(n-1)*step;
    let mut snapshots=BTreeMap::<i64,(i64,Value,Value)>::new();
    let mut sampled_hours=BTreeMap::<i64,usize>::new();
    {let mut q=c.prepare("SELECT observed_at,risk,sla FROM dashboard_history WHERE hour>=?1 AND observed_at<=?2 ORDER BY observed_at")?;
    for row in q.query_map(params![start,t],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?{
        let (ts,risk,sla)=row?;
        let risk:Value=serde_json::from_str(&risk).map_err(|_|bad("invalid stored risk history"))?;
        let sla:Value=serde_json::from_str(&sla).map_err(|_|bad("invalid stored SLA history"))?;
        let slot=bucket(ts,step);*sampled_hours.entry(slot).or_default()+=1;
        snapshots.insert(slot,(ts,risk,sla));
    }}
    let mut events=BTreeMap::<i64,Events>::new();
    {let mut q=c.prepare("SELECT ts,action,detail FROM audit WHERE ts>=?1 AND ts<=?2 AND action IN ('dashboard.cve.observed','dashboard.policy.no_longer_matched','patch.result','patch.apple.verified','patch.store.verified') ORDER BY ts,id")?;
    for row in q.query_map(params![start,t],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?{
        let (ts,action,detail)=row?;add_event(events.entry(bucket(ts,step)).or_default(),&action,&detail);
    }}
    let first_observed:Option<i64>=c.query_row("SELECT min(observed_at) FROM dashboard_history",[],|r|r.get(0))?;
    let mut rows=Vec::with_capacity(n as usize);
    for i in 0..n{
        let from=start+i*step;
        let snap=snapshots.remove(&from);
        let event=events.remove(&from);
        let (observed_at,risk,sla)=snap.map_or((None,Value::Null,Value::Null),|(t,r,s)|(Some(t),r,s));
        // Audit event counts are observed lower bounds, not downtime coverage.
        // No events plus no actual sample is an unknown bucket, not zero.
        let sampled=observed_at.is_some();
        let counts=if sampled||event.is_some(){
            let e=event.unwrap_or_default();
            // An audit-only bucket with a report must not imply zero CVE
            // observations, and vice versa. A sampled zero still means
            // "no recorded event", not uninterrupted coverage.
            json!({"first_observed_pairs":(sampled||e.has_discovery).then_some(e.discovered),"policy_no_longer_matched_pairs":(sampled||e.has_cessation).then_some(e.no_longer_matched),"successful_reports":(sampled||e.has_reports).then_some(e.success),"failed_reports":(sampled||e.has_reports).then_some(e.failed),"review_reports":(sampled||e.has_reports).then_some(e.review),"reboot_reports":(sampled||e.has_reports).then_some(e.reboot),"other_reports":(sampled||e.has_reports).then_some(e.other)})
        }else{Value::Null};
        let expected_hours=(bucket(t.min(from+step-1),HOUR)-from)/HOUR+1;
        rows.push(json!({"from":from,"to":(from+step).min(t),"observed_at":observed_at,"observed_hours":sampled_hours.remove(&from).unwrap_or(0),"expected_hours":expected_hours,"risk":risk,"sla":sla,"events":counts}));
    }
    Ok(json!({"period":p,"bucket_seconds":step,"timezone":"UTC","first_retained_observation":first_observed,"server_time":t,"items":rows}))
}
pub(super) async fn history(State(s):State<App>,h:HeaderMap,Query(f):Query<Filter>)->Api{
    admin(&s,&h)?;
    if period(&f.period).is_none(){return Err(bad("invalid history period"))}
    Ok(Json(tokio::task::spawn_blocking(move||{let c=db(&s)?;list(&c,&f.period,now())}).await.map_err(|_|bad("Dashboard history unavailable"))??))
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn buckets_keep_actual_samples_and_do_not_fill_gaps(){
        let c=Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,device_id TEXT,detail TEXT);").unwrap();initialize(&c).unwrap();
        let t=100*DAY+12*HOUR+30;
        save(&c,t-2*HOUR,&json!({"confirmed_pairs":9}),&json!({"open_pairs":5})).unwrap();
        save(&c,t-2*HOUR+10,&json!({"confirmed_pairs":7}),&json!({"open_pairs":4})).unwrap();
        save(&c,t-2*HOUR,&json!({"confirmed_pairs":99}),&json!({})).unwrap();
        save(&c,t,&json!({"confirmed_pairs":4}),&json!({"open_pairs":2})).unwrap();
        c.execute("INSERT INTO audit(ts,actor,action,device_id,detail) VALUES(?1,'agent','patch.result','d','job: reboot_required'),(?1,'agent','patch.apple.verified','d','job'),(?1,'agent','patch.result','d','job2: failed'),(?1,'server','dashboard.cve.observed','d','{\"count\":3}')",[t-HOUR]).unwrap();
        let v=list(&c,"24h",t).unwrap();let rows=v["items"].as_array().unwrap();assert_eq!(rows.len(),24);
        assert_eq!(rows[21]["risk"]["confirmed_pairs"],7);assert!(rows[20]["risk"].is_null());assert!(rows[20]["events"].is_null());
        assert!(rows[22]["risk"].is_null());assert_eq!(rows[22]["events"]["first_observed_pairs"],3);assert_eq!(rows[22]["events"]["successful_reports"],1);assert_eq!(rows[22]["events"]["failed_reports"],1);assert_eq!(rows[22]["events"]["reboot_reports"],1);assert!(rows[22]["events"]["policy_no_longer_matched_pairs"].is_null());assert_eq!(rows[22]["observed_hours"],0);
        assert_eq!(rows[23]["risk"]["confirmed_pairs"],4);
        let days=list(&c,"7d",t).unwrap();assert_eq!(days["items"][6]["risk"]["confirmed_pairs"],4);assert_eq!(days["items"][6]["events"]["successful_reports"],1);assert_eq!(days["items"][6]["observed_hours"],2);assert_eq!(days["items"][6]["expected_hours"],13);
        assert!(list(&c,"1y",t).is_err());
    }
    #[test]fn retention_prunes_only_samples(){
        let c=Connection::open_in_memory().unwrap();c.execute_batch("CREATE TABLE audit(id INTEGER PRIMARY KEY,ts INTEGER,action TEXT,detail TEXT);").unwrap();initialize(&c).unwrap();
        save(&c,DAY,&json!({}),&json!({})).unwrap();save(&c,100*DAY,&json!({}),&json!({})).unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM dashboard_history",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
}

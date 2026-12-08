//! Operator-only feed scheduling. Store intervals, not URLs or credentials.
//! Freshness thresholds remain conservative and independent of scheduling.
use super::*;

const SPECS:[(&str,i64,i64,i64);11]=[
    ("canonical",24,6,48),("debian",24,6,48),("rhel",24,12,168),("rpm",24,6,48),("apple",24,6,48),("kev",24,6,72),("epss",24,6,72),
    ("exploitdb",24,6,72),("bdu",24,6,72),("nvd:modified",6,1,24),("nvd:annual",168,24,168),
];
pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS source_sync_settings(source TEXT PRIMARY KEY, hours INTEGER NOT NULL);")?;
    for (name,default,_,_) in SPECS{c.execute("INSERT OR IGNORE INTO source_sync_settings VALUES(?1,?2)",params![name,default])?;}
    Ok(())
}
fn spec(name:&str)->Option<(i64,i64,i64)>{SPECS.iter().find(|(k,_,_,_)|*k==name).map(|(_,d,lo,hi)|(*d,*lo,*hi))}
pub(super) fn apply(c:&Connection,feed:&vulnerability::SyncState,debian:&vulnerability::SyncState,rhel:&vulnerability::SyncState,rpm:&vulnerability::SyncState,apple:&vulnerability::SyncState,risk:&risk::StateHandle)->rusqlite::Result<()>{
    for (name,default,min,max) in SPECS{
        let h:i64=c.query_row("SELECT hours FROM source_sync_settings WHERE source=?1",[name],|r|r.get(0)).optional()?.unwrap_or(default);
        let h=if (min..=max).contains(&h){h}else{default};
        if name=="canonical"{feed.set_interval(h*3600)}else if name=="debian"{debian.set_interval(h*3600)}else if name=="rhel"{rhel.set_interval(h*3600)}else if name=="rpm"{rpm.set_interval(h*3600)}else if name=="apple"{apple.set_interval(h*3600)}else{risk.set_interval(name,h*3600)}
    }Ok(())
}
pub(super) async fn list(State(s):State<App>,h:HeaderMap)->Api{
    admin(&s,&h)?;
    let v=tokio::task::spawn_blocking(move||{
        let r=s.risk.status();let canonical=vulnerability::metadata(&s.vulnerability_cache);
        let feed=s.feed_sync.status();let mut rows=Vec::new();
        for (key,_default,min,max) in SPECS{
            let mut row=json!({"id":key,"min_hours":min,"max_hours":max});
            if key=="canonical"{
                row["enabled"]=json!(s.feed_sync.enabled());row["interval_hours"]=json!(s.feed_sync.interval_hours());row["metadata"]=canonical.clone();row["activity"]=feed.clone();row["fresh"]=canonical["fresh"].clone();row["queued"]=json!(feed["phase"]=="queued");
            }else if key=="debian"{
                let m=debian::metadata(&s.debian_cache);let activity=s.debian_sync.status();
                row["enabled"]=json!(s.debian_sync.enabled());row["interval_hours"]=json!(s.debian_sync.interval_hours());row["metadata"]=m.clone();row["activity"]=activity.clone();row["fresh"]=m["fresh"].clone();row["queued"]=json!(activity["phase"]=="queued");
            }else if key=="rhel"{
                let m=rhel_vex::metadata(&s.rhel_cache);let activity=s.rhel_sync.status();
                row["enabled"]=json!(s.rhel_sync.enabled());row["interval_hours"]=json!(s.rhel_sync.interval_hours());row["metadata"]=m.clone();row["activity"]=activity.clone();row["fresh"]=m["fresh"].clone();row["queued"]=json!(activity["phase"]=="queued");
            }else if key=="rpm"{
                let m=rpm_feed::metadata(&s.rpm_cache);let activity=s.rpm_sync.status();
                row["enabled"]=json!(s.rpm_sync.enabled());row["interval_hours"]=json!(s.rpm_sync.interval_hours());row["metadata"]=m.clone();row["activity"]=activity.clone();row["fresh"]=m["fresh"].clone();row["queued"]=json!(activity["phase"]=="queued");
            }else if key=="apple"{
                let m=apple_advisory::metadata(&s.apple_cache);let activity=s.apple_sync.status();
                row["enabled"]=json!(s.apple_sync.enabled());row["interval_hours"]=json!(s.apple_sync.interval_hours());row["metadata"]=m.clone();row["activity"]=activity.clone();row["fresh"]=m["fresh"].clone();row["queued"]=json!(activity["phase"]=="queued");
            }else if key=="nvd:annual"{
                row["enabled"]=r["enabled"].clone();row["interval_hours"]=r["annual_interval_hours"].clone();row["activity"]=r["annual_activity"].clone();row["loaded"]=r["nvd_years_loaded"].clone();row["indexed"]=r["nvd_years_indexed"].clone();row["total"]=r["nvd_years_total"].clone();row["queued"]=json!(r["queued_sources"].as_array().is_some_and(|a|a.iter().any(|v|v==key)));row["years"]=r["years"].clone();
            }else{
                let data=&r["sources"][key];for field in ["interval_hours","metadata","activity","fresh","queued","tls_unverified"]{row[field]=data[field].clone()}row["enabled"]=r["enabled"].clone();
            }
            rows.push(row);
        }
        json!({"items":rows,"server_time":now()})
    }).await.map_err(|_|bad("source status unavailable"))?;
    Ok(Json(v))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub(super) struct Setting{hours:i64}
pub(super) async fn settings(State(s):State<App>,h:HeaderMap,Path(id):Path<String>,Json(b):Json<Setting>)->Api{
    admin(&s,&h)?;let (_,min,max)=spec(&id).ok_or_else(missing)?;
    if !(min..=max).contains(&b.hours){return Err(bad("synchronization interval out of range"))}
    // Serialize writes and application of the local setting under the same DB
    // lock so concurrent settings changes cannot leave a stale runtime interval.
    let mut c=db(&s)?;let tx=c.transaction()?;
    tx.execute("UPDATE source_sync_settings SET hours=?2 WHERE source=?1",params![id,b.hours])?;
    audit(&tx,"admin","source.settings","",&format!("{id}: {}h",b.hours))?;tx.commit()?;
    if id=="canonical"{s.feed_sync.set_interval(b.hours*3600)}else if id=="debian"{s.debian_sync.set_interval(b.hours*3600)}else if id=="rhel"{s.rhel_sync.set_interval(b.hours*3600)}else if id=="rpm"{s.rpm_sync.set_interval(b.hours*3600)}else if id=="apple"{s.apple_sync.set_interval(b.hours*3600)}else{s.risk.set_interval(&id,b.hours*3600)}
    Ok(Json(json!({"id":id,"hours":b.hours})))
}
pub(super) async fn refresh(State(s):State<App>,h:HeaderMap,Path(id):Path<String>)->Api{
    admin(&s,&h)?;spec(&id).ok_or_else(missing)?;
    let queued=if id=="canonical"{s.feed_sync.request()}else if id=="debian"{s.debian_sync.request()}else if id=="rhel"{s.rhel_sync.request()}else if id=="rpm"{s.rpm_sync.request()}else if id=="apple"{s.apple_sync.request()}else{s.risk.request_one(&id)};
    if !queued{return Err(conflict("source synchronization disabled or already queued"))}
    let c=db(&s)?;audit(&c,"admin","source.refresh","",&id)?;
    Ok(Json(json!({"queued":true,"id":id})))
}

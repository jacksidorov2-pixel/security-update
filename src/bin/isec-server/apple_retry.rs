use super::{App,db,mattermost};
use isec_update_center::{Inventory,Platform,now,release};
use rusqlite::{Connection,params,OptionalExtension};
use serde_json::{Value,json};
use uuid::Uuid;

const MAX_ATTEMPTS:i64=3;
const FIRST_DELAY:i64=15*60;
const ACTIVE_DELAY:i64=5*60;
const BACKOFF:[i64;3]=[60*60,4*60*60,12*60*60];
const NOTICE_MAX_ATTEMPTS:i64=5;
const NOTICE_BACKOFF:[i64;5]=[60,5*60,30*60,2*60*60,6*60*60];

#[derive(Debug)]
struct Notice{
    device_id:String,
    label:String,
    attempt:i64,
}

pub(super) fn initialize(c:&Connection)->rusqlite::Result<()>{
    c.execute_batch("CREATE TABLE IF NOT EXISTS apple_catalog_retries(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,inventory_revision INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,next_at INTEGER NOT NULL,last_status TEXT NOT NULL,updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS apple_catalog_retries_due ON apple_catalog_retries(next_at,attempts);
CREATE TABLE IF NOT EXISTS apple_catalog_notifications(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,attempts INTEGER NOT NULL DEFAULT 0,next_at INTEGER NOT NULL,delivered_at INTEGER,last_error TEXT,updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS apple_catalog_notifications_due ON apple_catalog_notifications(next_at,attempts,delivered_at);")
}

fn eligible(i:&Inventory)->Option<&'static str>{
    if i.platform!=Platform::Macos||!release::version(&i.agent_version).is_some_and(|v|v>=(0,8,37)){return None}
    let source=i.sources.iter().find(|source|source.source=="apple_updates")?;
    match source.state.as_str(){
        "ok"=>None,
        "unavailable"=>Some("unavailable"),
        "cached"=>Some("stale"),
        _=>None,
    }
}

fn clear(c:&Connection,id:&str)->rusqlite::Result<()>{
    c.execute("DELETE FROM apple_catalog_notifications WHERE device_id=?1",[id])?;
    c.execute("DELETE FROM apple_catalog_retries WHERE device_id=?1",[id])?;
    Ok(())
}

pub(super) fn reconcile(c:&Connection,id:&str,i:&Inventory,revision:i64)->rusqlite::Result<()>{
    if i.platform!=Platform::Macos{return Ok(())}
    let Some(status)=eligible(i)else{return clear(c,id)};
    let time=now();
    c.execute("INSERT INTO apple_catalog_retries(device_id,inventory_revision,attempts,next_at,last_status,updated_at) VALUES(?1,?2,0,?3,?4,?5) ON CONFLICT(device_id) DO UPDATE SET inventory_revision=excluded.inventory_revision,last_status=excluded.last_status,updated_at=excluded.updated_at",params![id,revision,time+FIRST_DELAY,status,time])?;
    Ok(())
}

pub(super) fn status(c:&Connection,id:&str)->rusqlite::Result<Option<Value>>{
    let Some(mut value)=c.query_row("SELECT attempts,next_at,last_status,updated_at FROM apple_catalog_retries WHERE device_id=?1",[id],|row|{
        let attempts=row.get::<_,i64>(0)?;
        Ok(json!({
            "state":if attempts>=MAX_ATTEMPTS{"exhausted"}else{"scheduled"},
            "attempts":attempts,
            "max_attempts":MAX_ATTEMPTS,
            "next_at":row.get::<_,i64>(1)?,
            "last_status":row.get::<_,String>(2)?,
            "updated_at":row.get::<_,i64>(3)?,
        }))
    }).optional()? else{return Ok(None)};
    let notification=c.query_row("SELECT attempts,next_at,delivered_at,last_error,updated_at FROM apple_catalog_notifications WHERE device_id=?1",[id],|row|{
        let attempts=row.get::<_,i64>(0)?;
        let delivered_at=row.get::<_,Option<i64>>(2)?;
        Ok(json!({
            "state":if delivered_at.is_some(){"delivered"}else if attempts>=NOTICE_MAX_ATTEMPTS{"failed"}else{"retrying"},
            "attempts":attempts,
            "max_attempts":NOTICE_MAX_ATTEMPTS,
            "next_at":row.get::<_,i64>(1)?,
            "delivered_at":delivered_at,
            "last_error":row.get::<_,Option<String>>(3)?,
            "updated_at":row.get::<_,i64>(4)?,
        }))
    }).optional()?;
    if let Some(notification)=notification{value["notification"]=notification}
    Ok(Some(value))
}

fn enqueue_due(c:&Connection,time:i64)->rusqlite::Result<usize>{
    let mut query=c.prepare("SELECT retry.device_id,retry.attempts FROM apple_catalog_retries retry JOIN devices device ON device.id=retry.device_id WHERE retry.next_at<=?1 AND retry.attempts<?2 AND device.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved' ORDER BY retry.next_at,retry.device_id LIMIT 100")?;
    let rows=query.query_map(params![time,MAX_ATTEMPTS],|row|Ok((row.get::<_,String>(0)?,row.get::<_,i64>(1)?)))?.collect::<Result<Vec<_>,_>>()?;
    drop(query);
    let mut queued=0;
    for(device_id,attempts)in rows{
        let active:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE device_id=?1 AND kind='scan' AND status IN ('queued','leased','awaiting_user','running'))",[&device_id],|row|row.get(0))?;
        if active{
            c.execute("UPDATE apple_catalog_retries SET next_at=?2,updated_at=?2 WHERE device_id=?1",params![device_id,time+ACTIVE_DELAY])?;
            continue
        }
        let attempt=attempts+1;
        let job=Uuid::new_v4().to_string();
        let message=format!("Automatic Apple catalogue retry {attempt}/{MAX_ATTEMPTS}");
        c.execute("INSERT INTO jobs(id,device_id,kind,status,created_at,expires_at,updated_at,message) VALUES(?1,?2,'scan','queued',?3,?4,?3,?5)",params![job,device_id,time,time+3600,message])?;
        c.execute("UPDATE apple_catalog_retries SET attempts=?2,next_at=?3,updated_at=?4 WHERE device_id=?1",params![device_id,attempt,time+BACKOFF[(attempt-1)as usize],time])?;
        c.execute("INSERT INTO audit(ts,actor,action,device_id,detail) VALUES(?1,'system','job.apple_catalog_retry',?2,?3)",params![time,device_id,format!("attempt {attempt}/{MAX_ATTEMPTS}")])?;
        queued+=1;
    }
    Ok(queued)
}

fn claim_notice(c:&Connection,time:i64)->rusqlite::Result<Option<Notice>>{
    let seed=c.query_row("SELECT retry.device_id FROM apple_catalog_retries retry JOIN devices device ON device.id=retry.device_id WHERE retry.attempts>=?1 AND device.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved' AND NOT EXISTS(SELECT 1 FROM apple_catalog_notifications notice WHERE notice.device_id=retry.device_id) ORDER BY retry.updated_at,retry.device_id LIMIT 1",[MAX_ATTEMPTS],|row|row.get::<_,String>(0)).optional()?;
    if let Some(device_id)=seed{
        c.execute("INSERT OR IGNORE INTO apple_catalog_notifications(device_id,attempts,next_at,updated_at) VALUES(?1,0,?2,?2)",params![device_id,time])?;
    }
    let candidate=c.query_row("SELECT notice.device_id,device.label,notice.attempts FROM apple_catalog_notifications notice JOIN apple_catalog_retries retry ON retry.device_id=notice.device_id JOIN devices device ON device.id=notice.device_id WHERE notice.delivered_at IS NULL AND notice.attempts<?1 AND notice.next_at<=?2 AND retry.attempts>=?3 AND device.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved' ORDER BY notice.next_at,notice.device_id LIMIT 1",params![NOTICE_MAX_ATTEMPTS,time,MAX_ATTEMPTS],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,i64>(2)?))).optional()?;
    let Some((device_id,label,attempts))=candidate else{return Ok(None)};
    let attempt=attempts+1;
    c.execute("UPDATE apple_catalog_notifications SET attempts=?2,next_at=?3,updated_at=?4 WHERE device_id=?1",params![device_id,attempt,time+NOTICE_BACKOFF[(attempt-1)as usize],time])?;
    Ok(Some(Notice{device_id,label,attempt}))
}

fn notice_text(notice:&Notice)->String{
    let label:String=notice.label.replace('\r'," ").replace('\n'," ").replace('`',"'").chars().take(160).collect();
    format!("**Инфраскоп:** Apple Software Update catalogue недоступен после {MAX_ATTEMPTS} автоматических проверок. Устройство: `{label}` (`{}`). Требуется проверка оператора; установка ПО не запускалась.",notice.device_id)
}

fn record_notice(c:&Connection,notice:&Notice,result:Result<(),&'static str>,time:i64)->rusqlite::Result<()>{
    match result{
        Ok(())=>{
            c.execute("UPDATE apple_catalog_notifications SET delivered_at=?2,last_error=NULL,updated_at=?2 WHERE device_id=?1",params![notice.device_id,time])?;
            c.execute("INSERT INTO audit(ts,actor,action,device_id,detail) VALUES(?1,'system','notification.apple_catalog_retry',?2,'mattermost delivered')",params![time,notice.device_id])?;
        }
        Err(reason)=>{
            c.execute("UPDATE apple_catalog_notifications SET last_error=?2,updated_at=?3 WHERE device_id=?1",params![notice.device_id,reason,time])?;
            if notice.attempt>=NOTICE_MAX_ATTEMPTS{
                c.execute("INSERT INTO audit(ts,actor,action,device_id,detail) VALUES(?1,'system','notification.apple_catalog_retry_failed',?2,?3)",params![time,notice.device_id,reason])?;
            }
        }
    }
    Ok(())
}

pub(super) async fn maintain(s:App,notifier:Option<mattermost::Client>){
    loop{
        if let Ok(connection)=db(&s){
            if let Err(error)=enqueue_due(&connection,now()){eprintln!("Apple catalogue retry scheduling failed: {error}")}
        }
        if let Some(notifier)=notifier.as_ref(){
            let notice=db(&s).ok().and_then(|connection|claim_notice(&connection,now()).map_err(|error|eprintln!("Apple catalogue notification scheduling failed: {error}")).ok()).flatten();
            if let Some(notice)=notice{
                let result=notifier.send_text(&notice_text(&notice)).await;
                if let Ok(connection)=db(&s){
                    if let Err(error)=record_notice(&connection,&notice,result,now()){eprintln!("Apple catalogue notification state failed: {error}")}
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::initialize;

    fn inventory(state:&str)->Inventory{
        serde_json::from_value(json!({"protocol":1,"agent_version":"0.8.37","platform":"macos","hostname":"pilot","os_version":"27.2.1","arch":"aarch64","packages":[],"available":[],"sources":[{"source":"apple_updates","state":state,"detail":"fixture"}],"reboot_required":false})).unwrap()
    }

    fn database()->Connection{
        let connection=Connection::open_in_memory().unwrap();
        initialize(&connection).unwrap();
        super::initialize(&connection).unwrap();
        connection.execute("INSERT INTO devices(id,label,platform,token_hash,created_at) VALUES('d','pilot','macos',X'00',0)",[]).unwrap();
        connection
    }

    #[test]
    fn bounded_backoff_deduplicates_and_clears(){
        let connection=database();
        reconcile(&connection,"d",&inventory("unavailable"),1).unwrap();
        assert_eq!(enqueue_due(&connection,now()).unwrap(),0);
        connection.execute("UPDATE apple_catalog_retries SET next_at=0",[]).unwrap();
        assert_eq!(enqueue_due(&connection,now()).unwrap(),1);
        assert_eq!(enqueue_due(&connection,now()+86400).unwrap(),0);
        for expected in[2,3]{
            connection.execute("UPDATE jobs SET status='succeeded'",[]).unwrap();
            connection.execute("UPDATE apple_catalog_retries SET next_at=0",[]).unwrap();
            assert_eq!(enqueue_due(&connection,now()).unwrap(),1);
            assert_eq!(status(&connection,"d").unwrap().unwrap()["attempts"],expected);
        }
        connection.execute("UPDATE jobs SET status='succeeded'",[]).unwrap();
        connection.execute("UPDATE apple_catalog_retries SET next_at=0",[]).unwrap();
        assert_eq!(enqueue_due(&connection,now()).unwrap(),0);
        assert_eq!(status(&connection,"d").unwrap().unwrap()["state"],"exhausted");
        reconcile(&connection,"d",&inventory("ok"),2).unwrap();
        assert!(status(&connection,"d").unwrap().is_none());
    }

    #[test]
    fn old_agent_is_not_scheduled(){
        let connection=database();
        let mut inventory=inventory("unavailable");
        inventory.agent_version="0.8.36".into();
        reconcile(&connection,"d",&inventory,1).unwrap();
        assert!(status(&connection,"d").unwrap().is_none());
    }

    #[test]
    fn non_macos_reconcile_does_not_write(){
        let connection=database();
        let mut inventory=inventory("unavailable");
        inventory.platform=Platform::Linux;
        let changes=connection.total_changes();
        reconcile(&connection,"d",&inventory,1).unwrap();
        assert_eq!(connection.total_changes(),changes);
    }

    #[test]
    fn notification_delivery_is_bounded_and_success_clears_state(){
        let connection=database();
        reconcile(&connection,"d",&inventory("unavailable"),1).unwrap();
        connection.execute("UPDATE apple_catalog_retries SET attempts=?1,next_at=0",[MAX_ATTEMPTS]).unwrap();
        for attempt in 1..=NOTICE_MAX_ATTEMPTS{
            connection.execute("UPDATE apple_catalog_notifications SET next_at=0",[]).unwrap();
            let notice=claim_notice(&connection,100+attempt).unwrap().unwrap();
            assert_eq!(notice.attempt,attempt);
            record_notice(&connection,&notice,Err("timeout"),100+attempt).unwrap();
        }
        assert!(claim_notice(&connection,10000).unwrap().is_none());
        assert_eq!(status(&connection,"d").unwrap().unwrap()["notification"]["state"],"failed");
        reconcile(&connection,"d",&inventory("ok"),2).unwrap();
        assert!(status(&connection,"d").unwrap().is_none());
    }

    #[test]
    fn notification_text_removes_newlines(){
        let notice=Notice{device_id:"device-id".into(),label:"pilot\nspoof".into(),attempt:1};
        let text=notice_text(&notice);
        assert!(text.contains("pilot spoof"));
        assert!(!text.contains("pilot\nspoof"));
    }
}

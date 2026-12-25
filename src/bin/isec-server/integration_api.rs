use super::*;
use axum::{Router,extract::Query,routing::get};
use serde::Deserialize;
use std::{error::Error,path::Path};

const ENV_FILE:&str="ISEC_INTEGRATION_TOKEN_FILE";
const MAX_FILE_BYTES:u64=1024;
const MAX_EVENTS:i64=500;
const MAX_DEVICES:i64=500;

pub(super) fn load_token()->Result<Option<[u8;32]>,Box<dyn Error>>{
    let Some(path)=std::env::var_os(ENV_FILE)else{return Ok(None)};
    let path=Path::new(&path);
    let metadata=std::fs::symlink_metadata(path)?;
    if !metadata.is_file(){return Err(format!("{ENV_FILE} must reference a regular file, not a symlink").into())}
    if metadata.len()==0||metadata.len()>MAX_FILE_BYTES{return Err(format!("{ENV_FILE} must contain 1..={MAX_FILE_BYTES} bytes").into())}
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode()&0o007!=0{return Err(format!("{ENV_FILE} must not be accessible to other users").into())}
    }
    let raw=std::fs::read_to_string(path)?;
    parse_token(raw.trim()).map(Some)
}

fn parse_token(token:&str)->Result<[u8;32],Box<dyn Error>>{
    if token.len()<32||token.len()>512||token.chars().any(|character|character.is_control()||character.is_whitespace()){
        return Err("integration token must be a random 32..512 character value without whitespace".into())
    }
    Ok(digest(token))
}

fn authorize(s:&App,headers:&HeaderMap)->Result<(),ApiError>{
    let expected=s.integration_token.as_ref().ok_or_else(denied)?;
    if bool::from(digest(bearer(headers)?).ct_eq(expected)){Ok(())}else{Err(denied())}
}

pub(super) fn routes()->Router<App>{
    Router::new()
        .route("/api/v1/integrations/v1/summary",get(summary))
        .route("/api/v1/integrations/v1/events",get(events))
        .route("/api/v1/integrations/v1/devices",get(devices))
        .route("/api/v1/integrations/v1/openapi.json",get(openapi))
}

async fn summary(State(s):State<App>,headers:HeaderMap)->Api{
    authorize(&s,&headers)?;
    let risk=registry::dashboard_history_summary(&s)?;
    let connection=db(&s)?;
    let total:i64=connection.query_row("SELECT count(*) FROM devices device WHERE device.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved'",[],|row|row.get(0))?;
    let online:i64=connection.query_row("SELECT count(*) FROM devices device WHERE device.revoked=0 AND device.last_seen IS NOT NULL AND ?1-device.last_seen<=360 AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved'",[now()],|row|row.get(0))?;
    let with_inventory:i64=connection.query_row("SELECT count(*) FROM devices device WHERE device.revoked=0 AND device.inventory_at IS NOT NULL AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved'",[],|row|row.get(0))?;
    let mut platforms=serde_json::Map::new();
    {
        let mut query=connection.prepare("SELECT device.platform,count(*) FROM devices device WHERE device.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved' GROUP BY device.platform ORDER BY device.platform")?;
        for row in query.query_map([],|row|Ok((row.get::<_,String>(0)?,row.get::<_,i64>(1)?)))?{
            let(platform,count)=row?;
            platforms.insert(platform,json!(count));
        }
    }
    let mut roles=serde_json::Map::new();
    {
        let mut query=connection.prepare("SELECT COALESCE(role.override_role,json_extract(role.automatic_json,'$.role'),'unknown'),count(*) FROM devices device LEFT JOIN device_roles role ON role.device_id=device.id WHERE device.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved' GROUP BY 1 ORDER BY 1")?;
        for row in query.query_map([],|row|Ok((row.get::<_,String>(0)?,row.get::<_,i64>(1)?)))?{
            let(role,count)=row?;
            roles.insert(role,json!(count));
        }
    }
    Ok(Json(json!({
        "schema_version":1,
        "generated_at":now(),
        "server_version":isec_update_center::SERVER_VERSION,
        "protocol":isec_update_center::PROTOCOL,
        "fleet":{"approved":total,"online":online,"with_inventory":with_inventory,"platforms":platforms,"roles":roles},
        "risk":risk,
    })))
}

#[derive(Default,Deserialize)]
struct EventQuery{
    after_id:Option<i64>,
    limit:Option<i64>,
}

async fn events(State(s):State<App>,headers:HeaderMap,Query(query):Query<EventQuery>)->Api{
    authorize(&s,&headers)?;
    let after=query.after_id.unwrap_or(0);
    let limit=query.limit.unwrap_or(100);
    if after<0||!(1..=MAX_EVENTS).contains(&limit){return Err(bad("after_id must be non-negative and limit must be 1..500"))}
    let connection=db(&s)?;
    let mut statement=connection.prepare("SELECT id,ts,actor,action,device_id,detail FROM audit WHERE id>?1 ORDER BY id LIMIT ?2")?;
    let mut rows=statement.query_map(params![after,limit+1],|row|Ok(json!({
        "id":row.get::<_,i64>(0)?,
        "ts":row.get::<_,i64>(1)?,
        "actor":row.get::<_,String>(2)?,
        "action":row.get::<_,String>(3)?,
        "device_id":row.get::<_,String>(4)?,
        "detail":row.get::<_,String>(5)?,
    })))?.collect::<Result<Vec<_>,_>>()?;
    let has_more=rows.len() as i64>limit;
    if has_more{rows.truncate(limit as usize)}
    let next_cursor=rows.last().and_then(|row|row["id"].as_i64()).unwrap_or(after);
    Ok(Json(json!({"schema_version":1,"generated_at":now(),"after_id":after,"next_cursor":next_cursor,"has_more":has_more,"items":rows})))
}


#[derive(Default,Deserialize)]
struct DeviceQuery{
    after_id:Option<String>,
    limit:Option<i64>,
}

async fn devices(State(s):State<App>,headers:HeaderMap,Query(query):Query<DeviceQuery>)->Api{
    authorize(&s,&headers)?;
    let limit=query.limit.unwrap_or(100);
    if !(1..=MAX_DEVICES).contains(&limit){
        return Err(bad("limit must be 1..500"))
    }
    let connection=db(&s)?;
    let mut after=query.after_id.unwrap_or_default();
    if !after.is_empty(){
        let canonical=Uuid::parse_str(&after).map_err(|_|bad("invalid device cursor"))?.to_string();
        // Preserve exact cursors for older enrollments that stored the original UUID text.
        // Otherwise compare normalized UUIDs so case changes cannot replay a page.
        if after!=canonical && !connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",[&after],|row|row.get::<_,bool>(0)
        )?{
            after=canonical;
        }
    }
    let mut statement=connection.prepare("SELECT device.id,device.label,device.platform,device.created_at,device.last_seen,device.inventory_at,json_extract(summary.summary_json,'$.hostname'),json_extract(summary.summary_json,'$.os_version'),json_extract(summary.summary_json,'$.agent_version'),COALESCE(role.override_role,json_extract(role.automatic_json,'$.role'),'unknown'),COALESCE(role.environment,json_extract(role.automatic_json,'$.environment')),COALESCE(json_extract(role.automatic_json,'$.arch'),json_extract(summary.summary_json,'$.arch')),device.inventory_revision FROM devices device LEFT JOIN device_inventory_summary summary ON summary.device_id=device.id LEFT JOIN device_roles role ON role.device_id=device.id WHERE device.id>?1 AND device.revoked=0 AND device.archived_at IS NULL AND COALESCE((SELECT state FROM enrollments WHERE device_id=device.id),'approved')='approved' ORDER BY device.id LIMIT ?2")?;
    let generated_at=now();
    let mut rows=statement.query_map(params![after,limit+1],|row|{
        let last_seen:Option<i64>=row.get(4)?;
        Ok(json!({
            "id":row.get::<_,String>(0)?,
            "label":row.get::<_,String>(1)?,
            "platform":row.get::<_,String>(2)?,
            "created_at":row.get::<_,i64>(3)?,
            "last_seen":last_seen,
            "inventory_at":row.get::<_,Option<i64>>(5)?,
            "online":last_seen.is_some_and(|seen|generated_at.saturating_sub(seen)<=360),
            "hostname":row.get::<_,Option<String>>(6)?,
            "os_version":row.get::<_,Option<String>>(7)?,
            "agent_version":row.get::<_,Option<String>>(8)?,
            "role":row.get::<_,String>(9)?,
            "environment":row.get::<_,Option<String>>(10)?,
            "arch":row.get::<_,Option<String>>(11)?,
            "inventory_revision":row.get::<_,i64>(12)?,
        }))
    })?.collect::<Result<Vec<_>,_>>()?;
    let has_more=rows.len() as i64>limit;
    if has_more{rows.truncate(limit as usize)}
    let next_cursor=rows.last().and_then(|row|row["id"].as_str()).unwrap_or(&after).to_owned();
    Ok(Json(json!({"schema_version":1,"generated_at":generated_at,"after_id":after,"next_cursor":next_cursor,"has_more":has_more,"items":rows})))
}

async fn openapi(State(s):State<App>,headers:HeaderMap)->Api{
    authorize(&s,&headers)?;
    Ok(Json(json!({
        "openapi":"3.1.0",
        "info":{"title":"Инфраскоп read-only integration API","version":"1"},
        "servers":[{"url":"/"}],
        "security":[{"bearerAuth":[]}],
        "paths":{
            "/api/v1/integrations/v1/summary":{"get":{"summary":"Current fleet and risk summary","responses":{"200":{"description":"Versioned summary"}}}},
            "/api/v1/integrations/v1/devices":{"get":{"summary":"Cursor-based active device export","parameters":[
                {"name":"after_id","in":"query","schema":{"type":"string","format":"uuid"}},
                {"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":500}}
            ],"responses":{"200":{"description":"Ascending active device page"}}}},
            "/api/v1/integrations/v1/events":{"get":{"summary":"Cursor-based audit event export","parameters":[
                {"name":"after_id","in":"query","schema":{"type":"integer","minimum":0}},
                {"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":500}}
            ],"responses":{"200":{"description":"Ascending event page"}}}},
            "/api/v1/integrations/v1/openapi.json":{"get":{"summary":"This contract","responses":{"200":{"description":"OpenAPI document"}}}}
        },
        "components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}}
    })))
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn token_validation_is_strict(){
        assert!(parse_token(&"a".repeat(32)).is_ok());
        assert!(parse_token("short").is_err());
        assert!(parse_token(&format!("{}\n","a".repeat(32))).is_err());
    }
}

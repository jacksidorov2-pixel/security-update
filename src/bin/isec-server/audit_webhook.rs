//! Single optional n8n wake-up signal. The consumer owns its events cursor.
use super::{db, digest, now, App};
use reqwest::{redirect::Policy, Client, Url};
use rusqlite::{params, Connection};
use std::{error::Error, fs, path::Path, time::Duration};
use subtle::ConstantTimeEq;

const FILE: &str = "ISEC_AUDIT_WEBHOOK_FILE";
const PERIOD: Duration = Duration::from_secs(30);

pub(super) struct Hook {
    url: Url,
    key: String,
    client: Client,
}

pub(super) fn configured(
    admin: &[u8; 32],
    integration: &super::integration_api::Readers,
) -> Result<Option<Hook>, Box<dyn Error>> {
    let Some(path) = std::env::var_os(FILE) else { return Ok(None) };
    if !integration.can_read_events() {
        return Err("audit webhook requires an events reader".into());
    }
    load(Path::new(&path), admin, |hash| integration.contains(hash)).map(Some)
}

fn load(path: &Path, admin: &[u8; 32], is_reader: impl Fn(&[u8; 32]) -> bool) -> Result<Hook, Box<dyn Error>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || !(1..=4096).contains(&meta.len()) {
        return Err("invalid audit webhook file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o027 != 0 {
            return Err("unsafe audit webhook permissions".into());
        }
    }
    let raw = fs::read_to_string(path)?;
    let mut lines = raw.lines();
    let endpoint = lines.next().unwrap_or_default();
    let key = lines.next().unwrap_or_default();
    let url = Url::parse(endpoint).map_err(|_| "invalid audit webhook URL")?;
    if url.scheme() != "https" || url.host_str().is_none() || url.path() == "/"
        || !url.username().is_empty() || url.password().is_some()
        || url.query().is_some() || url.fragment().is_some()
        || endpoint.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err("expected HTTPS audit webhook path without credentials, query or fragment".into());
    }
    let hash = digest(key);
    if lines.next().is_some() || key.len() != 64 || !key.bytes().all(|c| c.is_ascii_hexdigit())
        || bool::from(hash.ct_eq(admin)) || is_reader(&hash)
    {
        return Err("expected a separate 64 hex character audit webhook key".into());
    }
    let client = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    Ok(Hook { url, key: key.to_owned(), client })
}

impl Hook {
    async fn notify(&self, through: i64) -> bool {
        let body = serde_json::json!({
            "schema_version": 1,
            "event": "audit.available",
            "through_id": through
        });
        self.client.post(self.url.clone()).bearer_auth(&self.key).json(&body)
            .send().await.is_ok_and(|response| response.status().is_success())
    }
}

// Baseline only once. Never copy audit content, URL or key to delivery state.
pub(super) fn initialize(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_webhook_state(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            delivered INTEGER NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0,
            next_try INTEGER NOT NULL DEFAULT 0
         );
         INSERT OR IGNORE INTO audit_webhook_state(singleton, delivered)
         SELECT 1, COALESCE(MAX(id),0) FROM audit;"
    )
}

fn pending(c: &Connection, at: i64) -> rusqlite::Result<Option<i64>> {
    c.query_row(
        "SELECT delivered,next_try,(SELECT COALESCE(MAX(id),0) FROM audit)
         FROM audit_webhook_state WHERE singleton=1", [],
        |row| {
            let delivered: i64 = row.get(0)?;
            let due: i64 = row.get(1)?;
            let latest: i64 = row.get(2)?;
            Ok((latest > delivered && at >= due).then_some(latest))
        },
    )
}

fn record(c: &Connection, through: i64, ok: bool, at: i64) -> rusqlite::Result<()> {
    if ok {
        c.execute(
            "UPDATE audit_webhook_state SET delivered=MAX(delivered,?1),failures=0,next_try=0
             WHERE singleton=1", [through],
        )?;
    } else {
        c.execute(
            "UPDATE audit_webhook_state SET failures=MIN(5,failures+1),
                next_try=?1+MIN(900,30 << failures)
             WHERE singleton=1 AND delivered<?2", params![at, through],
        )?;
    }
    Ok(())
}

pub(super) async fn maintain(s: App, hook: Hook) {
    loop {
        tokio::time::sleep(PERIOD).await;
        // Never hold the shared database lock while contacting the receiver.
        let through = {
            let Ok(c) = db(&s) else { continue };
            match pending(&c, now()) {
                Ok(Some(id)) => id,
                Ok(None) => continue,
                Err(_) => {
                    eprintln!("audit webhook: cannot read delivery state");
                    continue;
                }
            }
        };
        let ok = hook.notify(through).await;
        if !ok {
            eprintln!("audit webhook: delivery failed, retry scheduled");
        }
        if let Ok(c) = db(&s) {
            if record(&c, through, ok, now()).is_err() {
                eprintln!("audit webhook: cannot save delivery state");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_coalescing_and_recovery() -> rusqlite::Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE audit(id INTEGER PRIMARY KEY); INSERT INTO audit VALUES(9);")?;
        initialize(&c)?;
        assert_eq!(pending(&c, 1)?, None);
        c.execute_batch("INSERT INTO audit VALUES(10),(11);")?;
        assert_eq!(pending(&c, 1)?, Some(11));
        record(&c, 11, false, 1)?;
        initialize(&c)?;
        assert_eq!(pending(&c, 30)?, None);
        let mut at = 31;
        for delay in [60, 120, 240, 480, 900, 900] {
            assert_eq!(pending(&c, at)?, Some(11));
            record(&c, 11, false, at)?;
            at += delay;
            assert_eq!(pending(&c, at - 1)?, None);
        }
        // An event committed during HTTP delivery must survive the acknowledgement.
        c.execute_batch("INSERT INTO audit VALUES(12);")?;
        record(&c, 11, true, at)?;
        assert_eq!(pending(&c, at)?, Some(12));
        record(&c, 12, true, at)?;
        initialize(&c)?;
        assert_eq!(pending(&c, at)?, None);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn requires_private_file_https_and_independent_key() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("hook");
        let read = || load(&p, &digest(&"a".repeat(64)), |hash| hash == &digest(&"b".repeat(64)));
        let good = "https://n8n.example/webhook/test";
        let key = "c".repeat(64);
        fs::write(&p, format!("{good}\n{key}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read().is_ok());
        let link = tmp.path().join("link");
        symlink(&p, &link).unwrap();
        assert!(load(&link, &[0;32], |_| false).is_err());
        for url in ["http://n8n.example/h", "https://a:b@n8n.example/h",
                    "https://n8n.example/h?q", "https://n8n.example/h#x", "https://n8n.example"] {
            fs::write(&p, format!("{url}\n{key}")).unwrap();
            assert!(read().is_err());
        }
        for bad in ["a".repeat(64), "b".repeat(64), "x".repeat(64), format!("{key}\nextra")] {
            fs::write(&p, format!("{good}\n{bad}")).unwrap();
            assert!(read().is_err());
        }
        fs::write(&p, format!("{good}\n{key}")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read().is_err());
    }

    #[tokio::test]
    async fn only_success_acknowledges_minimal_authenticated_signal() {
        use axum::{http::{HeaderMap, StatusCode}, routing::post, Json, Router};
        use serde_json::{json, Value};
        async fn receive(headers: HeaderMap, Json(body): Json<Value>) -> StatusCode {
            if headers["authorization"] == "Bearer fixture"
                && body == json!({"schema_version":1,"event":"audit.available","through_id":17})
            {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::BAD_REQUEST
            }
        }
        let app = Router::new()
            .route("/ok", post(receive))
            .route("/redirect", post(|| async { axum::response::Redirect::temporary("/ok") }))
            .route("/fail", post(|| async { StatusCode::SERVICE_UNAVAILABLE }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut hook = Hook {
            url: Url::parse(&format!("http://{addr}/ok")).unwrap(),
            key: "fixture".into(),
            client: Client::builder().no_proxy().redirect(Policy::none())
                .timeout(Duration::from_secs(5)).build().unwrap(),
        };
        assert!(hook.notify(17).await);
        assert!(!hook.notify(18).await);
        for path in ["/redirect", "/fail"] {
            hook.url.set_path(path);
            assert!(!hook.notify(17).await);
        }
        server.abort();
    }
}

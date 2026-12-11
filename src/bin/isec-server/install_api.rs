use super::*;
use isec_update_center::release::{self,Manifest};
fn authorize(s:&App,h:&HeaderMap)->Result<(),ApiError>{
    let key=digest(bearer(h)?);
    let c=db(s)?;
    let valid:i64=c.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_keys WHERE token_hash=?1 AND revoked=0 AND expires_at>?2 AND uses<max_uses)",params![key.as_slice(),now()],|r|r.get(0))?;
    if valid!=1{return Err(denied())}
    Ok(())
}
fn published(s:&App,platform:Platform,arch:&str)->Result<Manifest,ApiError>{
    let m=release::current_for(&s.release_dir,platform,arch).map_err(|_|conflict("no signed installer binary for this platform and architecture"))?;
    m.verify(&super::release_api::published_key(s)?).map_err(|_|conflict("published agent signature does not match server signing key"))?;
    Ok(m)
}
fn published_digest(s:&App,sha:&str)->Result<Manifest,ApiError>{
    let m=release::currents(&s.release_dir).into_iter().find(|m|m.sha256==sha).ok_or_else(||conflict("published installer changed; retry installation"))?;
    m.verify(&super::release_api::published_key(s)?).map_err(|_|conflict("published agent signature does not match server signing key"))?;
    Ok(m)
}
pub(super) async fn script()->impl IntoResponse{
    let linux=include_str!("../../../deploy/install-agent.sh")
        .replace("@@USER_UNIT@@",include_str!("../../../deploy/isec-agent.service").trim_end())
        .replace("@@HEADLESS_UNIT@@",include_str!("../../../deploy/isec-agent-headless.service").trim_end())
        .replace("@@SUPERVISOR@@",include_str!("../../../deploy/isec-agent-supervisor.sh").trim_end())
        .replace("@@UPDATER_UNIT@@",include_str!("../../../deploy/isec-agent-updater.service").trim_end())
        .replace("@@UPDATER_TIMER@@",include_str!("../../../deploy/isec-agent-updater.timer").trim_end());
    let mac=include_str!("../../../deploy/install-macos-online.sh")
        .replace("@@MAC_VERIFY@@",include_str!("../../../deploy/macos-verify-release.pl").trim_end())
        .replace("@@MAC_AGENT_PLIST@@",include_str!("../../../deploy/ru.isec.update.agent.plist").trim_end())
        .replace("@@MAC_RENDER@@",include_str!("../../../deploy/macos-render-launchagent.pl").trim_end())
        .replace("@@MAC_UPDATER_PLIST@@",include_str!("../../../deploy/ru.isec.update.updater.plist").trim_end())
        .replace("@@MAC_SUPERVISOR@@",include_str!("../../../deploy/isec-macos-supervisor.sh").trim_end());
    // Compound command parses completely before either installer starts.
    let script=format!("#!/bin/bash\ncase \"$(uname -s)\" in\nLinux)\n{linux}\n;;\nDarwin)\n{mac}\n;;\n*) echo 'Unsupported operating system' >&2; exit 1 ;;\nesac\n");
    ([(header::CONTENT_TYPE,"text/plain; charset=utf-8")],script)
}
pub(super) async fn manifest(State(s):State<App>,h:HeaderMap,Path(arch):Path<String>)->Api<Manifest>{
    authorize(&s,&h)?;Ok(Json(published(&s,Platform::Linux,&arch)?))
}
pub(super) async fn target_manifest(State(s):State<App>,h:HeaderMap,Path((platform,arch)):Path<(String,String)>)->Api<Manifest>{
    authorize(&s,&h)?;
    let platform=release::parse_platform(&platform).ok_or_else(||bad("unsupported platform"))?;
    Ok(Json(published(&s,platform,&arch)?))
}
pub(super) async fn binary(State(s):State<App>,h:HeaderMap,Path(sha):Path<String>)->Result<Response,ApiError>{
    authorize(&s,&h)?;
    let m=published_digest(&s,&sha)?;
    let bytes=tokio::task::spawn_blocking(move||release::binary(&s.release_dir,&m)).await.map_err(|_|bad("installation binary read failed"))?.map_err(|_|conflict("published installation binary missing or corrupt"))?;
    Ok(range_response(&h,bytes.into(),"application/octet-stream"))
}

// Keep a single verified, deterministic XZ representation in memory. All
// range requests for a digest refer to the same compressed bytes. The original
// signed manifest and uncompressed binary remain the trust anchor.
pub(super) type InstallCache=Arc<tokio::sync::Mutex<Option<(String,axum::body::Bytes)>>>;
fn range_response(h:&HeaderMap,bytes:axum::body::Bytes,content_type:&str)->Response{
    let total=bytes.len();
    let mut res=Response::builder().header(header::CONTENT_TYPE,content_type)
        .header(header::CACHE_CONTROL,"no-store").header(header::ACCEPT_RANGES,"bytes");
    if let Some(range)=h.get(header::RANGE){
        let parsed=range.to_str().ok().and_then(|r|r.strip_prefix("bytes="))
            .and_then(|r|r.split_once('-')).and_then(|(a,b)|{
                let a=a.parse::<usize>().ok()?;
                let b=if b.is_empty(){total.checked_sub(1)?}else{b.parse::<usize>().ok()?.min(total.checked_sub(1)?)};
                (a<=b&&a<total).then_some((a,b))
            });
        let Some((a,b))=parsed else{
            return res.status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE,format!("bytes */{total}"))
                .body(axum::body::Body::empty()).unwrap();
        };
        res=res.status(StatusCode::PARTIAL_CONTENT).header(header::CONTENT_RANGE,format!("bytes {a}-{b}/{total}"));
        let part=bytes.slice(a..=b);
        return res.header(header::CONTENT_LENGTH,part.len()).body(axum::body::Body::from(part)).unwrap();
    }
    res.header(header::CONTENT_LENGTH,total).body(axum::body::Body::from(bytes)).unwrap()
}
pub(super) async fn compressed(State(s):State<App>,h:HeaderMap,Path(sha):Path<String>)->Result<Response,ApiError>{
    authorize(&s,&h)?;
    let m=published_digest(&s,&sha)?;
    let mut cache=s.install_cache.lock().await;
    if let Some((digest,bytes))=cache.as_ref(){if digest==&sha{return Ok(range_response(&h,bytes.clone(),"application/x-xz"))}}
    let dir=s.release_dir.clone();
    let bytes=tokio::task::spawn_blocking(move||->Result<axum::body::Bytes,ApiError>{
        use std::io::Write;
        let raw=release::binary(&dir,&m).map_err(|_|conflict("published installation binary missing or corrupt"))?;
        let mut encoder=xz2::write::XzEncoder::new(Vec::new(),1);
        encoder.write_all(&raw).map_err(|_|bad("installation compression failed"))?;
        let compressed=encoder.finish().map_err(|_|bad("installation compression failed"))?;
        Ok(axum::body::Bytes::from(compressed))
    }).await.map_err(|_|bad("installation binary read failed"))??;
    *cache=Some((sha,bytes.clone()));
    Ok(range_response(&h,bytes,"application/x-xz"))
}

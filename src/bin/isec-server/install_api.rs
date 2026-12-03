use super::*;
use isec_update_center::release::{self,Manifest};
fn authorize(s:&App,h:&HeaderMap)->Result<(),ApiError>{
    let key=digest(bearer(h)?);
    let c=db(s)?;
    let valid:i64=c.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_keys WHERE token_hash=?1 AND revoked=0 AND expires_at>?2 AND uses<max_uses)",params![key.as_slice(),now()],|r|r.get(0))?;
    if valid!=1{return Err(denied())}
    Ok(())
}
fn published(s:&App)->Result<Manifest,ApiError>{
    let m=release::current(&s.release_dir).map_err(|_|conflict("no signed installer binary published"))?;
    let pin=super::release_api::published_key(s)?;
    m.verify(&pin).map_err(|_|conflict("published agent signature does not match server signing key"))?;
    if !release::version(&m.version).is_some_and(|v|v>=(0,4,4)){return Err(conflict("installer requires agent 0.4.4 or newer"))}
    Ok(m)
}
pub(super) async fn script()->impl IntoResponse{
    let script=include_str!("../../../deploy/install-agent.sh")
        .replace("@@USER_UNIT@@",include_str!("../../../deploy/isec-agent.service").trim_end())
        .replace("@@UPDATER_UNIT@@",include_str!("../../../deploy/isec-agent-updater.service").trim_end())
        .replace("@@UPDATER_TIMER@@",include_str!("../../../deploy/isec-agent-updater.timer").trim_end());
    ([(header::CONTENT_TYPE,"text/plain; charset=utf-8")],script)
}
pub(super) async fn manifest(State(s):State<App>,h:HeaderMap,Path(arch):Path<String>)->Api<Manifest>{
    authorize(&s,&h)?;
    let m=published(&s)?;
    if m.arch!=arch{return Err(conflict("no signed installation binary for this architecture"))}
    Ok(Json(m))
}
pub(super) async fn binary(State(s):State<App>,h:HeaderMap,Path(sha):Path<String>)->Result<Response,ApiError>{
    authorize(&s,&h)?;
    let m=published(&s)?;
    if m.sha256!=sha{return Err(conflict("published installer changed; retry installation"))}
    let bytes=tokio::task::spawn_blocking(move||release::binary(&s.release_dir,&m)).await.map_err(|_|bad("installation binary read failed"))?.map_err(|_|conflict("published installation binary missing or corrupt"))?;
    Ok(([(header::CONTENT_TYPE,"application/octet-stream")],bytes).into_response())
}

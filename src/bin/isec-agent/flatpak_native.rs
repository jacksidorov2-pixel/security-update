//! Flatpak: exact native transaction with explicit system/user scope.
use super::*;
use isec_update_center::patch::{self,Plan,PatchSource};
use std::process::Stdio;
use tokio::process::Command;

fn scope(original:&Plan,effective:Option<&Plan>)->Result<PatchSource,Error>{
    if !patch::valid_plan(original){return Err("invalid Flatpak plan".into())}
    let source=original.updates[0].source;
    if !source.is_flatpak()||original.updates.iter().any(|u|u.source!=source||u.installed.is_empty()){return Err("invalid Flatpak original scope".into())}
    if effective.is_some_and(|p|!patch::same_plan(original,p)&&!patch::extends_plan(original,p)){return Err("invalid Flatpak dependency plan".into())}
    Ok(source)
}
async fn transaction(original:&Plan,effective:Option<&Plan>)->Result<Plan,Error>{
    let source=scope(original,effective)?;
    let raw=serde_json::to_vec(&json!({"original":original,"effective":effective}))?;
    if raw.len()>patch::MAX_PLAN_JSON{return Err("Flatpak plan too large".into())}
    let mut cmd=Command::new("/usr/bin/python3");
    cmd.args(["-I","-c",inventory::FLATPAK_ADAPTER,if effective.is_some(){"apply"}else{"resolve"},source.as_str()])
        .env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").current_dir("/")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    // Elevated system transactions must ignore employee-controlled Flatpak,
    // OSTree, Python, XDG, and loader environment variables.
    if effective.is_some()&&source==PatchSource::FlatpakSystem{
        cmd.env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root");
    }
    use tokio::io::AsyncWriteExt;
    let mut child=cmd.spawn()?;let mut stdin=child.stdin.take().ok_or("Flatpak stdin unavailable")?;
    let task=async move{let(sent,out)=tokio::join!(async move{let r=stdin.write_all(&raw).await;drop(stdin);r},child.wait_with_output());let out=out?;if out.status.success(){sent?;}Ok::<_,Error>(out)};
    let out=if effective.is_none(){tokio::time::timeout(Duration::from_secs(180),task).await.map_err(|_|"Flatpak resolution timed out")??}else{task.await?};
    if !out.status.success(){
        let reason=String::from_utf8_lossy(&out.stderr);
        return Err(format!("Flatpak returned {}: {}",out.status.code().unwrap_or(-1),reason.lines().rev().find(|l|l.starts_with("Flatpak:")).unwrap_or("").chars().take(350).collect::<String>()).into())
    }
    if out.stdout.len()>patch::MAX_PLAN_JSON{return Err("Flatpak output too large".into())}
    let p:Plan=serde_json::from_slice(&out.stdout)?;
    if !patch::same_plan(original,&p)&&!patch::extends_plan(original,&p){return Err("Flatpak transaction changed approved versions".into())}
    if effective.is_some_and(|e|!patch::same_plan(e,&p)){return Err("Flatpak transaction differs from recorded plan".into())}
    Ok(p)
}
pub(super) async fn resolve(original:&Plan)->Result<Plan,Error>{transaction(original,None).await}
pub(super) async fn apply(original:&Plan,effective:&Plan)->Result<(),Error>{transaction(original,Some(effective)).await?;Ok(())}

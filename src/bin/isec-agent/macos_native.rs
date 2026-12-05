//! Native Apple Software Update only. The unprivileged agent handles the
//! consent and server lease; sudo and softwareupdate own their authentication
//! prompts in the employee's interactive Terminal. No passwords or shell
//! commands are accepted from the server.
use super::*;
use isec_update_center::patch::{self,Plan,PatchSource};
use tokio::process::Command;
use std::process::Stdio;

pub(super) const HELPER:&str="/Library/PrivilegedHelperTools/ru.isec.update.agent";
fn check_helper()->Result<(),Error>{
    for path in Path::new(HELPER).ancestors(){
        let m=std::fs::symlink_metadata(path)?;
        if m.uid()!=0||m.mode()&0o022!=0||(if path==Path::new(HELPER){!m.is_file()}else{!m.is_dir()}){
            return Err("macOS native helper must be installed in a protected root-owned directory".into())
        }
    }
    Ok(())
}
pub(super) fn apple_plan(plan:&Plan)->bool{
    patch::valid_plan(plan)&&plan.updates.iter().all(|u|u.source==PatchSource::Apple)
}
pub(super) async fn preflight(plan:&Plan)->Result<(),Error>{
    if !cfg!(target_os="macos")||!apple_plan(plan){return Err("invalid Apple update plan".into())}
    check_helper()?;
    inventory::apple::resolve(plan,patch::is_major_plan(plan)).await.map_err(|e|->Error{e.into()})?;
    Ok(())
}
pub(super) async fn elevate(plan:&Plan)->Result<(i32,String),Error>{
    if !cfg!(target_os="macos")||!apple_plan(plan)||!io::stdin().is_terminal()||!io::stdout().is_terminal(){
        return Err("Apple installation requires a local interactive terminal".into())
    }
    check_helper()?;
    let raw=serde_json::to_string(plan)?;
    if raw.len()>4096{return Err("invalid Apple plan size".into())}
    println!("macOS может запросить пароль администратора и владельца тома. Вводите его только в системном запросе. Сохраните работу.");
    let status=Command::new("/usr/bin/sudo").args(["--",HELPER,"apply-native-apple","--plan-json",&raw])
        .stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
    let code=status.code().unwrap_or(-1);
    Ok((code,if code==0{String::new()}else{"Apple updater or local authorization failed; see Terminal output".into()}))
}
pub(super) async fn apply(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    if !cfg!(target_os="macos")||args.next().as_deref()!=Some("--plan-json"){return Err("macOS only: apply-native-apple --plan-json PLAN".into())}
    let raw=args.next().ok_or("missing Apple plan")?;
    if raw.len()>4096||args.next().is_some(){return Err("invalid Apple plan input".into())}
    let plan:Plan=serde_json::from_str(&raw)?;
    if !apple_plan(&plan)||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("invalid plan or no local terminal".into())}
    let id=Command::new("/usr/bin/id").arg("-u").output().await?;
    if !id.status.success()||String::from_utf8_lossy(&id.stdout).trim()!="0"{return Err("Apple helper requires local administrator authorization".into())}
    check_helper()?;
    // A privileged helper cannot bypass the employee's major-upgrade choice.
    // Even direct local invocation requires a fresh explicit answer.
    let major=patch::is_major_plan(&plan);
    if major{
        let u=&plan.updates[0];
        println!("Переход на новую мажорную версию macOS: {} → {}.",u.installed,u.target);
        print!("Подтверждаете, что текущая мажорная версия не нужна для разработки или работы и разрешаете этот переход? [да/нет]: ");io::stdout().flush()?;
        let mut answer=String::new();io::stdin().read_line(&mut answer)?;
        if answer.trim().to_lowercase()!="да"{return Err("Major Apple upgrade not authorized locally".into())}
    }
    let labels=inventory::apple::resolve(&plan,major).await?;
    // The label is locally selected from the current Apple catalogue, never
    // provided as a command/option. Native verification remains enabled.
    // No --all, --restart, --force, --stdinpass, --agree-to-license.
    let status=Command::new("/usr/sbin/softwareupdate").arg("--install").args(labels)
        .env_clear().env("PATH","/usr/bin:/bin:/usr/sbin:/sbin").env("LC_ALL","C").env("LANG","C").env("HOME","/var/root")
        .current_dir("/").stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
    if !status.success(){return Err(format!("softwareupdate returned {}",status.code().unwrap_or(-1)).into())}
    Ok(())
}
const DIALOG:&str=r#"on run argv
    set msg to item 1 of argv
    set reply to display dialog msg with title "ISEC · Обновления безопасности" buttons {"Позже", "Открыть терминал"} default button "Открыть терминал" giving up after 120
    if gave up of reply then return "ignored"
    if button returned of reply is "Открыть терминал" then return "open"
    return "deferred"
end run"#;
const OPEN_TERMINAL:&str=r#"on run argv
    set conf to item 1 of argv
    set cmd to "/Library/PrivilegedHelperTools/ru.isec.update.agent update --config " & quoted form of conf
    tell application "Terminal"
        activate
        do script cmd
    end tell
end run"#;
const MESSAGE:&str=r#"on run argv
    display dialog (item 1 of argv) with title "ISEC · Обновления безопасности" buttons {"OK"} default button "OK" giving up after 120
end run"#;
pub(super) async fn active_session()->bool{
    if !cfg!(target_os="macos")||!Path::new("/usr/bin/osascript").is_file(){return false}
    let Ok(meta)=std::fs::metadata("/dev/console")else{return false};
    let Some(uid)=command_text("/usr/bin/id",&["-u"]).await.and_then(|v|v.parse::<u32>().ok())else{return false};
    uid!=0&&uid==meta.uid()
}
pub(super) async fn open_app_store()->Result<(),Error>{
    const STORE:&str="/System/Applications/App Store.app";
    if !active_session().await||!std::fs::symlink_metadata(STORE).is_ok_and(|m|m.is_dir()&&m.uid()==0&&m.mode()&0o022==0){
        return Err("system App Store or active console session unavailable".into())
    }
    let status=tokio::time::timeout(Duration::from_secs(15),Command::new("/usr/bin/open").args(["-a",STORE]).stdin(Stdio::null()).kill_on_drop(true).status()).await??;
    if !status.success(){return Err("system App Store could not be opened".into())}
    Ok(())
}
pub(super) async fn notify(plan_text:&str)->Result<&'static str,Error>{
    let out=tokio::time::timeout(Duration::from_secs(130),Command::new("/usr/bin/osascript")
        .args(["-e",DIALOG,plan_text]).stdin(Stdio::null()).kill_on_drop(true).output()).await??;
    if !out.status.success(){return Err("macOS notification unavailable".into())}
    match String::from_utf8_lossy(&out.stdout).trim(){
        "open"=>Ok("open"),"deferred"=>Ok("deferred"),"ignored"=>Ok("ignored"),_=>Err("unexpected local notification result".into())
    }
}
pub(super) async fn open_terminal(config:&Path)->Result<(),Error>{
    let config=std::path::absolute(config)?;
    let path=config.to_str().ok_or("non-UTF8 configuration path")?;
    let out=tokio::time::timeout(Duration::from_secs(45),Command::new("/usr/bin/osascript")
        .args(["-e",OPEN_TERMINAL,path]).stdin(Stdio::null()).kill_on_drop(true).output()).await;
    if matches!(out,Ok(Ok(ref o)) if o.status.success()){return Ok(())}
    // TCC can prohibit Apple Events to Terminal. Do not bypass it. Provide
    // the locally installed command, with the path shell-quoted, instead.
    let q=format!("'{}'",path.replace('\'',"'\\''"));
    let msg=format!("Откройте Терминал вручную и выполните:\n{HELPER} update --config {q}\n\nСистема может запросить разрешение на управление Terminal. Установка ещё не началась.");
    println!("{msg}");
    let out=tokio::time::timeout(Duration::from_secs(130),Command::new("/usr/bin/osascript")
        .args(["-e",MESSAGE,&msg]).stdin(Stdio::null()).kill_on_drop(true).output()).await??;
    if !out.status.success(){return Err("Could not display manual Terminal instructions".into())}
    Ok(())
}

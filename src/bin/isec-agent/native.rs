use super::*;
use isec_update_center::Inventory;
use isec_update_center::patch::{self,Assignment,Claim,Report,Plan,PatchSource,Update};
use tokio::process::Command;
use std::process::Stdio;

enum LocalUi{Terminal,Desktop(Vec<(String,String)>)}
const DESKTOP_KEYS:&[&str]=&["DISPLAY","WAYLAND_DISPLAY","XAUTHORITY","DBUS_SESSION_BUS_ADDRESS","XDG_RUNTIME_DIR","XDG_SESSION_TYPE"];
async fn desktop_environment(needs_root:bool)->Result<Vec<(String,String)>,&'static str>{
    if !Path::new("/usr/bin/zenity").is_file(){return Err("missing_zenity")}
    if needs_root&&!Path::new("/usr/bin/pkexec").is_file(){return Err("missing_pkexec")}
    let mut vars=std::collections::BTreeMap::new();
    for &key in DESKTOP_KEYS{if let Ok(v)=std::env::var(key){if !v.is_empty(){vars.insert(key.to_owned(),v);}}}
    // The user service can start before GNOME/KDE exports session variables.
    // Read the current user manager environment, never evaluate it as shell.
    if let Ok(Ok(out))=tokio::time::timeout(Duration::from_secs(3),Command::new("/usr/bin/systemctl").args(["--user","show-environment"]).kill_on_drop(true).output()).await{
        if out.status.success(){for line in String::from_utf8_lossy(&out.stdout).lines(){
            if let Some((key,value))=line.split_once('='){if DESKTOP_KEYS.contains(&key)&&!value.is_empty()&&!value.chars().any(char::is_control){vars.insert(key.to_owned(),value.to_owned());}}
        }}
    }
    if !vars.contains_key("DISPLAY")&&!vars.contains_key("WAYLAND_DISPLAY"){return Err("waiting_session")}
    Ok(vars.into_iter().collect())
}
fn ui_env(cmd:&mut Command,ui:&LocalUi){if let LocalUi::Desktop(env)=ui{cmd.envs(env.iter().map(|(k,v)|(k,v)));}}
fn apt_args(plan:&Plan,simulate:bool)->Vec<String>{
    let mut args=vec![
        "--no-remove","--no-install-recommends",
        "-o","APT::Get::AllowUnauthenticated=false",
        "-o","Acquire::AllowInsecureRepositories=false",
        "-o","Acquire::AllowDowngradeToInsecureRepositories=false",
        "-o","APT::Get::allow-Downgrades=false",
        "-o","APT::Get::allow-Change-Held-Packages=false",
    ].into_iter().map(str::to_owned).collect::<Vec<_>>();
    args.push(if simulate{"--simulate"}else{"--assume-yes"}.into());
    args.extend(["install".into(),"--".into()]);
    args.extend(plan.updates.iter().map(|u|format!("{}={}",u.name,u.target)));
    args
}
fn display_plan(plan:&Plan)->String{
    let mut text=format!("Одобрено обновлений: {}\n\n",plan.updates.len());
    for u in &plan.updates{text.push_str(&format!("[{}] {}: {} → {}\n",u.source.as_str(),u.name,if u.installed.is_empty(){"новый пакет (зависимость)"}else{&u.installed},u.target));}
    if patch::is_major_plan(plan){let u=&plan.updates[0];return format!("МАЖОРНОЕ обновление macOS: {} → {}\n\nТекущая версия не должна быть необходима для разработки или работы. Проверьте совместимость ПО, сохраните документы и резервную копию. Установка требует локальной системной авторизации; возможна перезагрузка. Подтвердите VPN или офисную сеть.",u.installed,u.target)}
    if patch::is_mau_plan(plan){
        let u=&plan.updates[0];let name=inventory::mau::app_name(&u.name).unwrap_or("Microsoft Office");
        return format!("Microsoft AutoUpdate: {name} · {} → {}\n\nСохраните работу и полностью закройте приложение. Не открывайте его до окончания проверки. Агент запросит только указанную версию, без принудительного закрытия, sudo, смены канала MAU и перезагрузки. Подтвердите подключение к VPN или офисной сети.",u.installed,u.target)
    }
    if patch::is_bundle_plan(plan){
        let u=&plan.updates[0];let name=u.name.rsplit_once('#').map(|(n,_)|n).unwrap_or("Приложение");
        return format!("Ручное обновление приложения: {name} · {} → {}\n\nИБ указала точную целевую версию. Проверьте предложение в штатном обновляющем модуле или на официальном сайте производителя. Используйте тот же канал и источник установки. Не устанавливайте другую версию; не отключайте защиту macOS. Агент не запускает приложение, не скачивает и не устанавливает пакеты. После обновления версия будет проверена по свежей инвентаризации в течение 24 часов.\nПодтвердите подключение к VPN или офисной сети.",u.installed,u.target)
    }
    if patch::is_store_plan(plan){
        let u=&plan.updates[0];let name=inventory::macos_apps::manual_app(&u.name).unwrap_or(&u.name);
        return format!("Ручное обновление App Store: {name} · {} → {}\n\nСохраните работу и закройте приложение. После согласия откроется штатный App Store. В разделе «Обновления» выберите только {name} версии {}. Не нажимайте «Обновить все». Если версия отличается, не устанавливайте её и сообщите ИБ. Агент не устанавливает приложения и не запрашивает пароль Apple ID. Целевая версия будет проверяться по инвентаризации в течение 24 часов.\nПодтвердите подключение к VPN или офисной сети.",u.installed,u.target,u.target)
    }
    if plan.updates.iter().all(|u|u.source.is_macos()){
        if plan.updates.iter().any(|u|u.source==PatchSource::Apple){text.push_str("\nПеред установкой будут повторно проверены точные версии Apple. Для macOS номер после @ — номер сборки. Обновление ОС может потребовать перезагрузку: агент не вызывает автоматический restart. Сохраните работу. Для установки может потребоваться пароль администратора и владельца тома.\n\nПодтвердите подключение к корпоративному VPN или офисной сети.");}
        if plan.updates.iter().any(|u|u.source==PatchSource::HomebrewFormula){text.push_str("\nHomebrew: проверяемые официальные Formula, без sudo, перед Apple. Проверьте точный план и, если появится, подтвердите штатный запрос Homebrew. Отмените при изменении версии, зависимостей или состава. Homebrew не гарантирует атомарную фиксацию версии; результат проверяется по установленным пакетам.");}
        if plan.updates.iter().any(|u|u.source==PatchSource::HomebrewCask){text.push_str("\nHomebrew Cask: только проверяемые app-only приложения. Закройте приложения и не открывайте их до завершения установки. Подтвердите загрузку и точный план отдельно; агент не завершает приложения принудительно и не вызывает sudo. Если Homebrew запросит sudo или предложит другие изменения, отмените операцию.");}
        return text
    }
    text.push_str("\nAPT, DNF, Zypper и Flatpak при необходимости установят или обновят обязательные зависимости; точный список и результат будут переданы в ИБ. Если обнаружатся несовпадения плана, установка не начнётся. Удаление пакетов и принудительный переход на старые версии запрещены.\n\nСохраните работу. После установки может потребоваться перезагрузка.\n\nПодтвердите, что подключены к корпоративному VPN или офисной сети. Для установки может потребоваться пароль администратора.");
    text
}
fn manual_notice_text(apps:&[patch::ManualAppNotice],compact:bool,pending:bool)->String{
    if apps.is_empty(){return if pending{"\n\nСведения об уязвимостях сторонних приложений ещё рассчитываются.".into()}else{String::new()}}
    let mut text=String::from("\n\nДополнительно обновите вручную следующие приложения через их штатный механизм или официальный источник. Указаны CVE, сопоставленные с установленной версией; не все совпадения подтверждены производителем. Центр их не устанавливает.\n");
    let limit=if compact{apps.len().min(5)}else{apps.len()};
    for a in &apps[..limit]{
        if !valid_text(&a.name,240)||!valid_text(&a.version,200){continue}
        let ids=a.cves.iter().filter(|v|v.starts_with("CVE-")&&v.len()<=32&&v.bytes().all(|c|c.is_ascii_uppercase()||c.is_ascii_digit()||c==b'-')).collect::<Vec<_>>();
        let count=if compact{ids.len().min(4)}else{ids.len()};
        let display=ids[..count].iter().map(|v|v.as_str()).collect::<Vec<_>>().join(", ");
        text.push_str(&format!("• {} {} — {}{}\n",a.name,a.version,display,if count<ids.len(){format!(" (+{})",ids.len()-count)}else{String::new()}));
    }
    if limit<apps.len(){text.push_str(&format!("Ещё приложений: {}. Полный список в Терминале.\n",apps.len()-limit));}
    if pending{text.push_str("Оценка части данных ещё выполняется.\n");}
    text
}
async fn prompt(plan:&Plan,ui:&LocalUi,notices:&[patch::ManualAppNotice],pending:bool)->Result<Option<&'static str>,Error>{
    let text=format!("{}{}",display_plan(plan),manual_notice_text(notices,false,pending));
    match ui{
        LocalUi::Terminal=>{
            println!("{text}");print!("{}",if patch::is_bundle_plan(plan){"Подключены к VPN/офисной сети и принимаете поручение на ручное обновление? [да/нет]: "}else if patch::is_store_plan(plan){"Подключены к VPN/офисной сети и согласны открыть App Store для ручного обновления? [да/нет]: "}else{"Подключены к VPN/офисной сети и согласны установить указанные пакеты? [да/нет]: "});io::stdout().flush()?;
            let mut answer=String::new();io::stdin().read_line(&mut answer)?;
            Ok(if matches!(answer.trim(),"да"|"Да"|"y"|"Y"|"yes"){None}else{Some("deferred")})
        }
        LocalUi::Desktop(_)=>{
            // A scrollable, plain-text plan and an explicit checkbox avoid
            // truncating a large set of packages on smaller screens.
            let mut file=tempfile::NamedTempFile::new()?;
            file.write_all(text.as_bytes())?;file.as_file().sync_all()?;
            let mut cmd=Command::new("/usr/bin/zenity");ui_env(&mut cmd,ui);
            let out=cmd.args(["--text-info","--title=ISEC · Обновления безопасности","--width=760","--height=580","--timeout=120","--checkbox=Я подключён к корпоративному VPN или офисной сети и согласен на установку","--ok-label=Установить","--cancel-label=Напомнить через 4 часа","--filename"]).arg(file.path()).stdin(Stdio::null()).kill_on_drop(true).output().await?;
            match out.status.code(){
                Some(0)=>Ok(None),Some(5)=>Ok(Some("ignored")),
                Some(1) if !String::from_utf8_lossy(&out.stderr).to_lowercase().contains("cannot open display")=>Ok(Some("deferred")),
                _=>Err("desktop dialog unavailable".into())
            }
        }
    }
}
async fn inform(ui:&LocalUi,text:&str){
    println!("{text}");
    if matches!(ui,LocalUi::Desktop(_)){
        let mut cmd=Command::new("/usr/bin/zenity");ui_env(&mut cmd,ui);
        let _=cmd.args(["--info","--title=ISEC · Результат обновления","--no-markup","--width=560","--timeout=45","--text",text]).stdin(Stdio::null()).kill_on_drop(true).output().await;
    }
}
fn diagnostic(text:&str,max:usize)->String{
    let mut result=String::new();
    for c in text.chars(){let c=if c.is_control(){' '}else{c};if result.len()+c.len_utf8()>max{break}result.push(c);}
    result.trim().to_owned()
}
async fn simulate(plan:&Plan)->Result<Plan,Error>{
    if !patch::valid_plan(plan)||plan.updates.iter().any(|u|u.source!=PatchSource::Apt){return Err("invalid approved APT plan".into())}
    let out=tokio::time::timeout(Duration::from_secs(120),Command::new("/usr/bin/apt-get").args(apt_args(plan,true)).env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("LANG","C").stdin(Stdio::null()).kill_on_drop(true).output()).await.map_err(|_|"APT simulation timed out")??;
    if !out.status.success(){
        let stderr=String::from_utf8_lossy(&out.stderr);
        let stdout=String::from_utf8_lossy(&out.stdout);
        let reason=stderr.lines().filter(|l|l.starts_with("E:")||l.starts_with("Error:")).chain(stdout.lines().filter(|l|l.contains("Depends:")||l.contains("but it is not going to be installed")||l.contains("Conflicts:"))).collect::<Vec<_>>().join("; ");
        let details=if reason.is_empty(){diagnostic(&stderr,350)}else{diagnostic(&reason,350)};
        return Err(format!("APT simulation exit {}: {}",out.status.code().unwrap_or(-1),details).into())
    }
    if out.stdout.len()>16*1024*1024{return Err("APT simulation output exceeded limit".into())}
    patch::resolve_simulation(plan,&String::from_utf8_lossy(&out.stdout)).map_err(|e|format!("APT: {e}").into())
}
fn snap_args(u:&Update)->Option<Vec<String>>{
    if u.source!=PatchSource::Snap||!patch::valid_update(u){return None}
    Some(vec!["refresh".into(),format!("--revision={}",patch::snap_revision(&u.target)?),u.name.clone()])
}
async fn snap_inventory()->Inventory{
    let mut i=inventory::identity().await;
    inventory::collect_snap(&mut i).await;
    i
}
async fn preflight(plan:&Plan,resolve_rpm:bool,ui:Option<&LocalUi>)->Result<Plan,Error>{
    if !patch::valid_plan(plan)||patch::is_handoff_plan(plan)||patch::is_mau_plan(plan){return Err("invalid approved native plan".into())}
    if plan.updates.iter().all(|u|u.source.is_macos()){
        let apple=patch::only_source(plan,PatchSource::Apple);
        let brew=patch::only_source(plan,PatchSource::HomebrewFormula);
        if !apple.updates.is_empty(){super::macos_native::preflight(&apple).await?;}
        if !brew.updates.is_empty(){super::homebrew_native::preflight(&brew).await?;}
        let casks=patch::only_source(plan,PatchSource::HomebrewCask);
        if !casks.updates.is_empty(){super::homebrew_cask_native::preflight(&casks).await?;}
        return Ok(plan.clone())
    }
    let apt=patch::only_source(plan,PatchSource::Apt);
    let mut resolved=if apt.updates.is_empty(){Plan{updates:vec![]}}else{simulate(&apt).await?};
    let snap=patch::only_source(plan,PatchSource::Snap);
    if !snap.updates.is_empty()&&!patch::matches_inventory(&snap,&snap_inventory().await){
        return Err("Snap installed or offered revisions changed; re-scan and approve again".into())
    }
    resolved.updates.extend(snap.updates);
    let rpm=patch::only_source(plan,PatchSource::Rpm);
    if !rpm.updates.is_empty(){
        let mut i=inventory::identity().await;inventory::collect_rpm(&mut i).await;
        if !patch::matches_inventory(&rpm,&i){return Err("RPM installed or offered versions changed; re-scan and approve again".into())}
        let rpm=if resolve_rpm{
            if inventory::zypper_distro(i.distro_id.as_deref()){
                let ui=ui.ok_or("Zypper must be resolved using the local administrator diagnostic")?;
                preview_zypper_elevated(&rpm,ui).await?
            }else{super::rpm_native::resolve(&rpm).await?}
        }else{rpm};
        if !patch::matches_installed(&rpm,&i){return Err("RPM dependency inventory differs from the resolved transaction".into())}
        resolved.updates.extend(rpm.updates);
    }
    for source in [PatchSource::FlatpakSystem,PatchSource::FlatpakUser]{
        let selected=patch::only_source(plan,source);
        if !selected.updates.is_empty(){
            let expanded=super::flatpak_native::resolve(&selected).await?;
            resolved.updates.extend(expanded.updates);
        }
    }
    if !patch::valid_plan(&resolved){return Err("resolved native plan is oversized or invalid".into())}
    Ok(resolved)
}
async fn apply_snap(u:&Update)->Result<(),Error>{
    let i=snap_inventory().await;
    if patch::source_verified(&i,PatchSource::Snap)&&i.packages.iter().any(|p|p.source=="snap"&&p.name==u.name&&p.version==u.target){
        println!("{}: approved revision already installed",u.name);return Ok(())
    }
    if !patch::matches_inventory(&Plan{updates:vec![u.clone()]},&i){return Err("Snap revision or candidate changed; refresh not started".into())}
    let args=snap_args(u).ok_or("invalid Snap refresh arguments")?;
    let status=Command::new("/usr/bin/snap").args(args)
        .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root")
        .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
    if !status.success(){return Err(format!("Snap refresh returned {}",status.code().unwrap_or(-1)).into())}
    Ok(())
}
const INSTALLED_AGENT:&str="/usr/local/bin/isec-agent";
async fn install(original:&Plan,plan:&Plan,ui:&LocalUi)->Result<(i32,String),Error>{
    if patch::is_handoff_plan(original)||patch::is_handoff_plan(plan)||patch::is_mau_plan(original)||patch::is_mau_plan(plan){return Err("Separate App Store/Office plan must not enter the generic native installer".into())}
    if plan.updates.iter().all(|u|u.source.is_macos()){
        if !patch::same_plan(original,plan)||!matches!(ui,LocalUi::Terminal){return Err("macOS installation requires the exact consented terminal plan".into())}
        let brew=patch::only_source(plan,PatchSource::HomebrewFormula);
        if !brew.updates.is_empty(){let result=super::homebrew_native::apply(&brew).await?;if result.0!=0{return Ok(result)}}
        let casks=patch::only_source(plan,PatchSource::HomebrewCask);
        if !casks.updates.is_empty(){let result=super::homebrew_cask_native::apply(&casks).await?;if result.0!=0{return Ok(result)}}
        let apple=patch::only_source(plan,PatchSource::Apple);
        if !apple.updates.is_empty(){return super::macos_native::elevate(&apple).await}
        return Ok((0,String::new()))
    }
    // Execute system and user transactions in their correct security contexts.
    // Preserve a partial result by collecting inventory after the attempt.
    let system=Plan{updates:plan.updates.iter().filter(|u|!u.source.is_flatpak()||u.source==PatchSource::FlatpakSystem).cloned().collect()};
    let system_original=Plan{updates:original.updates.iter().filter(|u|u.source!=PatchSource::FlatpakUser).cloned().collect()};
    let user=patch::only_source(plan,PatchSource::FlatpakUser);
    if !system.updates.is_empty(){
        let (code,reason)=install_elevated(&system_original,&system,ui).await?;
        // A cancelled authentication or failed system transaction terminates
        // this attempt rather than silently proceeding with another scope.
        if code!=0||user.updates.is_empty(){return Ok((code,reason))}
    }
    if !user.updates.is_empty(){
        let user_original=patch::only_source(original,PatchSource::FlatpakUser);
        if let Err(e)=super::flatpak_native::apply(&user_original,&user).await{return Ok((1,e.to_string()))}
    }
    Ok((0,String::new()))
}
fn elevated_command(ui:&LocalUi)->Result<Command,Error>{
    let binary=match ui{LocalUi::Terminal=>"/usr/bin/sudo",LocalUi::Desktop(_)=>"/usr/bin/pkexec"};
    if !Path::new(binary).is_file(){return Err("system elevation tool unavailable".into())}
    // Execute only the root-owned, installed native helper, never an arbitrary
    // service/user-controlled executable or shell command.
    let path=Path::new(INSTALLED_AGENT);
    for p in path.ancestors(){
        let meta=std::fs::symlink_metadata(p)?;
        if meta.uid()!=0||meta.mode()&0o022!=0||(if p==path{!meta.is_file()}else{!meta.is_dir()}){
            return Err("installed native helper is not root-owned and protected".into())
        }
    }
    let mut cmd=Command::new(binary);ui_env(&mut cmd,ui);
    cmd.arg(INSTALLED_AGENT);Ok(cmd)
}
async fn preview_zypper_elevated(original:&Plan,ui:&LocalUi)->Result<Plan,Error>{
    use tokio::io::AsyncWriteExt;
    let raw=serde_json::to_vec(original)?;
    if raw.len()>patch::MAX_PLAN_JSON{return Err("Zypper plan too large".into())}
    let mut cmd=elevated_command(ui)?;
    cmd.args(["plan-native-zypper","--stdin-plan"]).stdin(Stdio::piped()).stdout(Stdio::piped())
        .stderr(if matches!(ui,LocalUi::Terminal){Stdio::inherit()}else{Stdio::piped()}).kill_on_drop(true);
    let mut child=cmd.spawn()?;
    let mut input=child.stdin.take().ok_or("Zypper plan input unavailable")?;
    let (sent,out)=tokio::join!(async move{let result=input.write_all(&raw).await;drop(input);result},child.wait_with_output());
    let out=out?;
    if !out.status.success(){return Err(format!("Zypper preview/elevation failed: {}",diagnostic(&String::from_utf8_lossy(&out.stderr),250)).into())}
    sent?;
    if out.stdout.len()>patch::MAX_PLAN_JSON{return Err("Zypper preview too large".into())}
    let p:Plan=serde_json::from_slice(&out.stdout)?;
    if !patch::same_plan(original,&p)&&!patch::extends_plan(original,&p){return Err("Zypper preview failed exact plan validation".into())}
    Ok(p)
}
async fn install_elevated(original:&Plan,plan:&Plan,ui:&LocalUi)->Result<(i32,String),Error>{
    let mut cmd=elevated_command(ui)?;
    cmd.arg("apply-native-apt");
    let raw=if plan.updates.iter().any(|u|u.source==PatchSource::Rpm||u.source.is_flatpak()){
        cmd.arg("--stdin-resolved-plan");serde_json::to_vec(&json!({"original":original,"effective":plan}))?
    }else{cmd.arg("--stdin-plan");serde_json::to_vec(plan)?};if raw.len()>patch::MAX_PLAN_JSON{return Err("update plan too large".into())}
    let dnf5=Path::new("/usr/bin/dnf5").is_file()&&plan.updates.iter().any(|u|u.source==PatchSource::Rpm);
    cmd.stdin(Stdio::piped()).stdout(Stdio::inherit()).stderr(if matches!(ui,LocalUi::Terminal)&&!dnf5{Stdio::inherit()}else{Stdio::piped()});
    use tokio::io::AsyncWriteExt;
    let mut child=cmd.kill_on_drop(true).spawn()?;let mut stdin=child.stdin.take().ok_or("plan input unavailable")?;
    let (sent,out)=tokio::join!(async move{let result=stdin.write_all(&raw).await;drop(stdin);result},child.wait_with_output());
    let out=out?;if out.status.success(){sent?;}
    let stderr=String::from_utf8_lossy(&out.stderr);
    // Keep the safe DNF5 stage/error even when sudo/pkexec emitted a warning.
    let reason=if dnf5{
        let detail=stderr.lines().rev().find_map(|line|line.strip_prefix("Error: \"DNF5 ").and_then(|s|s.strip_suffix('"')))
            .map(|s|format!("DNF5 {s}"));
        // Rust main's error rendering depends on the boxed error type. Avoid
        // forwarding arbitrary helper output if the structured DNF5 error
        // is not available (authentication failures or other native tools).
        detail.or_else(||stderr.lines().any(|l|l=="Error: \"RPM versions changed after consent; no installation started\"").then(||"RPM versions changed after consent; no installation started".into()))
            .map_or_else(||"Check local agent / native updater logs".into(),|s|diagnostic(&s,350))
    }else{diagnostic(&stderr,350)};
    Ok((out.status.code().unwrap_or(-1),reason))

}
/// Short-lived root entry point. No enrollment credentials, remote API,
/// arbitrary commands or shell. Re-simulate after authentication.
#[derive(serde::Deserialize)]#[serde(deny_unknown_fields)]struct ResolvedRequest{original:Plan,effective:Plan}
fn read_plan_input()->Result<Vec<u8>,Error>{
    use std::io::Read;let mut raw=Vec::new();io::stdin().lock().take((patch::MAX_PLAN_JSON+1) as u64).read_to_end(&mut raw)?;
    if raw.len()>patch::MAX_PLAN_JSON{return Err("invalid plan size".into())}Ok(raw)
}
/// Read-only local diagnostic. Same unprivileged resolver used by consent flow.
pub(super) async fn plan_rpm(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    if !cfg!(target_os="linux")||args.next().as_deref()!=Some("--stdin-plan")||args.next().is_some(){return Err("plan-native-rpm --stdin-plan (Linux only)".into())}
    let original:Plan=serde_json::from_slice(&read_plan_input()?)?;
    if original.updates.iter().any(|u|u.source!=PatchSource::Rpm||u.installed.is_empty()){return Err("RPM-only diagnostic".into())}
    let resolved=preflight(&original,true,None).await?;
    if resolved.updates.iter().any(|u|u.source!=PatchSource::Rpm){return Err("RPM-only diagnostic".into())}
    println!("{}",serde_json::to_string(&resolved)?);Ok(())
}
pub(super) async fn plan_zypper(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    if !cfg!(target_os="linux")||args.next().as_deref()!=Some("--stdin-plan")||args.next().is_some(){return Err("plan-native-zypper --stdin-plan (Linux only; root diagnostic)".into())}
    let original:Plan=serde_json::from_slice(&read_plan_input()?)?;
    let p=super::zypper_native::preview(&original).await?;
    eprintln!("Zypper dry-run only: RPMs were not downloaded, file conflicts may not have been checked, no installation executed.");
    println!("{}",serde_json::to_string(&p)?);Ok(())
}
pub(super) async fn plan_flatpak(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    if !cfg!(target_os="linux")||args.next().as_deref()!=Some("--stdin-plan")||args.next().is_some(){return Err("plan-native-flatpak --stdin-plan (Linux only)".into())}
    let original:Plan=serde_json::from_slice(&read_plan_input()?)?;
    let p=super::flatpak_native::resolve(&original).await?;
    println!("{}",serde_json::to_string(&p)?);Ok(())
}
pub(super) async fn apply_native(mut args:impl Iterator<Item=String>)->Result<(),Error>{
    if !cfg!(target_os="linux"){return Err("Linux only".into())}
    let id=Command::new("/usr/bin/id").arg("-u").output().await?;
    if !id.status.success()||String::from_utf8_lossy(&id.stdout).trim()!="0"{return Err("native helper requires system elevation".into())}
    let input=args.next().ok_or("missing plan")?;
    if args.next().is_some(){return Err("invalid plan arguments".into())}
    let is_resolved=input=="--stdin-resolved-plan";
    let raw=if is_resolved||input=="--stdin-plan"{read_plan_input()?}else{input.into_bytes()};
    if raw.len()>patch::MAX_PLAN_JSON{return Err("invalid plan size".into())}
    let (original,plan)=if is_resolved{let r:ResolvedRequest=serde_json::from_slice(&raw)?;(r.original,r.effective)}else{let p:Plan=serde_json::from_slice(&raw)?;(p.clone(),p)};
    if !patch::same_plan(&original,&plan)&&!patch::extends_plan(&original,&plan){return Err("invalid consented dependency plan".into())}
    let i=inventory::identity().await;
    if !patch::valid_plan(&plan)||plan.updates.iter().any(|u|match u.source{
        PatchSource::Apt|PatchSource::Snap=>!patch::apt_distro(i.distro_id.as_deref()),
        PatchSource::Rpm=>!patch::rpm_distro(i.distro_id.as_deref())&&!(is_resolved&&inventory::zypper_distro(i.distro_id.as_deref())),
        PatchSource::FlatpakSystem=>false,
        PatchSource::FlatpakUser|PatchSource::Apple|PatchSource::HomebrewFormula|PatchSource::HomebrewCask|PatchSource::AppStoreManual|PatchSource::MicrosoftOffice|PatchSource::MacosBundleManual=>true
    }){return Err("invalid plan or unsupported distribution".into())}
    // Keep Flatpak separate from native OS package manager transactions.
    let flatpak=patch::only_source(&plan,PatchSource::FlatpakSystem);
    let flatpak_original=patch::only_source(&original,PatchSource::FlatpakSystem);
    let plan=Plan{updates:plan.updates.into_iter().filter(|u|!u.source.is_flatpak()).collect()};
    let original=Plan{updates:original.updates.into_iter().filter(|u|!u.source.is_flatpak()).collect()};
    if !flatpak.updates.is_empty(){
        // Resolve/compare once more immediately before installing Flatpak.
        super::flatpak_native::apply(&flatpak_original,&flatpak).await?;
    }
    if plan.updates.is_empty(){return Ok(())}
    let rpm=patch::only_source(&plan,PatchSource::Rpm);
    let rpm_original=patch::only_source(&original,PatchSource::Rpm);
    if !rpm.updates.is_empty(){
        if plan.updates.len()!=rpm.updates.len()||rpm_original.updates.is_empty(){return Err("invalid mixed RPM plan".into())}
        let mut i=inventory::identity().await;inventory::collect_rpm(&mut i).await;
        if !patch::matches_inventory(&rpm_original,&i)||!patch::matches_installed(&rpm,&i){return Err("RPM versions changed after consent; no installation started".into())}
        if inventory::zypper_distro(i.distro_id.as_deref()){
            return super::zypper_native::apply(&rpm_original,&rpm).await
        }
        return super::rpm_native::apply(&rpm_original,&rpm).await
    }
    let resolved=preflight(&plan,false,None).await?;
    if !patch::same_plan(&resolved,&plan){return Err("APT dependency transaction changed after consent; no installation started".into())}
    let apt=patch::only_source(&plan,PatchSource::Apt);
    let mut failed=false;
    if !apt.updates.is_empty(){
        let status=Command::new("/usr/bin/apt-get").args(apt_args(&apt,false))
            .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root")
            .env("DEBIAN_FRONTEND","noninteractive").stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
        if !status.success(){eprintln!("APT installation failed: {}",status.code().unwrap_or(-1));failed=true;}
    }
    // Snapd resolves its own signed base/content dependencies; request only
    // the named revisions, never a global refresh or channel switch.
    for u in plan.updates.iter().filter(|u|u.source==PatchSource::Snap){
        if let Err(e)=apply_snap(u).await{eprintln!("Snap {}: {e}",u.name);failed=true}
    }
    if failed{std::process::exit(1)}
    Ok(())
}
impl Agent{
    pub(super) async fn patch_pending(&self)->Result<Option<Assignment>,Error>{
        self.call::<Option<Assignment>,Value>(Method::GET,"/patches/pending",None).await
    }
    async fn patch_delivery(&self,id:&str,state:&str)->Result<(),Error>{
        let _:Value=self.call(Method::POST,&format!("/patches/{id}/delivery"),Some(&json!({"state":state}))).await?;Ok(())
    }
    async fn patch_report(&self,id:&str,report:&Report)->Result<String,Error>{
        let mut last=None;
        for delay in [0,2,5,10,30]{
            if delay>0{sleep(Duration::from_secs(delay)).await}
            match self.call::<Value,Report>(Method::POST,&format!("/patches/{id}/report"),Some(report)).await{
                Ok(v)=>return Ok(v["status"].as_str().unwrap_or("unknown").to_owned()),Err(e)=>last=Some(e)
            }
        }
        Err(last.unwrap_or_else(||"patch report delivery failed".into()))
    }
    async fn local_store_handoff(&self,lease:&Claim)->Result<(),Error>{
        let mut before=None;
        let prepared:Result<(),Error>=async{
            if !cfg!(target_os="macos")||(!patch::is_bundle_plan(&lease.plan)&&!self.config.macos_app_store_catalog)||!super::macos_native::active_session().await||!io::stdin().is_terminal()||!io::stdout().is_terminal(){
                return Err("App Store handoff requires an active local macOS Terminal and enabled catalogue".into())
            }
            before=Some(tokio::time::timeout(Duration::from_secs(600),self.collect_snapshot(self.config.macos_app_store_catalog)).await?);
            let snapshot=before.as_ref().ok_or("inventory unavailable")?;
            if !patch::matches_inventory(&lease.plan,snapshot){return Err("App Store identity, installed version or exact offer changed; scan and approve again".into())}
            self.post_snapshot(snapshot,false).await?;
            if patch::is_store_plan(&lease.plan){super::macos_native::open_app_store().await?;}else if let Some(app)=snapshot.mac_apps.iter().find(|a|inventory::macos_apps::bundle_handoff_key(a).as_deref()==Some(lease.plan.updates[0].name.as_str())){println!("Приложение: {} · {:?} · {} · Bundle ID: {}",app.name,app.scope,app.relative_path,app.bundle_id.as_deref().unwrap_or("не определён"));}
            Ok(())
        }.await;
        if let Err(e)=prepared{
            let report=Report{nonce:lease.nonce.clone(),exit_code:None,message:diagnostic(&format!("App Store handoff not completed: {e}"),480),reboot_required:None,inventory_verified:before.as_ref().is_some_and(|i|patch::plan_verified(&lease.plan,i)),packages:patch::results(&lease.plan,before.as_ref())};
            self.patch_report(&lease.id,&report).await?;
            println!("App Store: требуется проверка. {}",report.message);return Ok(())
        }
        // Opening a system application is not installation. Only a subsequent
        // independently submitted inventory can close the monitoring window.
        let mut last=None;
        for delay in [0,2,5,10]{
            if delay>0{sleep(Duration::from_secs(delay)).await}
            match self.call::<Value,_>(Method::POST,&format!("/patches/{}/store-opened",lease.id),Some(&json!({"nonce":lease.nonce}))).await{
                Ok(_)=>{if patch::is_bundle_plan(&lease.plan){println!("Поручение принято. Выполните только одобренное обновление штатным способом вручную. Агент проверит точную версию по новой инвентаризации в течение 24 часов.")}else{println!("App Store открыт. Выполните только одобренное обновление вручную. Целевая версия будет проверена новой инвентаризацией; окно проверки — 24 часа.")}return Ok(())},Err(e)=>last=Some(e)
            }
        }
        // Do not repeat open or send a contradictory report if the acknowledgement was lost.
        Err(last.unwrap_or_else(||"App Store handoff acknowledgement unavailable".into()))
    }
    async fn local_mau_install(&self,lease:&Claim)->Result<(),Error>{
        let plan=&lease.plan;
        let before=tokio::time::timeout(Duration::from_secs(600),self.collect_snapshot(self.config.macos_app_store_catalog)).await.ok();
        let prepared:Result<(),Error>=async{
            if !cfg!(target_os="macos")||!super::macos_native::active_session().await||!io::stdin().is_terminal()||!io::stdout().is_terminal(){
                return Err("Office update requires the active employee Terminal".into())
            }
            let i=before.as_ref().ok_or("fresh inventory unavailable")?;
            if !patch::matches_inventory(plan,i){return Err("Office installed build, registration or offered build changed; re-scan and approve again".into())}
            self.post_snapshot(i,false).await?;
            Ok(())
        }.await;
        let result=match prepared{
            Ok(())=>inventory::mau::apply(plan).await,
            Err(e)=>Err(e.to_string()),
        };
        let (started,mut exit_code,mut message)=match result{
            Ok((code,reason))=>(true,code,reason),
            Err(reason)=>(false,Some(1),format!("MAU not started: {reason}")),
        };
        let after=if started{tokio::time::timeout(Duration::from_secs(600),self.collect_snapshot(self.config.macos_app_store_catalog)).await.ok()}else{before.clone()};
        let mut verified=false;
        if let Some(i)=&after{
            verified=patch::plan_verified(plan,i);
            if let Err(e)=self.post_snapshot(i,false).await{
                eprintln!("Office post-install inventory delivery failed: {e}");verified=false;
            }
        }
        if started&&!before.as_ref().zip(after.as_ref()).is_some_and(|(b,a)|inventory::mau::other_apps_unchanged(b,a,&plan.updates[0].name)){
            exit_code=None;
            message="MAU review required: other pilot Office bundle state changed or could not be verified".into();
        }
        let packages=patch::results(plan,after.as_ref());
        let r=Report{nonce:lease.nonce.clone(),exit_code,message:diagnostic(&message,480),reboot_required:None,inventory_verified:verified,packages};
        let state=self.patch_report(&lease.id,&r).await?;
        for p in &r.packages{
            println!("Microsoft AutoUpdate · {}: {} → {} · факт: {}",inventory::mau::app_name(&p.name).map(str::to_owned).unwrap_or_else(||p.name.clone()),p.before,p.target,p.after.as_deref().unwrap_or("не подтверждён"));
        }
        let text=if state=="succeeded"{"Точная сборка Office подтверждена новой инвентаризацией."}else if !started{"Обновление не началось. Закройте приложение или проверьте каталог и повторите одобрение."}else{"Результат MAU требует ручной проверки. Не повторяйте установку до подтверждения состояния штатного обновляющего модуля."};
        println!("{text}");println!("{}",r.message);inform(&LocalUi::Terminal,text).await;Ok(())
    }
    pub(super) async fn local_patch(&self,manual:bool,config:&Path)->Result<(),Error>{
        if !cfg!(any(target_os="linux",target_os="macos")){return Err("unsupported platform".into())}
        let Some(assignment)=self.patch_pending().await?else{if manual{println!("Одобренных обновлений нет.");}return Ok(())};
        if !manual&&assignment.next_reminder>now(){return Ok(())}
        Uuid::parse_str(&assignment.id)?;
        if !patch::valid_plan(&assignment.plan)||cfg!(target_os="macos")!=assignment.plan.updates.iter().all(|u|u.source.is_macos()){return Err("invalid assignment for local platform".into())}
        if patch::is_major_plan(&assignment.plan)&&!self.local_major_allowed(&assignment.plan).await{
            println!("Мажорное обновление macOS заблокировано локальным ответом. Отправляется актуальный снимок.");
            self.send_inventory(false).await?;return Ok(())
        }
        println!("Задание {} получено: {} пакетов",assignment.id,assignment.plan.updates.len());
        // LaunchAgent never performs privileged work or claims a lease.
        // A notification opens a real Terminal where the employee sees the
        // latest exact plan and explicitly confirms the network and consent.
        if cfg!(target_os="macos")&&!manual{
            if !super::macos_native::active_session().await{
                self.patch_delivery(&assignment.id,"waiting_session").await?;return Ok(())
            }
            self.patch_delivery(&assignment.id,"presenting").await?;
            let msg=format!("{}{}\n\n{}",display_plan(&assignment.plan),manual_notice_text(&assignment.manual_apps,true,assignment.manual_apps_pending),if patch::is_handoff_plan(&assignment.plan){"Откройте Терминал для локального согласия."}else{"Откройте Терминал для подтверждения и системной авторизации."});
            match super::macos_native::notify(&msg).await{
                Ok("open")=>{
                    self.patch_delivery(&assignment.id,"waiting_terminal").await?;
                    super::macos_native::open_terminal(config).await?;
                },
                Ok(choice)=>{let _:Value=self.call(Method::POST,&format!("/patches/{}/defer",assignment.id),Some(&json!({"choice":choice}))).await?;},
                Err(e)=>{let _=self.patch_delivery(&assignment.id,"dialog_error").await;return Err(e)}
            }
            return Ok(())
        }
        let ui=if manual{
            if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("interactive terminal required".into())}
            LocalUi::Terminal
        }else{
            match desktop_environment(assignment.plan.updates.iter().any(|u|u.source!=PatchSource::FlatpakUser)).await{
                Ok(env)=>LocalUi::Desktop(env),
                Err(reason)=>{self.patch_delivery(&assignment.id,reason).await?;println!("Ожидается возможность показать уведомление: {reason}");return Ok(())}
            }
        };
        self.patch_delivery(&assignment.id,"presenting").await?;
        let choice=match prompt(&assignment.plan,&ui,&assignment.manual_apps,assignment.manual_apps_pending).await{
            Ok(v)=>v,Err(e)=>{let _=self.patch_delivery(&assignment.id,"dialog_error").await;return Err(e)}
        };
        if let Some(choice)=choice{
            if assignment.next_reminder<=now(){
                let _:Value=self.call(Method::POST,&format!("/patches/{}/defer",assignment.id),Some(&json!({"choice":choice}))).await?;
            }
            println!("Установка отложена. Повторное уведомление через 4 часа.");
            return Ok(())
        }
        // Prevent an older periodic inventory from overwriting the verified
        // post-install snapshot. Displaying the consent prompt never waits on it.
        self.patch_delivery(&assignment.id,"consent_waiting_scan").await?;
        let _guard=self.inventory_gate.lock().await;
        let _process=self.process_inventory_lock().await?;
        // Consent is explicit, never inferred from a timer or remote payload.
        let lease:Claim=self.call(Method::POST,&format!("/patches/{}/claim",assignment.id),Some(&json!({"consent":true,"network_confirmed":true,"plan":assignment.plan}))).await?;
        if lease.id!=assignment.id||lease.plan!=assignment.plan||!valid_text(&lease.nonce,128){return Err("invalid patch lease".into())}
        if patch::is_mau_plan(&lease.plan){return self.local_mau_install(&lease).await}
        if patch::is_handoff_plan(&lease.plan){return self.local_store_handoff(&lease).await}
        let dnf5=Path::new("/usr/bin/dnf5").is_file()&&lease.plan.updates.iter().any(|u|u.source==PatchSource::Rpm);
        let mut preparing=if dnf5{
            println!("DNF5: проверка актуальности пакетов, расчёт зависимостей и загрузка…");
            if matches!(&ui,LocalUi::Desktop(_)){
                let mut cmd=Command::new("/usr/bin/zenity");ui_env(&mut cmd,&ui);
                cmd.args(["--progress","--pulsate","--auto-close","--no-cancel","--title=ISEC · Подготовка RPM","--text=Проверка версий, расчёт зависимостей и загрузка пакетов. Установка ещё не началась."]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().ok()
            }else{None}
        }else{None};
        let before=tokio::time::timeout(Duration::from_secs(600),self.collect_snapshot(self.config.macos_app_store_catalog)).await.ok();
        let preflight=if before.as_ref().is_some_and(|i|patch::matches_installed(&lease.plan,i)&&(!patch::is_major_plan(&lease.plan)||patch::matches_inventory(&lease.plan,i))){
            preflight(&lease.plan,true,Some(&ui)).await
        }else{Err("installed package state changed or inventory unavailable; re-scan and approve again".into())};
        if let Some(child)=preparing.as_mut(){drop(child.stdin.take());let _=child.kill().await;}
        let zypper=before.as_ref().is_some_and(|i|inventory::zypper_distro(i.distro_id.as_deref()))&&lease.plan.updates.iter().any(|u|u.source==PatchSource::Rpm);
        let mut effective=lease.plan.clone();
        let preflight=match preflight{
            Ok(resolved) if patch::extends_plan(&lease.plan,&resolved)=>{
                let extra=resolved.updates.len()-lease.plan.updates.len();
                // Employee consent explicitly includes required dependencies.
                // Persist the exact transaction for audit before elevation.
                let result:Result<(),Error>=async {
                    // Zypper needs elevation for dry-run. If it expands the
                    // transaction, the employee must see and accept the exact
                    // expanded list before it is recorded or applied.
                    if zypper{
                        println!("Zypper: подтверждение полного списка обязательных зависимостей.");
                        if prompt(&resolved,&ui,&[],false).await?.is_some(){return Err("Employee declined the expanded Zypper transaction".into())}
                    }
                    let snapshot=before.as_ref().ok_or("inventory unavailable")?;
                    let _:Value=self.call(Method::POST,"/inventory",Some(snapshot)).await?;
                    let _:Value=self.call(Method::POST,&format!("/patches/{}/resolve",lease.id),Some(&json!({"nonce":lease.nonce,"plan":resolved}))).await?;
                    Ok(())
                }.await;
                match result{
                    Ok(())=>{effective=resolved;println!("Дополнительных обязательных пакетов: {extra}");Ok(())},
                    Err(e)=>Err(format!("Could not record required dependencies: {e}").into())
                }
            },
            Ok(resolved) if patch::same_plan(&resolved,&lease.plan)=>Ok(()),
            Ok(_)=>Err("Package manager resolved unexpected transaction".into()),
            Err(e)=>Err(e)
        };
        let (exit_code,message)=match preflight{
            Err(e)=>(None,format!("Installation not started: {e}")),
            Ok(())=>{
                println!("Начинается установка одобренных обновлений…");
                // A desktop progress indication, without exposing raw apt output.
                let mut progress=if matches!(&ui,LocalUi::Desktop(_)){
                    let mut cmd=Command::new("/usr/bin/zenity");ui_env(&mut cmd,&ui);
                    cmd.args(["--progress","--pulsate","--auto-close","--no-cancel","--title=ISEC · Установка","--text=Установка одобренных обновлений. Дождитесь завершения."]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().ok()
                }else{None};
                let result=install(&lease.plan,&effective,&ui).await;
                if let Some(child)=progress.as_mut(){drop(child.stdin.take());let _=child.kill().await;}
                match result{
                    Ok((0,_))=>(Some(0),"Native updater finished; package versions verified separately".into()),
                    Ok((code,reason))=>(Some(code),format!("Native updater or authentication returned exit code {code}: {reason}")),
                    Err(e) if effective.updates.iter().any(|u|matches!(u.source,PatchSource::HomebrewFormula|PatchSource::HomebrewCask))=>(None,format!("macOS installation stopped; check installed versions: {e}")),
                    Err(e)=>(None,format!("Installation could not start: {e}")),
                }
            }
        };
        let after=tokio::time::timeout(Duration::from_secs(600),self.collect_snapshot(self.config.macos_app_store_catalog)).await.ok();
        let verified=after.as_ref().is_some_and(|i|patch::plan_verified(&effective,i));
        if let Some(snapshot)=&after{
            if let Err(e)=self.call::<Value,_>(Method::POST,"/inventory",Some(snapshot)).await{eprintln!("Post-install inventory delivery failed: {e}")}
        }
        let packages=patch::results(&effective,after.as_ref());
        if cfg!(target_os="macos")&&matches!(&ui,LocalUi::Terminal){
            println!("Результат по каждому пакету:");
            for p in &packages{println!("{} · {}: {} → {} · факт: {}",
                p.source.as_str(),p.name,p.before,p.target,p.after.as_deref().unwrap_or("не подтверждён"));
                println!("  {}",if p.after.as_ref()==Some(&p.target){"Целевая версия подтверждена"}else{"Целевая версия НЕ подтверждена"});}
        }
        // A successful CLI result is not proof of installation. A macOS
        // upgrade offered with Action: restart can be staged before reboot;
        // record the old version and wait for a later verified inventory.
        let apple_pending=effective.updates.iter().any(|u|u.source==PatchSource::Apple)&&exit_code==Some(0)&&verified
            &&packages.iter().any(|x|x.source==PatchSource::Apple&&x.name=="macOS"&&x.after.as_ref()==Some(&x.before))
            &&packages.iter().all(|x|x.after.as_ref()==Some(&x.target)||(x.source==PatchSource::Apple&&x.name=="macOS"&&x.after.as_ref()==Some(&x.before)));
        let message=if apple_pending{"Apple updater returned success; target version not yet observed. Restart or check Software Update, then re-scan.".into()}else{message};
        let report=Report{nonce:lease.nonce,exit_code,message:diagnostic(&message,480),reboot_required:if apple_pending{Some(true)}else{after.as_ref().and_then(|i|i.reboot_required)},inventory_verified:verified,packages};
        let done=report.packages.iter().filter(|p|p.after.as_ref()==Some(&p.target)).count();
        let state=self.patch_report(&lease.id,&report).await?;
        let heading=if message.starts_with("Installation not started:")||message.starts_with("Installation could not start:"){"Установка не началась."}else{"Обновление завершилось."};
        let reason=if state=="succeeded"||state=="reboot_required" {String::new()}else{format!("\nПричина: {}\n",report.message)};
        let text=format!("{heading}\nПодтверждена целевая версия: {done} из {}.\nДополнительных зависимостей: {}.\nСтатус: {}.{reason}\n{}\nРезультат передан в отдел ИБ.",effective.updates.len(),effective.updates.len()-lease.plan.updates.len(),
            match state.as_str(){"succeeded"=>"Установлено","reboot_required"=>"Необходима перезагрузка","failed"=>"Ошибка",_=>"Требуется проверка"},
            if report.reboot_required==Some(true){"Сохраните работу и перезагрузите устройство вручную."}else{""});
        inform(&ui,&text).await;Ok(())
    }
    pub(super) async fn refresh_indexes(&self)->Result<(),Error>{
        if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("interactive terminal required".into())}
        if cfg!(target_os="macos"){
            print!("Подключены к VPN или офисной сети? Проверить каталоги Apple и Homebrew без установки? [да/нет]: ");io::stdout().flush()?;
            let mut answer=String::new();io::stdin().read_line(&mut answer)?;
            if matches!(answer.trim(),"да"|"Да"|"y"|"Y"|"yes"){self.send_inventory(false).await?}
            return Ok(())
        }
        if !patch::apt_distro(inventory::identity().await.distro_id.as_deref()){return Err("APT-based Linux only".into())}
        print!("Подключены к корпоративному VPN или офисной сети? Обновить индексы APT (без установки ПО)? [да/нет]: ");io::stdout().flush()?;
        let mut answer=String::new();io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim(),"да"|"Да"|"y"|"Y"|"yes"){return Ok(())}
        let status=Command::new("/usr/bin/sudo").args(["/usr/bin/apt-get","-o","Acquire::AllowInsecureRepositories=false","update"]).status().await?;
        if !status.success(){return Err("APT index refresh failed".into())}
        self.send_inventory(false).await
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn exact_snap_arguments(){
        let mut u=Update{source:PatchSource::Snap,name:"core22".into(),installed:"2026@rev3000".into(),target:"20261106@rev3177".into(),rpm_pin:None,cask_pin:None};
        assert_eq!(snap_args(&u).unwrap(),vec!["refresh","--revision=3177","core22"]);
        u.target="v@rev3177 --channel=edge".into();assert!(snap_args(&u).is_none());
    }
    #[test]fn no_shell_arguments(){
        let p=Plan{updates:vec![patch::Update{source:PatchSource::Apt,name:"git:amd64".into(),installed:"1".into(),target:"2".into(),rpm_pin:None,cask_pin:None}]};
        let a=apt_args(&p,false);
        assert!(a.contains(&"--no-remove".to_owned()));assert!(!a.contains(&"--only-upgrade".to_owned()));assert_eq!(a.last().unwrap(),"git:amd64=2");
    }
}

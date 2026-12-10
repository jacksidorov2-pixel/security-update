//! Local, supervised Cask app-only adapter. No silent upgrades or auto-quit.
use super::*;
use isec_update_center::inventory::{cask,homebrew::{self,Scope,Snapshot}};
use isec_update_center::patch::{self,Plan,Update,PatchSource};
use std::process::Stdio;

fn name(u:&Update)->Option<&str>{
    if u.source!=PatchSource::HomebrewCask||!patch::valid_update(u)||!cask::native_name(&u.name){return None}
    u.name.split_once(':').map(|(_,n)|n)
}
fn scope(plan:&Plan)->Result<Scope,Error>{
    if !cfg!(target_os="macos")||!patch::valid_plan(plan)||!plan.updates.iter().all(|u|name(u).is_some()){return Err("invalid native Cask plan".into())}
    homebrew::native_scope().ok_or_else(||"Native Homebrew unavailable".into())
}
fn matches(s:&Snapshot,u:&Update)->bool{s.cask_native_ok&&s.safe.contains(u)}
async fn verify_local(u:&Update,require_idle:bool)->Result<(),Error>{
    let pin=u.cask_pin.as_ref().ok_or("Cask pin missing")?;
    if !cask::writable(&u.name,&u.installed).await||!cask::app_evidence(&u.name,&u.installed,true).await.is_some_and(|e|cask::signer_matches(&e,pin)){
        return Err("Cask app location, ownership, version or signature cannot be verified".into())
    }
    if require_idle&&!cask::idle(&u.name,&u.installed,pin).await{return Err("Cask app or helper is running, or process state cannot be confirmed; close the application and try again".into())}
    Ok(())
}
pub(super) async fn preflight(p:&Plan)->Result<(),Error>{
    let scope=scope(p)?;let s=scope.snapshot().await?;
    for u in &p.updates{if !matches(&s,u){return Err("Cask recipe, receipt or archive hash changed; re-scan and approve again".into())}verify_local(u,false).await?}
    Ok(())
}
fn args(u:&Update,dry:bool)->Option<Vec<&str>>{
    Some(vec!["upgrade","--cask","--appdir=/Applications","--no-quit","--require-sha","--no-binaries",if dry{"--dry-run"}else{"--ask"},name(u)?])
}
fn preview_allowed(u:&Update,preview:&str)->bool{
    let Some(full)=name(u)else{return false};let short=full.rsplit('/').next().unwrap_or(full);
    let mut exact=0;
    for l in preview.lines(){
        let line=l.trim();if line.is_empty(){continue}
        if matches!(line,"==> Would upgrade 1 outdated cask:"|"==> Would upgrade 1 outdated package:"|"==> Would upgrade 1 outdated cask"|"==> Would upgrade 1 outdated package"){continue}
        let w:Vec<_>=line.split_whitespace().collect();
        if w.len()==4&&(w[0]==short||w[0]==full)&&w[1]==u.installed&&matches!(w[2],"->"|"→")&&w[3]==u.target{exact+=1;}
        else{return false}
    }
    exact==1
}
async fn cache(scope:Scope,u:&Update)->Result<PathBuf,Error>{
    let full=name(u).ok_or("invalid Cask token")?;
    let cache=scope.read(&["--cache","--cask",full],30).await?;
    let cache=cache.trim();if !valid_text(cache,4096){return Err("Cask cache path unavailable".into())}
    let path=PathBuf::from(cache);
    let base=scope.read(&["--cache"],30).await?;
    let base=PathBuf::from(base.trim()).canonicalize()?;
    let path=path.canonicalize()?;
    if !path.starts_with(base.join("downloads")){return Err("Cask archive outside Homebrew downloads cache".into())}
    Ok(path)
}
async fn hash_matches(scope:Scope,u:&Update)->Result<bool,Error>{
    let path=cache(scope,u).await?;
    let hash=u.cask_pin.as_ref().ok_or("Cask pin missing")?.sha256.clone();
    Ok(tokio::task::spawn_blocking(move||cask::verify_archive(&path,&hash)).await?)
}
pub(super) async fn apply(p:&Plan)->Result<(i32,String),Error>{
    let scope=scope(p)?;
    if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Cask requires interactive employee Terminal".into())}
    let id=command_text("/usr/bin/id",&["-u"]).await.ok_or("cannot check employee uid")?;
    if id.parse::<u32>().ok().is_none_or(|n|n==0){return Err("Cask requires non-root employee".into())}
    for u in &p.updates{
        let before=scope.snapshot().await?;
        if !matches(&before,u){return Err("Cask approved recipe, version or signer changed; re-scan and approve again".into())}
        verify_local(u,false).await?;
        let pin=u.cask_pin.as_ref().ok_or("Cask pin missing")?;
        let dry=args(u,true).ok_or("invalid Cask preview")?;
        let preview=scope.read(&dry,90).await?;
        if !preview_allowed(u,&preview){return Err("Cask dry-run is not one exact approved app upgrade".into())}
        println!("Homebrew Cask: {} {} → {}\nBundle: {}\nTeam ID: {}\nSHA-256: {}\n{}",u.name,u.installed,u.target,pin.bundle_id,pin.team_id,pin.sha256,preview);
        println!("Сохраните работу и закройте приложение. Не открывайте его до завершения обновления. Агент не завершает приложения и не запрашивает sudo. При изменении плана или запросе пароля sudo отмените операцию.");
        print!("Подтверждаете загрузку и установку этого приложения? [да/нет]: ");io::stdout().flush()?;
        let mut answer=String::new();io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim(),"да"|"Да"|"y"|"Y"|"yes"){return Ok((1,"Employee declined Cask preview".into()))}
        verify_local(u,true).await?;
        let current=scope.snapshot().await?;
        if current.packages!=before.packages||!matches(&current,u){return Err("Cask state changed after consent; no upgrade started".into())}
        println!("Загрузка одобренного архива Cask и проверка SHA-256…");
        scope.read(&["fetch","--cask",name(u).ok_or("invalid Cask")?],600).await?;
        if !hash_matches(scope,u).await?{return Err("Cask downloaded archive differs from approved SHA-256; no upgrade started".into())}
        let current=scope.snapshot().await?;
        if current.packages!=before.packages||!matches(&current,u){return Err("Cask recipe or installed state changed during download; no upgrade started".into())}
        let final_preview=scope.read(&dry,90).await?;
        if !preview_allowed(u,&final_preview)||final_preview!=preview{return Err("Cask native preview changed; no upgrade started".into())}
        verify_local(u,true).await?;
        if !hash_matches(scope,u).await?{return Err("Cask cached archive changed; no upgrade started".into())}
        if !cask::idle(&u.name,&u.installed,pin).await{return Err("Cask app or helper is running; no upgrade started".into())}
        // Native CLI cannot atomically pin a historical version; keep native
        // --ask and require the employee to cancel any changed plan.
        let mut cmd=scope.command(&args(u,false).ok_or("invalid Cask command")?);
        let status=cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
        let after=scope.snapshot().await?;
        if !status.success(){
            if after.packages!=current.packages{return Err("Cask failed and installed state changed; manual review required".into())}
            return Ok((status.code().unwrap_or(-1),"Cask upgrade failed or cancelled".into()))
        }
        if !cask::exact_after(&current,&after,u)||!cask::app_evidence(&u.name,&u.target,true).await.is_some_and(|e|cask::signer_matches(&e,pin)){
            return Err("Cask post-install receipt, exact app version, signing identity or other installed state differs; manual review required".into())
        }
        println!("Cask: {} {} → {} подтверждено.",u.name,u.installed,u.target);
    }
    Ok((0,String::new()))
}
#[cfg(test)]mod tests{
    use super::*;
    fn update()->Update{Update{source:PatchSource::HomebrewCask,name:format!("{}:homebrew/cask/joplin",std::env::consts::ARCH),installed:"3.4.4".into(),target:"3.4.5".into(),rpm_pin:None,cask_pin:Some(cask::Pin{sha256:"a".repeat(64),recipe_sha256:"b".repeat(64),bundle_id:"net.cozic.joplin-desktop".into(),team_id:"AB12345678".into()})}}
    #[test]fn strict_argv_and_preview(){
        let u=update();
        assert_eq!(args(&u,false).unwrap(),vec!["upgrade","--cask","--appdir=/Applications","--no-quit","--require-sha","--no-binaries","--ask","homebrew/cask/joplin"]);
        let good="==> Would upgrade 1 outdated cask:\njoplin 3.4.4 -> 3.4.5";
        assert!(preview_allowed(&u,good));
        for t in ["", "joplin 3.4.4 -> 3.4.6","joplin 3.4.4 -> 3.4.5\nother 1 -> 2","joplin 3.4.4 -> 3.4.5\nWould install dependency","joplin 3.4.4 -> 3.4.5\nWould quit app"]{assert!(!preview_allowed(&u,t),"{t}")}
        let mut u=u;u.cask_pin=None;assert!(args(&u,false).is_none());
    }
}

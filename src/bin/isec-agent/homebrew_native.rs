//! Supervised Homebrew pilot. No root command, no global upgrade, no Cask
//! installer, no native dependency broadening, no unattended confirmation.
use super::*;
use isec_update_center::inventory::homebrew::{self,Snapshot,Scope};
use isec_update_center::patch::{self,Plan,PatchSource,Update};
use std::process::Stdio;

fn formula_name(u:&Update)->Option<&str>{
    if u.source!=PatchSource::HomebrewFormula||!patch::valid_update(u)||!homebrew::native_name(&u.name){return None}
    u.name.split_once(':').map(|(_,name)|name)
}
fn selected(plan:&Plan)->Result<Scope,Error>{
    if !cfg!(target_os="macos")||!patch::valid_plan(plan)||!plan.updates.iter().all(|u|formula_name(u).is_some()){
        return Err("invalid native Homebrew formula plan".into())
    }
    homebrew::native_scope().ok_or_else(||"Native Homebrew installation not available".into())
}
fn matches(s:&Snapshot,u:&Update)->bool{s.native_ok&&s.safe.contains(u)}
pub(super) async fn preflight(plan:&Plan)->Result<(),Error>{
    let scope=selected(plan)?;let snapshot=scope.snapshot().await?;
    if !plan.updates.iter().all(|u|matches(&snapshot,u)){return Err("Homebrew formula/version, leaf status or pilot eligibility changed; scan and approve again".into())}
    Ok(())
}

// Every invocation names a single fully qualified official formula. --ask is
// mandatory when supported; native confirmation is NEVER answered by the agent.
fn args<'a>(u:&'a Update,dry:bool)->Option<Vec<&'a str>>{
    let formula=formula_name(u)?;
    Some(if dry{vec!["upgrade","--formula","--dry-run",formula]}else{vec!["upgrade","--formula","--ask",formula]})
}
// Accept only a single exact version transition. Unrecognised or expanded
// dry-runs require manual review; no best-effort installation.
fn preview_allowed(u:&Update,preview:&str)->bool{
    let Some(full)=formula_name(u)else{return false};
    let short=full.rsplit('/').next().unwrap_or(full);
    let mut exact=0;
    for line in preview.lines(){
        let lower=line.to_ascii_lowercase();
        if ["would install","would reinstall","would remove","would clean","would migrate","would link","would unlink","would upgrade dependencies","would upgrade dependents","would upgrade the following depend","would upgrade additional","would build","from source","dependent","dependencies","would upgrade 2","would upgrade 3"].iter().any(|p|lower.contains(*p)){return false}
        if line.contains(" -> ")||line.contains(" → "){
            let words:Vec<_>=line.split_whitespace().collect();
            if words.len()<4||!matches!(words[0],n if n==short||n==full)||words[1]!=u.installed||!matches!(words[2],"->"|"→")||words[3]!=u.target||words[4..].iter().any(|w|matches!(*w,"->"|"→")){return false}
            exact+=1;
        }
    }
    (1..=3).contains(&exact)
}
fn safe_terminal_text(t:&str)->String{
    t.chars().filter(|c|!c.is_control()||matches!(*c,'\n'|'\t')).take(24000).collect()
}
pub(super) async fn apply(plan:&Plan)->Result<(i32,String),Error>{
    let scope=selected(plan)?;
    if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Homebrew requires local interactive Terminal".into())}
    // Agent entry point is unprivileged, and brew itself must never receive
    // an elevated invocation. Do not run a package script with sudo.
    let id=command_text("/usr/bin/id",&["-u"]).await.ok_or("cannot check employee uid")?;
    if id=="0"||id.parse::<u32>().is_err(){return Err("Homebrew requires non-root employee".into())}
    for u in &plan.updates{
        let before=scope.snapshot().await?;
        if !matches(&before,u){return Err("Homebrew plan changed; installation stopped before next formula".into())}
        let dry=args(u,true).ok_or("invalid Homebrew preview arguments")?;
        let preview=scope.read(&dry,90).await?;
        if !preview_allowed(u,&preview){return Err("Homebrew preview is not a single exact approved transition; manual review required".into())}
        println!("Homebrew: {}  {} → {}\n{}",u.name,u.installed,u.target,safe_terminal_text(&preview));
        println!("Проверьте, что указан только этот пакет и точная версия. При иных версиях, зависимостях или удалениях выберите «нет».");
        print!("Подтверждаете показанный план Homebrew? [да/нет]: ");io::stdout().flush()?;
        let mut answer=String::new();io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim(),"да"|"Да"|"y"|"Y"|"yes"){return Ok((1,"Employee declined Homebrew preview".into()))}
        // Refresh the local evidence AFTER the preview/user prompt to avoid
        // accepting a stale current-version offer. Native --ask is an extra
        // confirmation; Homebrew CLI does not provide an atomic version pin.
        let current=scope.snapshot().await?;
        if !matches(&current,u)||before.packages!=current.packages{return Err("Homebrew state changed after preview; installation stopped".into())}
        let final_preview=scope.read(&dry,90).await?;
        if !preview_allowed(u,&final_preview)||preview!=final_preview{return Err("Homebrew preview changed; installation stopped".into())}
        println!("Если Homebrew покажет штатный запрос, подтвердите только прежний план. Если версия или состав изменились, отмените его. Не вводите пароль sudo.");
        let mut cmd=scope.command(&args(u,false).ok_or("invalid Homebrew upgrade arguments")?);
        let status=cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
        let after=scope.snapshot().await?;
        if !status.success(){
            if after.packages!=current.packages{return Err("Homebrew exited unsuccessfully and installed state changed; manual review required".into())}
            return Ok((status.code().unwrap_or(-1),"Homebrew upgrade failed or employee cancelled the native prompt".into()))
        }
        if !homebrew::exact_after(&current,&after,u){return Err("Homebrew post-install state differs from the approved formula; manual review required (other changes or exact target not verified)".into())}
    }
    Ok((0,String::new()))
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn exact_preview_only(){
        let u=Update{source:PatchSource::HomebrewFormula,name:format!("{}:homebrew/core/tree",std::env::consts::ARCH),installed:"2.1.0".into(),target:"2.2.0_1".into(),rpm_pin:None,cask_pin:None};
        assert_eq!(args(&u,false).unwrap(),vec!["upgrade","--formula","--ask","homebrew/core/tree"]);
        assert!(preview_allowed(&u,"==> Would upgrade 1 outdated package:\ntree 2.1.0 -> 2.2.0_1"));
        for bad in ["tree 2.1.0 -> 2.2.0","tree 2.0.0 -> 2.2.0_1","tree 2.1.0 -> 2.2.0_1\nextra 1 -> 2","Would install 1 dependency\ntree 2.1.0 -> 2.2.0_1","tree 2.1.0 -> 2.2.0_1\nWould remove a keg","", "tree 2.1.0 -> 2.2.0_1 -> 3"]{assert!(!preview_allowed(&u,bad),"{bad}")}
    }
}

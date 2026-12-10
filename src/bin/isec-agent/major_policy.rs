//! Local compatibility answer. Never inferred from installed tools or a
//! server instruction. Scoped to this registration and the current OS major.
use super::*;
use isec_update_center::{Inventory,inventory::apple::{self,MajorPreference}};
use serde::Deserialize;

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice{device_id:String,major:u32,keep_current:Option<bool>,retry_after:i64}
fn load(path:&Path,id:&str,major:u32)->Option<Choice>{
    let m=std::fs::symlink_metadata(path).ok()?;
    if !m.is_file()||m.mode()&0o077!=0||m.len()>2048{return None}
    let c:Choice=serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (c.device_id==id&&c.major==major).then_some(c)
}
fn save(path:&Path,c:&Choice)->Result<(),Error>{
    private_parent(path)?;
    let parent=path.parent().ok_or("policy directory missing")?;
    let mut file=tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&serde_json::to_vec(c)?)?;file.as_file().sync_all()?;
    file.persist(path)?;Ok(())
}
fn question(major:u32)->String{
    format!("Нужна ли вам текущая мажорная версия macOS {major} для разработки или рабочих задач?\n\nДа — Центр обновления будет предлагать только обновления этой версии macOS и приложений.\nНет — ИБ сможет отдельно одобрить переход на новую мажорную версию. Установка всё равно потребует вашего согласия.\nЕсли не уверены, выберите «Позже».")
}
const DIALOG:&str=r#"on run argv
    set reply to display dialog (item 1 of argv) with title "ISEC · Совместимость macOS" buttons {"Позже", "Нет, не нужна", "Да, нужна"} default button "Позже" giving up after 120
    if gave up of reply then return "later"
    if button returned of reply is "Да, нужна" then return "keep"
    if button returned of reply is "Нет, не нужна" then return "allow"
    return "later"
end run"#;
async fn gui_question(major:u32)->Option<bool>{
    let out=tokio::time::timeout(Duration::from_secs(130),tokio::process::Command::new("/usr/bin/osascript")
        .args(["-e",DIALOG,&question(major)]).stdin(std::process::Stdio::null()).kill_on_drop(true).output()).await.ok()?.ok()?;
    if !out.status.success(){return None}
    match String::from_utf8_lossy(&out.stdout).trim(){"keep"=>Some(true),"allow"=>Some(false),_=>None}
}
impl Agent{
    fn choice_path(&self)->Option<PathBuf>{Some(self.mac_lock.as_ref()?.parent()?.join("macos-major-policy.json"))}
    fn choice(&self,major:u32)->Option<Choice>{load(&self.choice_path()?,&self.config.device_id,major)}
    fn record_choice(&self,major:u32,keep_current:Option<bool>)->Result<(),Error>{
        let path=self.choice_path().ok_or("macOS policy path unavailable")?;
        save(&path,&Choice{device_id:self.config.device_id.clone(),major,keep_current,retry_after:now()+isec_update_center::patch::REMINDER_SECONDS})
    }
    pub(super) fn attach_major_policy(&self,i:&mut Inventory){
        i.macos_major_policy=apple::current_major(i).and_then(|major|Some(MajorPreference{major,keep_current:self.choice(major)?.keep_current?}));
    }
    pub(super) async fn collect_snapshot(&self,store_enabled:bool)->Inventory{
        let mut snapshot=inventory::collect_with_store(store_enabled).await;
        if snapshot.platform==Platform::Macos{
            // Old servers reject Store verification flags for non-iWork
            // identities. Keep the public catalogue, downgrade only the flag
            // when the authenticated server did not advertise this capability.
            let expanded=self.call::<Value,Value>(Method::GET,"/status",None).await.ok()
                .is_some_and(|v|v["capabilities"]["generic_macos_store"]==true);
            if !expanded{inventory::macos_apps::restrict_legacy_signatures(&mut snapshot);}
        }
        self.attach_major_policy(&mut snapshot);snapshot
    }
    // Called while the inventory lock is held, after the unmodified snapshot
    // has already reached the server. A dismissed or unavailable UI never
    // authorizes major upgrades; another prompt is due no sooner than 4h.
    pub(super) async fn ask_major_if_needed(&self,snapshot:&mut Inventory)->Result<bool,Error>{
        let Some(major)=apple::current_major(snapshot)else{return Ok(false)};
        if self.choice_path().is_none()||!apple::has_major_offer(snapshot)||self.choice(major).is_some_and(|c|c.keep_current.is_some()||c.retry_after>now())||!super::macos_native::active_session().await{return Ok(false)}
        // Record the cooldown before showing the dialog; a killed process
        // or timed-out dialog remains unanswered and safely blocked.
        self.record_choice(major,None)?;
        if let Some(keep)=gui_question(major).await{
            if !super::macos_native::active_session().await||apple::local_major().await!=Some(major){return Ok(false)}
            self.record_choice(major,Some(keep))?;
            self.attach_major_policy(snapshot);
            return Ok(true)
        }
        Ok(false)
    }
    pub(super) async fn local_major_allowed(&self,plan:&isec_update_center::patch::Plan)->bool{
        if !isec_update_center::patch::is_major_plan(plan){return true}
        if !super::macos_native::active_session().await{return false}
        let Some(major)=apple::local_major().await else{return false};
        apple::major(&plan.updates[0].installed)==Some(major)&&self.choice(major).is_some_and(|c|c.keep_current==Some(false))
    }
    pub(super) async fn change_major_policy(&self)->Result<(),Error>{
        if !cfg!(target_os="macos")||!io::stdin().is_terminal()||!io::stdout().is_terminal()||!super::macos_native::active_session().await{return Err("macos-policy requires the active employee's local Terminal".into())}
        {
            let _guard=self.inventory_gate.lock().await;let _process=self.process_inventory_lock().await?;
            let major=apple::local_major().await.ok_or("current macOS major unavailable")?;
            println!("{}",question(major));print!("Нужна текущая версия? [да/нет/позже]: ");io::stdout().flush()?;
            let mut answer=String::new();io::stdin().read_line(&mut answer)?;
            let keep=match answer.trim().to_lowercase().as_str(){"да"=>true,"нет"=>false,_=>{println!("Ответ не изменён.");return Ok(())}};
            if apple::local_major().await!=Some(major){return Err("macOS major changed; answer again".into())}
            self.record_choice(major,Some(keep))?;
        }
        if self.approved().await?{self.send_inventory(false).await?;}
        Ok(())
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn choice_is_bound_to_registration_and_major(){
        let dir=tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        let path=dir.path().join("macos-major-policy.json");
        let c=Choice{device_id:"station".into(),major:26,keep_current:Some(false),retry_after:0};
        save(&path,&c).unwrap();
        assert_eq!(load(&path,"station",26).unwrap().keep_current,Some(false));
        assert!(load(&path,"station",27).is_none());
        assert!(load(&path,"another",26).is_none());
        save(&path,&Choice{keep_current:Some(true),..c}).unwrap();
        assert_eq!(load(&path,"station",26).unwrap().keep_current,Some(true));
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&path,"station",26).is_none());
    }
}

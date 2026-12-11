//! Optional Linux observations carried in the existing protocol-1 source list.
//! No names, session IDs, network probes or remote commands are transmitted.
use super::{find,os_release,run,status};
use crate::{Inventory,Platform};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeSet,net::IpAddr,time::Duration};
use serde_json::Value;

const SOURCE:&str="device_observations_v1";
const MAX_IPS:usize=4;
#[derive(Debug,Default,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observations {
    #[serde(default,skip_serializing_if="Option::is_none")] pub profile:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub ips:Option<Vec<IpAddr>>,
    #[serde(default,skip_serializing_if="is_false")] pub ips_truncated:bool,
    #[serde(default,skip_serializing_if="Option::is_none")] pub gui:Option<bool>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub active_session:Option<bool>,
}
fn is_false(v:&bool)->bool{!*v}
fn usable_ip(ip:&IpAddr)->bool{
    !ip.is_loopback()&&!ip.is_unspecified()&&!ip.is_multicast()&&match ip{
        IpAddr::V4(v)=>!v.is_link_local()&&!v.is_broadcast(),
        IpAddr::V6(v)=>!v.is_unicast_link_local(),
    }
}
fn profile(release:&str)->Option<String>{
    if os_release(release,"ID")!="fedora"{return None}
    match os_release(release,"VARIANT_ID").as_str(){
        "server"=>Some("fedora-server".into()),
        "workstation"=>Some("fedora-workstation".into()),
        _=>None,
    }
}
fn parse_ips(text:&str)->Option<(Vec<IpAddr>,bool)>{
    let rows:Value=serde_json::from_str(text).ok()?;
    let mut ips=BTreeSet::new();
    for row in rows.as_array()?{
        for entry in row.get("addr_info")?.as_array()?{
            if entry.get("scope")?.as_str()? != "global"{continue}
            let ip:IpAddr=entry.get("local")?.as_str()?.parse().ok()?;
            if usable_ip(&ip){ips.insert(ip);}
        }
    }
    let truncated=ips.len()>MAX_IPS;
    Some((ips.into_iter().take(MAX_IPS).collect(),truncated))
}
fn parse_session(text:&str)->Option<(bool,bool)>{
    let mut class=None;let mut active=None;let mut kind=None;
    for line in text.lines(){
        let (key,value)=line.split_once('=')?;
        match key{"Class"=>class=Some(value),"Active"=>active=Some(value),"Type"=>kind=Some(value),_=>{}}
    }
    let is_user=matches!(class?,"user"|"user-early"|"user-light"|"user-early-light");
    let is_active=match active?{"yes"=>true,"no"=>false,_=>return None};
    Some((is_user&&matches!(kind?,"x11"|"wayland"|"mir"),is_user&&is_active))
}
async fn sessions()->Option<(Option<bool>,bool)>{
    let loginctl=find(&["/usr/bin/loginctl","/bin/loginctl"])?;
    let (rc,text)=run(&loginctl,&["list-sessions","--no-legend","--no-pager"],3).await.ok()?;
    if rc!=0{return None}
    let mut ids=BTreeSet::new();
    for line in text.lines().filter(|l|!l.trim().is_empty()){
        let id=line.split_whitespace().next()?;
        if id.len()>64||!id.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'_'||c==b'-')||id.starts_with('-'){return None}
        ids.insert(id);
    }
    // A very large or changing login table is unknown, not an empty session list.
    if ids.len()>16{return None}
    let mut gui=false;let mut active=false;
    for id in ids{
        let (rc,output)=run(&loginctl,&["show-session","-p","Class","-p","Type","-p","Active","--",id],2).await.ok()?;
        if rc!=0{return None}
        let (g,a)=parse_session(&output)?;
        gui|=g;active|=a;
    }
    // Absence of graphical sessions is not evidence that no GUI is installed.
    Some((gui.then_some(true),active))
}
async fn network()->Option<(Vec<IpAddr>,bool)>{
    let ip=find(&["/usr/sbin/ip","/sbin/ip","/usr/bin/ip","/bin/ip"])?;
    let (rc,text)=run(&ip,&["-j","address","show","scope","global"],4).await.ok()?;
    if rc!=0{return None}
    parse_ips(&text)
}
pub(super) async fn collect(i:&mut Inventory){
    if i.platform!=Platform::Linux||i.sources.len()>=40{return}
    let p=profile(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
    let (net,session)=tokio::join!(network(),tokio::time::timeout(Duration::from_secs(8),sessions()));
    let (ips,truncated)=match net{Some((v,t))=>(Some(v),t),None=>(None,false)};
    let (gui,active_session)=match session{Ok(Some((g,a)))=>(g,Some(a)),_=>(None,None)};
    let value=Observations{profile:p,ips,ips_truncated:truncated,gui,active_session};
    if let Ok(raw)=serde_json::to_string(&value){
        if raw.len()<=300{status(i,SOURCE,"ok",&raw)}
    }
}
/// Missing, malformed, duplicated or unsupported observations are ignored.
/// Old agents and legacy servers keep protocol 1 and the original source list.
pub fn read(i:&Inventory)->Option<Observations>{
    if i.platform!=Platform::Linux{return None}
    let mut rows=i.sources.iter().filter(|s|s.source==SOURCE);
    let s=rows.next()?;
    if rows.next().is_some()||s.state!="ok"||s.detail.len()>300{return None}
    let obs:Observations=serde_json::from_str(&s.detail).ok()?;
    if obs.profile.as_deref().is_some_and(|p|i.distro_id.as_deref()!=Some("fedora")||!matches!(p,"fedora-server"|"fedora-workstation"))
        ||obs.gui==Some(false)
        ||obs.ips.as_ref().is_some_and(|v|v.len()>MAX_IPS||v.iter().any(|ip|!usable_ip(ip))||v.iter().collect::<BTreeSet<_>>().len()!=v.len())
        ||obs.ips_truncated&&obs.ips.as_ref().is_none_or(|v|v.len()!=MAX_IPS){return None}
    Some(obs)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn explicit_profile_only(){
        assert_eq!(profile("ID=fedora\nVARIANT_ID=server").as_deref(),Some("fedora-server"));
        assert_eq!(profile("ID=ubuntu\nVARIANT_ID=server"),None);
        assert_eq!(profile("ID=fedora\nVARIANT_ID=cloud"),None);
    }
    #[test]fn global_ip_parser(){
        let (ips,short)=parse_ips(r#"[{"addr_info":[{"scope":"global","local":"10.0.0.2"},{"scope":"global","local":"2001:db8::1"},{"scope":"host","local":"127.0.0.1"},{"scope":"global","local":"10.0.0.2"}]}]"#).unwrap();
        assert_eq!(ips.len(),2);assert!(!short);
        assert!(parse_ips(r#"[{"addr_info":[{"scope":"global","local":"invalid"}]}]"#).is_none());
        assert_eq!(parse_ips("[]").unwrap(),(vec![],false));
        assert!(parse_ips(r#"{}"#).is_none());
    }
    #[test]fn session_evidence(){
        assert_eq!(parse_session("Class=user\nType=wayland\nActive=yes"),Some((true,true)));
        assert_eq!(parse_session("Class=user\nType=tty\nActive=yes"),Some((false,true)));
        assert_eq!(parse_session("Class=greeter\nType=x11\nActive=yes"),Some((false,false)));
        assert_eq!(parse_session("Class=user\nType=wayland\nActive=no"),Some((true,false)));
        assert_eq!(parse_session("Class=user\nActive=yes"),None);
    }
}

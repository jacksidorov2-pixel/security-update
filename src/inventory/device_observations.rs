//! Optional Linux and macOS observations carried in the existing protocol-1 source list.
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
// BSD ifconfig reports interface flags on the header and addresses on
// indented lines. Only active interfaces and non-link-local addresses count;
// scope suffixes are local interface names and never leave the device.
fn parse_macos_ips(text:&str)->Option<(Vec<IpAddr>,bool)>{
    let mut ips=BTreeSet::new();
    let mut up=false;let mut seen=false;
    for line in text.lines().filter(|l|!l.trim().is_empty()){
        if !line.starts_with(char::is_whitespace){
            let (_,rest)=line.split_once(": flags=")?;
            let (_,flags)=rest.split_once('<')?;
            let (flags,_)=flags.split_once('>')?;
            up=flags.split(',').any(|f|f=="UP");
            seen=true;continue
        }
        let mut words=line.split_whitespace();
        if !matches!(words.next(),Some("inet"|"inet6"))||!up{continue}
        let raw=words.next()?;
        let ip:IpAddr=raw.split('%').next()?.parse().ok()?;
        if usable_ip(&ip){ips.insert(ip);}
    }
    if !seen{return None}
    let truncated=ips.len()>MAX_IPS;
    Some((ips.into_iter().take(MAX_IPS).collect(),truncated))
}
async fn macos_network()->Option<(Vec<IpAddr>,bool)>{
    let (rc,text)=run("/sbin/ifconfig",&["-a"],4).await.ok()?;
    if rc!=0{return None}
    parse_macos_ips(&text)
}
// Positive evidence only: a normal local console owner AND a console
// login record. No usernames or UIDs are sent. Absence, ambiguity or a
// failed query is unknown, not proof of a headless server.
fn macos_console(uid:&str,who:&str)->Option<bool>{
    let uid=uid.trim().parse::<u32>().ok()?;
    if uid<500||uid==65534{return None}
    who.lines().any(|l|l.split_whitespace().nth(1)==Some("console")).then_some(true)
}
async fn macos_session()->Option<bool>{
    let (uid,who)=tokio::join!(run("/usr/bin/stat",&["-f","%u","/dev/console"],3),run("/usr/bin/who",&[],3));
    let (rc,uid)=uid.ok()?;let (wc,who)=who.ok()?;
    if rc!=0||wc!=0{return None}
    macos_console(&uid,&who)
}
pub(super) async fn collect(i:&mut Inventory){
    if i.sources.len()>=40{return}
    let (p,net,gui,active_session)=match i.platform{
        Platform::Linux=>{
            let p=profile(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
            let (net,session)=tokio::join!(network(),tokio::time::timeout(Duration::from_secs(8),sessions()));
            let (gui,active)=match session{Ok(Some((g,a)))=>(g,Some(a)),_=>(None,None)};
            (p,net,gui,active)
        },
        Platform::Macos=>{
            let (net,session)=tokio::join!(macos_network(),macos_session());
            (None,net,session,session)
        }
    };
    let (ips,truncated)=match net{Some((v,t))=>(Some(v),t),None=>(None,false)};
    let value=Observations{profile:p,ips,ips_truncated:truncated,gui,active_session};
    if let Ok(raw)=serde_json::to_string(&value){
        if raw.len()<=300{status(i,SOURCE,"ok",&raw)}
    }
}
/// Missing, malformed, duplicated or unsupported observations are ignored.
/// Old agents and legacy servers keep protocol 1 and the original source list.
pub fn read(i:&Inventory)->Option<Observations>{
    let mut rows=i.sources.iter().filter(|s|s.source==SOURCE);
    let s=rows.next()?;
    if rows.next().is_some()||s.state!="ok"||s.detail.len()>300{return None}
    let obs:Observations=serde_json::from_str(&s.detail).ok()?;
    if obs.profile.as_deref().is_some_and(|p|i.platform!=Platform::Linux||i.distro_id.as_deref()!=Some("fedora")||!matches!(p,"fedora-server"|"fedora-workstation"))
        ||obs.gui==Some(false)
        ||(i.platform==Platform::Macos&&(obs.active_session==Some(false)||obs.gui!=obs.active_session))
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
    #[test]fn macos_addresses(){
        let text="lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\nen0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 10.1.2.3 netmask 0xffffff00 broadcast 10.1.2.255\n\tinet6 fe80::1%en0 prefixlen 64\n\tinet6 2001:db8::1 prefixlen 64\nen1: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n\tinet 10.9.9.9 netmask 0xffffff00\n";
        let (ips,short)=parse_macos_ips(text).unwrap();
        assert_eq!(ips,vec!["10.1.2.3".parse::<IpAddr>().unwrap(),"2001:db8::1".parse::<IpAddr>().unwrap()]);
        assert!(!short);assert!(parse_macos_ips("garbage").is_none());
        assert_eq!(parse_macos_ips("lo0: flags=1<UP> mtu 1\n\tinet 127.0.0.1").unwrap(),(vec![],false));
        assert!(parse_macos_ips("en0: flags=1<UP> mtu 1\n\tinet invalid").is_none());
    }
    #[test]fn macos_session_evidence(){
        assert_eq!(macos_console("501\n","employee console Dec 11 09:00"),Some(true));
        assert_eq!(macos_console("0","employee console Dec 11 09:00"),None);
        assert_eq!(macos_console("501","employee ttys000 Dec 11 09:00"),None);
        assert_eq!(macos_console("bad","employee console Dec 11 09:00"),None);
    }
    #[test]fn session_evidence(){
        assert_eq!(parse_session("Class=user\nType=wayland\nActive=yes"),Some((true,true)));
        assert_eq!(parse_session("Class=user\nType=tty\nActive=yes"),Some((false,true)));
        assert_eq!(parse_session("Class=greeter\nType=x11\nActive=yes"),Some((false,false)));
        assert_eq!(parse_session("Class=user\nType=wayland\nActive=no"),Some((true,false)));
        assert_eq!(parse_session("Class=user\nActive=yes"),None);
    }
}

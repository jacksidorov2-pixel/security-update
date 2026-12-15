//! Versioned protocol shared by the read-only agent and management server.
pub mod inventory;
pub mod patch;
pub mod vulnerability;
pub mod debian;
pub mod rhel_vex;
pub mod rpm_feed;
pub mod apple_advisory;
pub mod vendor_evidence;
pub mod release;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROTOCOL: u32 = 1;
pub const MAX_PACKAGES: usize = 25_000;
// Server package version, independent agent identity, and stable wire protocol.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const AGENT_VERSION: &str = env!("ISEC_AGENT_VERSION");
pub fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().min(i64::MAX as u64) as i64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Platform { Linux, Macos }
impl Platform { pub fn as_str(self) -> &'static str { match self { Self::Linux=>"linux", Self::Macos=>"macos" } } }
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package { pub source: String, pub name: String, pub version: String, #[serde(default)] pub source_package: Option<String>, #[serde(default)] pub source_version: Option<String>, #[serde(default,skip_serializing_if="Option::is_none")] pub cask_identity: Option<inventory::cask::Evidence> }
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Available { pub source: String, pub name: String, pub target: String, #[serde(default,skip_serializing_if="Option::is_none")] pub cask_pin: Option<inventory::cask::Pin> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStatus { pub source: String, pub state: String, pub detail: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inventory {
    pub protocol: u32, pub agent_version: String, pub platform: Platform,
    pub hostname: String, pub os_version: String, pub arch: String,
    #[serde(default,skip_serializing_if="Option::is_none")] pub hardware_uuid: Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub hardware_uuid_kind: Option<String>,
    pub packages: Vec<Package>, pub available: Vec<Available>, pub sources: Vec<SourceStatus>,
    pub reboot_required: Option<bool>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub macos_major_policy: Option<inventory::apple::MajorPreference>,
    #[serde(default,skip_serializing_if="Vec::is_empty")] pub mac_apps: Vec<inventory::macos_apps::Application>,
    #[serde(default)] pub distro_id: Option<String>,
    #[serde(default)] pub distro_version: Option<String>,
    #[serde(default)] pub native_apt: bool,
    #[serde(default)] pub native_snap: bool,
    #[serde(default)] pub native_rpm: bool,
    #[serde(default)] pub agent_release_key: Option<String>,
    #[serde(default,skip_serializing_if="Vec::is_empty")] pub apt_evidence: Vec<vendor_evidence::AptEvidence>,
    #[serde(default,skip_serializing_if="Vec::is_empty")] pub rpm_advisories: Vec<vendor_evidence::RpmAdvisory>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub rpm_advisory_at: Option<i64>,
    #[serde(default,skip_serializing_if="Vec::is_empty")] pub rpm_candidate_origins: Vec<vendor_evidence::RpmCandidateOrigin>,
    #[serde(default,skip_serializing_if="Vec::is_empty")] pub rpm_candidate_evidence: Vec<vendor_evidence::RpmCandidateEvidence>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="snake_case")]
pub enum JobKind { Scan, RequestUpdate }
impl JobKind { pub fn as_str(self)->&'static str {match self {Self::Scan=>"scan",Self::RequestUpdate=>"request_update"}} }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewJob { pub kind: JobKind }
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Lease { pub id: String, pub kind: JobKind, pub nonce: String, pub expires_at: i64 }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Outcome { Scanned, AwaitingUser, Completed, ManualReview, Cancelled, Failed }
impl Outcome { pub fn as_str(self)-> &'static str {match self {Self::Scanned|Self::Completed=>"succeeded",Self::AwaitingUser=>"awaiting_user",Self::ManualReview=>"manual_review",Self::Cancelled=>"cancelled",Self::Failed=>"failed"}} }
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobResult { pub nonce: String, pub outcome: Outcome, pub exit_code: Option<i32>, pub message: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub server: String, pub device_id: String, pub token: String,
    #[serde(default="default_interval")] pub interval_seconds: u64,
    #[serde(default="default_inventory_interval")] pub inventory_interval_seconds: u64,
    #[serde(default)] pub allow_local_http: bool,
    #[serde(default)] pub updater_path: Option<String>,
    #[serde(default)] pub ca_certificate: Option<String>,
    #[serde(default)] pub updater_public_key: Option<String>,
    #[serde(default="default_true",skip_serializing_if="is_true")] pub macos_app_store_catalog: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRequest {
    pub device_id: String, pub token: String, pub platform: Platform,
    pub hostname: String, pub os_version: String, pub arch: String,
    pub agent_version: String, pub username: Option<String>,
    pub hardware_uuid: Option<String>,
    #[serde(default)] pub hardware_uuid_kind: Option<String>,
}
fn default_true()->bool{true}
fn is_true(v:&bool)->bool{*v}
fn default_interval()->u64{60}
fn default_inventory_interval()->u64{3600}
/// Reject control characters and bound all user/agent-provided text.
pub fn valid_text(s:&str, max:usize)->bool { !s.is_empty() && s.len()<=max && !s.chars().any(char::is_control) }
pub fn valid_device_identifier(platform:Platform,value:Option<&str>,kind:Option<&str>)->bool{
    match (platform,value,kind){
        (_,None,None)=>true,
        (Platform::Linux,Some(v),Some("openvpn3_machine_hash"))=>v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),
        (Platform::Linux,Some(v),None|Some("platform_uuid_legacy"))|(Platform::Macos,Some(v),None|Some("platform_uuid"))=>uuid::Uuid::parse_str(v).is_ok_and(|u|!u.is_nil()),
        _=>false,
    }
}
pub fn valid_inventory(i:&Inventory)->bool {
    i.protocol==PROTOCOL && inventory::macos_apps::valid_inventory(i) && inventory::mau::valid_inventory(i) && inventory::apple::valid_preference(i) && vendor_evidence::valid(i) && valid_text(&i.hostname,253) && valid_text(&i.os_version,200) && valid_text(&i.arch,32) && valid_text(&i.agent_version,40)
        && i.distro_id.as_ref().is_none_or(|s|valid_text(s,40)) && i.distro_version.as_ref().is_none_or(|s|valid_text(s,40))
        && valid_device_identifier(i.platform,i.hardware_uuid.as_deref(),i.hardware_uuid_kind.as_deref())
        && i.agent_release_key.as_ref().is_none_or(|key|release::valid_public_key(key))
        && i.packages.len()<=MAX_PACKAGES && i.available.len()<=MAX_PACKAGES && i.sources.len()<=40
        && i.packages.iter().all(|p|valid_text(&p.source,32)&&valid_text(&p.name,300)&&valid_text(&p.version,300)&&p.source_package.as_ref().is_none_or(|v|valid_text(v,300))&&p.source_version.as_ref().is_none_or(|v|valid_text(v,300))&&p.cask_identity.as_ref().is_none_or(|e|p.source==inventory::cask::APP&&inventory::cask::valid_evidence(e)))
        && i.available.iter().all(|p|valid_text(&p.source,32)&&valid_text(&p.name,300)&&valid_text(&p.target,300)&&p.cask_pin.as_ref().is_none_or(|pin|p.source==inventory::cask::APP&&inventory::cask::valid_pin(pin)))
        && i.sources.iter().all(|s|valid_text(&s.source,32)&&matches!(s.state.as_str(),"ok"|"unavailable"|"cached"|"not_supported")&&valid_text(&s.detail,300))
}
#[cfg(test)] mod tests { use super::*; #[test] fn protocol_rejects_arbitrary_command(){assert!(serde_json::from_str::<NewJob>(r#"{"kind":"scan","command":"sudo bash"}"#).is_err());assert!(serde_json::from_str::<NewJob>(r#"{"kind":"shell"}"#).is_err());} #[test] fn text_validation(){assert!(!valid_text("bad\nname",30));assert!(!valid_text("",3));assert!(valid_text("Firefox",20));} #[test]fn device_identifier_validation(){let hash="a".repeat(64);assert!(valid_device_identifier(Platform::Linux,Some(&hash),Some("openvpn3_machine_hash")));assert!(!valid_device_identifier(Platform::Macos,Some(&hash),Some("openvpn3_machine_hash")));assert!(valid_device_identifier(Platform::Linux,Some("123e4567-e89b-12d3-a456-426614174000"),None));assert!(!valid_device_identifier(Platform::Linux,Some(&hash.to_uppercase()),Some("openvpn3_machine_hash")));} }

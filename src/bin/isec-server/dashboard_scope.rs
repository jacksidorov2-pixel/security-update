//! Shared read-only scope for the live Dashboard and SLA. Historical
//! aggregates deliberately remain fleet-wide; current membership cannot be
//! retroactively applied to observations.
use super::*;
#[derive(Default,Clone,Deserialize,serde::Serialize)]
#[serde(default,deny_unknown_fields)]
pub(super) struct Scope{pub role:String,pub platform:String,pub environment:String,pub group:String}
impl Scope{
    pub(super) fn validate(&self)->Result<(),ApiError>{
        if !matches!(self.role.as_str(),""|"workstation"|"server"|"unknown")
            ||!matches!(self.platform.as_str(),""|"linux"|"macos")
            ||(!self.environment.is_empty()&&!valid_text(&self.environment,80))
            ||(!self.group.is_empty()&&self.group!="none"&&Uuid::parse_str(&self.group).is_err()){
            return Err(bad("invalid dashboard scope"))
        }
        Ok(())
    }
    pub(super) fn ids(&self,c:&Connection)->Result<BTreeSet<String>,ApiError>{
        let mut q=c.prepare("SELECT d.id FROM devices d
          LEFT JOIN device_roles r ON r.device_id=d.id
          LEFT JOIN policy_members m ON m.device_id=d.id
          LEFT JOIN policy_groups g ON g.id=m.group_id AND g.archived=0
          WHERE d.revoked=0 AND COALESCE((SELECT state FROM enrollments WHERE device_id=d.id),'approved')='approved'
          AND (?1='' OR COALESCE(r.override_role,json_extract(r.automatic_json,'$.role'),'unknown')=?1)
          AND (?2='' OR d.platform=?2)
          AND (?3='' OR COALESCE(r.environment,'')=?3)
          AND (?4='' OR (?4='none' AND g.id IS NULL) OR g.id=?4)")?;
        let rows=q.query_map(params![self.role,self.platform,self.environment,self.group],|r|r.get(0))?.collect::<Result<BTreeSet<String>,_>>()?;
        Ok(rows)
    }
}

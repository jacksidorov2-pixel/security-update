//! Signed, content-addressed agent releases. Signing key stays with the
//! operator; the agent and its privileged installer pin a root-owned public key.
use crate::{Platform,valid_text};
use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair,UnparsedPublicKey,ED25519}};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{io::{Read,Write},path::{Path,PathBuf}};
pub type Error=Box<dyn std::error::Error+Send+Sync>;
pub const MAX_BINARY:u64=32*1024*1024;
#[cfg(not(target_os="macos"))]
pub const TRUST_PATH:&str="/etc/isec-update/agent-release.pub";
#[cfg(target_os="macos")]
pub const TRUST_PATH:&str="/Library/Application Support/ISEC Update/agent-release.pub";
pub const MAC_AGENT_PATH:&str="/Library/PrivilegedHelperTools/ru.isec.update.agent";
pub const TARGETS: [(Platform,&str);4]=[(Platform::Linux,"x86_64"),(Platform::Linux,"aarch64"),(Platform::Macos,"x86_64"),(Platform::Macos,"aarch64")];
pub fn local_platform()->Platform{if cfg!(target_os="macos"){Platform::Macos}else{Platform::Linux}}
pub fn parse_platform(s:&str)->Option<Platform>{match s{"linux"=>Some(Platform::Linux),"macos"=>Some(Platform::Macos),_=>None}}
pub fn supported_target(platform:Platform,arch:&str)->bool{TARGETS.contains(&(platform,arch))}
pub fn minimum(platform:Platform)->(u32,u32,u32){match platform{Platform::Linux=>(0,4,9),Platform::Macos=>(0,8,1)}}
pub const AGENT_PATH:&str="/usr/local/bin/isec-agent";

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest{
    pub version:String,pub platform:Platform,pub arch:String,pub size:u64,
    pub sha256:String,pub public_key:String,pub signature:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Assignment{pub id:String,pub manifest:Manifest,pub next_reminder:i64}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Claim{pub id:String,pub manifest:Manifest,pub nonce:String}

pub fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
pub fn unhex<const N:usize>(s:&str)->Option<[u8;N]>{
    if s.len()!=N*2||!s.bytes().all(|b|b.is_ascii_hexdigit()){return None}
    let mut out=[0;N];for (i,b) in out.iter_mut().enumerate(){*b=u8::from_str_radix(&s[i*2..i*2+2],16).ok()?}
    Some(out)
}
pub fn version(v:&str)->Option<(u32,u32,u32)>{
    let mut p=v.split('.');
    let parse=|s:&str|if !s.is_empty()&&s.len()<=10&&s.bytes().all(|b|b.is_ascii_digit())&&(s=="0"||!s.starts_with('0')){s.parse::<u32>().ok()}else{None};
    let out=(parse(p.next()?)?,parse(p.next()?)?,parse(p.next()?)?);
    if p.next().is_some(){None}else{Some(out)}
}
// The identity is deliberately embedded only in the agent executable. It is
// independent of the operator-supplied manifest version and safe to inspect
// without executing an uploaded/downloaded binary.
pub const IDENTITY_PREFIX:&str="\0ISEC-AGENT-IDENTITY-V1:";
pub fn identity_required(v:&str)->bool{version(v).is_some_and(|v|v>=(0,4,9))}
pub fn verify_identity(bytes:&[u8],expected_version:&str,arch:&str)->Result<(),Error>{
    verify_identity_for(bytes,expected_version,Platform::Linux,arch)
}
pub fn verify_identity_for(bytes:&[u8],expected_version:&str,platform:Platform,arch:&str)->Result<(),Error>{
    if !version(expected_version).is_some_and(|v|v>=minimum(platform)){return Err("legacy agent builds without embedded identity cannot be published; use 0.4.9 or newer".into())}
    match platform{
        Platform::Linux=>{
            if bytes.len()<64||!bytes.starts_with(b"\x7fELF\x02\x01\x01"){return Err("not a supported Linux ELF64 agent executable".into())}
            let kind=u16::from_le_bytes([bytes[16],bytes[17]]);
            let machine=u16::from_le_bytes([bytes[18],bytes[19]]);
            if !matches!(kind,2|3)||!matches!((arch,machine),("x86_64",62)|("aarch64",183)){
                return Err("agent ELF architecture or executable type does not match manifest".into())
            }
        },
        Platform::Macos=>{
            // Thin little-endian Mach-O 64 MH_EXECUTE, never fat, dylib or script.
            if bytes.len()<32||!bytes.starts_with(&[0xcf,0xfa,0xed,0xfe]){return Err("not a thin macOS Mach-O executable".into())}
            let cpu=u32::from_le_bytes(bytes[4..8].try_into()?);
            let kind=u32::from_le_bytes(bytes[12..16].try_into()?);
            if kind!=2||!matches!((arch,cpu),("x86_64",0x01000007)|("aarch64",0x0100000c)){return Err("agent Mach-O architecture or executable type does not match manifest".into())}
        }
    }
    let prefix=IDENTITY_PREFIX.as_bytes();let mut found=None;
    for (offset,window) in bytes.windows(prefix.len()).enumerate(){
        if window!=prefix{continue}
        let tail=&bytes[offset+prefix.len()..];
        let Some(end)=tail.iter().take(34).position(|b|*b==0)else{continue};
        let Ok(value)=std::str::from_utf8(&tail[..end])else{continue};
        if version(value).is_none(){continue}
        if found.is_some_and(|old|old!=value){return Err("ambiguous embedded agent identity".into())}
        found=Some(value);
    }
    match found{
        Some(v) if v==expected_version=>Ok(()),
        Some(v)=>Err(format!("agent binary version {v} does not match requested {expected_version}").into()),
        None=>Err("binary has no embedded ISEC agent version identity; wrong or obsolete artifact".into())
    }
}
pub fn newer(target:&str,current:&str)->bool{matches!((version(target),version(current)),(Some(a),Some(b)) if a>b)}
impl Manifest{
    fn payload(&self)->Vec<u8>{
        let message=format!("ISEC-AGENT-RELEASE-V1\n{}\n{}\n{}\n{}\n{}\n",self.version,self.platform.as_str(),self.arch,self.size,self.sha256).into_bytes();
        if self.platform==Platform::Linux{return message}
        // OpenSSH SSHSIG (PROTOCOL.sshsig), namespace isec-release. Allows
        // stock macOS ssh-keygen -Y verify to check the SAME Ed25519 signature
        // without Homebrew, Xcode or a newly downloaded executable.
        let mut payload=b"SSHSIG".to_vec();
        let digest=sha2::Sha512::digest(&message);
        for field in [b"isec-release".as_slice(),b"".as_slice(),b"sha512".as_slice(),digest.as_slice()]{
            payload.extend_from_slice(&(field.len() as u32).to_be_bytes());payload.extend_from_slice(field);
        }
        payload
    }
    pub fn validate(&self)->Result<(),Error>{
        if version(&self.version).is_none()||!supported_target(self.platform,&self.arch)||self.platform==Platform::Macos&&!version(&self.version).is_some_and(|v|v>=minimum(self.platform))
            ||self.size==0||self.size>MAX_BINARY||unhex::<32>(&self.sha256).is_none()||self.sha256!=self.sha256.to_lowercase()
            ||unhex::<32>(&self.public_key).is_none()||self.public_key!=self.public_key.to_lowercase()||unhex::<64>(&self.signature).is_none(){return Err("invalid signed agent release manifest".into())}
        Ok(())
    }
    pub fn verify(&self,pin:&str)->Result<(),Error>{
        self.validate()?;
        if self.public_key!=pin{return Err("agent release signing key not trusted".into())}
        let key=unhex::<32>(pin).ok_or("invalid pinned signing key")?;
        let sig=unhex::<64>(&self.signature).ok_or("invalid release signature")?;
        UnparsedPublicKey::new(&ED25519,key).verify(&self.payload(),&sig).map_err(|_|"agent release signature verification failed")?;
        Ok(())
    }
    pub fn verify_binary(&self,pin:&str,bytes:&[u8])->Result<(),Error>{
        self.verify(pin)?;
        if bytes.len() as u64!=self.size||hex(&Sha256::digest(bytes))!=self.sha256{return Err("agent binary size or SHA-256 mismatch".into())}
        verify_identity_for(bytes,&self.version,self.platform,&self.arch)
    }
    pub fn compatible(&self,platform:Platform,arch:&str,current:&str)->bool{
        self.platform==platform&&self.arch==arch&&newer(&self.version,current)
    }
}
pub fn read_bounded(path:&Path,max:u64)->Result<Vec<u8>,Error>{
    let f=std::fs::File::open(path)?;
    if !f.metadata()?.is_file()||f.metadata()?.len()>max{return Err("release file is not a bounded regular file".into())}
    let mut bytes=Vec::new();f.take(max+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64>max{return Err("release file too large".into())}Ok(bytes)
}
pub fn current(dir:&Path)->Result<Manifest,Error>{
    load_current(&dir.join("current.json"))
}
fn load_current(path:&Path)->Result<Manifest,Error>{
    let m:Manifest=serde_json::from_slice(&read_bounded(path,8192)?)?;
    m.verify(&m.public_key)?;if !version(&m.version).is_some_and(|v|v>=minimum(m.platform)){return Err("legacy published agent release must be replaced with identity-verified build".into())}Ok(m)
}
pub fn manifest_name(platform:Platform,arch:&str)->Result<String,Error>{
    if !supported_target(platform,arch){return Err("unsupported release target".into())}
    Ok(if platform==Platform::Linux&&arch=="x86_64"{"current.json".into()}else{format!("current-{}-{arch}.json",platform.as_str())})
}
pub fn current_for(dir:&Path,platform:Platform,arch:&str)->Result<Manifest,Error>{
    let path=dir.join(manifest_name(platform,arch)?);
    let m=if platform==Platform::Linux&&arch=="aarch64"&&!path.exists(){current(dir)?}else{load_current(&path)?};
    if m.platform!=platform||m.arch!=arch{return Err("published target mismatch".into())}Ok(m)
}
pub fn currents(dir:&Path)->Vec<Manifest>{
    TARGETS.iter().filter_map(|(p,a)|current_for(dir,*p,a).ok()).collect()
}
pub fn binary_path(dir:&Path,m:&Manifest)->Result<PathBuf,Error>{
    m.validate()?;Ok(dir.join(format!("{}.bin",m.sha256)))
}
pub fn binary(dir:&Path,m:&Manifest)->Result<Vec<u8>,Error>{
    let bytes=read_bounded(&binary_path(dir,m)?,MAX_BINARY)?;m.verify_binary(&m.public_key,&bytes)?;Ok(bytes)
}
pub fn default_dir(db:&Path)->PathBuf{db.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new(".")).join("agent-releases")}
#[cfg(unix)]
pub fn trusted_path(path:&Path,file:bool)->Result<(),Error>{
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute(){return Err("trusted path must be absolute".into())}
    for (n,p) in path.ancestors().enumerate(){
        let m=std::fs::symlink_metadata(p)?;
        if m.uid()!=0||m.mode()&0o022!=0||(if n==0&&file{!m.is_file()}else{!m.is_dir()}){return Err(format!("trusted path {} is not protected (uid={}, mode={:o})",p.display(),m.uid(),m.mode()&0o7777).into())}
    }
    Ok(())
}
#[cfg(not(unix))]pub fn trusted_path(_: &Path,_:bool)->Result<(),Error>{Err("Unix trust path required".into())}
pub fn pinned_key()->Result<String,Error>{
    let path=Path::new(TRUST_PATH);trusted_path(path,true)?;
    let key=String::from_utf8(read_bounded(path,256)?)?.trim().to_lowercase();
    if unhex::<32>(&key).is_none(){return Err("invalid root-owned agent release public key".into())}Ok(key)
}
#[cfg(unix)]
fn create_private(path:&Path,bytes:&[u8])->Result<(),Error>{
    use std::os::unix::fs::OpenOptionsExt;
    let mut f=std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;f.sync_all()?;Ok(())
}
pub fn keygen(dir:&Path)->Result<(),Error>{
    std::fs::create_dir(dir)?;
    #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(dir,std::fs::Permissions::from_mode(0o700))?;}
    let pkcs8=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|"key generation failed")?;
    let key=Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_|"key initialization failed")?;
    create_private(&dir.join("private.pkcs8"),pkcs8.as_ref())?;
    create_private(&dir.join("agent-release.pub"),format!("{}\n",hex(key.public_key().as_ref())).as_bytes())?;
    println!("Created release signing key and public key. Keep private.pkcs8 outside the server service account.");Ok(())
}
pub fn sign(key_path:&Path,binary_path:&Path,version:&str,arch:&str,dir:&Path)->Result<Manifest,Error>{
    sign_for(key_path,binary_path,version,Platform::Linux,arch,dir)
}
pub fn sign_for(key_path:&Path,binary_path:&Path,version:&str,platform:Platform,arch:&str,dir:&Path)->Result<Manifest,Error>{
    let name=manifest_name(platform,arch)?;
    let bytes=read_bounded(binary_path,MAX_BINARY)?;
    verify_identity_for(&bytes,version,platform,arch)?;
    let private=read_bounded(key_path,4096)?;
    let key=Ed25519KeyPair::from_pkcs8(&private).map_err(|_|"invalid Ed25519 signing key")?;
    let mut m=Manifest{version:version.into(),platform,arch:arch.into(),size:bytes.len() as u64,sha256:hex(&Sha256::digest(&bytes)),public_key:hex(key.public_key().as_ref()),signature:"0".repeat(128)};
    m.validate()?;
    m.signature=hex(key.sign(&m.payload()).as_ref());m.verify_binary(&m.public_key,&bytes)?;
    std::fs::create_dir_all(dir)?;
    let mut f=tempfile::NamedTempFile::new_in(dir)?;f.write_all(&bytes)?;f.as_file().sync_all()?;f.persist(self::binary_path(dir,&m)?).map_err(|e|e.error)?;
    let mut f=tempfile::NamedTempFile::new_in(dir)?;f.write_all(&serde_json::to_vec_pretty(&m)?)?;f.as_file().sync_all()?;f.persist(dir.join(name)).map_err(|e|e.error)?;
    Ok(m)
}
pub fn valid_public_key(key:&str)->bool{valid_text(key,64)&&unhex::<32>(key).is_some()&&key==key.to_lowercase()}
#[cfg(test)]mod tests{
    use super::*;
    fn fixture(v:&str,arch:u16)->Vec<u8>{
        let mut b=vec![0;64];b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");b[16..18].copy_from_slice(&3u16.to_le_bytes());b[18..20].copy_from_slice(&arch.to_le_bytes());
        b.extend_from_slice(format!("{IDENTITY_PREFIX}{v}\0").as_bytes());b
    }
    #[test]fn signing_verification_and_rollback(){
        let d=tempfile::tempdir().unwrap();let key=d.path().join("key");keygen(&key).unwrap();
        let b=d.path().join("agent");let bytes=fixture("0.4.9",62);std::fs::write(&b,&bytes).unwrap();
        let m=sign(&key.join("private.pkcs8"),&b,"0.4.9","x86_64",&d.path().join("release")).unwrap();
        assert!(m.verify_binary(&m.public_key,&bytes).is_ok());
        assert!(m.verify_binary(&m.public_key,b"tampered").is_err());assert!(m.verify(&"0".repeat(64)).is_err());
        let mut bad=m.clone();bad.version="0.4.10".into();assert!(bad.verify(&m.public_key).is_err());
        assert!(m.compatible(Platform::Linux,"x86_64","0.4.8"));assert!(!m.compatible(Platform::Linux,"x86_64","0.4.9"));assert!(!m.compatible(Platform::Linux,"aarch64","0.4.8"));
        assert!(sign(&key.join("private.pkcs8"),&b,"0.4.10","x86_64",&d.path().join("wrong")).is_err());
        assert!(sign(&key.join("private.pkcs8"),&b,"0.4.9","aarch64",&d.path().join("wrong-arch")).is_err());
        assert!(!d.path().join("wrong").exists());assert!(!d.path().join("wrong-arch").exists());
        std::fs::write(&b,b"old binary without embedded identity").unwrap();
        assert!(sign(&key.join("private.pkcs8"),&b,"0.4.9","x86_64",&d.path().join("legacy")).is_err());
        let mut ambiguity=bytes.clone();ambiguity.extend_from_slice(format!("{IDENTITY_PREFIX}0.4.10\0").as_bytes());assert!(verify_identity(&ambiguity,"0.4.9","x86_64").is_err());
    }
}

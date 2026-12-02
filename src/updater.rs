//! An operator-signed updater is executable only after verifying its signature
//! against an independently pinned Ed25519 public key. Jobs never carry shell.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ring::signature::{UnparsedPublicKey, ED25519};

pub const MAX_SCRIPT_BYTES: usize = 512 * 1024;
pub const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdaterBundle {
    pub public_key: String,
    pub signature: String,
    pub script: String,
}

pub fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != 2 * N || !value.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    let mut result = [0; N];
    for (i, dst) in result.iter_mut().enumerate() {
        *dst = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(result)
}

impl UpdaterBundle {
    pub fn verify(&self, pinned_key: &str) -> Result<(), &'static str> {
        let pinned = decode_hex::<32>(pinned_key).ok_or("invalid pinned updater public key")?;
        let key = decode_hex::<32>(&self.public_key).ok_or("invalid bundle public key")?;
        let signature = decode_hex::<64>(&self.signature).ok_or("invalid updater signature")?;
        if pinned != key { return Err("updater signing key does not match the pinned key"); }
        if self.script.is_empty() || self.script.len() > MAX_SCRIPT_BYTES || self.script.contains('\0') {
            return Err("invalid updater script size or contents");
        }
        UnparsedPublicKey::new(&ED25519, pinned)
            .verify(self.script.as_bytes(), &signature)
            .map_err(|_| "updater signature verification failed")
    }

    pub fn sha256(&self) -> String {
        format!("{:x}", Sha256::digest(self.script.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
    fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
    #[test]
    fn rejects_tampering_and_wrong_signing_key() {
        let key = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap().as_ref()).unwrap();
        let script = "#!/bin/bash\nexit 0\n".to_string();
        let public_key = hex(key.public_key().as_ref());
        let mut bundle = UpdaterBundle { signature: hex(key.sign(script.as_bytes()).as_ref()), script, public_key: public_key.clone() };
        assert!(bundle.verify(&public_key).is_ok());
        assert!(bundle.verify(&"00".repeat(32)).is_err());
        bundle.script.push_str("echo tampered\n");
        assert!(bundle.verify(&public_key).is_err());
    }
}

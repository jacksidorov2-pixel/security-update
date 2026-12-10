use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=AGENT_VERSION");
    let file = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"))
        .join("AGENT_VERSION");
    let raw = fs::read_to_string(file).expect("read AGENT_VERSION");
    let version = raw.trim();
    let parts: Vec<_> = version.split('.').collect();
    assert!(
        parts.len() == 3 && parts.iter().all(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0')) && p.parse::<u32>().is_ok()
        }),
        "AGENT_VERSION must be a canonical numeric major.minor.patch"
    );
    println!("cargo:rustc-env=ISEC_AGENT_VERSION={version}");
}

//! Read-only Zypper package catalogue. The XML schema is documented upstream:
//! https://github.com/openSUSE/zypper/blob/master/src/output/xmlout.rnc
//! No repository operations, package installs or privilege elevation here.
use crate::{patch, Package, MAX_PACKAGES};
use quick_xml::{events::{BytesStart, Event}, Reader};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn distro(id: Option<&str>) -> bool {
    matches!(id, Some("opensuse" | "opensuse-leap" | "opensuse-tumbleweed" |
        "opensuse-microos" | "suse" | "sles" | "sled" | "sles_sap" | "slemicro" |
        "sle-micro" | "sl-micro"))
}

fn attrs(e: &BytesStart<'_>, reader: &Reader<&[u8]>) -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for a in e.attributes() {
        let a = a.ok()?;
        let key = std::str::from_utf8(a.key.as_ref()).ok()?.to_owned();
        let value = a.decode_and_unescape_value(reader.decoder()).ok()?.into_owned();
        if out.insert(key, value).is_some() { return None; }
    }
    Some(out)
}

/// A successful result requires one complete stream and one update list.
/// Errors, warnings (including skipped repos) and prompts invalidate the
/// whole observation instead of silently reporting zero updates.
pub(super) fn parse(raw: &str, packages: &[Package]) -> Option<Vec<(String, String)>> {
    if raw.len() > 16 * 1024 * 1024 { return None; }
    let mut installed = BTreeMap::<&str, BTreeSet<&str>>::new();
    for p in packages.iter().filter(|p| p.source == "rpm") {
        installed.entry(&p.name).or_default().insert(&p.version);
    }
    let mut reader = Reader::from_str(raw);
    let mut path = Vec::<String>::new();
    let (mut roots, mut statuses, mut lists, mut rows) = (0, 0, 0, 0usize);
    let mut candidates = BTreeMap::<String, Option<String>>::new();
    loop {
        let (e, empty) = match reader.read_event().ok()? {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(e) => {
                if path.pop()?.as_bytes() != e.name().as_ref() { return None; }
                continue;
            }
            Event::DocType(_) => return None,
            Event::Text(t) if path.is_empty() => {
                if !t.as_ref().iter().all(|b| b.is_ascii_whitespace()) { return None; }
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };
        let name = std::str::from_utf8(e.name().as_ref()).ok()?.to_owned();
        if path.len() > 64 { return None; }
        if path.is_empty() {
            if name != "stream" || roots != 0 { return None; }
            roots += 1;
        }
        if name == "message" {
            let a = attrs(&e, &reader)?;
            if a.get("type").map(String::as_str) != Some("info") { return None; }
        }
        if name == "prompt" { return None; }
        if path.iter().map(String::as_str).eq(["stream"]) && name == "update-status" {
            statuses += 1;
        }
        if path.iter().map(String::as_str).eq(["stream", "update-status"]) && name == "update-list" {
            lists += 1;
        }
        if path.iter().map(String::as_str).eq(["stream", "update-status", "update-list"]) {
            if name != "update" { return None; }
            rows += 1;
            if rows > MAX_PACKAGES { return None; }
            let a = attrs(&e, &reader)?;
            if a.get("kind")?.as_str() != "package" { return None; }
            let arch = a.get("arch")?;
            let key = format!("{}.{}", a.get("name")?, arch);
            if !patch::rpm_name(&key) { return None; }
            let target = patch::normalize_evr(a.get("edition")?)?;
            let old = a.get("edition-old").and_then(|v| patch::normalize_evr(v));
            // No architecture changes, new packages, downgrades, or guesses
            // about multiversion RPMs. Only exact installed -> target pairs.
            if a.get("arch-old").is_none_or(|v| v == arch) {
                if let (Some(old), Some(versions)) = (old, installed.get(key.as_str())) {
                    if versions.len() == 1 && versions.contains(old.as_str())
                        && patch::rpm_cmp(&target, &old) == Some(std::cmp::Ordering::Greater)
                    {
                        candidates.entry(key).and_modify(|v| {
                            if v.as_ref() != Some(&target) { *v = None; }
                        }).or_insert(Some(target));
                    }
                }
            }
        }
        if !empty { path.push(name); }
    }
    if !path.is_empty() || (roots, statuses, lists) != (1, 1, 1) { return None; }
    Some(candidates.into_iter().filter_map(|(n, v)| v.map(|v| (n, v))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn installed(name: &str, version: &str) -> Package {
        Package { source: "rpm".into(), name: name.into(), version: version.into(),
                  source_package: None, source_version: None,cask_identity:None }
    }
    fn xml(rows: &str) -> String {
        format!(r#"<?xml version="1.0"?><stream><message type="info">Reading installed packages...</message><update-status version="0.6"><update-list>{rows}</update-list></update-status></stream>"#)
    }
    #[test]
    fn exact_evr_and_architecture() {
        let inventory = vec![installed("demo.x86_64", "0:1.9-3"), installed("other.noarch", "1:2-1"),
            installed("kernel-default.x86_64", "0:1-1"), installed("kernel-default.x86_64", "0:2-1")];
        let raw = xml(r#"<update kind="package" name="demo" edition="1.10-3" arch="x86_64" edition-old="1.9-3"><summary>Fix &amp; update</summary><description>release</description><source url="https://example.invalid/repo" alias="repo"/></update>
          <update kind="package" name="other" edition="2:1-1" edition-old="1:2-1" arch="noarch"/>
          <update kind="package" name="other" edition="2:3-1" edition-old="1:2-1" arch="x86_64" arch-old="noarch"/>
          <update kind="package" name="kernel-default" edition="3-1" edition-old="2-1" arch="x86_64"/>
          <update kind="package" name="new" edition="2-1" arch="noarch"/>"#);
        assert_eq!(parse(&raw, &inventory), Some(vec![("demo.x86_64".into(), "0:1.10-3".into()),
            ("other.noarch".into(), "2:1-1".into())]));
        assert_eq!(parse(&xml(""), &inventory), Some(vec![]));
    }
    #[test]
    fn stale_malformed_and_ambiguous() {
        let inventory = vec![installed("demo.noarch", "0:2-1")];
        let good = r#"<update kind="package" name="demo" edition="3-1" edition-old="2-1" arch="noarch"/>"#;
        let other = r#"<update kind="package" name="demo" edition="4-1" edition-old="2-1" arch="noarch"/>"#;
        assert_eq!(parse(&xml(&format!("{good}{other}")), &inventory), Some(vec![]));
        for row in [
            r#"<update kind="package" name="demo" edition="1-1" edition-old="2-1" arch="noarch"/>"#,
            r#"<update kind="package" name="demo" edition="3-1" edition-old="1-1" arch="noarch"/>"#,
        ] { assert_eq!(parse(&xml(row), &inventory), Some(vec![])); }
        for raw in [
            "<stream/>".into(),
            "<stream><update-status><update-list></update-list></stream>".into(),
            "<!DOCTYPE stream><stream/>".into(),
            xml(good).replace("</stream>", "<message type=\"warning\">Repository skipped</message></stream>"),
            xml(good).replace("</stream>", "<prompt id=\"1\"/></stream>"),
            xml(good).replace("</stream>", "</stream><stream/>"),
            xml(r#"<update kind="package" name="demo" edition="not_an_evr" arch="noarch"/>"#),
        ] { assert_eq!(parse(&raw, &inventory), None, "{raw}"); }
    }
}

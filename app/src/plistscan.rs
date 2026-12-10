//! Native plist and iOS backup reader: XML and binary property lists, key/value rendering, and
//! `Manifest.db` inventory with MVT-style suspicious path/domain indicators. The read side of
//! libimobiledevice and the Mobile Verification Toolkit.

use plist::Value;
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeMap;
use std::path::Path;

pub fn is_plist(data: &[u8]) -> bool {
    data.starts_with(b"bplist00") || (data.len() > 16 && data[..data.len().min(512)].windows(6).any(|w| w == &b"<plist"[..]))
}

pub fn scan(path: &Path) -> Result<Vec<String>, String> {
    if path.is_dir() {
        return scan_dir(path);
    }
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if name == "manifest.db" || name.ends_with(".db") || name.ends_with(".sqlite") {
        return backup_db(path);
    }
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !is_plist(&data) {
        return Err("Not a plist (no bplist00 header or <plist element) and not a Manifest.db.".into());
    }
    let v = Value::from_reader(std::io::Cursor::new(data)).map_err(|e| format!("plist: {e}"))?;
    let mut lines = vec![format!("Plist        {}", path.display())];
    let mut body = Vec::new();
    render(&v, "root", 0, &mut body);
    let mut flags = Vec::new();
    indicators(&v, &mut flags);
    if !flags.is_empty() {
        lines.push(String::new());
        lines.push(format!("Indicators ({})", flags.len()));
        lines.extend(flags.iter().map(|f| format!("  {f}")));
    }
    lines.push(String::new());
    lines.extend(body);
    Ok(lines)
}

fn scan_dir(dir: &Path) -> Result<Vec<String>, String> {
    let manifest = dir.join("Manifest.db");
    if manifest.is_file() {
        let mut out = backup_db(&manifest)?;
        for name in ["Manifest.plist", "Status.plist", "Info.plist"] {
            let p = dir.join(name);
            if p.is_file() {
                if let Ok(data) = std::fs::read(&p) {
                    if let Ok(v) = Value::from_reader(std::io::Cursor::new(data)) {
                        if name == "Manifest.plist" {
                            out.push(String::new());
                            out.push("Backup metadata".into());
                            out.extend(backup_metadata(&v));
                        } else if name == "Status.plist" {
                            out.push(String::new());
                            out.push("Backup status".into());
                            out.extend(status_metadata(&v));
                        }
                        out.push(String::new());
                        out.push(format!("{name}"));
                        let mut body = Vec::new();
                        render(&v, "root", 0, &mut body);
                        out.extend(body.into_iter().take(120));
                    }
                }
            }
        }
        return Ok(out);
    }
    let mut found = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() && p.extension().map(|x| x.to_string_lossy().eq_ignore_ascii_case("plist")).unwrap_or(false) {
                if let Ok(data) = std::fs::read(&p) {
                    if let Ok(v) = Value::from_reader(std::io::Cursor::new(data)) {
                        found.push(p.display().to_string());
                        let mut body = Vec::new();
                        render(&v, "root", 0, &mut body);
                        found.extend(body.into_iter().take(80));
                    }
                }
            }
        }
    }
    if found.is_empty() {
        Err(format!("{}: no Manifest.db, Manifest.plist or .plist files found", dir.display()))
    } else {
        Ok(found)
    }
}

fn backup_db(path: &Path) -> Result<Vec<String>, String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut lines = vec![format!("iOS backup   {}", path.display())];
    let mut rows: Vec<(String, String, i64)> = Vec::new();
    let sql = "SELECT domain, relativePath, flags FROM Files LIMIT 1200";
    match conn.prepare(sql) {
        Ok(mut stmt) => {
            let mapped = stmt.query_map([], |r| Ok((r.get::<_, String>(0).unwrap_or_default(), r.get::<_, String>(1).unwrap_or_default(), r.get::<_, i64>(2).unwrap_or(0))));
            if let Ok(mapped) = mapped {
                for row in mapped.flatten() {
                    rows.push(row);
                }
            }
        }
        Err(e) => {
            lines.push(format!("Files query failed: {e}"));
            return Ok(lines);
        }
    }
    let mut domains: BTreeMap<String, usize> = BTreeMap::new();
    let mut suspicious = Vec::new();
    for (domain, rel, flags) in &rows {
        *domains.entry(domain.clone()).or_default() += 1;
        let low = format!("{domain}/{rel}").to_ascii_lowercase();
        if ["frida", "cydia", "sileo", "zebra", "substitute", "substrate", "jailbreak", "unc0ver", "checkra1n", "palera1n", "trollstore", "objection", "ssh", "authorized_keys", "configurationprofiles", "profiles", "keychain", "sms", "callhistory", "accounts", "onion", "tor", "vpn"]
            .iter()
            .any(|k| low.contains(k))
        {
            suspicious.push(format!("{domain}/{rel}  flags {flags}"));
        }
    }
    lines.push(format!("Files        {}", rows.len()));
    lines.push(format!("Domains      {}", domains.len()));
    for (d, n) in domains.iter().take(30) {
        lines.push(format!("  {d:<44} {n}"));
    }
    lines.push(String::new());
    lines.push(format!("Suspicious paths ({})", suspicious.len()));
    if suspicious.is_empty() {
        lines.push("  (none of the built-in MVT-style path indicators matched)".into());
    }
    for s in suspicious.iter().take(120) {
        lines.push(format!("  {s}"));
    }
    lines.push(String::new());
    lines.push("Files".into());
    for (domain, rel, flags) in rows.iter().take(200) {
        lines.push(format!("  {domain}/{rel}  [{}]", flag_label(*flags)));
    }
    lines.push("Only the Files table is read. Encrypted backup files are not decrypted.".into());
    Ok(lines)
}

fn flag_label(flags: i64) -> String {
    let mut parts = Vec::new();
    if flags & 1 != 0 {
        parts.push("file");
    }
    if flags & 2 != 0 {
        parts.push("dir");
    }
    if flags & 4 != 0 {
        parts.push("link");
    }
    if parts.is_empty() {
        format!("flags {flags}")
    } else {
        format!("{flags}: {}", parts.join("+"))
    }
}

fn dict_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_dictionary().and_then(|d| d.get(key))
}

fn short_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.chars().take(120).collect(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(n) => n.to_string(),
        Value::Real(f) => f.to_string(),
        Value::Date(d) => format!("{d:?}"),
        Value::Data(d) => format!("{} bytes", d.len()),
        _ => value_str(v).chars().take(120).collect(),
    }
}

fn backup_metadata(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(enc) = dict_get(v, "IsEncrypted").and_then(|x| x.as_boolean()) {
        out.push(format!("Encryption   {}", if enc { "encrypted backup" } else { "UNENCRYPTED backup (data at rest is readable)" }));
    } else {
        out.push("Encryption   not stated in Manifest.plist".into());
    }
    if let Some(pc) = dict_get(v, "WasPasscodeSet").and_then(|x| x.as_boolean()) {
        out.push(format!("Passcode     {}", if pc { "was set on the device" } else { "not set" }));
    }
    if let Some(pc) = dict_get(v, "PasscodeState").map(short_value) {
        out.push(format!("Passcode state {pc}"));
    }
    match dict_get(v, "BackupKeyBag").and_then(|x| x.as_data()) {
        Some(kb) => out.push(format!("Key bag      {} bytes (wrapped class keys)", kb.len())),
        None => out.push("Key bag      absent".into()),
    }
    for (key, label) in [("DeviceName", "Device"), ("ProductVersion", "iOS"), ("BuildVersion", "Build"), ("ProductType", "Model"), ("SerialNumber", "Serial"), ("UniqueIdentifier", "UDID")] {
        if let Some(x) = dict_get(v, key).map(short_value) {
            let shown = if key == "SerialNumber" || key == "UniqueIdentifier" {
                if x.len() > 8 { format!("{}...{}", &x[..4], &x[x.len() - 4..]) } else { x }
            } else {
                x
            };
            out.push(format!("{label:<12} {shown}"));
        }
    }
    if let Some(d) = dict_get(v, "LastBackupDate").map(short_value) {
        out.push(format!("Last backup  {d}"));
    }
    out
}

fn status_metadata(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for (key, label) in [("IsFullBackup", "Full backup"), ("SnapshotState", "Snapshot"), ("UUID", "UUID"), ("Date", "Date"), ("Version", "Version")] {
        if let Some(x) = dict_get(v, key).map(short_value) {
            out.push(format!("{label:<12} {x}"));
        }
    }
    out
}

fn render(v: &Value, key: &str, depth: usize, out: &mut Vec<String>) {
    if out.len() > 2000 || depth > 10 {
        return;
    }
    let ind = "  ".repeat(depth);
    match v {
        Value::Dictionary(d) => {
            out.push(format!("{ind}{key}:"));
            for (k, v) in d {
                render(v, k, depth + 1, out);
            }
        }
        Value::Array(a) => {
            out.push(format!("{ind}{key} [{} items]", a.len()));
            for (i, v) in a.iter().take(80).enumerate() {
                render(v, &format!("[{i}]"), depth + 1, out);
            }
            if a.len() > 80 {
                out.push(format!("{ind}  ... {} more", a.len() - 80));
            }
        }
        Value::String(s) => out.push(format!("{ind}{key} = {}", s.chars().take(500).collect::<String>())),
        Value::Boolean(b) => out.push(format!("{ind}{key} = {b}")),
        Value::Integer(n) => out.push(format!("{ind}{key} = {n}")),
        Value::Real(f) => out.push(format!("{ind}{key} = {f}")),
        Value::Date(d) => out.push(format!("{ind}{key} = {d:?}")),
        Value::Data(b) => out.push(format!("{ind}{key} = {} bytes  {}", b.len(), b.iter().take(24).map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "))),
        Value::Uid(u) => out.push(format!("{ind}{key} = uid {u:?}")),
        _ => out.push(format!("{ind}{key} = ?")),
    }
}

fn indicators(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Dictionary(d) => {
            for (k, v) in d {
                let kl = k.to_ascii_lowercase();
                if kl.contains("payloadtype") {
                    let s = value_str(v);
                    if s.to_ascii_lowercase().contains("configuration") || s.to_ascii_lowercase().contains("profile") {
                        out.push(format!("configuration profile payload: {s}"));
                    }
                }
                if kl.contains("payloadidentifier") || kl.contains("payloadorganization") || kl.contains("payloaddisplayname") {
                    out.push(format!("{k}: {}", value_str(v)));
                }
                if kl.contains("jailbreak") || kl.contains("cydia") || kl.contains("substrate") {
                    out.push(format!("jailbreak-related key: {k}"));
                }
                indicators(v, out);
            }
        }
        Value::Array(a) => {
            for v in a {
                indicators(v, out);
            }
        }
        _ => {}
    }
    out.truncate(80);
}

fn value_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Integer(n) => n.to_string(),
        Value::Boolean(b) => b.to_string(),
        _ => format!("{v:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_plist_renders() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string><key>PayloadIdentifier</key><string>com.example.test</string></dict></plist>"#;
        assert!(is_plist(xml));
        let v = Value::from_reader(std::io::Cursor::new(xml)).unwrap();
        let mut body = Vec::new();
        render(&v, "root", 0, &mut body);
        assert!(body.iter().any(|l| l.contains("PayloadType")));
        let mut flags = Vec::new();
        indicators(&v, &mut flags);
        assert!(flags.iter().any(|f| f.contains("configuration profile")));
    }

    #[test]
    fn backup_metadata_posture() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>IsEncrypted</key><false/>
<key>WasPasscodeSet</key><true/>
<key>ProductVersion</key><string>17.1</string>
<key>DeviceName</key><string>Test iPhone</string>
<key>SerialNumber</key><string>ABCDEF123456</string>
<key>BackupKeyBag</key><data>AAAA</data>
</dict></plist>"#;
        let v = Value::from_reader(std::io::Cursor::new(xml)).unwrap();
        let m = backup_metadata(&v).join("\n");
        assert!(m.contains("UNENCRYPTED"), "{m}");
        assert!(m.contains("Passcode") && m.contains("iOS") && m.contains("Key bag"), "{m}");
        assert!(m.contains("ABCD...3456"), "{m}");
        assert_eq!(flag_label(3), "3: file+dir");
    }

    #[test]
    fn manifest_db_reads() {
        let p = std::env::temp_dir().join(format!("rt-manifest-{}.db", std::process::id()));
        let conn = Connection::open(&p).unwrap();
        conn.execute_batch("CREATE TABLE Files(fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB); INSERT INTO Files VALUES('a','HomeDomain','Library/SMS/sms.db',1,x'00'); INSERT INTO Files VALUES('b','AppDomain-com.example','Documents/note.txt',1,x'00');").unwrap();
        drop(conn);
        let lines = backup_db(&p).unwrap();
        assert!(lines.iter().any(|l| l.contains("HomeDomain")));
        assert!(lines.iter().any(|l| l.contains("Suspicious paths")));
        let _ = std::fs::remove_file(p);
    }
}

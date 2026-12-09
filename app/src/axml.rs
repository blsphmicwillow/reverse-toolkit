//! Native Android binary XML (AXML) decoder: turns the compiled AndroidManifest.xml inside an
//! APK back into readable XML and pulls out what MobSF / Apktool / Androguard report first -
//! package, versions, SDK levels, permissions, components (and which are exported) and risky
//! flags. Static only; untrusted input, so every read is bounds-checked.

const RES_STRING_POOL: u16 = 0x0001;
const RES_XML: u16 = 0x0003;
const RES_XML_RESOURCE_MAP: u16 = 0x0180;
const RES_XML_START_ELEMENT: u16 = 0x0102;
const RES_XML_END_ELEMENT: u16 = 0x0103;
const NONE: u32 = 0xFFFF_FFFF;

pub struct Manifest {
    pub xml: Vec<String>,     // decoded, indented XML
    pub summary: Vec<String>, // MobSF-style findings
}

fn u16at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Attribute names are sometimes stripped from the string pool (obfuscators do this); the
/// resource map still gives the android:attr id, so name the ones that matter.
fn attr_by_res_id(id: u32) -> Option<&'static str> {
    Some(match id {
        0x0101_0001 => "label",
        0x0101_0002 => "icon",
        0x0101_0003 => "name",
        0x0101_0006 => "permission",
        0x0101_000f => "debuggable",
        0x0101_0010 => "exported",
        0x0101_020c => "minSdkVersion",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_0270 => "targetSdkVersion",
        0x0101_0280 => "allowBackup",
        0x0101_04ec => "usesCleartextTraffic",
        _ => return None,
    })
}

fn read_pool(d: &[u8], start: usize) -> Option<Vec<String>> {
    let count = u32at(d, start + 8)? as usize;
    let flags = u32at(d, start + 16)?;
    let strings_start = u32at(d, start + 20)? as usize;
    let utf8 = flags & 0x100 != 0;
    let mut out = Vec::with_capacity(count.min(65_536));
    for i in 0..count.min(65_536) {
        let off = start + strings_start + u32at(d, start + 28 + i * 4)? as usize;
        let s = if utf8 {
            // u8 utf16-length (1-2 bytes), u8 utf8-length (1-2 bytes), bytes
            let mut p = off;
            let skip = |p: &mut usize| -> Option<usize> {
                let b = *d.get(*p)? as usize;
                *p += 1;
                if b & 0x80 != 0 {
                    let b2 = *d.get(*p)? as usize;
                    *p += 1;
                    Some(((b & 0x7f) << 8) | b2)
                } else {
                    Some(b)
                }
            };
            skip(&mut p)?;
            let len = skip(&mut p)?;
            String::from_utf8_lossy(d.get(p..p + len)?).into_owned()
        } else {
            let mut len = u16at(d, off)? as usize;
            let mut p = off + 2;
            if len & 0x8000 != 0 {
                len = ((len & 0x7fff) << 16) | u16at(d, p)? as usize;
                p += 2;
            }
            let units: Vec<u16> = (0..len.min(1 << 16)).filter_map(|k| u16at(d, p + k * 2)).collect();
            String::from_utf16_lossy(&units)
        };
        out.push(s);
    }
    Some(out)
}

fn typed_value(pool: &[String], raw: u32, dtype: u8, data: u32) -> String {
    if raw != NONE {
        return pool.get(raw as usize).cloned().unwrap_or_default();
    }
    match dtype {
        0x03 => pool.get(data as usize).cloned().unwrap_or_default(),
        0x10 => (data as i32).to_string(),
        0x11 => format!("0x{data:x}"),
        0x12 => (data != 0).to_string(),
        0x01 => format!("@0x{data:08x}"),
        _ => format!("0x{data:x}"),
    }
}

struct Elem {
    name: String,
    attrs: Vec<(String, String)>,
}

pub fn is_axml(d: &[u8]) -> bool {
    u16at(d, 0) == Some(RES_XML)
}

pub fn decode(d: &[u8]) -> Result<Manifest, String> {
    if !is_axml(d) {
        return Err("not a binary AndroidManifest (AXML) file".into());
    }
    let mut pool: Vec<String> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    let mut elems: Vec<(usize, Elem)> = Vec::new(); // (depth, element) in document order
    let mut xml = Vec::new();
    let mut depth = 0usize;
    let mut off = u16at(d, 2).unwrap_or(8) as usize;
    let mut guard = 0;
    while off + 8 <= d.len() && guard < 200_000 {
        guard += 1;
        let (Some(ty), Some(size)) = (u16at(d, off), u32at(d, off + 4)) else { break };
        let size = size as usize;
        if size < 8 {
            break;
        }
        match ty {
            RES_STRING_POOL => pool = read_pool(d, off).ok_or("corrupt string pool")?,
            RES_XML_RESOURCE_MAP => res_ids = (0..(size - 8) / 4).filter_map(|i| u32at(d, off + 8 + i * 4)).collect(),
            RES_XML_START_ELEMENT => {
                let name = pool.get(u32at(d, off + 20).unwrap_or(NONE) as usize).cloned().unwrap_or_default();
                let attr_start = u16at(d, off + 24).unwrap_or(20) as usize;
                let attr_size = u16at(d, off + 26).unwrap_or(20) as usize;
                let count = u16at(d, off + 28).unwrap_or(0) as usize;
                let mut attrs = Vec::new();
                for i in 0..count.min(256) {
                    let a = off + 16 + attr_start + i * attr_size.max(20);
                    let (Some(ni), Some(raw), Some(dt), Some(data)) = (u32at(d, a + 4), u32at(d, a + 8), d.get(a + 15).copied(), u32at(d, a + 16)) else {
                        break;
                    };
                    let mut an = pool.get(ni as usize).cloned().unwrap_or_default();
                    if an.is_empty() {
                        an = res_ids.get(ni as usize).and_then(|&id| attr_by_res_id(id)).unwrap_or("?").to_string();
                    }
                    attrs.push((an, typed_value(&pool, raw, dt, data)));
                }
                let shown: String = attrs.iter().map(|(k, v)| format!(" {k}=\"{v}\"")).collect();
                xml.push(format!("{}<{name}{shown}>", "  ".repeat(depth)));
                elems.push((depth, Elem { name, attrs }));
                depth += 1;
            }
            RES_XML_END_ELEMENT => {
                depth = depth.saturating_sub(1);
                let name = pool.get(u32at(d, off + 20).unwrap_or(NONE) as usize).cloned().unwrap_or_default();
                xml.push(format!("{}</{name}>", "  ".repeat(depth)));
            }
            _ => {}
        }
        off += size;
    }
    if elems.is_empty() {
        return Err("no XML elements decoded".into());
    }
    Ok(Manifest { xml, summary: summarize(&elems) })
}

fn summarize(elems: &[(usize, Elem)]) -> Vec<String> {
    let get = |e: &Elem, k: &str| e.attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let mut out = Vec::new();
    let mut perms = Vec::new();
    let mut comps = Vec::new();
    let mut flags = Vec::new();
    let mut actions = Vec::new();
    // which component an intent-filter belongs to: the nearest open component above it
    let mut current_component: Option<usize> = None;
    for (depth, e) in elems {
        match e.name.as_str() {
            "manifest" => {
                out.push(format!("Package:        {}", get(e, "package").unwrap_or_default()));
                out.push(format!(
                    "Version:        {} (code {})",
                    get(e, "versionName").unwrap_or_default(),
                    get(e, "versionCode").unwrap_or_default()
                ));
            }
            "uses-sdk" => out.push(format!(
                "SDK:            min {}  target {}",
                get(e, "minSdkVersion").unwrap_or("-".into()),
                get(e, "targetSdkVersion").unwrap_or("-".into())
            )),
            "uses-permission" | "uses-permission-sdk-23" => {
                if let Some(p) = get(e, "name") {
                    perms.push(p);
                }
            }
            "application" => {
                for (k, risky) in [("debuggable", "true"), ("allowBackup", "true"), ("usesCleartextTraffic", "true")] {
                    if get(e, k).as_deref() == Some(risky) {
                        flags.push(format!("android:{k}=true"));
                    }
                }
            }
            "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                let exported = get(e, "exported");
                comps.push((e.name.clone(), get(e, "name").unwrap_or_default(), exported, false, *depth));
                current_component = Some(comps.len() - 1);
            }
            "intent-filter" => {
                if let Some(i) = current_component {
                    if *depth > comps[i].4 {
                        comps[i].3 = true;
                    }
                }
            }
            "action" => {
                if let Some(a) = get(e, "name") {
                    actions.push(a);
                }
            }
            _ => {}
        }
    }
    const DANGEROUS: &[&str] = &[
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_CALL_LOG", "RECORD_AUDIO", "CAMERA",
        "ACCESS_FINE_LOCATION", "READ_PHONE_STATE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
        "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
        "QUERY_ALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE",
    ];
    out.push(format!("Permissions ({}):", perms.len()));
    for p in &perms {
        let danger = DANGEROUS.iter().any(|d| p.ends_with(d));
        out.push(format!("  {}{p}", if danger { "[!] " } else { "    " }));
    }
    out.push(format!("Components ({}):", comps.len()));
    for (kind, name, exported, has_filter, _) in &comps {
        // pre-Android-12 rule: a component with an intent-filter is exported unless it says no
        let is_exported = match exported.as_deref() {
            Some("true") => true,
            Some("false") => false,
            _ => *has_filter,
        };
        out.push(format!("  {}{kind:<9} {name}", if is_exported { "[exported] " } else { "           " }));
    }
    if !actions.is_empty() {
        out.push(format!("Intent actions: {}", actions.join(", ")));
    }
    if flags.is_empty() {
        out.push("Risky flags:    none".into());
    } else {
        out.push(format!("Risky flags:    {}", flags.join(", ")));
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Build a minimal UTF-16 AXML document (test fixture; also used by archive tests).
    /// `elems` are (name, [(attr, string value)]) nested in order (each child of the previous).
    pub fn build(strings: &[&str], tree: &[(u32, Vec<(u32, u32)>)]) -> Vec<u8> {
        // string pool
        let mut data = Vec::new();
        let mut offs = Vec::new();
        for s in strings {
            offs.push(data.len() as u32);
            let units: Vec<u16> = s.encode_utf16().collect();
            data.extend((units.len() as u16).to_le_bytes());
            for u in units {
                data.extend(u.to_le_bytes());
            }
            data.extend([0, 0]);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let strings_start = 28 + 4 * strings.len() as u32;
        let mut pool = Vec::new();
        pool.extend(RES_STRING_POOL.to_le_bytes());
        pool.extend(28u16.to_le_bytes());
        pool.extend((strings_start + data.len() as u32).to_le_bytes());
        pool.extend((strings.len() as u32).to_le_bytes());
        pool.extend(0u32.to_le_bytes()); // styles
        pool.extend(0u32.to_le_bytes()); // flags: utf-16
        pool.extend(strings_start.to_le_bytes());
        pool.extend(0u32.to_le_bytes());
        for o in offs {
            pool.extend(o.to_le_bytes());
        }
        pool.extend(&data);

        let mut body = Vec::new();
        for (name, attrs) in tree {
            body.extend(RES_XML_START_ELEMENT.to_le_bytes());
            body.extend(16u16.to_le_bytes());
            body.extend((36 + 20 * attrs.len() as u32).to_le_bytes());
            body.extend([0u8; 8]); // line, comment
            body.extend(NONE.to_le_bytes()); // ns
            body.extend(name.to_le_bytes());
            body.extend(20u16.to_le_bytes());
            body.extend(20u16.to_le_bytes());
            body.extend((attrs.len() as u16).to_le_bytes());
            body.extend([0u8; 6]);
            for (an, av) in attrs {
                body.extend(NONE.to_le_bytes());
                body.extend(an.to_le_bytes());
                body.extend(av.to_le_bytes()); // raw string value
                body.extend(8u16.to_le_bytes());
                body.push(0);
                body.push(0x03);
                body.extend(av.to_le_bytes());
            }
        }
        for (name, _) in tree.iter().rev() {
            body.extend(RES_XML_END_ELEMENT.to_le_bytes());
            body.extend(16u16.to_le_bytes());
            body.extend(24u32.to_le_bytes());
            body.extend([0u8; 8]);
            body.extend(NONE.to_le_bytes());
            body.extend(name.to_le_bytes());
        }
        let mut doc = Vec::new();
        doc.extend(RES_XML.to_le_bytes());
        doc.extend(8u16.to_le_bytes());
        doc.extend((8 + pool.len() + body.len()).to_le_bytes()[..4].to_vec());
        doc.extend(pool);
        doc.extend(body);
        doc
    }

    pub fn sample() -> Vec<u8> {
        let s = [
            "manifest", "package", "com.evil.app", "uses-permission", "name", "android.permission.READ_SMS",
            "application", "debuggable", "true", "receiver", ".SmsSpy", "intent-filter", "action",
            "android.provider.Telephony.SMS_RECEIVED",
        ];
        build(
            &s,
            &[
                (0, vec![(1, 2)]),
                (3, vec![(4, 5)]),
                (6, vec![(7, 8)]),
                (9, vec![(4, 10)]),
                (11, vec![]),
                (12, vec![(4, 13)]),
            ],
        )
    }

    #[test]
    fn decodes_manifest_and_flags_risk() {
        let m = decode(&sample()).unwrap();
        let s = m.summary.join("\n");
        assert!(s.contains("Package:        com.evil.app"), "{s}");
        assert!(s.contains("[!] android.permission.READ_SMS"), "{s}");
        assert!(s.contains("android:debuggable=true"), "{s}");
        assert!(s.contains("[exported] receiver  .SmsSpy"), "{s}");
        assert!(s.contains("SMS_RECEIVED"), "{s}");
        assert!(m.xml[0].starts_with("<manifest package=\"com.evil.app\""), "{:?}", m.xml);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"not axml at all").is_err());
        // truncated header must not panic
        assert!(decode(&[3, 0, 8, 0, 255, 255]).is_err());
    }
}

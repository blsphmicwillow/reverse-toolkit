//! Native ZIP/APK/JAR explorer: parse the central directory and triage mobile/Java archives
//! (the first thing Apktool / JADX / MobSF / Androguard do before decompiling).

pub struct Entry {
    pub name: String,
    pub comp_size: u64,
    pub uncomp_size: u64,
    pub method: &'static str,
}

pub struct Archive {
    pub kind: &'static str,
    pub entries: Vec<Entry>,
    pub notes: Vec<String>,
    pub total: usize,
}

pub fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06")
}

fn u16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

/// Find the End Of Central Directory record (scanning back from the end, past any comment).
fn find_eocd(d: &[u8]) -> Option<usize> {
    let min = 22;
    if d.len() < min {
        return None;
    }
    let start = d.len().saturating_sub(min + 65535);
    (start..=d.len() - min).rev().find(|&i| &d[i..i + 4] == b"PK\x05\x06")
}

pub fn parse(data: &[u8], max_entries: usize) -> Result<Archive, String> {
    let eocd = find_eocd(data).ok_or("not a ZIP (no end-of-central-directory record)")?;
    let count = u16(data, eocd + 10) as usize;
    let cd_off = u32(data, eocd + 16) as usize;
    let mut entries = Vec::new();
    let mut off = cd_off;
    let mut names: Vec<String> = Vec::new();
    while off + 46 <= data.len() && &data[off..off + 4] == b"PK\x01\x02" {
        let method = u16(data, off + 10);
        let comp = u32(data, off + 20) as u64;
        let uncomp = u32(data, off + 24) as u64;
        let nlen = u16(data, off + 28) as usize;
        let elen = u16(data, off + 30) as usize;
        let clen = u16(data, off + 32) as usize;
        let name = String::from_utf8_lossy(data.get(off + 46..off + 46 + nlen).unwrap_or(&[])).into_owned();
        names.push(name.clone());
        if entries.len() < max_entries {
            entries.push(Entry {
                name,
                comp_size: comp,
                uncomp_size: uncomp,
                method: match method {
                    0 => "stored",
                    8 => "deflate",
                    12 => "bzip2",
                    14 => "lzma",
                    93 => "zstd",
                    _ => "other",
                },
            });
        }
        off += 46 + nlen + elen + clen;
    }

    let has = |n: &str| names.iter().any(|e| e == n || e.ends_with(n));
    let any = |n: &str| names.iter().any(|e| e.contains(n));
    let (kind, mut notes) = if has("AndroidManifest.xml") && any("classes.dex") {
        ("Android APK", vec!["AndroidManifest.xml + classes.dex present -> decompile DEX for Smali/Java".to_string()])
    } else if has("AndroidManifest.xml") {
        ("Android bundle", vec!["AndroidManifest.xml present".to_string()])
    } else if has("META-INF/MANIFEST.MF") && any(".class") {
        ("Java JAR", vec!["Java classes present -> decompile for source".to_string()])
    } else if any("Payload/") && any(".app/") {
        ("iOS IPA", vec!["Payload/*.app present (iOS application archive)".to_string()])
    } else if has("[Content_Types].xml") {
        ("Office/OOXML document", vec!["OOXML container (docx/xlsx/pptx)".to_string()])
    } else {
        ("ZIP archive", vec![])
    };
    let dex = names.iter().filter(|n| n.ends_with(".dex")).count();
    if dex > 0 {
        notes.push(format!("{dex} DEX file(s)"));
    }
    if any("lib/") {
        let abis: Vec<&str> = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"].into_iter().filter(|a| any(&format!("lib/{a}/"))).collect();
        if !abis.is_empty() {
            notes.push(format!("native libraries for: {}", abis.join(", ")));
        }
    }
    Ok(Archive { kind, entries, notes, total: count.max(names.len()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    // minimal zip: one stored entry "AndroidManifest.xml" + central dir + eocd
    fn apk_like() -> Vec<u8> {
        let name = b"AndroidManifest.xml";
        let mut cd = Vec::new();
        cd.extend(b"PK\x01\x02"); // central header
        cd.extend([0u8; 6]); // ver made/needed, flags
        cd.extend([0u8; 2]); // method = stored
        cd.extend([0u8; 4]); // time/date
        cd.extend([0u8; 4]); // crc
        cd.extend(5u32.to_le_bytes()); // comp size
        cd.extend(5u32.to_le_bytes()); // uncomp size
        cd.extend((name.len() as u16).to_le_bytes());
        cd.extend([0u8; 2]); // extra len
        cd.extend([0u8; 2]); // comment len
        cd.extend([0u8; 8]); // disk, attrs
        cd.extend([0u8; 4]); // local header off
        cd.extend(name);
        // second entry classes.dex
        let n2 = b"classes.dex";
        let cd2_start = cd.len();
        cd.extend(b"PK\x01\x02");
        cd.extend([0u8; 6]);
        cd.extend([0u8; 2]);
        cd.extend([0u8; 4]);
        cd.extend([0u8; 4]);
        cd.extend(5u32.to_le_bytes());
        cd.extend(5u32.to_le_bytes());
        cd.extend((n2.len() as u16).to_le_bytes());
        cd.extend([0u8; 2]);
        cd.extend([0u8; 2]);
        cd.extend([0u8; 8]);
        cd.extend([0u8; 4]);
        cd.extend(n2);
        let _ = cd2_start;

        let mut d = b"PK\x03\x04local-data-placeholder".to_vec();
        let cd_off = d.len();
        d.extend(&cd);
        // eocd
        d.extend(b"PK\x05\x06");
        d.extend([0u8; 4]); // disk numbers
        d.extend(2u16.to_le_bytes()); // entries this disk
        d.extend(2u16.to_le_bytes()); // total entries
        d.extend((cd.len() as u32).to_le_bytes()); // cd size
        d.extend((cd_off as u32).to_le_bytes()); // cd offset
        d.extend([0u8; 2]); // comment len
        d
    }

    #[test]
    fn detects_apk() {
        let a = parse(&apk_like(), 100).unwrap();
        assert_eq!(a.kind, "Android APK");
        assert_eq!(a.entries.len(), 2);
        assert!(a.entries.iter().any(|e| e.name == "classes.dex"));
        assert!(a.notes.iter().any(|n| n.contains("DEX")));
    }

    #[test]
    fn rejects_non_zip() {
        assert!(parse(b"\x7fELF not a zip", 10).is_err());
    }
}

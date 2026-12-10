//! Native ZIP/APK/JAR explorer: parse the central directory, extract entries (stored and
//! deflate, size-capped), and triage mobile/Java/Office archives - decode the binary
//! AndroidManifest, parse the DEX inside an APK, read a JAR manifest, and pull a VBA project
//! out of an OOXML file. The pass Apktool / JADX / MobSF / Androguard / olevba start with.

use std::io::Read;

/// Largest entry we will inflate (zip-bomb guard).
const MAX_EXTRACT: u64 = 64 << 20;

pub struct Entry {
    pub name: String,
    pub comp_size: u64,
    pub uncomp_size: u64,
    pub method: &'static str,
    local_off: u64,
    method_id: u16,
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
        let local_off = u32(data, off + 42) as u64;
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
                local_off,
                method_id: method,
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

/// Extract one entry's bytes (stored or deflate), capped at MAX_EXTRACT. Untrusted input:
/// every offset is checked, and inflation stops at the cap instead of trusting the header.
pub fn extract(data: &[u8], e: &Entry) -> Result<Vec<u8>, String> {
    let lo = e.local_off as usize;
    if data.get(lo..lo + 4) != Some(b"PK\x03\x04") {
        return Err(format!("{}: bad local header", e.name));
    }
    let le16 = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let (nlen, elen) = (le16(lo + 26).ok_or("truncated")?, le16(lo + 28).ok_or("truncated")?);
    let start = lo + 30 + nlen + elen;
    let comp = data.get(start..start + e.comp_size as usize).ok_or_else(|| format!("{}: data runs past end of file", e.name))?;
    match e.method_id {
        0 => Ok(comp.iter().take(MAX_EXTRACT as usize).copied().collect()),
        8 => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(comp).take(MAX_EXTRACT).read_to_end(&mut out).map_err(|err| format!("{}: inflate failed: {err}", e.name))?;
            Ok(out)
        }
        m => Err(format!("{}: compression method {m} not supported", e.name)),
    }
}

fn find<'a>(a: &'a Archive, name: &str) -> Option<&'a Entry> {
    a.entries.iter().find(|e| e.name == name)
}

/// Look inside the archive: what Apktool/MobSF/JADX/olevba show after unpacking.
/// Returns titled sections of text lines.
pub fn deep(data: &[u8], a: &Archive) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    // Android: signing block, binary manifest, DEX
    if find(a, "AndroidManifest.xml").is_some() || a.entries.iter().any(|e| e.name.ends_with(".dex")) {
        out.push(("APK signing (v2/v3 block)".into(), crate::apksign::scan(data)));
    }
    if let Some(e) = find(a, "AndroidManifest.xml") {
        match extract(data, e).and_then(|b| crate::axml::decode(&b)) {
            Ok(m) => {
                out.push(("Manifest analysis".into(), m.summary));
                out.push(("AndroidManifest.xml (decoded)".into(), m.xml));
            }
            Err(err) => out.push(("AndroidManifest.xml".into(), vec![err])),
        }
    }
    for e in a.entries.iter().filter(|e| e.name.ends_with(".dex")).take(8) {
        let lines = match extract(data, e).and_then(|b| crate::dex::parse(&b, 2000)) {
            Ok(info) => crate::dex::describe(&info, 400),
            Err(err) => vec![err],
        };
        out.push((format!("{} (DEX inside archive)", e.name), lines));
        if let Ok(info) = extract(data, e).and_then(|b| crate::dex::parse(&b, 2000)) {
            if !info.smali.is_empty() {
                let mut smali = Vec::new();
                for m in info.smali.iter().take(160) {
                    smali.push(format!("{}->{}{}", m.class, m.name, m.proto));
                    smali.extend(m.lines.iter().take(80).map(|l| format!("  {l}")));
                }
                if info.smali.len() > 160 {
                    smali.push(format!("... {} more methods", info.smali.len() - 160));
                }
                out.push((format!("{} (Smali)", e.name), smali));
                out.push((format!("{} (Java body view)", e.name), crate::smali::java_source(&info.smali, 80)));
                out.push((format!("{} (method xrefs)", e.name), crate::smali::xrefs(&info.smali, 40)));
            }
        }
    }
    // Java: manifest + main class + class count
    if let Some(e) = find(a, "META-INF/MANIFEST.MF") {
        if let Ok(b) = extract(data, e) {
            let text = String::from_utf8_lossy(&b);
            let mut lines: Vec<String> = text.lines().take(60).map(str::to_string).collect();
            let classes = a.entries.iter().filter(|e| e.name.ends_with(".class")).count();
            lines.push(format!("({classes} .class files in the archive)"));
            out.push(("META-INF/MANIFEST.MF".into(), lines));
        }
    }
    // Office OOXML with macros: vbaProject.bin is an OLE file holding the VBA project
    for e in a.entries.iter().filter(|e| e.name.ends_with("vbaProject.bin")).take(2) {
        let lines = match extract(data, e).and_then(|b| crate::office::parse(&b, 200)) {
            Ok(doc) => crate::office::describe(&doc, 200),
            Err(err) => vec![err],
        };
        out.push((format!("{} (VBA project)", e.name), lines));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real zip with deflate-compressed entries, written with flate2 (no fixture files).
    fn real_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, body) in files {
            let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(body).unwrap();
            let comp = enc.finish().unwrap();
            let lo = out.len() as u32;
            out.extend(b"PK\x03\x04");
            out.extend([20, 0, 0, 0, 8, 0, 0, 0, 0, 0]); // ver, flags, method=8, time, date
            out.extend([0u8; 4]); // crc (not checked)
            out.extend((comp.len() as u32).to_le_bytes());
            out.extend((body.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(&comp);
            cd.extend(b"PK\x01\x02");
            cd.extend([20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            cd.extend([0u8; 4]);
            cd.extend((comp.len() as u32).to_le_bytes());
            cd.extend((body.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0u8; 8]); // extra len, comment len, disk, internal attrs
            cd.extend(0u32.to_le_bytes()); // ext attrs
            cd.extend(lo.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&cd);
        out.extend(b"PK\x05\x06");
        out.extend([0u8; 4]);
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend([0u8; 2]);
        out
    }

    #[test]
    fn extracts_and_decodes_a_real_apk() {
        let manifest = crate::axml::tests::sample();
        let zip = real_zip(&[("AndroidManifest.xml", &manifest), ("META-INF/MANIFEST.MF", b"Main-Class: com.x.Main\r\n")]);
        let a = parse(&zip, 100).unwrap();
        let body = extract(&zip, &a.entries[0]).unwrap();
        assert_eq!(body, manifest, "deflate round-trip");
        let sections = deep(&zip, &a);
        let all: String = sections.iter().flat_map(|(t, l)| std::iter::once(t.clone()).chain(l.iter().cloned())).collect::<Vec<_>>().join("\n");
        assert!(all.contains("Package:        com.evil.app"), "{all}");
        assert!(all.contains("Main-Class: com.x.Main"), "{all}");
    }

    /// Manual check on a real file: RT_SAMPLE=/path/x.apk cargo test -- --ignored deep_on_sample --nocapture
    #[test]
    #[ignore]
    fn deep_on_sample() {
        let Ok(p) = std::env::var("RT_SAMPLE") else { return };
        let d = std::fs::read(p).unwrap();
        let a = parse(&d, 100_000).unwrap();
        println!("{} - {} entries", a.kind, a.total);
        for (t, l) in deep(&d, &a) {
            println!("== {t}");
            l.iter().take(25).for_each(|x| println!("{x}"));
        }
    }

    #[test]
    fn extract_rejects_bad_offsets() {
        let zip = real_zip(&[("a.txt", b"hello")]);
        let mut a = parse(&zip, 10).unwrap();
        a.entries[0].local_off = 999_999;
        assert!(extract(&zip, &a.entries[0]).is_err());
    }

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

#[cfg(test)]
mod apk_tests {
    /// RT_APK=/path/to/app.apk cargo test -- --ignored apk_sample --nocapture
    #[test]
    #[ignore]
    fn apk_sample() {
        let Ok(p) = std::env::var("RT_APK") else { return };
        let data = std::fs::read(p).expect("read apk");
        let a = super::parse(&data, 1000).expect("parse apk");
        println!("kind={} entries={} notes={:?}", a.kind, a.total, a.notes);
        for (title, lines) in super::deep(&data, &a) {
            println!("--- {title} ({} lines)", lines.len());
            for line in lines.iter().take(8) {
                println!("  {line}");
            }
        }
    }
}

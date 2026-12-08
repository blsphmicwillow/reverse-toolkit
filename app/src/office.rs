//! Native OLE / Compound File Binary reader for Office documents. It lists the streams of a
//! .doc / .xls / .ppt / .msi and flags a VBA macro project, which is the first pass that
//! Oletools (oleid / olevba) does. Static only: no macro code is run or decompiled.

use std::collections::HashSet;

const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const FREE: u32 = 0xFFFF_FFFF; // unused sector
const END: u32 = 0xFFFF_FFFE; // end of chain
const MAX_SECTORS: usize = 4096;
const MAX_ENTRIES: usize = 10_000;
const MAX_STREAMS: usize = 512;
const HEADER: usize = 512;

/// Streams that every Office file has; anything else next to a VBA project is a module.
const KNOWN: &[&str] = &[
    "worddocument",
    "0table",
    "1table",
    "data",
    "summaryinformation",
    "documentsummaryinformation",
    "compobj",
    "objectpool",
    "workbook",
    "book",
    "powerpoint document",
    "pictures",
    "current user",
    "binary",
    "_stringpool",
    "_stringdata",
    "__properties_version1.0",
];

pub struct Stream {
    pub name: String,
    pub size: u64,
}

pub struct Document {
    pub kind: &'static str,
    pub streams: Vec<Stream>,
    pub macro_modules: Vec<String>,
    pub notes: Vec<String>,
}

pub fn is_ole(data: &[u8]) -> bool {
    data.len() >= HEADER && data[..8] == MAGIC
}

fn u16at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Sector n starts after the 512 byte header, one sector later for each id.
fn sector_offset(sector: u32, sector_size: usize) -> Option<usize> {
    (sector as usize + 1).checked_mul(sector_size)
}

/// FAT sector ids from the header DIFAT and from any chained DIFAT sectors.
fn fat_sector_ids(data: &[u8], sector_size: usize) -> Vec<u32> {
    let mut ids: Vec<u32> = Vec::new();
    for i in 0..109 {
        if let Some(v) = u32at(data, 0x4c + i * 4) {
            if v < END {
                ids.push(v);
            }
        }
    }
    let per_sector = (sector_size / 4).max(2);
    let mut sector = u32at(data, 0x44).unwrap_or(END);
    let mut seen: HashSet<u32> = HashSet::new();
    let mut steps = 0;
    while sector < END && steps < 256 && seen.insert(sector) {
        let Some(off) = sector_offset(sector, sector_size) else { break };
        let Some(block) = data.get(off..off + sector_size) else { break };
        for i in 0..per_sector - 1 {
            if let Some(v) = u32at(block, i * 4) {
                if v < END {
                    ids.push(v);
                }
            }
        }
        sector = u32at(block, (per_sector - 1) * 4).unwrap_or(END);
        steps += 1;
    }
    let count = u32at(data, 0x2c).unwrap_or(0) as usize;
    if count > 0 {
        ids.truncate(count.min(1024));
    }
    ids.truncate(1024);
    ids
}

fn read_fat(data: &[u8], sector_size: usize) -> Vec<u32> {
    let per_sector = (sector_size / 4).max(1);
    let mut fat = Vec::new();
    for id in fat_sector_ids(data, sector_size) {
        let Some(off) = sector_offset(id, sector_size) else { continue };
        let Some(block) = data.get(off..off + sector_size) else { continue };
        for i in 0..per_sector {
            fat.push(u32at(block, i * 4).unwrap_or(FREE));
        }
    }
    fat
}

fn entry_name(e: &[u8]) -> String {
    let len = u16at(e, 0x40).unwrap_or(0) as usize;
    let units_len = (len.min(64) / 2).max(1);
    let mut units: Vec<u16> = Vec::with_capacity(units_len);
    for i in 0..units_len {
        match u16at(e, i * 2) {
            Some(0) => break,
            Some(v) => units.push(v),
            None => break,
        }
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

struct DirEntry {
    name: String,
    object: u8, // 1 storage, 2 stream, 5 root
    size: u64,
}

fn parse_entry(e: &[u8]) -> Option<DirEntry> {
    if e.len() < 128 {
        return None;
    }
    let object = *e.get(0x42)?;
    if object != 1 && object != 2 && object != 5 {
        return None;
    }
    Some(DirEntry { name: entry_name(e), object, size: u32at(e, 0x78).unwrap_or(0) as u64 })
}

fn read_directory(data: &[u8], fat: &[u32], sector_size: usize) -> Vec<DirEntry> {
    let mut out = Vec::new();
    let mut sector = u32at(data, 0x30).unwrap_or(END);
    let mut seen: HashSet<u32> = HashSet::new();
    let mut steps = 0;
    while sector < END && steps < MAX_SECTORS && out.len() < MAX_ENTRIES && seen.insert(sector) {
        let Some(off) = sector_offset(sector, sector_size) else { break };
        let Some(block) = data.get(off..off + sector_size) else { break };
        for e in block.chunks_exact(128) {
            if out.len() >= MAX_ENTRIES {
                break;
            }
            if let Some(entry) = parse_entry(e) {
                out.push(entry);
            }
        }
        sector = fat.get(sector as usize).copied().unwrap_or(END);
        steps += 1;
    }
    out
}

fn kind_of(names: &[String]) -> &'static str {
    let has = |n: &str| names.iter().any(|x| x.eq_ignore_ascii_case(n));
    if has("WordDocument") {
        "Word document"
    } else if has("Workbook") || has("Book") {
        "Excel workbook"
    } else if has("PowerPoint Document") {
        "PowerPoint presentation"
    } else if has("_StringPool") || has("_StringData") || has("Binary") && has("_Tables") {
        "MSI installer"
    } else if has("__properties_version1.0") {
        "Outlook message"
    } else {
        "OLE compound file"
    }
}

pub fn parse(data: &[u8], limit: usize) -> Result<Document, String> {
    if !is_ole(data) {
        return Err("not an OLE compound file (bad magic)".into());
    }
    let sector_shift = u16at(data, 0x1e).unwrap_or(9);
    let sector_size = match sector_shift {
        9 => 512usize,
        12 => 4096usize,
        other => return Err(format!("unsupported sector shift {other}")),
    };
    let fat = read_fat(data, sector_size);
    if fat.is_empty() {
        return Err("empty FAT: the file has no sector table".into());
    }
    let entries = read_directory(data, &fat, sector_size);
    if entries.is_empty() {
        return Err("empty directory: no entries found".into());
    }

    let names: Vec<String> = entries.iter().filter(|e| e.object == 2).map(|e| e.name.clone()).collect();
    let all_names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    let has_vba = all_names.iter().any(|n| n.eq_ignore_ascii_case("VBA") || n.eq_ignore_ascii_case("_VBA_PROJECT") || n.eq_ignore_ascii_case("dir"));

    let mut streams: Vec<Stream> = Vec::new();
    let mut macro_modules: Vec<String> = Vec::new();
    for e in entries.iter().filter(|e| e.object == 2) {
        if streams.len() < MAX_STREAMS && streams.len() < limit {
            streams.push(Stream { name: e.name.clone(), size: e.size });
        }
        if has_vba
            && macro_modules.len() < 200
            && !e.name.is_empty()
            && !KNOWN.iter().any(|k| e.name.eq_ignore_ascii_case(k))
        {
            macro_modules.push(e.name.clone());
        }
    }

    let mut notes = Vec::new();
    if has_vba {
        notes.push("VBA macro project present; macro source is not decompiled here".to_string());
    }
    if macro_modules.is_empty() && has_vba {
        notes.push("VBA project found but no separate module stream is visible".to_string());
    }
    if names.len() > streams.len() {
        notes.push(format!("{} streams total, showing {}", names.len(), streams.len()));
    }
    if sector_shift == 12 {
        notes.push("Version 4 container: 4096 byte sectors".to_string());
    }

    Ok(Document { kind: kind_of(&all_names), streams, macro_modules, notes })
}

pub fn describe(d: &Document, limit: usize) -> Vec<String> {
    let mut out = vec![
        format!("{}  ({} streams){}", d.kind, d.streams.len(), if d.macro_modules.is_empty() { "" } else { ", VBA project present" }),
        format!(
            "VBA modules: {}",
            if d.macro_modules.is_empty() { "(none)".to_string() } else { d.macro_modules.join(", ") }
        ),
        String::new(),
        format!("{:>10}  name", "size"),
    ];
    for s in d.streams.iter().take(limit) {
        out.push(format!("{:>10}  {}", s.size, s.name));
    }
    if d.streams.len() > limit {
        out.push(format!("... {} more streams", d.streams.len() - limit));
    }
    out.extend(d.notes.iter().map(|n| format!("note: {n}")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_name(e: &mut [u8], name: &str) {
        for (i, u) in name.encode_utf16().enumerate() {
            let o = i * 2;
            if o + 2 <= 64 {
                e[o..o + 2].copy_from_slice(&u.to_le_bytes());
            }
        }
        let len = ((name.encode_utf16().count() + 1) * 2) as u16;
        e[0x40..0x42].copy_from_slice(&len.to_le_bytes());
    }

    fn entry(name: &str, object: u8, size: u32) -> Vec<u8> {
        let mut e = vec![0u8; 128];
        put_name(&mut e, name);
        e[0x42] = object;
        e[0x74..0x78].copy_from_slice(&END.to_le_bytes());
        e[0x78..0x7c].copy_from_slice(&size.to_le_bytes());
        e
    }

    fn synth() -> Vec<u8> {
        let sector = 512usize;
        let mut d = vec![0u8; HEADER + sector * 2];
        d[..8].copy_from_slice(&MAGIC);
        d[0x1e..0x20].copy_from_slice(&9u16.to_le_bytes()); // 512 byte sectors
        d[0x20..0x22].copy_from_slice(&6u16.to_le_bytes()); // 64 byte mini sectors
        d[0x2c..0x30].copy_from_slice(&1u32.to_le_bytes()); // one FAT sector
        d[0x30..0x34].copy_from_slice(&1u32.to_le_bytes()); // first directory sector
        d[0x38..0x3c].copy_from_slice(&4096u32.to_le_bytes());
        d[0x3c..0x40].copy_from_slice(&END.to_le_bytes());
        d[0x44..0x48].copy_from_slice(&END.to_le_bytes());
        d[0x4c..0x50].copy_from_slice(&0u32.to_le_bytes()); // FAT sector 0
        for i in 1..109 {
            d[0x4c + i * 4..0x50 + i * 4].copy_from_slice(&FREE.to_le_bytes());
        }
        // FAT: sector 0 is the FAT itself, sector 1 is the single directory sector
        let fat_off = HEADER;
        for i in 0..(sector / 4) {
            d[fat_off + i * 4..fat_off + i * 4 + 4].copy_from_slice(&FREE.to_le_bytes());
        }
        d[fat_off..fat_off + 4].copy_from_slice(&END.to_le_bytes());
        d[fat_off + 4..fat_off + 8].copy_from_slice(&END.to_le_bytes());
        // directory sector 1
        let dir_off = HEADER + sector;
        let entries = [
            entry("Root Entry", 5, 0),
            entry("WordDocument", 2, 0x1000),
            entry("VBA", 1, 0),
            entry("Module1", 2, 0x200),
        ];
        for (i, e) in entries.iter().enumerate() {
            d[dir_off + i * 128..dir_off + i * 128 + 128].copy_from_slice(e);
        }
        d
    }

    #[test]
    fn parses_word_with_vba() {
        let d = synth();
        assert!(is_ole(&d));
        let doc = parse(&d, 100).unwrap();
        assert_eq!(doc.kind, "Word document");
        assert!(doc.streams.iter().any(|s| s.name == "WordDocument"));
        assert!(doc.macro_modules.iter().any(|m| m == "Module1"));
        assert!(doc.notes.iter().any(|n| n.contains("VBA")));
        let text = describe(&doc, 10).join("\n");
        assert!(text.contains("WordDocument") && text.contains("Word document"));
    }

    #[test]
    fn rejects_non_ole_and_garbage() {
        assert!(!is_ole(b"not an ole file"));
        assert!(parse(b"not an ole file at all", 10).is_err());
        let d = synth();
        assert!(parse(&d[..600], 10).is_err() || parse(&d[..600], 10).unwrap().streams.is_empty());
        // a header with a sector shift that we do not support
        let mut bad = d.clone();
        bad[0x1e..0x20].copy_from_slice(&7u16.to_le_bytes());
        assert!(parse(&bad, 10).is_err());
    }

    #[test]
    fn guide_names_are_readable() {
        assert_eq!(entry_name(&entry("Module1", 2, 0)), "Module1");
        assert_eq!(entry_name(&[0u8; 128]), "");
    }
}

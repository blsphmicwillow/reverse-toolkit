//! Native UEFI firmware reader: firmware volume headers, FFS files and section tables.
//! This is the read pass that UEFITool and CHIPSEC give you for a firmware image.
//! Static only, no code is run and nothing is decompressed.

pub struct Volume {
    pub offset: usize,
    pub size: u64,
    pub file_count: usize,
}

pub struct FileEntry {
    pub volume: usize,
    pub offset: usize,
    pub guid: String,
    pub kind: &'static str,
    pub size: u64,
    pub sections: Vec<&'static str>,
}

pub struct Firmware {
    pub volumes: Vec<Volume>,
    pub files: Vec<FileEntry>,
    pub notes: Vec<String>,
}

const MAX_VOLUMES: usize = 512;
const MAX_FILES: usize = 4000;
const MAX_SECTIONS: usize = 32;

fn u8_at(d: &[u8], o: usize) -> Option<u8> {
    d.get(o).copied()
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u64le(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8).map(|b| {
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        u64::from_le_bytes(a)
    })
}

fn u24le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 3).map(|b| b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16)
}

/// GUID in the UEFI packing: first three fields little-endian, rest byte order.
fn guid(d: &[u8], o: usize) -> Option<String> {
    let b = d.get(o..o + 16)?;
    Some(format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

fn file_kind(t: u8) -> &'static str {
    match t {
        0x01 => "RAW",
        0x02 => "FREEFORM",
        0x03 => "SECURITY_CORE",
        0x04 => "PEI_CORE",
        0x05 => "DXE_CORE",
        0x06 => "PEIM",
        0x07 => "DXE driver",
        0x08 => "COMBINED_PEIM_DRIVER",
        0x09 => "APPLICATION",
        0x0a => "SMM",
        0x0b => "FIRMWARE_VOLUME_IMAGE",
        0x0c => "COMBINED_SMM_DXE",
        0x0d => "SMM_CORE",
        0x0e => "MM_STANDALONE",
        0xf0 => "PAD",
        _ => "unknown",
    }
}

fn section_kind(t: u8) -> &'static str {
    match t {
        0x10 => "PE32",
        0x11 => "PIC",
        0x12 => "TE",
        0x13 => "DXE_DEPEX",
        0x14 => "VERSION",
        0x15 => "UI",
        0x16 => "COMPATIBILITY16",
        0x17 => "UI_NAME",
        0x18 => "CRC32",
        0x19 => "RAW",
        0x1a => "PAD",
        0x1b => "FREEFORM_GUIDED",
        0x1c => "PAD",
        0x1d => "UNCOMPRESSED",
        0x1e => "COMPRESSED",
        0x1f => "GUID_DEFINED",
        _ => "unknown",
    }
}

/// A validated volume: (start offset, length, header length).
fn volume_at(data: &[u8], sig: usize) -> Option<(usize, u64, usize)> {
    let start = sig.checked_sub(0x28)?;
    let len = u64le(data, start + 0x20)?;
    let hdr = u16le(data, start + 0x30)? as usize;
    if len < 0x48 || hdr < 0x38 || hdr as u64 > len {
        return None;
    }
    let end = (start as u64).checked_add(len)?;
    if end > data.len() as u64 {
        return None;
    }
    Some((start, len, hdr))
}

/// True when the data holds a firmware volume with a plausible header in front of the
/// `_FVH` signature. Capsules without a volume signature are not reported.
pub fn is_firmware(data: &[u8]) -> bool {
    if data.len() < 0x48 {
        return false;
    }
    let mut i = 0;
    while i + 4 <= data.len() {
        if &data[i..i + 4] == b"_FVH" && volume_at(data, i).is_some() {
            return true;
        }
        i += 4;
    }
    false
}

fn walk_sections(data: &[u8], start: usize, end: usize) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    let mut p = start;
    while p + 4 <= end && out.len() < MAX_SECTIONS {
        let size = u24le(data, p).unwrap_or(0) as usize;
        if size < 4 || p + size > end {
            break;
        }
        out.push(section_kind(u8_at(data, p + 3).unwrap_or(0)));
        p = (p + size + 3) & !3;
    }
    out
}

/// Walk one volume's file headers. Returns (file count, saw a 0xFFFFFF size field).
fn walk_volume(data: &[u8], start: usize, len: usize, hdr: usize, vol: usize, out: &mut Vec<FileEntry>, limit: usize) -> (usize, bool) {
    let end = start + len;
    let mut p = start + hdr;
    let mut count = 0;
    let mut resynced = false;
    let cap = MAX_FILES.min(limit.max(1));
    while p + 24 <= end && out.len() < cap {
        let Some(g) = guid(data, p) else { break };
        let ftype = u8_at(data, p + 18).unwrap_or(0);
        let size = u24le(data, p + 20).unwrap_or(0) as usize;
        if size == 0 {
            break;
        }
        if size == 0x00FF_FFFF {
            // the volume tail is a pad file with an open size: step to the next boundary
            let next = (p + 8) & !7;
            if next <= p {
                break;
            }
            p = next;
            resynced = true;
            continue;
        }
        if p + size > end {
            break;
        }
        let sections = if ftype == 0x01 || ftype == 0xf0 { Vec::new() } else { walk_sections(data, p + 24, p + size) };
        out.push(FileEntry { volume: vol, offset: p, guid: g, kind: file_kind(ftype), size: size as u64, sections });
        count += 1;
        p = (p + size + 7) & !7;
    }
    (count, resynced)
}

pub fn scan(data: &[u8], limit: usize) -> Firmware {
    let mut fw = Firmware { volumes: Vec::new(), files: Vec::new(), notes: Vec::new() };
    if data.len() < 0x48 {
        return fw;
    }
    let cap = MAX_VOLUMES.min(limit.max(1));
    let mut i = 0;
    let mut unknown_types: Vec<u8> = Vec::new();
    while i + 4 <= data.len() && fw.volumes.len() < cap {
        if &data[i..i + 4] == b"_FVH" {
            if let Some((start, len, hdr)) = volume_at(data, i) {
                let idx = fw.volumes.len();
                let (files, resynced) = walk_volume(data, start, len as usize, hdr, idx, &mut fw.files, limit);
                if resynced {
                    fw.notes.push(format!("Volume at {start:#x}: a 0xFFFFFF size field was found, walked to the next 8 byte boundary"));
                }
                fw.volumes.push(Volume { offset: start, size: len, file_count: files });
                i = start + len as usize;
                continue;
            }
        }
        i += 4;
    }
    for f in &fw.files {
        if f.kind == "unknown" {
            if let Some(t) = u8_at(data, f.offset + 18) {
                if !unknown_types.contains(&t) {
                    unknown_types.push(t);
                }
            }
        }
    }
    for t in unknown_types {
        fw.notes.push(format!("File type 0x{t:02x} has no known name (listed as unknown)"));
    }
    if fw.volumes.is_empty() {
        fw.notes.push("No firmware volume header found (needs an _FVH signature with a valid size)".into());
    }
    fw
}

pub fn describe(fw: &Firmware, limit: usize) -> Vec<String> {
    let mut out = vec![format!("{} firmware volume(s), {} FFS file(s)", fw.volumes.len(), fw.files.len())];
    for (i, v) in fw.volumes.iter().enumerate() {
        out.push(format!("volume {i}: offset {:#x}, {} bytes, {} files", v.offset, v.size, v.file_count));
    }
    out.extend(fw.notes.iter().map(|n| format!("note: {n}")));
    out.push(String::new());
    out.push(format!("{:>10}  {:<24} {:>8}  {:<36} sections", "offset", "kind", "size", "guid"));
    for f in fw.files.iter().take(limit) {
        let sections = if f.sections.is_empty() { "-".to_string() } else { f.sections.join(",") };
        out.push(format!("{:>12}  {:<24} {:>8}  {:<36} {}", format!("v{}:{:#x}", f.volume, f.offset), f.kind, f.size, f.guid, sections));
    }
    if fw.files.len() > limit {
        out.push(format!("... {} more files", fw.files.len() - limit));
    }
    if fw.files.is_empty() {
        out.push("(no FFS files inside the volumes)".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_fv() -> Vec<u8> {
        let len = 0x200usize;
        let hdr = 0x48usize;
        let mut d = vec![0u8; len];
        d[0x28..0x2c].copy_from_slice(b"_FVH");
        d[0x20..0x28].copy_from_slice(&(len as u64).to_le_bytes());
        d[0x30..0x32].copy_from_slice(&(hdr as u16).to_le_bytes());
        let f = hdr;
        let g: [u8; 16] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00];
        d[f..f + 16].copy_from_slice(&g);
        d[f + 18] = 0x07; // DXE driver
        let size = 0x60usize;
        d[f + 20..f + 23].copy_from_slice(&[size as u8, (size >> 8) as u8, (size >> 16) as u8]);
        d[f + 23] = 0xf8;
        let s = f + 24;
        let ssize = 0x30usize;
        d[s..s + 3].copy_from_slice(&[ssize as u8, (ssize >> 8) as u8, (ssize >> 16) as u8]);
        d[s + 3] = 0x10; // PE32
        d
    }

    #[test]
    fn finds_volume_and_driver() {
        let d = synth_fv();
        assert!(is_firmware(&d));
        let fw = scan(&d, 100);
        assert_eq!(fw.volumes.len(), 1, "{:?}", fw.notes);
        assert_eq!(fw.volumes[0].offset, 0);
        assert_eq!(fw.volumes[0].size, 0x200);
        assert_eq!(fw.volumes[0].file_count, 1);
        assert_eq!(fw.files.len(), 1);
        assert_eq!(fw.files[0].kind, "DXE driver");
        assert_eq!(fw.files[0].size, 0x60);
        assert_eq!(fw.files[0].guid, "44332211-6655-8877-99AA-BBCCDDEEFF00");
        assert_eq!(fw.files[0].sections, vec!["PE32"]);
        assert!(describe(&fw, 10).iter().any(|l| l.contains("44332211-6655-8877-99AA-BBCCDDEEFF00")));
    }

    #[test]
    fn garbage_and_truncated_input_is_safe() {
        assert!(!is_firmware(b"just some text"));
        assert!(scan(b"", 10).volumes.is_empty());
        assert!(scan(&[0xff; 512], 10).files.is_empty());
        let mut d = synth_fv();
        d.truncate(0x100); // volume claims 0x200 bytes
        assert!(!is_firmware(&d));
        let fw = scan(&d, 10);
        assert!(fw.volumes.is_empty());
        assert!(!fw.notes.is_empty());
    }

    #[test]
    fn walks_sections_and_stops_on_bad_size() {
        let mut d = synth_fv();
        let s = 0x48 + 24;
        // second section with an impossible size must stop the walk, not panic
        d[s + 0x30..s + 0x33].copy_from_slice(&[0xff, 0xff, 0x00]);
        d[s + 0x33] = 0x12;
        let fw = scan(&d, 10);
        assert_eq!(fw.files.len(), 1);
        assert_eq!(fw.files[0].sections, vec!["PE32"]);
        assert!(section_kind(0x1e) == "COMPRESSED" && file_kind(0x99) == "unknown");
    }
}

//! Native disk-image reader: MBR and GPT partition tables, FAT12/16/32 directory traversal with
//! long names and deleted entries, and read-only timeline output. The first pass Sleuth Kit /
//! Autopsy / Plaso do before carving and reporting.

use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

struct Image {
    r: Box<dyn ReadSeek>,
    len: u64,
}

impl Image {
    fn open(path: &Path) -> Result<Self, String> {
        let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let len = f.metadata().map_err(|e| e.to_string())?.len();
        Ok(Image { r: Box::new(f), len })
    }

    fn from_bytes(b: Vec<u8>) -> Self {
        let len = b.len() as u64;
        Image { r: Box::new(Cursor::new(b)), len }
    }

    fn read(&mut self, off: u64, len: usize) -> Option<Vec<u8>> {
        if off.checked_add(len as u64)? > self.len {
            return None;
        }
        self.r.seek(SeekFrom::Start(off)).ok()?;
        let mut b = vec![0u8; len];
        self.r.read_exact(&mut b).ok()?;
        Some(b)
    }
}

fn u16le(d: &[u8], o: usize) -> u16 {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0)
}
fn u32le(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0)
}
fn u64le(d: &[u8], o: usize) -> u64 {
    d.get(o..o + 8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])).unwrap_or(0)
}

struct Part {
    start: u64,
    size: u64,
    kind: String,
}

pub fn scan(path: &Path) -> Result<Vec<String>, String> {
    let mut img = Image::open(path)?;
    let mut lines = vec![format!("Image        {}", path.display()), format!("Size         {} bytes ({:.2} GiB)", img.len, img.len as f64 / (1u64 << 30) as f64)];
    let parts = partitions(&mut img);
    if parts.is_empty() {
        lines.push("Partitions   none (raw filesystem or unknown image)".into());
        let len = img.len;
        fs_at(&mut img, 0, len, &mut lines, 0);
    } else {
        lines.push(format!("Partitions   {}", parts.len()));
        for (i, p) in parts.iter().enumerate() {
            lines.push(format!("  [{i}] {:<34} start {:>12}  size {:>12}  ({:.2} GiB)", p.kind, p.start, p.size, p.size as f64 / (1u64 << 30) as f64));
            fs_at(&mut img, p.start, p.size, &mut lines, i);
        }
    }
    Ok(lines)
}

fn partitions(img: &mut Image) -> Vec<Part> {
    let Some(boot) = img.read(0, 512) else { return Vec::new() };
    if boot.get(510..512) != Some(&[0x55, 0xaa]) {
        return Vec::new();
    }
    let types: Vec<u8> = (0..4).map(|i| boot[446 + i * 16 + 4]).collect();
    if types.contains(&0xee) {
        return gpt(img);
    }
    let mut out = Vec::new();
    for i in 0..4 {
        let e = &boot[446 + i * 16..446 + (i + 1) * 16];
        let ty = e[4];
        let start = u32le(e, 8) as u64;
        let sectors = u32le(e, 12) as u64;
        if ty != 0 && sectors != 0 {
            out.push(Part { start: start * 512, size: sectors * 512, kind: format!("MBR type {ty:#04x}") });
        }
    }
    out
}

fn gpt(img: &mut Image) -> Vec<Part> {
    let Some(h) = img.read(512, 92) else { return Vec::new() };
    if &h[..8] != b"EFI PART" {
        return Vec::new();
    }
    let entry_lba = u64le(&h, 72);
    let count = u32le(&h, 80).min(128) as usize;
    let esize = u32le(&h, 84).max(128) as usize;
    let Some(table) = img.read(entry_lba * 512, count * esize) else { return Vec::new() };
    let mut out = Vec::new();
    for i in 0..count {
        let e = &table[i * esize..(i + 1) * esize];
        let first = u64le(e, 32);
        let last = u64le(e, 40);
        if first == 0 || last < first {
            continue;
        }
        let name: Vec<u16> = (0..36).map(|j| u16le(e, 56 + j * 2)).take_while(|c| *c != 0).collect();
        let name = String::from_utf16_lossy(&name);
        let kind = gpt_type(&e[..16]);
        out.push(Part { start: first * 512, size: (last - first + 1) * 512, kind: if name.is_empty() { kind } else { format!("{kind} ({name})") } });
    }
    out
}

fn gpt_type(g: &[u8]) -> String {
    let hex: String = g.iter().map(|b| format!("{b:02x}")).collect();
    match hex.as_str() {
        "28732ac11ff8d211ba4b00a0c93ec93b" => "EFI System".into(),
        "a2a0d0ebe5b9334487c068b6b72699c7" => "Microsoft basic data".into(),
        "ebd0a0a2b9e5443387c068b6b72699c7" => "Microsoft basic data".into(),
        "0fc63daf84834747e5e4163d4d2a2b2e" => "Linux filesystem".into(),
        "af3dc60f838472478e79331c2b4b6b6f" => "Linux swap".into(),
        "79d3d6e64dcc4741a2b6f9d1c3a3a8a4" => "Apple APFS".into(),
        "48465300f0a34747a6a8f5b1b7f8a7b8" => "Apple HFS+".into(),
        "005346480000aa11aa11003065430000" => "Apple HFS".into(),
        "00a0c93ec93b00000000000000000000" => "unused".into(),
        _ => format!("GPT {}", &hex[..hex.len().min(12)]),
    }
}

fn fs_at(img: &mut Image, start: u64, size: u64, lines: &mut Vec<String>, idx: usize) {
    let Some(head) = img.read(start, 4096) else { return };
    let prefix = format!("  [{idx}]");
    if head.get(3..11) == Some(b"NTFS    ") {
        lines.push(format!("{prefix} NTFS filesystem (not listed yet)"));
        return;
    }
    if head.get(3..11) == Some(b"EXFAT   ") {
        lines.push(format!("{prefix} exFAT filesystem (not listed yet)"));
        return;
    }
    if head.get(1024 + 56..1024 + 58) == Some(&[0x53, 0xef]) {
        lines.push(format!("{prefix} ext2/3/4 filesystem (metadata detected; directory pass is next)"));
        return;
    }
    if let Some(mut fat) = Fat::parse(&head) {
        fat.load_fat(img, start);
        lines.push(format!(
            "{prefix} FAT{}  label {:?}  {} B/sector  {} sectors/cluster  root entries {}  data start {}",
            fat.kind, fat.label, fat.bps, fat.spc, fat.root_entries, fat.data_start
        ));
        let mut recs = Vec::new();
        let root = if fat.kind == 32 {
            fat.read_chain(img, fat.root_cluster)
        } else {
            let root_off = start + (fat.reserved as u64 + fat.fats as u64 * fat.fat_size as u64) * fat.bps as u64;
            img.read(root_off, fat.root_entries as usize * 32)
        };
        if let Some(data) = root {
            fat.walk(img, &data, String::new(), 0, &mut recs);
        }
        lines.push(format!("{prefix} {} entries", recs.len()));
        for r in recs.iter().take(300) {
            lines.push(format!("{prefix}   {:<1} {:<52} {:>10}  cl {:>7}  {}", if r.dir { "D" } else { "F" }, r.path, r.size, r.cluster, r.mtime));
        }
        let deleted = recs.iter().filter(|r| r.deleted).count();
        if deleted > 0 {
            lines.push(format!("{prefix} {deleted} deleted entries retained"));
        }
        let mut timeline: Vec<&Rec> = recs.iter().filter(|r| !r.mtime.is_empty()).collect();
        timeline.sort_by(|a, b| b.mtime.cmp(&a.mtime));
        if !timeline.is_empty() {
            lines.push(format!("{prefix} Timeline (newest first)"));
            for r in timeline.iter().take(40) {
                lines.push(format!("{prefix}   {}  {}", r.mtime, r.path));
            }
        }
    } else {
        lines.push(format!("{prefix} no recognised filesystem at offset {start} (size {size})"));
    }
}

struct Fat {
    bps: u16,
    spc: u8,
    reserved: u16,
    fats: u8,
    root_entries: u16,
    fat_size: u32,
    root_cluster: u32,
    kind: u8,
    label: String,
    data_start: u64,
    part_start: u64,
    fat: Vec<u8>,
}

struct Rec {
    path: String,
    size: u32,
    cluster: u32,
    dir: bool,
    deleted: bool,
    mtime: String,
}

impl Fat {
    fn parse(boot: &[u8]) -> Option<Self> {
        let bps = u16le(boot, 11);
        let spc = *boot.get(13)?;
        if bps < 128 || spc == 0 {
            return None;
        }
        let reserved = u16le(boot, 14);
        let fats = *boot.get(16)?;
        let root_entries = u16le(boot, 17);
        let total16 = u16le(boot, 19) as u32;
        let fat16 = u16le(boot, 22) as u32;
        let total32 = u32le(boot, 32);
        let fat32 = u32le(boot, 36);
        let fat_size = if fat16 != 0 { fat16 } else { fat32 };
        let total = if total16 != 0 { total16 } else { total32 };
        if fats == 0 || fat_size == 0 || total == 0 {
            return None;
        }
        let root_dir_sectors = ((root_entries as u32 * 32) + bps as u32 - 1) / bps as u32;
        let data_sectors = total.saturating_sub(reserved as u32 + fats as u32 * fat_size + root_dir_sectors);
        let clusters = data_sectors / spc as u32;
        let kind = match boot.get(54..62) {
            Some(b"FAT12   ") => 12,
            Some(b"FAT16   ") => 16,
            _ => match boot.get(82..90) {
                Some(b"FAT32   ") => 32,
                _ if clusters < 4085 => 12,
                _ if clusters < 65525 => 16,
                _ => 32,
            },
        };
        let label_off = if kind == 32 { 71 } else { 43 };
        let label = String::from_utf8_lossy(boot.get(label_off..label_off + 11).unwrap_or(&[])).trim().to_string();
        let data_start = (reserved as u64 + fats as u64 * fat_size as u64 + root_dir_sectors as u64) * bps as u64;
        let fat = Vec::new();
        Some(Fat { bps, spc, reserved, fats, root_entries, fat_size, root_cluster: u32le(boot, 44), kind, label, data_start, part_start: 0, fat })
    }

    fn load_fat(&mut self, img: &mut Image, part_start: u64) {
        self.part_start = part_start;
        let off = part_start + self.reserved as u64 * self.bps as u64;
        self.fat = img.read(off, self.fat_size as usize * self.bps as usize).unwrap_or_default();
    }

    fn next(&self, cluster: u32) -> u32 {
        match self.kind {
            12 => {
                let i = cluster as usize * 3 / 2;
                let v = u16le(&self.fat, i);
                if cluster & 1 == 0 { (v & 0x0fff) as u32 } else { (v >> 4) as u32 }
            }
            16 => u16le(&self.fat, cluster as usize * 2) as u32,
            _ => u32le(&self.fat, cluster as usize * 4) & 0x0fff_ffff,
        }
    }

    fn chain(&self, mut c: u32) -> Vec<u32> {
        let mut out = Vec::new();
        for _ in 0..4096 {
            if c < 2 || c >= 0x0fff_fff7 {
                break;
            }
            out.push(c);
            let n = self.next(c);
            if n == c {
                break;
            }
            c = n;
        }
        out
    }

    fn read_chain(&mut self, img: &mut Image, cluster: u32) -> Option<Vec<u8>> {
        // load FAT lazily on first chain read
        if self.fat.is_empty() {
            return None;
        }
        let cs = self.bps as u64 * self.spc as u64;
        let mut out = Vec::new();
        for c in self.chain(cluster) {
            let off = self.part_start + self.data_start + (c as u64 - 2) * cs;
            if let Some(b) = img.read(off, cs as usize) {
                out.extend_from_slice(&b);
            }
            if out.len() > (16 << 20) {
                break;
            }
        }
        Some(out)
    }

    fn walk(&mut self, img: &mut Image, data: &[u8], path: String, depth: usize, out: &mut Vec<Rec>) {
        if depth > 4 || out.len() > 800 {
            return;
        }
        let mut lfn: Vec<(u8, Vec<u16>)> = Vec::new();
        for e in data.chunks_exact(32) {
            if e[0] == 0x00 {
                break;
            }
            let attr = e[11];
            if attr == 0x0f {
                let seq = e[0];
                let mut chars = Vec::new();
                for o in [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30] {
                    chars.push(u16le(e, o));
                }
                lfn.push((seq, chars));
                continue;
            }
            if attr & 0x08 != 0 {
                lfn.clear();
                continue;
            }
            let deleted = e[0] == 0xe5;
            let short = short_name(e);
            if short == "." || short == ".." {
                lfn.clear();
                continue;
            }
            let name = if lfn.is_empty() { short } else { long_name(&mut lfn) };
            let cluster = ((u16le(e, 20) as u32) << 16) | u16le(e, 26) as u32;
            let size = u32le(e, 28);
            let is_dir = attr & 0x10 != 0;
            let full = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
            if !name.is_empty() {
                out.push(Rec {
                    path: format!("{}{}", if deleted { "[deleted] " } else { "" }, full),
                    size,
                    cluster,
                    dir: is_dir,
                    deleted,
                    mtime: fat_time(u16le(e, 24), u16le(e, 22)),
                });
            }
            if is_dir && cluster >= 2 && !deleted {
                if let Some(child) = self.read_chain(img, cluster) {
                    self.walk(img, &child, full, depth + 1, out);
                }
            }
        }
    }
}

fn short_name(e: &[u8]) -> String {
    let mut base: Vec<u8> = e.get(..8).unwrap_or(&[]).to_vec();
    if base.first() == Some(&0x05) {
        base[0] = 0xe5;
    }
    let base = String::from_utf8_lossy(&base).trim_end().to_string();
    let ext = String::from_utf8_lossy(e.get(8..11).unwrap_or(&[])).trim_end().to_string();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

fn long_name(lfn: &mut Vec<(u8, Vec<u16>)>) -> String {
    lfn.sort_by_key(|(seq, _)| *seq & 0x1f);
    let mut units = Vec::new();
    for (_, chars) in lfn.iter() {
        for c in chars {
            if *c == 0 || *c == 0xffff {
                break;
            }
            units.push(*c);
        }
    }
    lfn.clear();
    String::from_utf16_lossy(&units)
}

fn fat_time(date: u16, time: u16) -> String {
    if date == 0 {
        return String::new();
    }
    let y = 1980 + (date >> 9);
    let m = (date >> 5) & 0xf;
    let d = date & 0x1f;
    let h = time >> 11;
    let mi = (time >> 5) & 0x3f;
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mbr_with_partition() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[446 + 4] = 0x0c;
        b[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        b[446 + 12..446 + 16].copy_from_slice(&100u32.to_le_bytes());
        b[510] = 0x55;
        b[511] = 0xaa;
        b
    }

    /// Minimal FAT16 image: boot sector, one FAT, one root entry, one data cluster.
    fn fat16_image() -> Vec<u8> {
        let bps = 512u32;
        let spc = 1u32;
        let reserved = 1u32;
        let fats = 1u32;
        let root_entries = 16u32;
        let total = 128u32;
        let fat_size = 16u32;
        let mut img = vec![0u8; (total * bps) as usize];
        img[0] = 0xeb;
        img[1] = 0x3c;
        img[2] = 0x90;
        img[3..11].copy_from_slice(b"MSDOS5.0");
        img[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        img[13] = spc as u8;
        img[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
        img[16] = fats as u8;
        img[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
        img[19..21].copy_from_slice(&(total as u16).to_le_bytes());
        img[22..24].copy_from_slice(&(fat_size as u16).to_le_bytes());
        img[54..62].copy_from_slice(b"FAT16   ");
        img[510] = 0x55;
        img[511] = 0xaa;
        let fat = (reserved * bps) as usize;
        img[fat..fat + 2].copy_from_slice(&0xfff8u16.to_le_bytes());
        img[fat + 2..fat + 4].copy_from_slice(&0xffffu16.to_le_bytes());
        img[fat + 4..fat + 6].copy_from_slice(&0xffffu16.to_le_bytes());
        let root = ((reserved + fats * fat_size) * bps) as usize;
        let e = &mut img[root..root + 32];
        e[..8].copy_from_slice(b"HELLO   ");
        e[8..11].copy_from_slice(b"TXT");
        e[11] = 0x20;
        e[26..28].copy_from_slice(&2u16.to_le_bytes());
        e[28..32].copy_from_slice(&5u32.to_le_bytes());
        let data = ((reserved + fats * fat_size + 1) * bps) as usize;
        img[data..data + 5].copy_from_slice(b"hello");
        img
    }

    #[test]
    fn mbr_partitions() {
        let mut img = Image::from_bytes(mbr_with_partition());
        let p = partitions(&mut img);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].start, 2048 * 512);
    }

    #[test]
    fn fat_listing() {
        let data = fat16_image();
        let mut img = Image::from_bytes(data);
        let head = img.read(0, 4096).unwrap();
        let mut fat = Fat::parse(&head).expect("fat");
        assert_eq!(fat.kind, 16);
        fat.load_fat(&mut img, 0);
        let root = img.read((fat.reserved as u64 + fat.fats as u64 * fat.fat_size as u64) * fat.bps as u64, fat.root_entries as usize * 32).unwrap();
        let mut recs = Vec::new();
        fat.walk(&mut img, &root, String::new(), 0, &mut recs);
        assert!(recs.iter().any(|r| r.path == "HELLO.TXT" && r.size == 5 && r.cluster == 2));
    }
}

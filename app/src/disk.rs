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

/// Read one file from a disk image by its path. Supports FAT, ext and NTFS.
pub fn extract(path: &Path, inner: &str) -> Result<Vec<String>, String> {
    let mut img = Image::open(path)?;
    let parts = partitions(&mut img);
    let mut candidates = Vec::new();
    if parts.is_empty() {
        let len = img.len;
        candidates.push((0u64, len));
    } else {
        for p in &parts {
            candidates.push((p.start, p.size));
        }
    }
    if inner.eq_ignore_ascii_case("ads") || inner.eq_ignore_ascii_case("streams") {
        let mut out = vec![format!("Image        {}", path.display()), "NTFS alternate data streams".into()];
        for (start, _) in candidates.iter().copied() {
            let Some(head) = img.read(start, 4096) else { continue };
            if head.get(3..11) != Some(b"NTFS    ") {
                continue;
            }
            let Some(n) = Ntfs::parse(&head) else { continue };
            let recs = n.records(&mut img, start, 60_000);
            out.extend(ntfs_ads(&recs));
        }
        if out.len() <= 2 {
            out.push("  (no NTFS filesystem or no alternate data streams found)".into());
        }
        return Ok(out);
    }
    let inode_req = inner.strip_prefix("inode:").and_then(|s| s.trim().parse::<u32>().ok());
    let rec_req = inner.strip_prefix("rec:").map(|s| s.split(':').collect::<Vec<_>>());
    for (start, size) in candidates {
        let data_opt = if let Some(ino) = inode_req {
            img.read(start, 4096).and_then(|head| Ext::parse(&head)?.read_inode_data(&mut img, start, ino))
        } else if let Some(parts) = &rec_req {
            let rec = parts.first().and_then(|s| s.trim().parse::<u32>().ok());
            let stream = parts.get(1).map(|s| s.trim()).filter(|s| !s.is_empty());
            match (rec, img.read(start, 4096)) {
                (Some(rec), Some(head)) => Ntfs::parse(&head).and_then(|n| n.read_record(&mut img, start, rec, stream)),
                _ => None,
            }
        } else {
            extract_at(&mut img, start, size, inner)
        };
        if let Some(data) = data_opt {
            let mut lines = vec![
                format!("Image        {}", path.display()),
                format!("Inner path   {inner}"),
                format!("Size         {} bytes", data.len()),
            ];
            let text: String = data.iter().take(4096).map(|b| if b.is_ascii_graphic() || *b == b'\n' || *b == b'\r' || *b == b'\t' { *b as char } else { '.' }).collect();
            let printable = data.iter().filter(|b| b.is_ascii_graphic() || **b == b'\n' || **b == b'\r' || **b == b'\t').count();
            lines.push(String::new());
            lines.push("Hex (first 512 bytes)".into());
            for (i, chunk) in data.chunks(16).take(32).enumerate() {
                lines.push(format!("  {:08x}  {:<48} |{}|", i * 16, chunk.iter().map(|b| format!("{b:02x} ")).collect::<String>(), chunk.iter().map(|b| if b.is_ascii_graphic() { *b as char } else { '.' }).collect::<String>()));
            }
            if data.len() > 512 {
                lines.push(format!("  ... {} more bytes", data.len() - 512));
            }
            if printable * 100 / data.len().max(1) > 70 {
                lines.push(String::new());
                lines.push("Text preview".into());
                lines.extend(text.lines().take(80).map(str::to_string));
            }
            return Ok(lines);
        }
    }
    Err(format!("{inner} was not found in any FAT/ext/NTFS filesystem in the image (use inode:N for an ext unlinked inode, or rec:N for an NTFS MFT record)"))
}

fn extract_at(img: &mut Image, start: u64, _size: u64, inner: &str) -> Option<Vec<u8>> {
    let head = img.read(start, 4096)?;
    let inner = inner.trim_start_matches('/');
    if head.get(3..11) == Some(b"NTFS    ") {
        let ntfs = Ntfs::parse(&head)?;
        return ntfs.read_file(img, start, inner);
    }
    if head.get(3..11) == Some(b"EXFAT   ") {
        let mut x = Exfat::parse(&head)?;
        x.load(img, start);
        let mut recs = Vec::new();
        if let Some(root) = x.read_chain(img, x.root) {
            x.walk(img, &root, String::new(), 0, &mut recs);
        }
        let r = recs.iter().find(|r| r.path.eq_ignore_ascii_case(inner))?;
        let mut data = if r.dir { Vec::new() } else { x.read_chain(img, r.cluster).unwrap_or_default() };
        data.truncate(r.size as usize);
        return Some(data);
    }
    if let Some(mut fat) = Fat::parse(&head) {
        fat.load_fat(img, start);
        return fat.read_file(img, start, inner);
    }
    if let Some(ext) = Ext::parse(&head) {
        return ext.read_file(img, start, inner);
    }
    None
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
        if let Some(ntfs) = Ntfs::parse(&head) {
            lines.push(format!("{prefix} NTFS  {} B/sector  {} B/cluster  MFT LCN {}  record {} B", ntfs.bps, ntfs.cluster_size, ntfs.mft_lcn, ntfs.record_size));
            let recs = ntfs.records(img, start, 5000);
            lines.push(format!("{prefix} {} MFT records ({} deleted)", recs.len(), recs.iter().filter(|r| !r.1.in_use).count()));
            for (path, r) in recs.iter().take(300) {
                lines.push(format!("{prefix}   {:<1} {:<58} {:>10}  rec {:>6}  {}{}", if r.is_dir { "D" } else { "F" }, path, r.size, r.rec_no, r.mtime, if r.streams.is_empty() { String::new() } else { format!("  ADS: {}", r.streams.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ")) }));
            }
        }
        return;
    }
    if head.get(3..11) == Some(b"EXFAT   ") {
        if let Some(mut x) = Exfat::parse(&head) {
            x.load(img, start);
            lines.push(format!("{prefix} exFAT  label {:?}  {} B/sector  {} B/cluster  root cluster {}", x.label, x.bps, x.cluster_size, x.root));
            let mut recs = Vec::new();
            if let Some(root) = x.read_chain(img, x.root) {
                x.walk(img, &root, String::new(), 0, &mut recs);
            }
            lines.push(format!("{prefix} {} entries", recs.len()));
            for r in recs.iter().take(300) {
                lines.push(format!("{prefix}   {:<1} {:<52} {:>10}  cl {:>7}  {}", if r.dir { "D" } else { "F" }, r.path, r.size, r.cluster, r.mtime));
            }
            let mut timeline: Vec<&Rec> = recs.iter().filter(|r| !r.mtime.is_empty()).collect();
            timeline.sort_by(|a, b| b.mtime.cmp(&a.mtime));
            if !timeline.is_empty() {
                lines.push(format!("{prefix} Timeline (newest first)"));
                for r in timeline.iter().take(40) {
                    lines.push(format!("{prefix}   {}  {}", r.mtime, r.path));
                }
            }
        }
        return;
    }
    if let Some(ext) = Ext::parse(&head) {
        lines.push(format!(
            "{prefix} ext2/3/4  label {:?}  {} B/block  {} inodes/group  inode size {}",
            ext.label, ext.bs, ext.inodes_per_group, ext.inode_size
        ));
        let mut recs = Vec::new();
        ext.walk(img, start, 2, "", 0, &mut recs);
        let deleted = ext.deleted_inodes(img, start, 200);
        lines.push(format!("{prefix} {} entries ({} deleted directory entries, {} unlinked inodes)", recs.len(), recs.iter().filter(|r| r.deleted).count(), deleted.len()));
        for r in recs.iter().take(300) {
            lines.push(format!("{prefix}   {:<1} {:<52} {:>10}  ino {:>7}  {}", if r.dir { "D" } else { "F" }, r.path, r.size, r.cluster, r.mtime));
        }
        for r in deleted.iter().take(80) {
            lines.push(format!("{prefix}   [deleted] {:<46} {:>10}  {}", r.path, r.size, r.mtime));
        }
        let mut timeline: Vec<&Rec> = recs.iter().chain(deleted.iter()).filter(|r| !r.mtime.is_empty()).collect();
        timeline.sort_by(|a, b| b.mtime.cmp(&a.mtime));
        if !timeline.is_empty() {
            lines.push(format!("{prefix} Timeline (newest first)"));
            for r in timeline.iter().take(40) {
                lines.push(format!("{prefix}   {}  {}", r.mtime, r.path));
            }
        }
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

fn runlist(d: &[u8], mut p: usize) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut lcn = 0i64;
    for _ in 0..1024 {
        let Some(&h) = d.get(p) else { break };
        if h == 0 {
            break;
        }
        p += 1;
        let len_size = (h & 0x0f) as usize;
        let off_size = (h >> 4) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            break;
        }
        let mut len = 0u64;
        for i in 0..len_size {
            len |= (*d.get(p + i).unwrap_or(&0) as u64) << (i * 8);
        }
        p += len_size;
        let mut off = 0i64;
        for i in 0..off_size {
            off |= (*d.get(p + i).unwrap_or(&0) as i64) << (i * 8);
        }
        if off_size > 0 && (off & (1 << (off_size * 8 - 1))) != 0 {
            off |= -1 << (off_size * 8);
        }
        p += off_size;
        lcn += off;
        if lcn >= 0 {
            out.push((lcn as u64, len));
        }
    }
    out
}

struct Ntfs {
    bps: u64,
    cluster_size: u64,
    mft_lcn: u64,
    record_size: usize,
}

#[derive(Clone)]
struct NtfsStream {
    name: String,
    size: u64,
    data_runs: Vec<(u64, u64)>,
    resident: Vec<u8>,
}

struct NtfsRec {
    rec_no: u32,
    parent: u32,
    name: String,
    is_dir: bool,
    in_use: bool,
    size: u64,
    mtime: String,
    data_runs: Vec<(u64, u64)>,
    resident: Vec<u8>,
    streams: Vec<NtfsStream>,
}

impl Ntfs {
    fn parse(boot: &[u8]) -> Option<Self> {
        if boot.get(3..11)? != b"NTFS    " {
            return None;
        }
        let bps = u16le(boot, 11) as u64;
        let spc = *boot.get(13)? as u64;
        if bps < 128 || spc == 0 {
            return None;
        }
        let cluster_size = bps * spc;
        let mft_lcn = u64le(boot, 48);
        let cpr = *boot.get(64)? as i8;
        let record_size = if cpr < 0 { 1usize << (-cpr as u32).min(20) } else { (cpr as u64 * cluster_size) as usize };
        if record_size < 256 || record_size > 65536 {
            return None;
        }
        Some(Ntfs { bps, cluster_size, mft_lcn, record_size })
    }

    fn read_record(&self, img: &mut Image, start: u64, rec_no: u32, stream: Option<&str>) -> Option<Vec<u8>> {
        let recs = self.records(img, start, 60_000);
        let (_, r) = recs.iter().find(|(_, r)| r.rec_no == rec_no)?;
        if let Some(stream) = stream {
            let st = r.streams.iter().find(|s| s.name.eq_ignore_ascii_case(stream))?;
            return self.read_data(img, start, st.size, &st.data_runs, &st.resident);
        }
        self.read_data(img, start, r.size, &r.data_runs, &r.resident)
    }

    fn read_file(&self, img: &mut Image, start: u64, inner: &str) -> Option<Vec<u8>> {
        let (base, stream) = match inner.rsplit_once(':') {
            Some((b, s)) if !s.is_empty() && !b.is_empty() => (b, Some(s)),
            _ => (inner, None),
        };
        let recs = self.records(img, start, 5000);
        let (_, r) = recs.iter().find(|(p, _)| p.eq_ignore_ascii_case(base))?;
        if let Some(stream) = stream {
            let st = r.streams.iter().find(|s| s.name.eq_ignore_ascii_case(stream))?;
            return self.read_data(img, start, st.size, &st.data_runs, &st.resident);
        }
        self.read_data(img, start, r.size, &r.data_runs, &r.resident)
    }

    fn read_data(&self, img: &mut Image, start: u64, size: u64, runs: &[(u64, u64)], resident: &[u8]) -> Option<Vec<u8>> {
        if !resident.is_empty() {
            return Some(resident.to_vec());
        }
        let mut data = Vec::new();
        for (lcn, count) in runs {
            if let Some(b) = img.read(start + lcn * self.cluster_size, (*count * self.cluster_size).min(16 << 20) as usize) {
                data.extend_from_slice(&b);
            }
            if data.len() > (16 << 20) {
                break;
            }
        }
        data.truncate(size as usize);
        Some(data)
    }

    fn records(&self, img: &mut Image, start: u64, max: usize) -> Vec<(String, NtfsRec)> {
        let data = self.mft_data(img, start);
        let mut raw = Vec::new();
        if data.len() >= self.record_size {
            for i in 0..max.min(data.len() / self.record_size) {
                let r = &data[i * self.record_size..(i + 1) * self.record_size];
                if let Some(mut rec) = self.record(r) {
                    rec.rec_no = i as u32;
                    raw.push(rec);
                }
            }
        } else {
            let mft = start + self.mft_lcn * self.cluster_size;
            for i in 0..max {
                let off = mft + i as u64 * self.record_size as u64;
                let Some(r) = img.read(off, self.record_size) else { break };
                if let Some(mut rec) = self.record(&r) {
                    rec.rec_no = i as u32;
                    raw.push(rec);
                }
            }
        }
        let map: std::collections::HashMap<u32, usize> = raw.iter().enumerate().map(|(i, r)| (r.rec_no, i)).collect();
        let mut out: Vec<(String, NtfsRec)> = raw
            .iter()
            .filter(|r| r.name != "." && !r.name.is_empty())
            .map(|r| {
                let mut path = r.name.clone();
                let mut parent = r.parent;
                for _ in 0..16 {
                    if parent == 5 || parent == r.rec_no {
                        break;
                    }
                    let Some(&pi) = map.get(&parent) else { break };
                    let p = &raw[pi];
                    if p.name == "." || p.name.is_empty() {
                        break;
                    }
                    path = format!("{}/{}", p.name, path);
                    parent = p.parent;
                }
                (path, NtfsRec { rec_no: r.rec_no, parent: r.parent, name: r.name.clone(), is_dir: r.is_dir, in_use: r.in_use, size: r.size, mtime: r.mtime.clone(), data_runs: r.data_runs.clone(), resident: r.resident.clone(), streams: r.streams.clone() })
            })
            .collect();
        out.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
        out
    }

    fn mft_data(&self, img: &mut Image, start: u64) -> Vec<u8> {
        let mft = start + self.mft_lcn * self.cluster_size;
        let Some(raw) = img.read(mft, self.record_size) else { return Vec::new() };
        let Some(fixed) = self.fixup(&raw) else { return Vec::new() };
        let attrs = u16le(&fixed, 20) as usize;
        let mut p = attrs;
        while p + 8 <= fixed.len() {
            let ty = u32le(&fixed, p);
            if ty == 0xffff_ffff {
                break;
            }
            let len = u32le(&fixed, p + 4) as usize;
            if len < 8 || p + len > fixed.len() {
                break;
            }
            if ty == 0x80 && fixed[p + 8] != 0 && fixed[p + 9] == 0 {
                let roff = u16le(&fixed, p + 32) as usize;
                let runs = runlist(&fixed[p..p + len], roff);
                let mut out = Vec::new();
                for (lcn, count) in runs {
                    if count == 0 {
                        continue;
                    }
                    let off = start + lcn * self.cluster_size;
                    if let Some(b) = img.read(off, (count * self.cluster_size).min(32 << 20) as usize) {
                        out.extend_from_slice(&b);
                    }
                    if out.len() > (32 << 20) {
                        break;
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
            p += len;
        }
        Vec::new()
    }

    fn fixup(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let mut rec = raw.to_vec();
        let usa_off = u16le(&rec, 4) as usize;
        let usa_count = u16le(&rec, 6) as usize;
        if usa_off + usa_count * 2 > rec.len() || usa_count < 2 {
            return None;
        }
        let usn = [rec[usa_off], rec[usa_off + 1]];
        for i in 1..usa_count {
            let end = i * self.bps as usize;
            if end > rec.len() || end < 2 {
                return None;
            }
            if rec[end - 2..end] != usn {
                return None;
            }
            let src = [rec[usa_off + i * 2], rec[usa_off + i * 2 + 1]];
            rec[end - 2..end].copy_from_slice(&src);
        }
        Some(rec)
    }

    fn record(&self, raw: &[u8]) -> Option<NtfsRec> {
        if raw.get(..4)? != b"FILE" {
            return None;
        }
        let rec = self.fixup(raw)?;
        let flags = u16le(&rec, 22);
        let in_use = flags & 1 != 0;
        let is_dir = flags & 2 != 0;
        let attrs = u16le(&rec, 20) as usize;
        let mut name = String::new();
        let mut parent = 5u32;
        let mut size = 0u64;
        let mut mtime = String::new();
        let mut data_runs: Vec<(u64, u64)> = Vec::new();
        let mut resident: Vec<u8> = Vec::new();
        let mut streams: Vec<NtfsStream> = Vec::new();
        let mut p = attrs;
        while p + 8 <= rec.len() {
            let ty = u32le(&rec, p);
            if ty == 0xffff_ffff {
                break;
            }
            let len = u32le(&rec, p + 4) as usize;
            if len < 8 || p + len > rec.len() {
                break;
            }
            let nonres = rec[p + 8] != 0;
            let name_len = rec[p + 9] as usize;
            if ty == 0x30 && !nonres && name_len == 0 {
                let vlen = u32le(&rec, p + 16) as usize;
                let voff = u16le(&rec, p + 20) as usize;
                if let Some(v) = rec.get(p + voff..p + voff + vlen) {
                    if v.len() >= 66 {
                        let ns = v[65];
                        if ns != 2 {
                            parent = (u64le(v, 0) & 0x0000_ffff_ffff_ffff) as u32;
                            let nlen = v[64] as usize;
                            let units: Vec<u16> = (0..nlen.min(255)).map(|i| u16le(v, 66 + i * 2)).collect();
                            name = String::from_utf16_lossy(&units);
                            size = u64le(v, 48);
                            mtime = filetime(u64le(v, 16));
                        }
                    }
                }
            } else if ty == 0x80 && name_len > 0 {
                let noff = u16le(&rec, p + 10) as usize;
                let units: Vec<u16> = (0..name_len / 2).map(|i| u16le(&rec, p + noff + i * 2)).collect();
                let name = String::from_utf16_lossy(&units);
                if !name.is_empty() {
                    let mut st = NtfsStream { name, size: 0, data_runs: Vec::new(), resident: Vec::new() };
                    if nonres {
                        st.size = u64le(&rec, p + 48);
                        let roff = u16le(&rec, p + 32) as usize;
                        st.data_runs = runlist(&rec[p..p + len], roff);
                    } else {
                        let vlen = u32le(&rec, p + 16) as usize;
                        let voff = u16le(&rec, p + 20) as usize;
                        st.size = vlen as u64;
                        if let Some(v) = rec.get(p + voff..p + voff + vlen) {
                            st.resident = v.to_vec();
                        }
                    }
                    streams.push(st);
                }
            } else if ty == 0x80 && name_len == 0 {
                if nonres {
                    size = u64le(&rec, p + 48);
                    let roff = u16le(&rec, p + 32) as usize;
                    data_runs = runlist(&rec[p..p + len], roff);
                } else {
                    let vlen = u32le(&rec, p + 16) as usize;
                    let voff = u16le(&rec, p + 20) as usize;
                    size = vlen as u64;
                    if let Some(v) = rec.get(p + voff..p + voff + vlen) {
                        resident = v.to_vec();
                    }
                }
            }
            p += len;
        }
        if name.is_empty() {
            return None;
        }
        Some(NtfsRec { rec_no: 0, parent, name, is_dir, in_use, size, mtime, data_runs, resident, streams })
    }
}

fn ntfs_ads(recs: &[(String, NtfsRec)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut count = 0usize;
    let mut records = 0usize;
    for (path, r) in recs {
        if r.streams.is_empty() {
            continue;
        }
        records += 1;
        out.push(format!("{path}  rec {}  [{} stream(s)]", r.rec_no, r.streams.len()));
        for st in &r.streams {
            out.push(format!("  :{:<32} {:>10} bytes", st.name, st.size));
            count += 1;
        }
    }
    if out.is_empty() {
        out.push("  (no named streams in the MFT records)".into());
    } else {
        out.insert(0, format!("{count} streams across {records} records"));
    }
    out
}

fn filetime(t: u64) -> String {
    if t == 0 {
        return String::new();
    }
    let secs = (t / 10_000_000) as i64 - 11_644_473_600;
    if secs < 0 {
        return String::new();
    }
    unix_time(secs as u32)
}

struct Exfat {
    bps: u64,
    cluster_size: u64,
    fat_off: u64,
    fat_len: u64,
    heap_off: u64,
    root: u32,
    label: String,
    part_start: u64,
    fat: Vec<u8>,
}

impl Exfat {
    fn parse(boot: &[u8]) -> Option<Self> {
        if boot.get(3..11)? != b"EXFAT   " {
            return None;
        }
        let bps_shift = *boot.get(108)?;
        let spc_shift = *boot.get(109)?;
        if bps_shift > 16 || spc_shift > 8 {
            return None;
        }
        let bps = 1u64 << bps_shift;
        let cluster_size = bps << spc_shift;
        let fat_off = u32le(boot, 80) as u64;
        let fat_len = u32le(boot, 84) as u64;
        let heap_off = u32le(boot, 88) as u64;
        let root = u32le(boot, 96);
        let label_units: Vec<u16> = (0..11).map(|i| u16le(boot, 112 + i * 2)).take_while(|c| *c != 0).collect();
        let label = String::from_utf16_lossy(&label_units);
        Some(Exfat { bps, cluster_size, fat_off, fat_len, heap_off, root, label, part_start: 0, fat: Vec::new() })
    }

    fn load(&mut self, img: &mut Image, part_start: u64) {
        self.part_start = part_start;
        self.fat = img.read(part_start + self.fat_off * self.bps, (self.fat_len * self.bps).min(16 << 20) as usize).unwrap_or_default();
    }

    fn next(&self, c: u32) -> u32 {
        u32le(&self.fat, c as usize * 4)
    }

    fn read_chain(&mut self, img: &mut Image, start: u32) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut c = start;
        for _ in 0..4096 {
            if c < 2 || c >= 0xffff_fff7 {
                break;
            }
            let off = self.part_start + self.heap_off * self.bps + (c as u64 - 2) * self.cluster_size;
            if let Some(b) = img.read(off, self.cluster_size as usize) {
                out.extend_from_slice(&b);
            }
            if out.len() > (16 << 20) {
                break;
            }
            let n = self.next(c);
            if n == c || n >= 0xffff_fff8 {
                break;
            }
            c = n;
        }
        Some(out)
    }

    fn walk(&mut self, img: &mut Image, data: &[u8], path: String, depth: usize, out: &mut Vec<Rec>) {
        if depth > 4 || out.len() > 800 {
            return;
        }
        let mut i = 0usize;
        while i + 32 <= data.len() {
            let ty = data[i];
            if ty == 0 {
                break;
            }
            if ty == 0x85 || ty == 0x05 {
                let deleted = ty == 0x05;
                let sec = data[i + 1] as usize;
                if sec < 2 || i + 32 * (sec + 1) > data.len() {
                    i += 32;
                    continue;
                }
                let attrs = u16le(data, i + 4);
                let mtime = exfat_time(u32le(data, i + 12));
                let stream = i + 32;
                let stream_ty = if deleted { 0x40 } else { 0xc0 };
                let name_ty = if deleted { 0x41 } else { 0xc1 };
                if data.get(stream) != Some(&stream_ty) {
                    i += 32;
                    continue;
                }
                let name_len = data[stream + 3] as usize;
                let first = u32le(data, stream + 20);
                let size = u64le(data, stream + 24);
                let mut units = Vec::new();
                for n in 0..sec.saturating_sub(1) {
                    let e = i + 32 * (n + 2);
                    if data.get(e) == Some(&name_ty) {
                        for c in 0..15 {
                            units.push(u16le(data, e + 2 + c * 2));
                        }
                    }
                }
                units.truncate(name_len);
                let name = String::from_utf16_lossy(&units);
                let is_dir = attrs & 0x10 != 0;
                if !name.is_empty() {
                    let full = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
                    let shown = if deleted { format!("[deleted] {full}") } else { full.clone() };
                    out.push(Rec {
                        path: shown,
                        size: size.min(u32::MAX as u64) as u32,
                        cluster: first,
                        dir: is_dir,
                        deleted,
                        mtime,
                    });
                    if is_dir && first >= 2 && !deleted {
                        if let Some(child) = self.read_chain(img, first) {
                            self.walk(img, &child, full, depth + 1, out);
                        }
                    }
                }
                i += 32 * (sec + 1);
                continue;
            }
            i += 32;
        }
    }
}

fn exfat_time(t: u32) -> String {
    if t == 0 {
        return String::new();
    }
    let y = 1980 + ((t >> 25) & 0x7f);
    let m = (t >> 21) & 0x0f;
    let d = (t >> 16) & 0x1f;
    let h = (t >> 11) & 0x1f;
    let mi = (t >> 5) & 0x3f;
    let s = (t & 0x1f) * 2;
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}")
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

#[derive(Debug)]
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

impl Fat {
    fn read_file(&mut self, img: &mut Image, start: u64, inner: &str) -> Option<Vec<u8>> {
        let root = if self.kind == 32 {
            self.read_chain(img, self.root_cluster)
        } else {
            let root_off = start + (self.reserved as u64 + self.fats as u64 * self.fat_size as u64) * self.bps as u64;
            img.read(root_off, self.root_entries as usize * 32)
        }?;
        let mut recs = Vec::new();
        self.walk(img, &root, String::new(), 0, &mut recs);
        let r = recs.iter().find(|r| r.path.eq_ignore_ascii_case(inner))?;
        let mut data = self.read_chain(img, r.cluster).unwrap_or_default();
        data.truncate(r.size as usize);
        Some(data)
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

    fn exfat_image() -> Vec<u8> {
        let bps = 512u32;
        let mut img = vec![0u8; bps as usize * 8];
        img[3..11].copy_from_slice(b"EXFAT   ");
        img[80..84].copy_from_slice(&1u32.to_le_bytes()); // fat offset sector
        img[84..88].copy_from_slice(&1u32.to_le_bytes()); // fat length
        img[88..92].copy_from_slice(&2u32.to_le_bytes()); // cluster heap sector
        img[92..96].copy_from_slice(&16u32.to_le_bytes()); // cluster count
        img[96..100].copy_from_slice(&2u32.to_le_bytes()); // root cluster
        img[108] = 9; // 512 B sector
        img[109] = 0; // 1 sector/cluster
        let fat = bps as usize;
        img[fat..fat + 4].copy_from_slice(&0xfffffff8u32.to_le_bytes());
        img[fat + 4..fat + 8].copy_from_slice(&0xffffffffu32.to_le_bytes());
        img[fat + 8..fat + 12].copy_from_slice(&0xffffffffu32.to_le_bytes());
        img[fat + 12..fat + 16].copy_from_slice(&0xffffffffu32.to_le_bytes());
        let heap = 2 * bps as usize;
        let e = &mut img[heap..heap + 32 * 4];
        e[0] = 0x85;
        e[1] = 2;
        e[4..6].copy_from_slice(&0x20u16.to_le_bytes());
        e[32] = 0xc0;
        e[35] = 5;
        e[32 + 20..32 + 24].copy_from_slice(&3u32.to_le_bytes());
        e[32 + 24..32 + 32].copy_from_slice(&5u64.to_le_bytes());
        e[64] = 0xc1;
        for (i, c) in "HELLO".encode_utf16().enumerate() {
            e[64 + 2 + i * 2..64 + 4 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        let data = heap + bps as usize;
        img[data..data + 5].copy_from_slice(b"hello");
        img
    }

    /// One FILE record carrying a resident unnamed $DATA and a named resident stream.
    fn ntfs_record_with_ads() -> Vec<u8> {
        let mut rec = vec![0u8; 1024];
        rec[..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[20..22].copy_from_slice(&0x38u16.to_le_bytes());
        rec[22..24].copy_from_slice(&1u16.to_le_bytes());
        let mut p = 0x38usize;
        // $FILE_NAME
        rec[p..p + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[p + 4..p + 8].copy_from_slice(&112u32.to_le_bytes());
        rec[p + 8] = 0;
        rec[p + 9] = 0;
        rec[p + 16..p + 20].copy_from_slice(&88u32.to_le_bytes());
        rec[p + 20..p + 22].copy_from_slice(&24u16.to_le_bytes());
        let v = p + 24;
        rec[v + 48..v + 56].copy_from_slice(&4u64.to_le_bytes());
        rec[v + 64] = 11;
        rec[v + 65] = 0;
        for (i, c) in "adstest.txt".encode_utf16().enumerate() {
            rec[v + 66 + i * 2..v + 68 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        p += 112;
        // unnamed $DATA, resident "main"
        rec[p..p + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[p + 4..p + 8].copy_from_slice(&32u32.to_le_bytes());
        rec[p + 8] = 0;
        rec[p + 9] = 0;
        rec[p + 16..p + 20].copy_from_slice(&4u32.to_le_bytes());
        rec[p + 20..p + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[p + 24..p + 28].copy_from_slice(b"main");
        p += 32;
        // named $DATA "secret", resident "hi"
        rec[p..p + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[p + 4..p + 8].copy_from_slice(&48u32.to_le_bytes());
        rec[p + 8] = 0;
        rec[p + 9] = 12;
        rec[p + 10..p + 12].copy_from_slice(&24u16.to_le_bytes());
        rec[p + 16..p + 20].copy_from_slice(&2u32.to_le_bytes());
        rec[p + 20..p + 22].copy_from_slice(&36u16.to_le_bytes());
        for (i, c) in "secret".encode_utf16().enumerate() {
            rec[p + 24 + i * 2..p + 26 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        rec[p + 36..p + 38].copy_from_slice(b"hi");
        p += 48;
        rec[p..p + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        rec[0x30] = 0xaa;
        rec[0x31] = 0xbb;
        rec[510] = 0xaa;
        rec[511] = 0xbb;
        rec[1022] = 0xaa;
        rec[1023] = 0xbb;
        rec
    }

    #[test]
    fn ntfs_named_stream() {
        let mut boot = vec![0u8; 512];
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[64] = (-10i8) as u8;
        let n = Ntfs::parse(&boot).expect("ntfs");
        let r = n.record(&ntfs_record_with_ads()).expect("record");
        assert_eq!(r.name, "adstest.txt");
        assert_eq!(r.streams.len(), 1);
        assert_eq!(r.streams[0].name, "secret");
        assert_eq!(r.streams[0].resident, b"hi");
        let mut img = Image::from_bytes(Vec::new());
        assert_eq!(n.read_data(&mut img, 0, 4, &[], &r.resident).as_deref(), Some(&b"main"[..]));
    }

    #[test]
    fn fat_file_extract() {
        let p = std::env::temp_dir().join(format!("rt-fat-{}.img", std::process::id()));
        std::fs::write(&p, fat16_image()).unwrap();
        let lines = extract(&p, "HELLO.TXT").expect("extract");
        let text = lines.join("\n");
        assert!(text.contains("Size         5 bytes"), "{text}");
        assert!(text.contains("hello"), "{text}");
        let _ = std::fs::remove_file(p);
    }

    fn exfat_deleted_image() -> Vec<u8> {
        let mut img = exfat_image();
        let heap = 2 * 512usize;
        // deleted file set: 0x05, stream 0x40, name 0x41
        img[heap + 96] = 0x05;
        img[heap + 97] = 2;
        img[heap + 96 + 4..heap + 96 + 6].copy_from_slice(&0x20u16.to_le_bytes());
        img[heap + 128] = 0x40;
        img[heap + 128 + 3] = 4;
        img[heap + 128 + 20..heap + 128 + 24].copy_from_slice(&3u32.to_le_bytes());
        img[heap + 128 + 24..heap + 128 + 32].copy_from_slice(&4u64.to_le_bytes());
        img[heap + 160] = 0x41;
        for (i, c) in "GONE".encode_utf16().enumerate() {
            img[heap + 162 + i * 2..heap + 164 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        img
    }

    #[test]
    fn exfat_deleted_listing() {
        let p = std::env::temp_dir().join(format!("rt-exfat-del-{}.img", std::process::id()));
        std::fs::write(&p, exfat_deleted_image()).unwrap();
        let lines = scan(&p).expect("scan");
        let text = lines.join("\n");
        assert!(text.contains("[deleted] GONE"), "{text}");
    }

    #[test]
    fn exfat_listing() {
        let data = exfat_image();
        let mut img = Image::from_bytes(data);
        let head = img.read(0, 4096).unwrap();
        let mut x = Exfat::parse(&head).expect("exfat");
        x.load(&mut img, 0);
        let root = x.read_chain(&mut img, x.root).unwrap();
        let mut recs = Vec::new();
        x.walk(&mut img, &root, String::new(), 0, &mut recs);
        assert!(recs.iter().any(|r| r.path == "HELLO" && r.size == 5 && r.cluster == 3), "{recs:?}");
    }

    #[test]
    fn mbr_partitions() {
        let mut img = Image::from_bytes(mbr_with_partition());
        let p = partitions(&mut img);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].start, 2048 * 512);
    }

    #[test]
    fn ntfs_ads_formatting() {
        let rec = NtfsRec { rec_no: 42, parent: 5, name: "file.txt".into(), is_dir: false, in_use: true, size: 10, mtime: String::new(), data_runs: vec![], resident: vec![], streams: vec![NtfsStream { name: "secret".into(), size: 4, data_runs: vec![], resident: b"hide".to_vec() }] };
        let lines = ntfs_ads(&[("file.txt".into(), rec)]);
        let text = lines.join("\n");
        assert!(text.contains(":secret") && text.contains("rec 42"), "{text}");
    }

    #[test]
    fn ntfs_runlist() {
        assert_eq!(runlist(&[0x11, 0x02, 0x03, 0x00], 0), vec![(3, 2)]);
        assert_eq!(runlist(&[0x11, 0x01, 0x05, 0x11, 0x02, 0x01, 0x00], 0), vec![(5, 1), (6, 2)]);
    }

    #[test]
    fn ntfs_filetime() {
        assert_eq!(filetime(0), "");
        assert_eq!(filetime(116_444_736_000_000_000 + 864_000_000_000), "1970-01-02 00:00");
    }

    #[test]
    fn unix_dates() {
        assert_eq!(unix_time(0), "");
        assert_eq!(unix_time(1), "1970-01-01 00:00");
        assert_eq!(unix_time(1_700_000_000), "2023-11-14 22:13");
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

// ---------------------------------------------------------------------------------------------
// ext2/3/4 read-only directory pass

struct Ext {
    bs: u64,
    inodes_count: u32,
    blocks_count: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: u64,
    first_data_block: u32,
    label: String,
}

struct Inode {
    mode: u16,
    size: u64,
    mtime: u32,
    dtime: u32,
    links: u16,
    flags: u32,
    block: Vec<u8>,
}

impl Ext {
    fn parse(head: &[u8]) -> Option<Self> {
        let sb = head.get(1024..)?;
        if u16le(sb, 56) != 0xef53 {
            return None;
        }
        let log = u32le(sb, 24).min(6);
        let bs = 1024u64 << log;
        let inodes_count = u32le(sb, 0);
        let blocks_count = u32le(sb, 4);
        let blocks_per_group = u32le(sb, 32).max(1);
        let inodes_per_group = u32le(sb, 40).max(1);
        let rev = u32le(sb, 76);
        let inode_size = if rev >= 1 { u16le(sb, 88).max(128) as u64 } else { 128 };
        let first_data_block = u32le(sb, 20);
        let label = String::from_utf8_lossy(sb.get(120..136).unwrap_or(&[])).trim_end_matches('\0').trim().to_string();
        Some(Ext { bs, inodes_count, blocks_count, blocks_per_group, inodes_per_group, inode_size, first_data_block, label })
    }

    fn gd_off(&self) -> u64 {
        (self.first_data_block as u64 + 1) * self.bs
    }

    fn inode(&self, img: &mut Image, start: u64, ino: u32) -> Option<Inode> {
        if ino == 0 {
            return None;
        }
        let group = (ino - 1) / self.inodes_per_group;
        let index = (ino - 1) % self.inodes_per_group;
        let gd = img.read(start + self.gd_off() + group as u64 * 32, 32)?;
        let table = u32le(&gd, 8) as u64;
        let off = start + table * self.bs + index as u64 * self.inode_size;
        let raw = img.read(off, self.inode_size as usize)?;
        let mode = u16le(&raw, 0);
        let size_lo = u32le(&raw, 4) as u64;
        let size_hi = if mode & 0xf000 == 0x8000 { u32le(&raw, 108) as u64 } else { 0 };
        let mtime = u32le(&raw, 16);
        let dtime = u32le(&raw, 20);
        let links = u16le(&raw, 26);
        let flags = u32le(&raw, 32);
        let block = raw.get(40..100)?.to_vec();
        Some(Inode { mode, size: size_lo | (size_hi << 32), mtime, dtime, links, flags, block })
    }

    fn blocks(&self, img: &mut Image, start: u64, node: &Inode) -> Vec<u64> {
        let mut out = Vec::new();
        if node.flags & 0x0008_0000 != 0 {
            self.extents(img, start, &node.block, 0, &mut out);
        } else {
            for i in 0..12 {
                let b = u32le(&node.block, i * 4) as u64;
                if b != 0 {
                    out.push(b);
                }
            }
            let single = u32le(&node.block, 12) as u64;
            if single != 0 {
                if let Some(block) = img.read(start + single * self.bs, self.bs as usize) {
                    for i in 0..(self.bs as usize / 4) {
                        let b = u32le(&block, i * 4) as u64;
                        if b != 0 {
                            out.push(b);
                        }
                    }
                }
            }
        }
        out.truncate(256);
        out
    }

    fn extents(&self, img: &mut Image, start: u64, node: &[u8], depth: u16, out: &mut Vec<u64>) {
        if out.len() > 256 || node.len() < 12 {
            return;
        }
        let magic = u16le(node, 0);
        if magic != 0xf30a {
            return;
        }
        let entries = u16le(node, 2).min(340) as usize;
        let node_depth = u16le(node, 6);
        for i in 0..entries {
            let e = &node[12 + i * 12..12 + (i + 1) * 12];
            if node_depth == 0 {
                let len = u16le(e, 4) & 0x7fff;
                let lo = u32le(e, 8) as u64;
                let hi = u16le(e, 6) as u64;
                let first = (hi << 32) | lo;
                for b in first..first + len as u64 {
                    if b != 0 {
                        out.push(b);
                    }
                    if out.len() > 256 {
                        return;
                    }
                }
            } else {
                let lo = u32le(e, 4) as u64;
                let hi = u16le(e, 8) as u64;
                let child = (hi << 32) | lo;
                if let Some(bytes) = img.read(start + child * self.bs, self.bs as usize) {
                    let _ = depth;
                    self.extents(img, start, &bytes, node_depth.saturating_sub(1), out);
                }
            }
        }
    }

    fn read_inode_data(&self, img: &mut Image, start: u64, ino: u32) -> Option<Vec<u8>> {
        let node = self.inode(img, start, ino)?;
        if node.mode & 0xf000 != 0x8000 {
            return None;
        }
        let mut data = Vec::new();
        for b in self.blocks(img, start, &node) {
            if let Some(chunk) = img.read(start + b * self.bs, self.bs as usize) {
                data.extend_from_slice(&chunk);
            }
            if data.len() > (16 << 20) {
                break;
            }
        }
        data.truncate(node.size as usize);
        Some(data)
    }

    fn read_file(&self, img: &mut Image, start: u64, inner: &str) -> Option<Vec<u8>> {
        let mut recs = Vec::new();
        self.walk(img, start, 2, "", 0, &mut recs);
        let r = recs.iter().find(|r| r.path.eq_ignore_ascii_case(inner))?;
        if r.dir {
            return Some(Vec::new());
        }
        let node = self.inode(img, start, r.cluster)?;
        let mut data = Vec::new();
        for b in self.blocks(img, start, &node) {
            if let Some(chunk) = img.read(start + b * self.bs, self.bs as usize) {
                data.extend_from_slice(&chunk);
            }
            if data.len() > (16 << 20) {
                break;
            }
        }
        data.truncate(node.size as usize);
        Some(data)
    }

    fn deleted_inodes(&self, img: &mut Image, start: u64, max: usize) -> Vec<Rec> {
        let mut out = Vec::new();
        let groups = ((self.inodes_count + self.inodes_per_group - 1) / self.inodes_per_group).min(64);
        for g in 0..groups {
            if out.len() >= max {
                break;
            }
            let Some(gd) = img.read(start + self.gd_off() + g as u64 * 32, 32) else { break };
            let table = u32le(&gd, 8) as u64;
            let count = self.inodes_per_group.min(4096);
            for idx in 0..count {
                if out.len() >= max {
                    break;
                }
                let ino = g * self.inodes_per_group + idx + 1;
                let off = start + table * self.bs + idx as u64 * self.inode_size;
                let Some(raw) = img.read(off, self.inode_size as usize) else { continue };
                let mode = u16le(&raw, 0);
                if mode == 0 {
                    continue;
                }
                let dtime = u32le(&raw, 20);
                if dtime == 0 {
                    continue;
                }
                let ftype = mode & 0xf000;
                if !matches!(ftype, 0x8000 | 0x4000 | 0xa000) {
                    continue;
                }
                let size = u32le(&raw, 4) as u64 | ((u32le(&raw, 108) as u64) << 32);
                if size > self.blocks_count as u64 * self.bs {
                    continue;
                }
                out.push(Rec {
                    path: format!("inode {ino} mode {mode:#06x}"),
                    size: size.min(u32::MAX as u64) as u32,
                    cluster: ino,
                    dir: mode & 0xf000 == 0x4000,
                    deleted: true,
                    mtime: unix_time(u32le(&raw, 16)),
                });
            }
        }
        out
    }

    fn walk(&self, img: &mut Image, start: u64, ino: u32, path: &str, depth: usize, out: &mut Vec<Rec>) {
        if depth > 4 || out.len() > 800 {
            return;
        }
        let Some(node) = self.inode(img, start, ino) else { return };
        if node.mode & 0xf000 != 0x4000 {
            return;
        }
        let blocks = self.blocks(img, start, &node);
        for b in blocks {
            let Some(data) = img.read(start + b * self.bs, self.bs as usize) else { continue };
            let mut p = 0usize;
            while p + 8 <= data.len() {
                let child = u32le(&data, p);
                let rec_len = u16le(&data, p + 4) as usize;
                let name_len = *data.get(p + 6).unwrap_or(&0) as usize;
                if rec_len < 8 || p + rec_len > data.len() {
                    break;
                }
                if name_len > 0 && name_len <= rec_len.saturating_sub(8) {
                    let name = String::from_utf8_lossy(&data[p + 8..p + 8 + name_len]).into_owned();
                    if name != "." && name != ".." && !name.is_empty() {
                        let full = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
                        if child == 0 {
                            out.push(Rec {
                                path: format!("[deleted] {full}"),
                                size: 0,
                                cluster: 0,
                                dir: false,
                                deleted: true,
                                mtime: String::new(),
                            });
                        } else if let Some(cn) = self.inode(img, start, child) {
                            let is_dir = cn.mode & 0xf000 == 0x4000;
                            out.push(Rec {
                                path: full.clone(),
                                size: cn.size.min(u32::MAX as u64) as u32,
                                cluster: child,
                                dir: is_dir,
                                deleted: cn.links == 0 || cn.dtime != 0,
                                mtime: unix_time(cn.mtime),
                            });
                            if is_dir {
                                self.walk(img, start, child, &full, depth + 1, out);
                            }
                        }
                    }
                }
                p += rec_len;
            }
        }
    }
}

fn unix_time(secs: u32) -> String {
    if secs == 0 {
        return String::new();
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}


#[cfg(test)]
mod ext_tests {
    use super::*;

    /// RT_EXT=/path/to/ext.img cargo test -- --ignored ext_sample --nocapture
    #[test]
    #[ignore]
    fn ext_sample() {
        let Ok(p) = std::env::var("RT_EXT") else { return };
        let lines = super::scan(std::path::Path::new(&p)).expect("scan");
        for line in lines.iter().take(80) {
            println!("{line}");
        }
        if let Ok(lines) = super::extract(std::path::Path::new(&p), "hello.txt") {
            println!("extract: {}", lines.iter().take(4).cloned().collect::<Vec<_>>().join(" | "));
        }
        if let Ok(lines) = super::extract(std::path::Path::new(&p), "inode:13") {
            println!("inode: {}", lines.iter().take(5).cloned().collect::<Vec<_>>().join(" | "));
        }
    }
}

#[cfg(test)]
mod ntfs_tests {
    use super::*;

    /// RT_NTFS=/path/to/ntfs.img cargo test -- --ignored ntfs_sample --nocapture
    #[test]
    #[ignore]
    fn ntfs_sample() {
        let Ok(p) = std::env::var("RT_NTFS") else { return };
        let mut img = Image::open(std::path::Path::new(&p)).expect("open");
        let head = img.read(0, 4096).expect("boot");
        let n = Ntfs::parse(&head).expect("ntfs");
        let recs = n.records(&mut img, 0, 5000);
        println!("records={} deleted={}", recs.len(), recs.iter().filter(|r| !r.1.in_use).count());
        if let Ok(lines) = super::extract(std::path::Path::new(&p), "rec:66") {
            println!("rec:66 {}", lines.iter().take(4).cloned().collect::<Vec<_>>().join(" | "));
        }
        for (path, r) in recs.iter().take(40) {
            println!("{:<60} size={} dir={} in_use={} rec={} {}", path, r.size, r.is_dir, r.in_use, r.rec_no, r.mtime);
        }
        if let Ok(lines) = super::extract(std::path::Path::new(&p), "1000-bytes-file") {
            println!("extract: {}", lines.iter().take(4).cloned().collect::<Vec<_>>().join(" | "));
        }
    }
}

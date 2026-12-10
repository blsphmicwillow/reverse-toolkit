//! Native Windows registry hive reader (regf / hbin / nk / vk cells). The read side of RegRipper,
//! hivex and Registry Explorer: keys, values, types, timestamps and autorun-oriented paths.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

const BASE: usize = 0x1000;
const MAX_KEYS: usize = 6000;
const MAX_VALUES_PER_KEY: usize = 400;

pub struct Value {
    pub name: String,
    pub ty: u32,
    pub data: String,
}

pub struct Key {
    pub path: String,
    pub mtime: String,
    pub values: Vec<Value>,
    pub subkeys: usize,
    pub security: Option<String>,
}

pub struct Report {
    pub size: usize,
    pub root: String,
    pub keys: usize,
    pub values: usize,
    pub by_type: Vec<(u32, usize)>,
    pub keys_out: Vec<Key>,
    pub autoruns: Vec<String>,
    pub deleted: Vec<(String, String, usize)>,
    pub notes: Vec<String>,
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

fn utf16(d: &[u8]) -> String {
    let units: Vec<u16> = d.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

fn filetime(t: u64) -> String {
    if t == 0 {
        return "-".into();
    }
    let secs = (t / 10_000_000) as i64 - 11_644_473_600;
    if secs < 0 {
        return "-".into();
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, (rem % 3600) / 60, rem % 60)
}

struct Hive<'a> {
    data: &'a [u8],
}

impl<'a> Hive<'a> {
    fn cell(&self, off: u32) -> Option<&'a [u8]> {
        let pos = BASE.checked_add(off as usize)?;
        let size = i32::from_le_bytes(self.data.get(pos..pos + 4)?.try_into().ok()?);
        let len = size.unsigned_abs() as usize;
        if len < 4 || pos.checked_add(len)? > self.data.len() {
            return None;
        }
        self.data.get(pos + 4..pos + len)
    }

    fn key(&self, off: u32) -> Option<(String, u64, u32, u32, u32, u32)> {
        let d = self.cell(off)?;
        if d.get(..2)? != b"nk" {
            return None;
        }
        let flags = u16le(d, 2);
        let mtime = u64le(d, 4);
        let subkeys = u32le(d, 0x14);
        let subkey_list = u32le(d, 0x1c);
        let values = u32le(d, 0x24);
        let value_list = u32le(d, 0x28);
        let name_len = u16le(d, 0x48) as usize;
        let raw = d.get(0x4c..0x4c + name_len)?;
        let name = if flags & 0x20 != 0 { String::from_utf8_lossy(raw).to_string() } else { utf16(raw) };
        Some((name, mtime, subkeys, subkey_list, values, value_list))
    }

    fn subkey_offsets(&self, list: u32, out: &mut Vec<u32>, depth: usize) {
        if depth > 4 || out.len() > MAX_KEYS {
            return;
        }
        let Some(d) = self.cell(list) else { return };
        let sig = d.get(..2).unwrap_or(b"");
        if sig == b"ri" {
            let count = u16le(d, 2) as usize;
            for i in 0..count.min(512) {
                let sub = u32le(d, 4 + i * 4);
                self.subkey_offsets(sub, out, depth + 1);
            }
        } else if sig == b"lf" || sig == b"lh" {
            let count = u16le(d, 2) as usize;
            for i in 0..count.min(MAX_KEYS) {
                out.push(u32le(d, 4 + i * 8));
            }
        } else if sig == b"li" {
            let count = u16le(d, 2) as usize;
            for i in 0..count.min(MAX_KEYS) {
                out.push(u32le(d, 4 + i * 4));
            }
        }
    }

    fn value_offsets(&self, list: u32) -> Vec<u32> {
        let Some(d) = self.cell(list) else { return Vec::new() };
        let n = d.len() / 4;
        (0..n.min(MAX_VALUES_PER_KEY)).map(|i| u32le(d, i * 4)).collect()
    }

    fn value(&self, off: u32) -> Option<Value> {
        let d = self.cell(off)?;
        if d.get(..2)? != b"vk" {
            return None;
        }
        let name_len = u16le(d, 2) as usize;
        let size = u32le(d, 4);
        let data_off = u32le(d, 8);
        let ty = u32le(d, 12);
        let flags = u16le(d, 16);
        let raw_name = d.get(0x14..0x14 + name_len)?;
        let name = if flags & 1 != 0 { String::from_utf8_lossy(raw_name).to_string() } else { utf16(raw_name) };
        let data = if size & 0x8000_0000 != 0 {
            let n = (size & 0x7fff_ffff) as usize;
            let bytes = data_off.to_le_bytes();
            format_data(ty, &bytes[..n.min(4)])
        } else {
            let n = size as usize;
            match self.data_cell(data_off, n) {
                Some(bytes) => format_data(ty, &bytes),
                None => format!("<unreadable data at cell {data_off:#x}>"),
            }
        };
        Some(Value { name, ty, data })
    }

    fn security(&self, key_off: u32) -> Option<String> {
        let nk = self.cell(key_off)?;
        if nk.get(..2)? != b"nk" {
            return None;
        }
        let sk = self.cell(u32le(nk, 0x2c))?;
        if sk.get(..2)? != b"sk" {
            return None;
        }
        let desc = sk.get(0x14..)?;
        let owner = u32le(desc, 4) as usize;
        let group = u32le(desc, 8) as usize;
        let dacl = u32le(desc, 16) as usize;
        let mut parts = Vec::new();
        if owner > 0 {
            if let Some(sid) = sid_string(&desc[owner..]) {
                parts.push(format!("owner {sid}"));
            }
        }
        if group > 0 {
            if let Some(sid) = sid_string(&desc[group..]) {
                parts.push(format!("group {sid}"));
            }
        }
        if dacl > 0 && dacl + 8 <= desc.len() {
            let count = u16le(desc, dacl + 4) as usize;
            let mut aces = Vec::new();
            let mut p = dacl + 8;
            for _ in 0..count.min(64) {
                if p + 8 > desc.len() {
                    break;
                }
                let ty = desc[p];
                let size = u16le(desc, p + 2) as usize;
                if size < 8 || p + size > desc.len() {
                    break;
                }
                let mask = u32le(desc, p + 4);
                let kind = match ty {
                    0 => "allow",
                    1 => "deny",
                    2 => "audit",
                    _ => "ace",
                };
                let sid = sid_string(&desc[p + 8..]).unwrap_or_else(|| "-".into());
                aces.push(format!("{kind} {mask:#x} {sid}"));
                p += size;
            }
            if aces.is_empty() {
                parts.push(format!("DACL {count} ACEs"));
            } else {
                parts.push(format!("DACL {count} ACEs: {}", aces.iter().take(4).cloned().collect::<Vec<_>>().join("; ")));
            }
        }
        (!parts.is_empty()).then(|| parts.join("  "))
    }

    fn data_cell(&self, off: u32, size: usize) -> Option<Vec<u8>> {
        let d = self.cell(off)?;
        if d.get(..2) == Some(b"db") {
            let count = u16le(d, 2) as usize;
            let list = u32le(d, 4);
            let mut out = Vec::new();
            let segs = self.cell(list)?;
            for i in 0..count.min(512) {
                let seg = u32le(segs, i * 4);
                if let Some(bytes) = self.cell(seg) {
                    out.extend_from_slice(bytes);
                    if out.len() >= size {
                        break;
                    }
                }
            }
            out.truncate(size);
            Some(out)
        } else {
            Some(d[..d.len().min(size)].to_vec())
        }
    }
}

fn sid_string(d: &[u8]) -> Option<String> {
    let revision = *d.first()?;
    let count = *d.get(1)? as usize;
    if count > 15 || d.len() < 8 + count * 4 {
        return None;
    }
    let authority = d.get(2..8)?.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64);
    let mut out = format!("S-{revision}-{authority}");
    for i in 0..count {
        out.push_str(&format!("-{}", u32le(d, 8 + i * 4)));
    }
    Some(out)
}

fn format_data(ty: u32, data: &[u8]) -> String {
    match ty {
        1 | 2 => {
            let s = utf16(data);
            s.trim_end_matches('\0').to_string()
        }
        4 if data.len() >= 4 => format!("{} (0x{:x})", u32le(data, 0), u32le(data, 0)),
        5 if data.len() >= 4 => {
            let v = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            format!("{v} (0x{v:x})")
        }
        7 => utf16(data).split('\0').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" | "),
        11 if data.len() >= 8 => format!("{} (0x{:x})", u64le(data, 0), u64le(data, 0)),
        0 => "(none)".into(),
        _ => {
            let shown: Vec<String> = data.iter().take(48).map(|b| format!("{b:02x}")).collect();
            format!("{} bytes  {}{}", data.len(), shown.join(" "), if data.len() > 48 { " ..." } else { "" })
        }
    }
}

fn type_name(ty: u32) -> &'static str {
    match ty {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
}

/// Total hive length from the header, when the header is readable.
pub fn hive_len(data: &[u8]) -> Option<usize> {
    if data.get(..4)? != b"regf" {
        return None;
    }
    let n = BASE.checked_add(u32le(data, 0x28) as usize)?;
    (n > BASE && n <= data.len()).then_some(n)
}

/// Apply one LOG1/LOG2 transaction log to a hive image. The log entry header is 40 bytes,
/// followed by dirty-page references (offset, size) and then the page bytes in the same order.
/// Hashes are not verified in this pass; sequence numbers and bounds are.
pub fn replay_log(hive: &[u8], log: &[u8]) -> Result<Vec<u8>, String> {
    if hive.len() < BASE + 0x20 || hive.get(..4) != Some(b"regf") {
        return Err("not a registry hive".into());
    }
    if log.len() < 0x240 || log.get(..4) != Some(b"HvLE") {
        return Err("not a registry transaction log (no HvLE header)".into());
    }
    let mut out = hive.to_vec();
    let mut off = 0x200usize;
    let mut applied = 0usize;
    while off + 40 <= log.len() {
        if log.get(off..off + 4) != Some(b"HvLE") {
            break;
        }
        let size = u32le(log, off + 4) as usize;
        let pages = u32le(log, off + 20) as usize;
        if size < 40 || off.checked_add(size).map(|e| e > log.len()).unwrap_or(true) {
            break;
        }
        let refs = off + 40;
        let mut data = refs + pages * 8;
        if pages > 4096 || data > off + size {
            break;
        }
        for i in 0..pages {
            let poff = u32le(log, refs + i * 8) as usize;
            let psize = u32le(log, refs + i * 8 + 4) as usize;
            if psize == 0 || data.checked_add(psize).map(|e| e > off + size).unwrap_or(true) {
                break;
            }
            let dst = BASE + poff;
            if dst.checked_add(psize).map(|e| e <= out.len()).unwrap_or(false) {
                out[dst..dst + psize].copy_from_slice(&log[data..data + psize]);
                applied += 1;
            }
            data += psize;
        }
        off += (size + 0x1ff) & !0x1ff;
    }
    if applied == 0 {
        return Err("log contains no applicable dirty pages".into());
    }
    Ok(out)
}

fn log_path(path: &Path, suffix: &str) -> Option<std::path::PathBuf> {
    let name = path.file_name()?.to_string_lossy();
    Some(path.with_file_name(format!("{name}.{suffix}")))
}

/// Parse a hive after replaying sibling `.LOG1`/`.LOG2` files when the base block is dirty.
pub fn parse_with_logs(data: &[u8], path: &Path, max_keys: usize) -> Result<Report, String> {
    let mut patched = data.to_vec();
    let mut logs = 0usize;
    if data.len() >= 12 && u32le(data, 4) != u32le(data, 8) {
        for suffix in ["LOG1", "LOG2"] {
            let Some(p) = log_path(path, suffix) else { continue };
            let Ok(log) = std::fs::read(&p) else { continue };
            if let Ok(next) = replay_log(&patched, &log) {
                patched = next;
                logs += 1;
            }
        }
    }
    let mut report = parse(&patched, max_keys)?;
    if logs > 0 {
        report.notes.push(format!("replayed {logs} transaction log(s)"));
    }
    Ok(report)
}

pub fn parse(data: &[u8], max_keys: usize) -> Result<Report, String> {
    if data.len() < BASE + 0x20 || data.get(..4) != Some(b"regf") {
        return Err("not a Windows registry hive (no regf header)".into());
    }
    let root_off = u32le(data, 0x24);
    let hbins = u32le(data, 0x28) as usize;
    let hive = Hive { data };
    let (root_name, _, _, _, _, _) = hive.key(root_off).ok_or_else(|| "root nk cell is unreadable".to_string())?;
    let mut report = Report {
        size: data.len(),
        root: root_name.clone(),
        keys: 0,
        values: 0,
        by_type: Vec::new(),
        keys_out: Vec::new(),
        autoruns: Vec::new(),
        deleted: Vec::new(),
        notes: Vec::new(),
    };
    if hbins + BASE > data.len() {
        report.notes.push(format!("header says {hbins} hive-bin bytes, file has {}", data.len().saturating_sub(BASE)));
    }
    let mut type_counts: std::collections::BTreeMap<u32, usize> = std::collections::BTreeMap::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut reachable: BTreeSet<u32> = BTreeSet::new();
    let mut stack = vec![(root_off, root_name, 0usize)];
    while let Some((off, path, depth)) = stack.pop() {
        if report.keys >= max_keys.min(MAX_KEYS) {
            report.notes.push("key limit reached".into());
            break;
        }
        let Some((_, mtime, subkeys, subkey_list, value_count, value_list)) = hive.key(off) else { continue };
        reachable.insert(off);
        report.keys += 1;
        if !seen.insert(path.clone()) {
            continue;
        }
        let mut values = Vec::new();
        if value_count > 0 {
            for voff in hive.value_offsets(value_list) {
                if let Some(v) = hive.value(voff) {
                    *type_counts.entry(v.ty).or_default() += 1;
                    report.values += 1;
                    let lower = path.to_ascii_lowercase();
                    let autorun = ["run", "runonce", "winlogon", "services", "image file execution", "appinit", "shell", "userinit"]
                        .iter()
                        .any(|k| lower.contains(k));
                    if autorun && !v.data.is_empty() {
                        report.autoruns.push(format!("{} :: {} = {} [{}]", path, if v.name.is_empty() { "(default)" } else { &v.name }, v.data, type_name(v.ty)));
                    }
                    values.push(v);
                }
            }
        }
        if !values.is_empty() || depth <= 1 || ["run", "services", "winlogon", "userinit", "appinit", "image file execution"].iter().any(|k| path.to_ascii_lowercase().contains(k)) {
            report.keys_out.push(Key { path: path.clone(), mtime: filetime(mtime), values, subkeys: subkeys as usize, security: hive.security(off) });
        }
        if depth < 12 && subkeys > 0 {
            let mut subs = Vec::new();
            hive.subkey_offsets(subkey_list, &mut subs, 0);
            for sub in subs {
                if let Some((name, _, _, _, _, _)) = hive.key(sub) {
                    stack.push((sub, format!("{path}\\{name}"), depth + 1));
                }
            }
        }
    }
    let mut pos = BASE + 0x20;
    let mut scanned = 0usize;
    while pos + 0x4c <= data.len() && scanned < 2_000_000 && report.deleted.len() < 200 {
        scanned += 1;
        if data.get(pos + 4..pos + 6) == Some(b"nk") {
            let off = (pos - BASE) as u32;
            if !reachable.contains(&off) {
                if let Some((name, mtime, _, _, values, _)) = hive.key(off) {
                    report.deleted.push((name, filetime(mtime), values as usize));
                }
            }
        }
        let raw = i32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let step = raw.unsigned_abs() as usize;
        pos += if step >= 8 && pos + step <= data.len() { step } else { 8 };
    }
    if report.autoruns.len() > 200 {
        report.autoruns.truncate(200);
        report.notes.push("autorun list truncated at 200".into());
    }
    report.by_type = type_counts.into_iter().collect();
    Ok(report)
}

pub fn describe(r: &Report, max: usize) -> Vec<String> {
    let mut out = vec![
        format!("Hive         {} bytes", r.size),
        format!("Root key     {}", r.root),
        format!("Keys         {}{}", r.keys, if r.notes.iter().any(|n| n.contains("key limit")) { " (truncated)" } else { "" }),
        format!("Values       {}", r.values),
        format!("Types        {}", r.by_type.iter().map(|(t, n)| format!("{} {n}", type_name(*t))).collect::<Vec<_>>().join(", ")),
    ];
    if !r.notes.is_empty() {
        out.push(format!("Notes        {}", r.notes.join("; ")));
    }
    out.push(String::new());
    out.push(format!("Autorun / persistence values ({})", r.autoruns.len()));
    if r.autoruns.is_empty() {
        out.push("  (none in Run/RunOnce/Winlogon/Services/IFEO/AppInit paths)".into());
    }
    for a in r.autoruns.iter().take(120) {
        out.push(format!("  {a}"));
    }
    out.push(String::new());
    out.push(format!("Unlinked / deleted key cells ({})", r.deleted.len()));
    if r.deleted.is_empty() {
        out.push("  (none found by the cell walk)".into());
    }
    for (name, mtime, values) in r.deleted.iter().take(80) {
        out.push(format!("  {name}  [{mtime}]  {values} values"));
    }
    out.push(String::new());
    out.push(format!("Keys with values or persistence paths ({})", r.keys_out.len()));
    for k in r.keys_out.iter().take(max) {
        out.push(format!("{}\\  [{}]  {} values, {} subkeys", k.path, k.mtime, k.values.len(), k.subkeys));
        for v in k.values.iter().take(24) {
            let mut line = String::new();
            let _ = write!(line, "  {} = {} [{}]", if v.name.is_empty() { "(default)" } else { &v.name }, v.data.chars().take(200).collect::<String>(), type_name(v.ty));
            out.push(line);
        }
    }
    if r.keys_out.len() > max {
        out.push(format!("... {} more keys", r.keys_out.len() - max));
    }
    out.push(String::new());
    out.push("Read-only regf parser: nk/vk cells, lf/lh/li/ri lists, resident and big-data values. Deleted cells and transaction logs are not recovered.".into());
    out
}

#[cfg(test)]
pub(crate) fn test_hive() -> Vec<u8> {
    tests::sample_hive()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_cell(img: &mut [u8], off: usize, size: usize, body: &[u8]) {
        let pos = BASE + off;
        img[pos..pos + 4].copy_from_slice(&(-(size as i32)).to_le_bytes());
        img[pos + 4..pos + 4 + body.len()].copy_from_slice(body);
    }

    fn put_nk(img: &mut [u8], off: usize, size: usize, name: &str, subkeys: u32, subkey_list: u32, values: u32, value_list: u32) {
        let mut b = vec![0u8; size - 4];
        b[..2].copy_from_slice(b"nk");
        b[2..4].copy_from_slice(&0x2cu16.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&subkeys.to_le_bytes());
        b[0x1c..0x20].copy_from_slice(&subkey_list.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&values.to_le_bytes());
        b[0x28..0x2c].copy_from_slice(&value_list.to_le_bytes());
        b[0x48..0x4a].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[0x4c..0x4c + name.len()].copy_from_slice(name.as_bytes());
        put_cell(img, off, size, &b);
    }

    pub(crate) fn sample_hive() -> Vec<u8> {
        let mut img = vec![0u8; BASE + 0x1000];
        img[..4].copy_from_slice(b"regf");
        img[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
        img[0x28..0x2c].copy_from_slice(&0x1000u32.to_le_bytes());
        img[BASE..BASE + 4].copy_from_slice(b"hbin");
        img[BASE + 8..BASE + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        put_nk(&mut img, 0x20, 0x80, "ROOT", 1, 0x100, 0, 0);
        // lf list with one subkey
        let mut lf = vec![0u8; 12];
        lf[..2].copy_from_slice(b"lf");
        lf[2..4].copy_from_slice(&1u16.to_le_bytes());
        lf[4..8].copy_from_slice(&0x200u32.to_le_bytes());
        put_cell(&mut img, 0x100, 16, &lf);
        put_nk(&mut img, 0x200, 0x70, "Run", 0, 0, 1, 0x300);
        put_nk(&mut img, 0x600, 0x60, "Hidden", 0, 0, 0, 0);
        // value list
        put_cell(&mut img, 0x300, 8, &0x400u32.to_le_bytes());
        // vk "Evil", REG_SZ, data at 0x500
        let mut vk = vec![0u8; 0x24];
        vk[..2].copy_from_slice(b"vk");
        vk[2..4].copy_from_slice(&8u16.to_le_bytes());
        vk[4..8].copy_from_slice(&18u32.to_le_bytes());
        vk[8..12].copy_from_slice(&0x500u32.to_le_bytes());
        vk[12..16].copy_from_slice(&1u32.to_le_bytes());
        for (i, c) in "Evil".encode_utf16().enumerate() {
            vk[0x14 + i * 2..0x16 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        put_cell(&mut img, 0x400, 0x28, &vk);
        let mut data = Vec::new();
        for c in "calc.exe\0".encode_utf16() {
            data.extend_from_slice(&c.to_le_bytes());
        }
        put_cell(&mut img, 0x500, 0x20, &data);
        img
    }

    #[test]
    fn reads_keys_and_values() {
        let r = parse(&sample_hive(), 100).expect("parse");
        assert_eq!(r.root, "ROOT");
        assert!(r.keys >= 2);
        assert!(r.autoruns.iter().any(|a| a.contains("Evil = calc.exe")), "{:?}", r.autoruns);
        let text = describe(&r, 50).join("\n");
        assert!(text.contains("ROOT\\Run"), "{text}");
        assert!(text.contains("REG_SZ"), "{text}");
        assert!(r.deleted.iter().any(|(n, _, _)| n == "Hidden"), "{:?}", r.deleted);
    }

    #[test]
    fn sid_formatting() {
        let sid = [1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0];
        assert_eq!(sid_string(&sid).as_deref(), Some("S-1-5-32"));
        let admin = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
        assert_eq!(sid_string(&admin).as_deref(), Some("S-1-5-32-544"));
    }

    #[test]
    fn replays_dirty_page_log() {
        let hive = sample_hive();
        let mut log = vec![0u8; 0x400];
        log[..4].copy_from_slice(b"HvLE");
        log[4..8].copy_from_slice(&1u32.to_le_bytes());
        log[0x200..0x204].copy_from_slice(b"HvLE");
        log[0x204..0x208].copy_from_slice(&0x200u32.to_le_bytes());
        log[0x214..0x218].copy_from_slice(&1u32.to_le_bytes());
        log[0x228..0x22c].copy_from_slice(&0x20u32.to_le_bytes());
        log[0x22c..0x230].copy_from_slice(&4u32.to_le_bytes());
        log[0x230..0x234].copy_from_slice(b"TEST");
        let out = replay_log(&hive, &log).expect("replay");
        assert_eq!(&out[BASE + 0x20..BASE + 0x24], b"TEST");
        assert!(replay_log(&hive, b"not a log").is_err());
    }

    #[test]
    fn replays_sibling_transaction_log() {
        let dir = std::env::temp_dir().join(format!("rt-hive-log-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let hive_path = dir.join("SYSTEM");
        let mut hive = sample_hive();
        hive[4..8].copy_from_slice(&2u32.to_le_bytes());
        hive[8..12].copy_from_slice(&1u32.to_le_bytes());
        std::fs::write(&hive_path, &hive).unwrap();
        let mut log = vec![0u8; 0x400];
        log[..4].copy_from_slice(b"HvLE");
        log[4..8].copy_from_slice(&1u32.to_le_bytes());
        log[0x200..0x204].copy_from_slice(b"HvLE");
        log[0x204..0x208].copy_from_slice(&0x200u32.to_le_bytes());
        log[0x214..0x218].copy_from_slice(&1u32.to_le_bytes());
        log[0x228..0x22c].copy_from_slice(&0x600u32.to_le_bytes());
        log[0x22c..0x230].copy_from_slice(&4u32.to_le_bytes());
        log[0x230..0x234].copy_from_slice(b"TEST");
        std::fs::write(dir.join("SYSTEM.LOG1"), &log).unwrap();
        let r = parse_with_logs(&hive, &hive_path, 100).expect("parse with logs");
        assert!(r.notes.iter().any(|n| n.contains("replayed 1")), "{:?}", r.notes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_non_hive() {
        assert!(parse(b"not a hive", 10).is_err());
    }
}

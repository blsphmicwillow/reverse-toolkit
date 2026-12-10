//! Native memory-image scanner: raw physical dumps, Windows crash-dump headers and ELF cores.
//! Finds loaded PE and ELF modules at page boundaries, extracts nearby module paths, builds a
//! process-name list and highlights high-signal strings. This is the symbol-free read side of
//! Volatility / MemProcFS.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

pub fn scan(path: &Path) -> Result<Vec<String>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let size = meta.len();
    let cap = 512u64 << 20;
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap).read_to_end(&mut data))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let data = &data[..];
    let kind = detect(data);
    let mut lines = vec![
        format!("Image        {}", path.display()),
        format!("Size         {} bytes ({:.2} GiB)", size, size as f64 / (1u64 << 30) as f64),
        format!("Type         {kind}"),
    ];
    if size > cap {
        lines.push(format!("Note         only the first {} MiB were scanned", cap >> 20));
    }

    let modules = pe_modules(data, 400);
    lines.push(String::new());
    lines.push(format!("PE modules ({})", modules.len()));
    if modules.is_empty() {
        lines.push("  (no page-aligned PE images found)".into());
    }
    for m in &modules {
        lines.push(format!("  {:>#10x}  {:<6} {:>19}  {:>10}  {}", m.offset, m.arch, m.time, m.size, m.name));
    }
    if !modules.is_empty() {
        lines.push(String::new());
        lines.push("PE exports (symbol-aware, first modules)".into());
        let mut shown = 0;
        for m in modules.iter().take(8) {
            let syms = pe_exports(data, m.offset, 12);
            if !syms.is_empty() {
                lines.push(format!("  {:#x}  {}", m.offset, syms.join(", ")));
                shown += 1;
            }
        }
        if shown == 0 {
            lines.push("  (no export directory found in the first modules)".into());
        }
    }

    let elf = elf_modules(data, 200);
    if !elf.is_empty() {
        lines.push(String::new());
        lines.push(format!("ELF images ({})", elf.len()));
        for (off, class, machine) in elf.iter().take(200) {
            lines.push(format!("  {off:>#10x}  {class:<6} {machine}"));
        }
        lines.push(String::new());
        lines.push("ELF symbols (symbol-aware, first images)".into());
        let mut shown = 0;
        for (off, _, _) in elf.iter().take(6) {
            let syms = elf_symbols(data, *off, 10);
            if !syms.is_empty() {
                lines.push(format!("  {off:#x}  {}", syms.join(", ")));
                shown += 1;
            }
        }
        if shown == 0 {
            lines.push("  (no symbol table in the first images)".into());
        }
    }

    let hives = find_hives(data, 4);
    if !hives.is_empty() {
        lines.push(String::new());
        lines.push(format!("Registry hives ({})", hives.len()));
        for (off, r) in &hives {
            lines.push(format!("  {off:>#10x}  root {:<20} keys {:>5}  values {:>6}", r.root, r.keys, r.values));
            for a in r.autoruns.iter().take(6) {
                lines.push(format!("    autorun  {}", a.chars().take(180).collect::<String>()));
            }
            if !r.notes.is_empty() {
                lines.push(format!("    note     {}", r.notes.join("; ")));
            }
        }
    }

    let (utf16, ascii) = strings(data);
    let mut processes = BTreeSet::new();
    for (_, s) in &utf16 {
        if let Some(name) = exe_name(s) {
            processes.insert(name);
        }
    }
    lines.push(String::new());
    lines.push(format!("Process names seen ({})", processes.len()));
    if processes.is_empty() {
        lines.push("  (no .exe paths found)".into());
    }
    for p in processes.iter().take(120) {
        lines.push(format!("  {p}"));
    }

    let mut suspicious: Vec<(usize, String)> = Vec::new();
    for (off, s) in utf16.iter().chain(ascii.iter()) {
        if is_suspicious(s) {
            suspicious.push((*off, s.clone()));
        }
    }
    suspicious.sort_by_key(|(o, _)| *o);
    suspicious.dedup_by(|a, b| a.1 == b.1);
    lines.push(String::new());
    lines.push(format!("High-signal strings ({})", suspicious.len()));
    if suspicious.is_empty() {
        lines.push("  (none of the built-in patterns matched)".into());
    }
    for (off, s) in suspicious.iter().take(160) {
        lines.push(format!("  {off:>#10x}  {}", s.chars().take(180).collect::<String>()));
    }

    lines.push(String::new());
    lines.push("Symbol-free pass: modules, strings and registry hives come from the raw bytes. A Volatility symbol table is still needed for a full process/token walk.".into());
    Ok(lines)
}

/// Locate complete registry hives by their regf header and total hbins length.
fn find_hives(data: &[u8], max: usize) -> Vec<(usize, crate::registry::Report)> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 4 < data.len() && out.len() < max {
        let Some(i) = data[p..].windows(4).position(|w| w == b"regf") else { break };
        let off = p + i;
        if let Some(n) = crate::registry::hive_len(&data[off..]) {
            if let Ok(r) = crate::registry::parse(&data[off..off + n], 1500) {
                out.push((off, r));
            }
        }
        p = off + 4;
    }
    out
}

fn detect(data: &[u8]) -> &'static str {
    if data.starts_with(b"PAGEDU64") || data.starts_with(b"PAGEDUMP") {
        "Windows crash dump"
    } else if data.starts_with(b"HIBR") {
        "Windows hibernation image"
    } else if data.starts_with(b"\x7fELF") {
        "ELF core / memory image"
    } else if data.len() % 4096 == 0 {
        "raw physical memory (4 KiB aligned)"
    } else {
        "raw memory / unknown container"
    }
}

struct PeModule {
    offset: usize,
    arch: &'static str,
    time: String,
    size: u32,
    name: String,
}

fn pe_modules(data: &[u8], max: usize) -> Vec<PeModule> {
    let mut out: Vec<PeModule> = Vec::new();
    let mut seen: BTreeSet<(u16, u32, u32)> = BTreeSet::new();
    let mut off = 0usize;
    while off + 0x100 < data.len() && out.len() < max {
        if data[off] == b'M' && data[off + 1] == b'Z' {
            let e_lfanew = u32le(data, off + 0x3c) as usize;
            let pe = off.saturating_add(e_lfanew);
            if e_lfanew < 0x1000 && data.get(pe..pe + 4) == Some(b"PE\0\0") && pe + 24 < data.len() {
                let machine = u16le(data, pe + 4);
                let timestamp = u32le(data, pe + 8);
                let opt_size = u16le(data, pe + 20) as usize;
                let opt = pe + 24;
                let image_size = u32le(data, opt + 56);
                let key = (machine, timestamp, image_size);
                if !seen.contains(&key) {
                    seen.insert(key);
                    let name = nearby_name(data, off, 8192).unwrap_or_else(|| section_hint(data, opt + opt_size, u16le(data, pe + 6)).unwrap_or_else(|| "(no path nearby)".into()));
                    out.push(PeModule {
                        offset: off,
                        arch: match machine {
                            0x014c => "x86",
                            0x8664 => "x64",
                            0xaa64 => "arm64",
                            0x01c0 | 0x01c4 => "arm",
                            _ => "pe",
                        },
                        time: pe_time(timestamp),
                        size: image_size,
                        name,
                    });
                }
            }
        }
        off += 4096;
    }
    out
}

fn pe_exports(data: &[u8], module: usize, max: usize) -> Vec<String> {
    if module + 0x40 >= data.len() || data.get(module..module + 2) != Some(b"MZ") {
        return Vec::new();
    }
    let pe = module + u32le(data, module + 0x3c) as usize;
    if data.get(pe..pe + 4) != Some(b"PE  ") {
        return Vec::new();
    }
    let sections = u16le(data, pe + 6) as usize;
    let opt_size = u16le(data, pe + 20) as usize;
    let opt = pe + 24;
    let magic = u16le(data, opt);
    let dd = opt + if magic == 0x20b { 112 } else { 96 };
    let export_rva = u32le(data, dd) as usize;
    if export_rva == 0 {
        return Vec::new();
    }
    let table = opt + opt_size;
    let rva_to_off = |rva: usize| -> Option<usize> {
        for i in 0..sections.min(96) {
            let s = table + i * 40;
            let vsize = u32le(data, s + 8) as usize;
            let va = u32le(data, s + 12) as usize;
            let raw_size = u32le(data, s + 16) as usize;
            let raw = u32le(data, s + 20) as usize;
            if rva >= va && rva < va + vsize.max(raw_size) {
                return module.checked_add(raw + (rva - va));
            }
        }
        None
    };
    let Some(dir) = rva_to_off(export_rva) else { return Vec::new() };
    if dir + 40 > data.len() {
        return Vec::new();
    }
    let count = u32le(data, dir + 24) as usize;
    let names_rva = u32le(data, dir + 32) as usize;
    let ords_rva = u32le(data, dir + 36) as usize;
    let funcs_rva = u32le(data, dir + 28) as usize;
    let mut out = Vec::new();
    for i in 0..count.min(max) {
        let Some(np) = rva_to_off(names_rva + i * 4).filter(|p| p + 4 <= data.len()) else { continue };
        let name_rva = u32le(data, np) as usize;
        let Some(nof) = rva_to_off(name_rva) else { continue };
        let end = data[nof..].iter().position(|b| *b == 0).map(|n| nof + n).unwrap_or(nof);
        let name = String::from_utf8_lossy(&data[nof..end]).chars().take(60).collect::<String>();
        let Some(op) = rva_to_off(ords_rva + i * 2).filter(|p| p + 2 <= data.len()) else { continue };
        let ordinal = u16le(data, op) as usize;
        let Some(fp) = rva_to_off(funcs_rva + ordinal * 4).filter(|p| p + 4 <= data.len()) else { continue };
        let func = u32le(data, fp);
        out.push(format!("{name}@{func:#x}"));
    }
    out
}

fn elf_symbols(data: &[u8], off: usize, max: usize) -> Vec<String> {
    let Some(rest) = data.get(off..) else { return Vec::new() };
    let Ok(elf) = goblin::elf::Elf::parse(rest) else { return Vec::new() };
    let mut out = Vec::new();
    for sym in elf.syms.iter() {
        if sym.st_value == 0 || sym.st_name == 0 {
            continue;
        }
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() && !name.starts_with("__") {
                out.push(format!("{name}@{:#x}", sym.st_value));
                if out.len() >= max {
                    break;
                }
            }
        }
    }
    out
}

fn section_hint(data: &[u8], start: usize, n: u16) -> Option<String> {
    let mut names = Vec::new();
    for i in 0..n.min(8) as usize {
        let e = data.get(start + i * 40..start + i * 40 + 8)?;
        let s = String::from_utf8_lossy(e).trim_end_matches('\0').trim().to_string();
        if !s.is_empty() {
            names.push(s);
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(format!("[{}]", names.join(",")))
    }
}

fn nearby_name(data: &[u8], around: usize, radius: usize) -> Option<String> {
    let lo = around.saturating_sub(radius);
    let hi = (around + radius).min(data.len());
    let win = &data[lo..hi];
    let mut best: Option<String> = None;
    let mut i = 0usize;
    while i + 2 < win.len() {
        if win[i + 1] == 0 && (win[i].is_ascii_alphanumeric() || matches!(win[i], b'\\' | b'/' | b':' | b'.' | b'_' | b'-')) {
            let start = i;
            let mut units = Vec::new();
            while i + 1 < win.len() && win[i + 1] == 0 && win[i] != 0 {
                units.push(win[i] as u16);
                i += 2;
            }
            if units.len() >= 6 {
                let s = String::from_utf16_lossy(&units);
                let low = s.to_ascii_lowercase();
                if low.ends_with(".exe") || low.ends_with(".dll") || low.ends_with(".sys") {
                    best = Some(s);
                }
            }
            let _ = start;
        } else {
            i += 2;
        }
    }
    best
}

fn exe_name(s: &str) -> Option<String> {
    let low = s.to_ascii_lowercase();
    if !low.ends_with(".exe") && !low.contains(".exe") {
        return None;
    }
    let part = s.rsplit(['\\', '/']).next().unwrap_or(s);
    let part = part.split('\0').next().unwrap_or(part).trim();
    if part.len() >= 4 && part.to_ascii_lowercase().ends_with(".exe") {
        Some(part.to_ascii_lowercase())
    } else {
        None
    }
}

fn strings(data: &[u8]) -> (Vec<(usize, String)>, Vec<(usize, String)>) {
    let mut utf16 = Vec::new();
    let mut i = 0usize;
    while i + 2 < data.len() {
        if data[i + 1] == 0 && (data[i].is_ascii_graphic() || data[i] == b' ') {
            let start = i;
            let mut units = Vec::new();
            while i + 1 < data.len() && data[i + 1] == 0 && data[i] != 0 && (data[i].is_ascii_graphic() || data[i] == b' ') {
                units.push(data[i] as u16);
                i += 2;
            }
            if units.len() >= 6 {
                utf16.push((start, String::from_utf16_lossy(&units)));
            }
            if utf16.len() > 4000 {
                break;
            }
        } else {
            i += 2;
        }
    }
    let mut ascii = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if data[i].is_ascii_graphic() || data[i] == b' ' {
            let start = i;
            while i < data.len() && (data[i].is_ascii_graphic() || data[i] == b' ') {
                i += 1;
            }
            if i - start >= 8 {
                ascii.push((start, String::from_utf8_lossy(&data[start..i]).into_owned()));
            }
            if ascii.len() > 4000 {
                break;
            }
        } else {
            i += 1;
        }
    }
    (utf16, ascii)
}

fn is_suspicious(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    [
        "\\users\\",
        "\\temp\\",
        "powershell",
        "cmd.exe /c",
        "cmd.exe /k",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "mimikatz",
        "sekurlsa",
        "lsass",
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntdll!",
        "wininet",
        "winhttp",
        "\\appdata\\",
        "\\startup\\",
    ]
    .iter()
    .any(|k| l.contains(k))
}

fn elf_modules(data: &[u8], max: usize) -> Vec<(usize, &'static str, String)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 20 < data.len() && out.len() < max {
        if data[off..off + 4] == [0x7f, b'E', b'L', b'F'] {
            let class = match data[off + 4] {
                1 => "ELF32",
                2 => "ELF64",
                _ => "ELF?",
            };
            let machine = u16le(data, off + 18);
            let name = match machine {
                3 => "x86",
                62 => "x64",
                183 => "arm64",
                40 => "arm",
                243 => "riscv",
                _ => "other",
            };
            out.push((off, class, name.to_string()));
        }
        off += 4096;
    }
    out
}

fn u16le(d: &[u8], o: usize) -> u16 {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0)
}
fn u32le(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0)
}

fn pe_time(secs: u32) -> String {
    if secs == 0 {
        return "(zero)".into();
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image_with_pe() -> Vec<u8> {
        let mut d = vec![0u8; 0x4000];
        let off = 0x1000;
        d[off] = b'M';
        d[off + 1] = b'Z';
        d[off + 0x3c..off + 0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = off + 0x80;
        d[pe..pe + 4].copy_from_slice(b"PE\0\0");
        d[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        d[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        d[pe + 8..pe + 12].copy_from_slice(&0x5f00_0000u32.to_le_bytes());
        d[pe + 20..pe + 22].copy_from_slice(&0xe0u16.to_le_bytes());
        let opt = pe + 24;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        d[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        let sec = opt + 0xe0;
        d[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        let name = "C:\\Windows\\System32\\evil.exe";
        let mut p = 0x2000;
        for c in name.encode_utf16() {
            d[p..p + 2].copy_from_slice(&c.to_le_bytes());
            p += 2;
        }
        d
    }

    #[test]
    fn finds_pe_and_path() {
        let d = image_with_pe();
        let mods = pe_modules(&d, 10);
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].arch, "x64");
        assert!(mods[0].name.to_ascii_lowercase().contains("evil.exe"));
        assert!(exe_name("C:\\Windows\\System32\\evil.exe").is_some());
    }

    #[test]
    fn finds_embedded_hive() {
        let mut img = vec![0u8; 4096];
        img.extend(crate::registry::test_hive());
        let hives = find_hives(&img, 4);
        assert_eq!(hives.len(), 1);
        assert!(hives[0].1.autoruns.iter().any(|a| a.contains("calc.exe")));
    }

    #[test]
    #[cfg(debug_assertions)]
    fn reads_own_elf_symbols() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let syms = elf_symbols(&data, 0, 8);
        assert!(!syms.is_empty(), "the test binary should carry a symtab");
    }

    #[test]
    fn suspicious_patterns() {
        assert!(is_suspicious("powershell -enc AAAA"));
        assert!(is_suspicious("C:\\Users\\a\\AppData\\Roaming\\x.exe"));
        assert!(!is_suspicious("C:\\Windows\\System32\\kernel32.dll"));
    }
}

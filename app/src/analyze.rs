//! Built-in static analyzer: the core of what DIE / pefile / LIEF / FLOSS / Capstone give you,
//! natively in Rust, no external tools needed.

use goblin::{Object, mach::Mach};
use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::path::Path;

const MAX_FILE: u64 = 1 << 30; // shortcut: whole file in memory, 1 GiB cap; mmap if bigger inputs matter
const MAX_STRINGS: usize = 3000;
const MAX_LIST: usize = 2000;
const DISASM_INSNS: usize = 80;

pub struct Section {
    pub name: String,
    pub vaddr: u64,
    pub size: u64,
    pub offset: u64,
    pub entropy: f64,
}

pub struct Report {
    pub path: String,
    pub size: usize,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub entropy: f64,
    pub format: String,
    pub arch: String,
    pub entry: Option<u64>,
    pub sections: Vec<Section>,
    pub libraries: Vec<String>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub strings: Vec<String>,
    pub disasm: Vec<String>,
    pub hex: Vec<String>,
    pub notes: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    data.iter().for_each(|&b| counts[b as usize] += 1);
    let n = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| (c as f64 / n) * -(c as f64 / n).log2()).sum()
}

/// ASCII and UTF-16LE printable runs, like `strings` / FLOSS static strings.
pub fn strings(data: &[u8], min: usize) -> Vec<String> {
    let printable = |b: u8| b == b'\t' || (0x20..0x7f).contains(&b);
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in data {
        if printable(b) {
            cur.push(b as char);
        } else {
            if cur.len() >= min {
                out.push(std::mem::take(&mut cur));
            }
            cur.clear();
        }
    }
    if cur.len() >= min {
        out.push(cur);
    }
    for start in 0..2 {
        let mut cur = String::new();
        for ch in data[start.min(data.len())..].chunks_exact(2) {
            if ch[1] == 0 && printable(ch[0]) {
                cur.push(ch[0] as char);
            } else {
                if cur.len() >= min {
                    out.push(format!("[utf16] {}", std::mem::take(&mut cur)));
                }
                cur.clear();
            }
        }
        if cur.len() >= min {
            out.push(format!("[utf16] {cur}"));
        }
    }
    out
}

fn hexdump(data: &[u8], rows: usize) -> Vec<String> {
    data.chunks(16)
        .take(rows)
        .enumerate()
        .map(|(i, c)| {
            let h: Vec<String> = c.iter().map(|b| format!("{b:02x}")).collect();
            let a: String = c.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
            format!("{:08x}  {:<48} {a}", i * 16, h.join(" "))
        })
        .collect()
}

fn disasm(code: &[u8], bitness: u32, ip: u64) -> Vec<String> {
    let mut dec = Decoder::with_ip(bitness, code, ip, DecoderOptions::NONE);
    let mut fmt = NasmFormatter::new();
    let mut out = Vec::new();
    let mut text = String::new();
    while dec.can_decode() && out.len() < DISASM_INSNS {
        let insn = dec.decode();
        text.clear();
        fmt.format(&insn, &mut text);
        let start = (insn.ip() - ip) as usize;
        let bytes = hex(&code[start..start + insn.len()]);
        out.push(format!("{:016x}  {:<20} {text}", insn.ip(), bytes));
    }
    out
}

fn va_to_off(sections: &[Section], va: u64) -> Option<u64> {
    sections
        .iter()
        .find(|s| s.size > 0 && va >= s.vaddr && va < s.vaddr + s.size)
        .map(|s| va - s.vaddr + s.offset)
}

fn sect(data: &[u8], name: String, vaddr: u64, size: u64, offset: u64, raw: u64) -> Section {
    let raw = data.get(offset as usize..(offset + raw) as usize).unwrap_or(&[]);
    Section { name, vaddr, size, offset, entropy: entropy(raw) }
}

pub fn analyze(path: &Path) -> Result<Report, String> {
    let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len > MAX_FILE {
        return Err(format!("File is {len} bytes; the built-in analyzer caps at 1 GiB"));
    }
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut r = Report {
        path: path.display().to_string(),
        size: data.len(),
        md5: hex(&Md5::digest(&data)),
        sha1: hex(&Sha1::digest(&data)),
        sha256: hex(&Sha256::digest(&data)),
        entropy: entropy(&data),
        format: "Unknown / raw data".into(),
        arch: String::new(),
        entry: None,
        sections: vec![],
        libraries: vec![],
        imports: vec![],
        exports: vec![],
        strings: strings(&data, 6),
        disasm: vec![],
        hex: hexdump(&data, 32),
        notes: vec![],
    };
    if r.strings.len() > MAX_STRINGS {
        r.notes.push(format!("{} strings found, showing first {MAX_STRINGS}", r.strings.len()));
        r.strings.truncate(MAX_STRINGS);
    }
    let mut bitness = 0; // x86 decoder bitness, 0 = not x86

    let parsed = Object::parse(&data);
    match &parsed {
        Ok(Object::Elf(elf)) => {
            use goblin::elf::header::*;
            r.format = format!("ELF{} {}", if elf.is_64 { "64" } else { "32" }, et_to_str(elf.header.e_type));
            r.arch = machine_to_str(elf.header.e_machine).into();
            bitness = match elf.header.e_machine {
                EM_X86_64 => 64,
                EM_386 => 32,
                _ => 0,
            };
            r.entry = Some(elf.entry);
            for sh in &elf.section_headers {
                let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
                let raw = if sh.sh_type == goblin::elf::section_header::SHT_NOBITS { 0 } else { sh.sh_size };
                r.sections.push(sect(&data, name, sh.sh_addr, sh.sh_size, sh.sh_offset, raw));
            }
            if r.sections.iter().all(|s| s.vaddr == 0) {
                // stripped section table: fall back to loadable segments
                for ph in elf.program_headers.iter().filter(|p| p.p_type == goblin::elf::program_header::PT_LOAD) {
                    r.sections.push(sect(&data, "LOAD".into(), ph.p_vaddr, ph.p_memsz, ph.p_offset, ph.p_filesz));
                }
            }
            r.libraries = elf.libraries.iter().map(|s| s.to_string()).collect();
            for sym in elf.dynsyms.iter() {
                let Some(name) = elf.dynstrtab.get_at(sym.st_name).filter(|n| !n.is_empty()) else { continue };
                if sym.is_import() {
                    r.imports.push(name.into());
                } else if sym.st_bind() != goblin::elf::sym::STB_LOCAL {
                    r.exports.push(name.into());
                }
            }
        }
        Ok(Object::PE(pe)) => {
            r.format = format!("PE{} {}", if pe.is_64 { "32+" } else { "32" }, if pe.is_lib { "DLL" } else { "executable" });
            let machine = pe.header.coff_header.machine;
            r.arch = match machine {
                0x8664 => "x86-64",
                0x14c => "x86",
                0xaa64 => "ARM64",
                0x1c0 | 0x1c4 => "ARM",
                _ => "other",
            }
            .into();
            bitness = match machine {
                0x8664 => 64,
                0x14c => 32,
                _ => 0,
            };
            let base = pe.image_base as u64;
            r.entry = Some(base + pe.entry as u64);
            for s in &pe.sections {
                let size = (s.virtual_size as u64).max(s.size_of_raw_data as u64);
                let name = s.name().unwrap_or("?").to_string();
                r.sections.push(sect(&data, name, base + s.virtual_address as u64, size, s.pointer_to_raw_data as u64, s.size_of_raw_data as u64));
            }
            r.libraries = pe.libraries.iter().map(|s| s.to_string()).collect();
            r.imports = pe.imports.iter().map(|i| format!("{}!{}", i.dll, i.name)).collect();
            r.exports = pe.exports.iter().filter_map(|e| e.name.map(String::from)).collect();
            if pe.header.optional_header.is_some_and(|o| o.data_directories.get_clr_runtime_header().is_some()) {
                r.notes.push(".NET assembly: try ILSpy (ilspycmd) for C# decompilation".into());
            }
        }
        Ok(Object::Mach(Mach::Binary(m))) => {
            use goblin::mach::constants::cputype::*;
            r.format = format!("Mach-O{} (filetype {})", if m.is_64 { " 64-bit" } else { "" }, m.header.filetype);
            r.arch = match m.header.cputype() {
                CPU_TYPE_X86_64 => "x86-64",
                CPU_TYPE_X86 => "x86",
                CPU_TYPE_ARM64 => "ARM64",
                CPU_TYPE_ARM => "ARM",
                _ => "other",
            }
            .into();
            bitness = match m.header.cputype() {
                CPU_TYPE_X86_64 => 64,
                CPU_TYPE_X86 => 32,
                _ => 0,
            };
            r.entry = Some(m.entry);
            for seg in &m.segments {
                for (s, _) in seg.sections().unwrap_or_default() {
                    let name = format!("{},{}", s.segname().unwrap_or("?"), s.name().unwrap_or("?"));
                    r.sections.push(sect(&data, name, s.addr, s.size, s.offset as u64, s.size));
                }
            }
            r.libraries = m.libs.iter().filter(|l| *l != &"self").map(|s| s.to_string()).collect();
            r.imports = m.imports().unwrap_or_default().iter().map(|i| format!("{}!{}", i.dylib, i.name)).collect();
            r.exports = m.exports().unwrap_or_default().into_iter().map(|e| e.name).collect();
        }
        Ok(Object::Mach(Mach::Fat(fat))) => {
            r.format = "Mach-O universal (fat) binary".into();
            let arches: Vec<String> = fat.iter_arches().filter_map(Result::ok).map(|a| format!("cputype {:#x} @ {:#x}", a.cputype, a.offset)).collect();
            r.notes.push(format!("Slices: {}. Extract one with `lipo -thin` to analyze it.", arches.join(", ")));
        }
        Ok(Object::Archive(_)) => r.format = "ar archive (static library)".into(),
        // goblin reports non-executables as Ok(Unknown), so both arms fall back to magic bytes
        Ok(Object::Unknown(_)) | Err(_) => {
            let err = parsed.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
            let magic = data.get(..4).unwrap_or(&[]);
            r.format = match magic {
                [0x50, 0x4b, 3, 4] | [0x50, 0x4b, 5, 6] => "ZIP container (APK / JAR / Office / archive)".into(),
                [0xca, 0xfe, 0xba, 0xbe] => "Java class file".into(),
                [0x64, 0x65, 0x78, 0x0a] => "Android DEX".into(),
                [0xd0, 0xcf, 0x11, 0xe0] => "OLE compound file (Office 97-2003 / MSI / MSG)".into(),
                [0x0a, 0x0d, 0x0d, 0x0a] => "pcapng network capture".into(),
                [0xa1, 0xb2, 0xc3, 0xd4] | [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1] => "pcap network capture".into(),
                [0x03, 0x00, 0x08, 0x00] => "Android binary XML (AndroidManifest)".into(),
                [0x7f, b'E', b'L', b'F'] | [b'M', b'Z', ..] if !err.is_empty() => format!("Malformed executable ({err})"),
                _ => r.format,
            };
        }
        Ok(_) => {}
    }

    if let Some(entry) = r.entry {
        // Mach-O LC_MAIN entries are file offsets; others are virtual addresses
        let off = va_to_off(&r.sections, entry).or_else(|| (entry < data.len() as u64).then_some(entry));
        match (bitness, off) {
            (0, _) => r.notes.push(format!("Disassembly is built in for x86/x64; {} needs radare2/Ghidra", r.arch)),
            (_, Some(off)) => {
                let code = &data[off as usize..(off as usize + 16 * DISASM_INSNS).min(data.len())];
                r.disasm = disasm(code, bitness, entry);
            }
            (_, None) => r.notes.push("Entry point is not backed by file data".into()),
        }
    }
    for list in [&mut r.imports, &mut r.exports] {
        if list.len() > MAX_LIST {
            list.truncate(MAX_LIST);
        }
    }
    if r.entropy > 7.2 {
        r.notes.push(format!("High overall entropy ({:.2}): likely packed, compressed or encrypted", r.entropy));
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[0; 64]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn finds_ascii_and_utf16_strings() {
        let mut d = b"\x00\x01hello world\x00ab\x00".to_vec();
        d.extend("secret!".encode_utf16().flat_map(|c| c.to_le_bytes()));
        let s = strings(&d, 6);
        assert!(s.contains(&"hello world".to_string()));
        assert!(s.iter().any(|x| x.starts_with("[utf16]") && x.ends_with("secret!")));
        assert!(!s.iter().any(|x| x == "ab"));
    }

    #[test]
    fn disassembles_x64() {
        let lines = disasm(&[0x55, 0x48, 0x89, 0xe5, 0xc3], 64, 0x1000);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("push rbp") && lines[2].ends_with("ret"));
    }

    #[test]
    fn analyzes_own_binary() {
        let r = analyze(&std::env::current_exe().unwrap()).unwrap();
        assert_eq!(r.sha256.len(), 64);
        assert!(!r.sections.is_empty() && r.entry.is_some(), "{}", r.format);
        if cfg!(target_arch = "x86_64") {
            assert!(!r.disasm.is_empty(), "{:?}", r.notes);
        }
    }
}

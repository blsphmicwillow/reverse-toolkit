//! Native function-level reverse engineering: symbol and prologue function discovery, per-function
//! disassembly, caller (xref) search and an approximate pseudo-C listing. This is the Ghidra /
//! radare2 / Cutter / Rizin / Binary Ninja style layer, built on iced-x86 and goblin only.

use goblin::mach::Mach::Binary as MachBinary;
use goblin::Object;
use iced_x86::{
    Decoder, DecoderOptions, Formatter, Instruction, Mnemonic, NasmFormatter, OpKind,
};

const MAX_FUNCS: usize = 2000; // per-file function cap
const MAX_CALLERS: usize = 200;
#[allow(dead_code)] // used by the UI summary and by other callers
const MAX_DESCRIBE: usize = 200;

/// One discovered routine. `addr` is a FILE OFFSET (not a virtual address) so that it can index
/// straight into the bytes the UI keeps in memory.
#[derive(Clone, Debug, PartialEq)]
pub struct Function {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub symbol: bool,
}

/// A section or segment, kept as a small map between virtual addresses and file offsets.
struct Sect {
    vaddr: u64,
    vsize: u64,
    offset: u64,
    fsize: u64,
    exec: bool,
}

struct RawFunc {
    name: Option<String>,
    addr: u64,
    size: u64,
    symbol: bool,
}

fn bitness(arch: &str) -> u32 {
    let a = arch.to_ascii_lowercase();
    if a.contains("64") || a.contains("amd64") {
        64
    } else {
        32
    }
}

fn is_x86(arch: &str) -> bool {
    let a = arch.to_ascii_lowercase();
    a.is_empty() || a.contains("x86") || a.contains("amd64") || a.contains("x64") || a.contains("i386") || a.contains("i686")
}

fn va_to_off(sects: &[Sect], va: u64) -> Option<u64> {
    sects
        .iter()
        .find(|s| s.fsize > 0 && va >= s.vaddr && va < s.vaddr + s.vsize.max(s.fsize))
        .map(|s| s.offset + (va - s.vaddr))
}

fn in_exec(sects: &[Sect], off: u64) -> bool {
    let any_exec = sects.iter().any(|s| s.exec && s.fsize > 0);
    !any_exec || sects.iter().any(|s| s.exec && s.fsize > 0 && off >= s.offset && off < s.offset + s.fsize)
}

/// Parse the container for section layout and symbol-defined functions. Never fails: an unknown
/// format returns one fake executable range covering the whole buffer.
fn image(data: &[u8]) -> (Vec<Sect>, Vec<RawFunc>) {
    let mut sects: Vec<Sect> = Vec::new();
    let mut funcs: Vec<RawFunc> = Vec::new();

    match Object::parse(data) {
        Ok(Object::Elf(elf)) => {
            use goblin::elf::{section_header, sym};
            for sh in &elf.section_headers {
                let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
                let exec = sh.sh_flags & u64::from(section_header::SHF_EXECINSTR) != 0 || name == ".text" || name == ".init" || name == ".fini";
                let fsize = if sh.sh_type == section_header::SHT_NOBITS { 0 } else { sh.sh_size };
                sects.push(Sect { vaddr: sh.sh_addr, vsize: sh.sh_size, offset: sh.sh_offset, fsize, exec });
            }
            for s in elf.syms.iter() {
                if s.st_type() != sym::STT_FUNC || s.st_value == 0 || s.st_shndx == 0 {
                    continue;
                }
                let Some(name) = elf.strtab.get_at(s.st_name).filter(|n| !n.is_empty()) else { continue };
                funcs.push(RawFunc { name: Some(name.to_string()), addr: s.st_value, size: s.st_size, symbol: true });
            }
            for s in elf.dynsyms.iter() {
                if s.st_type() != sym::STT_FUNC || s.st_value == 0 || s.st_shndx == 0 {
                    continue;
                }
                let Some(name) = elf.dynstrtab.get_at(s.st_name).filter(|n| !n.is_empty()) else { continue };
                funcs.push(RawFunc { name: Some(name.to_string()), addr: s.st_value, size: s.st_size, symbol: true });
            }
        }
        Ok(Object::PE(pe)) => {
            let base = pe.image_base as u64;
            for s in &pe.sections {
                let name = s.name().unwrap_or("");
                let exec = s.characteristics & 0x2000_0000 != 0 || name == ".text";
                sects.push(Sect {
                    vaddr: base + s.virtual_address as u64,
                    vsize: (s.virtual_size as u64).max(s.size_of_raw_data as u64),
                    offset: s.pointer_to_raw_data as u64,
                    fsize: s.size_of_raw_data as u64,
                    exec,
                });
            }
            for e in &pe.exports {
                let (Some(name), true) = (e.name.as_ref(), e.rva != 0) else { continue };
                funcs.push(RawFunc { name: Some(name.to_string()), addr: base + e.rva as u64, size: 0, symbol: true });
            }
        }
        Ok(Object::Mach(MachBinary(m))) => {
            for seg in &m.segments {
                for (sect, _) in seg.sections().unwrap_or_default() {
                    let name = sect.name().unwrap_or("");
                    // S_ATTR_PURE_INSTRUCTIONS / S_ATTR_SOME_INSTRUCTIONS, or a text section by name
                    let exec = sect.flags & 0x8000_0000 != 0 || sect.flags & 0x0000_0400 != 0 || name == "__text";
                    sects.push(Sect {
                        vaddr: sect.addr,
                        vsize: sect.size,
                        offset: sect.offset as u64,
                        fsize: sect.size,
                        exec,
                    });
                }
            }
            for sym in m.symbols() {
                let Ok((name, n)) = sym else { continue };
                // n_type & N_TYPE == N_SECT: defined in a section
                if n.n_value == 0 || n.n_type & 0x0e != 0x0e || name.is_empty() {
                    continue;
                }
                let clean = name.strip_prefix('_').unwrap_or(name).to_string();
                funcs.push(RawFunc { name: Some(clean), addr: n.n_value, size: 0, symbol: true });
            }
        }
        _ => {}
    }

    if !sects.iter().any(|s| s.exec && s.fsize > 0) {
        sects.push(Sect { vaddr: 0, vsize: data.len() as u64, offset: 0, fsize: data.len() as u64, exec: true });
    }

    // virtual addresses to file offsets
    let len = data.len() as u64;
    funcs.retain_mut(|f| {
        let off = va_to_off(&sects, f.addr).filter(|o| *o < len).unwrap_or(f.addr);
        if off >= len || !in_exec(&sects, off) {
            return false;
        }
        f.addr = off;
        true
    });

    (sects, funcs)
}

/// True when the byte before `off` looks like the end of the previous routine or alignment padding.
fn boundary(data: &[u8], off: usize, start: usize) -> bool {
    off == start || matches!(data.get(off - 1), Some(0xc3 | 0x90 | 0xcc | 0x00 | 0xfa | 0x66))
}

fn prologues(data: &[u8], sects: &[Sect], bits: u32) -> Vec<RawFunc> {
    const X64: &[&[u8]] = &[&[0x55, 0x48, 0x89, 0xe5], &[0x48, 0x89, 0x5c, 0x24], &[0x48, 0x83, 0xec], &[0xf3, 0x0f, 0x1e, 0xfa]];
    const X86: &[&[u8]] = &[&[0x55, 0x89, 0xe5], &[0x83, 0xec], &[0x53, 0x89, 0xe5], &[0xf3, 0x0f, 0x1e, 0xfb]];
    let pats = if bits == 64 { X64 } else { X86 };
    let mut out = Vec::new();
    for s in sects.iter().filter(|s| s.exec && s.fsize > 0) {
        let start = s.offset as usize;
        let end = (s.offset + s.fsize).min(data.len() as u64) as usize;
        if start >= end {
            continue;
        }
        for off in start..end {
            if !boundary(data, off, start) {
                continue;
            }
            let window = &data[off..(off + 5).min(data.len())];
            let hit = window.starts_with(&[0x55]) || pats.iter().any(|p| window.starts_with(p));
            if hit {
                out.push(RawFunc { name: None, addr: off as u64, size: 0, symbol: false });
            }
            if out.len() > MAX_FUNCS * 8 {
                return out;
            }
        }
    }
    out
}

/// Find functions from symbols first, then from prologue byte patterns. `arch` is the analysis arch
/// string, for example "x86-64" or "x86".
pub fn discover(data: &[u8], arch: &str) -> Vec<Function> {
    if data.is_empty() {
        return Vec::new();
    }
    let (sects, mut raws) = image(data);
    raws.extend(prologues(data, &sects, bitness(arch)));

    // symbols win at the same address, then file order
    raws.sort_by_key(|r| (r.addr, std::cmp::Reverse(r.symbol)));
    let len = data.len() as u64;
    let mut out: Vec<Function> = Vec::new();
    let mut symbol_end = 0u64;
    for r in raws {
        if r.addr >= len {
            continue;
        }
        if out.last().is_some_and(|prev| prev.addr == r.addr) {
            continue;
        }
        if !r.symbol && r.addr < symbol_end {
            continue; // prologue inside a known symbol-sized routine
        }
        if r.symbol && r.size > 0 {
            symbol_end = r.addr + r.size;
        }
        let name = r.name.unwrap_or_else(|| format!("sub_{:x}", r.addr));
        out.push(Function { name, addr: r.addr, size: r.size, symbol: r.symbol });
        if out.len() >= MAX_FUNCS {
            break;
        }
    }
    for i in 0..out.len() {
        if out[i].size == 0 {
            let next = out.get(i + 1).map(|f| f.addr).unwrap_or(len);
            out[i].size = next.saturating_sub(out[i].addr).max(1);
        }
        out[i].size = out[i].size.min(len - out[i].addr).max(1);
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

fn code_range<'a>(data: &'a [u8], f: &Function) -> &'a [u8] {
    let start = f.addr as usize;
    if start >= data.len() {
        return &[];
    }
    let size = if f.size == 0 { data.len() - start } else { f.size as usize };
    let end = (start + size).min(data.len());
    &data[start..end]
}

/// Disassemble one function for x86-64. Use `disasm_arch` when the file may be 32-bit.
#[allow(dead_code)]
pub fn disasm(data: &[u8], f: &Function, limit: usize) -> Vec<String> {
    disasm_arch(data, f, "x86-64", limit)
}

/// Disassemble one function. Stops at `ret`, `iret`, `int3` or the derived function size.
pub fn disasm_arch(data: &[u8], f: &Function, arch: &str, limit: usize) -> Vec<String> {
    if limit == 0 || f.addr >= data.len() as u64 {
        return Vec::new();
    }
    if !is_x86(arch) {
        return vec![format!("({arch} is not x86/x64: function disassembly is not built in)")];
    }
    let code = code_range(data, f);
    let mut dec = Decoder::with_ip(bitness(arch), code, f.addr, DecoderOptions::NONE);
    let mut fmt = NasmFormatter::new();
    let mut out = Vec::new();
    let mut text = String::new();
    while dec.can_decode() && out.len() < limit {
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        text.clear();
        fmt.format(&insn, &mut text);
        let start = (insn.ip() - f.addr) as usize;
        let bytes = hex(&code[start..(start + insn.len()).min(code.len())]);
        out.push(format!("{:#010x}  {:<20}  {}", insn.ip(), bytes, text));
        if matches!(insn.mnemonic(), Mnemonic::Ret | Mnemonic::Retf | Mnemonic::Int3 | Mnemonic::Ud2) {
            break;
        }
    }
    out
}

fn fmt_insn(fmt: &mut NasmFormatter, insn: &Instruction) -> String {
    let mut text = String::new();
    fmt.format(insn, &mut text);
    text
}

/// Split a formatted instruction into mnemonic, first operand and optional second operand.
fn split_ops(text: &str) -> (String, Option<String>, Option<String>) {
    let Some((m, rest)) = text.split_once(' ') else {
        return (text.to_string(), None, None);
    };
    let rest = rest.trim();
    match rest.split_once(',') {
        Some((a, b)) => (m.to_string(), Some(a.trim().to_string()), Some(b.trim().to_string())),
        None if rest.is_empty() => (m.to_string(), None, None),
        None => (m.to_string(), Some(rest.to_string()), None),
    }
}

fn arith_symbol(mn: Mnemonic) -> &'static str {
    match mn {
        Mnemonic::Add => "+",
        Mnemonic::Sub => "-",
        Mnemonic::Imul => "*",
        Mnemonic::Xor => "^",
        Mnemonic::And => "&",
        Mnemonic::Or => "|",
        Mnemonic::Shl | Mnemonic::Sal => "<<",
        Mnemonic::Shr | Mnemonic::Sar => ">>",
        _ => "+",
    }
}

fn jcc_condition(mn: Mnemonic, args: &Option<(String, String)>) -> String {
    let Some((a, b)) = args.clone() else { return "true".into() };
    if a.is_empty() || b.is_empty() {
        return "true".into();
    }
    let op = match mn {
        Mnemonic::Je => "==",
        Mnemonic::Jne => "!=",
        Mnemonic::Jl | Mnemonic::Jb => "<",
        Mnemonic::Jle | Mnemonic::Jbe => "<=",
        Mnemonic::Jg | Mnemonic::Ja => ">",
        Mnemonic::Jge | Mnemonic::Jae => ">=",
        _ => return "true".into(),
    };
    format!("{a} {op} {b}")
}

fn branch_target(insn: &Instruction, text: &str) -> String {
    if insn.op_count() > 0 && insn.op0_kind() == OpKind::NearBranch64 {
        return format!("{:#x}", insn.near_branch64());
    }
    split_ops(text).1.unwrap_or_else(|| "?".into())
}

fn callee_name(syms: &[Function], target: u64) -> String {
    syms.iter().find(|f| f.addr == target).map(|f| f.name.clone()).unwrap_or_else(|| format!("sub_{target:x}"))
}

/// Approximate C listing for one function, x86-64 assumed. Output is a teaching aid, not a
/// decompiler: it keeps the raw instructions as comments where it cannot model a statement.
#[allow(dead_code)]
pub fn pseudo_c(data: &[u8], f: &Function, limit: usize) -> Vec<String> {
    pseudo_c_arch(data, f, "x86-64", limit)
}

pub fn pseudo_c_arch(data: &[u8], f: &Function, arch: &str, limit: usize) -> Vec<String> {
    if limit == 0 || f.addr >= data.len() as u64 {
        return Vec::new();
    }
    if !is_x86(arch) {
        return vec![format!("// ({arch} is not x86/x64: no pseudo-C)")];
    }
    let code = code_range(data, f);
    let mut dec = Decoder::with_ip(bitness(arch), code, f.addr, DecoderOptions::NONE);
    let mut fmt = NasmFormatter::new();
    let mut body: Vec<String> = Vec::new();
    let mut cmp_args: Option<(String, String)> = None;
    let mut sets_return = false;
    let mut syms: Option<Vec<Function>> = None;

    while dec.can_decode() && body.len() + 3 < limit {
        let insn = dec.decode();
        if insn.is_invalid() {
            body.push("// (invalid instruction, listing stopped)".into());
            break;
        }
        let text = fmt_insn(&mut fmt, &insn);
        let (mn, first, second) = split_ops(&text);
        let dst_is_return = first.as_deref().is_some_and(|a| a == "rax" || a == "eax" || a == "al");
        let pair = first.clone().zip(second.clone());
        let line = match insn.mnemonic() {
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Int3 => None,
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Lea => {
                if dst_is_return {
                    sets_return = true;
                }
                pair.map(|(a, b)| format!("{a} = {b};"))
            }
            Mnemonic::Add | Mnemonic::Sub | Mnemonic::Imul | Mnemonic::Xor | Mnemonic::And | Mnemonic::Or | Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sal | Mnemonic::Sar => {
                if dst_is_return {
                    sets_return = true;
                }
                match pair {
                    Some((a, b)) => Some(format!("{a} = {a} {} {b};", arith_symbol(insn.mnemonic()))),
                    None => Some(format!("{mn}();")),
                }
            }
            Mnemonic::Inc | Mnemonic::Dec => first.map(|a| format!("{a} {}= 1;", if insn.mnemonic() == Mnemonic::Inc { "+" } else { "-" })),
            Mnemonic::Cmp | Mnemonic::Test => {
                cmp_args = pair;
                None
            }
            Mnemonic::Push => first.map(|a| format!("stack_push({a});")),
            Mnemonic::Pop => first.map(|a| format!("{a} = stack_pop();")),
            Mnemonic::Call => {
                let target = if insn.op_count() > 0 && insn.op0_kind() == OpKind::NearBranch64 {
                    Some(insn.near_branch64())
                } else {
                    None
                };
                let name = match target {
                    Some(t) => {
                        let list = syms.get_or_insert_with(|| discover(data, arch));
                        callee_name(list, t)
                    }
                    None => "indirect_call".to_string(),
                };
                Some(format!("{name}(...);"))
            }
            Mnemonic::Jmp => Some(format!("goto {};", branch_target(&insn, &text))),
            Mnemonic::Je | Mnemonic::Jne | Mnemonic::Jl | Mnemonic::Jle | Mnemonic::Jg | Mnemonic::Jge | Mnemonic::Jb | Mnemonic::Jbe | Mnemonic::Ja | Mnemonic::Jae => {
                Some(format!("if ({}) goto {};", jcc_condition(insn.mnemonic(), &cmp_args), branch_target(&insn, &text)))
            }
            Mnemonic::Ret | Mnemonic::Retf => {
                body.push(if sets_return { "return rax;".into() } else { "return;".into() });
                break;
            }
            Mnemonic::Syscall | Mnemonic::Sysenter => Some("/* syscall */".into()),
            Mnemonic::Hlt => Some("/* halt */".into()),
            _ => Some(format!("/* {text} */")),
        };
        if let Some(line) = line {
            body.push(line);
        }
    }

    let ret_ty = if sets_return { "long" } else { "void" };
    let mut out = vec![
        "// approximate decompilation from x86 instructions, not a real decompiler".to_string(),
        format!("{ret_ty} {}(...)", f.name),
        "{".to_string(),
    ];
    out.extend(body);
    out.push("}".to_string());
    out.truncate(limit.max(1));
    out
}

/// Linear call-site scan. Finds E8 rel32 calls and, for 32-bit code, FF 15 absolute calls.
pub fn callers(data: &[u8], arch: &str, target: u64) -> Vec<u64> {
    let bits = bitness(arch);
    let mut out = Vec::new();
    if data.len() < 5 {
        return out;
    }
    let mut i = 0usize;
    while i + 1 < data.len() {
        if data[i] == 0xe8 && i + 5 <= data.len() {
            let rel = i32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]) as i64;
            if (i as i64 + 5) + rel == target as i64 {
                out.push(i as u64);
                if out.len() >= MAX_CALLERS {
                    return out;
                }
            }
            i += 5;
            continue;
        }
        if bits == 32 && data[i] == 0xff && data[i + 1] == 0x15 && i + 6 <= data.len() {
            let abs = u32::from_le_bytes([data[i + 2], data[i + 3], data[i + 4], data[i + 5]]) as u64;
            if abs == target {
                out.push(i as u64);
                if out.len() >= MAX_CALLERS {
                    return out;
                }
            }
        }
        i += 1;
    }
    out
}

/// One summary line per function for a table view.
#[allow(dead_code)] // one-line-per-function summary for callers that do not need clickable rows
pub fn describe(data: &[u8], arch: &str) -> Vec<String> {
    discover(data, arch)
        .iter()
        .take(MAX_DESCRIBE)
        .map(|f| {
            format!(
                "{:#010x}  {:<32} {:>6} bytes  {}",
                f.addr,
                f.name,
                f.size,
                if f.symbol { "symbol" } else { "prologue" }
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_has_no_functions() {
        assert!(discover(&[], "x86-64").is_empty());
        assert!(describe(&[], "x86-64").is_empty());
        assert!(callers(&[], "x86-64", 0x10).is_empty());
    }

    #[test]
    fn finds_prologue_in_raw_bytes() {
        let mut data = vec![0u8; 16];
        data.extend([0x55, 0x48, 0x89, 0xe5, 0xc3]);
        data.extend([0x90; 8]);
        data.extend([0x55, 0x48, 0x89, 0xe5, 0xc3]);
        let fs = discover(&data, "x86-64");
        assert!(fs.len() >= 2, "{fs:?}");
        assert!(fs.iter().all(|f| !f.symbol && f.addr < data.len() as u64 && f.size >= 1));
        assert_eq!(fs[0].name, "sub_10");
        assert!(fs.windows(2).all(|w| w[0].addr < w[1].addr));
    }

    #[test]
    fn disassembles_a_prologue_and_stops_at_ret() {
        let data = [0x55u8, 0x48, 0x89, 0xe5, 0xc3, 0x90, 0x90];
        let f = Function { name: "sub_0".into(), addr: 0, size: data.len() as u64, symbol: false };
        let lines = disasm_arch(&data, &f, "x86-64", 32);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].ends_with("push rbp"));
        assert!(lines[1].ends_with("mov rbp,rsp") || lines[1].ends_with("mov rbp, rsp"), "{:?}", lines[1]);
        assert!(lines[2].ends_with("ret"));
        assert!(lines[0].starts_with("0x00000000"));
    }

    #[test]
    fn disassembles_x86_32() {
        let data = [0x55u8, 0x89, 0xe5, 0xc3];
        let f = Function { name: "sub_0".into(), addr: 0, size: 4, symbol: false };
        let lines = disasm_arch(&data, &f, "x86", 16);
        assert!(lines[0].ends_with("push ebp"), "{lines:?}");
        assert!(lines.iter().any(|l| l.ends_with("ret")));
    }

    #[test]
    fn pseudo_c_handles_code_and_garbage() {
        let data = [0x55u8, 0x48, 0x89, 0xe5, 0x48, 0xb8, 7, 0, 0, 0, 0, 0, 0, 0, 0xc3];
        let f = Function { name: "answer".into(), addr: 0, size: data.len() as u64, symbol: true };
        let lines = pseudo_c_arch(&data, &f, "x86-64", 40);
        assert!(lines[0].starts_with("// approximate"));
        assert!(lines.iter().any(|l| l.contains("answer(")));
        assert!(lines.iter().any(|l| l.starts_with("rax = 7") || l.starts_with("rax = 0x7")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("return")));

        let junk: Vec<u8> = (0..512).map(|i| (i * 37 % 251) as u8).collect();
        let f2 = Function { name: "junk".into(), addr: 0, size: junk.len() as u64, symbol: false };
        let out = pseudo_c_arch(&junk, &f2, "x86-64", 50);
        assert!(!out.is_empty() && out.last().unwrap() == "}");
    }

    #[test]
    fn finds_direct_callers() {
        // call at offset 0 jumps to 0x10: rel32 = 0x10 - 5 = 0x0b
        let mut data = vec![0xe8, 0x0b, 0x00, 0x00, 0x00];
        data.extend([0x90; 11]);
        assert_eq!(callers(&data, "x86-64", 0x10), vec![0]);
        assert!(callers(&data, "x86-64", 0x11).is_empty());
    }

    #[test]
    fn symbols_are_stable_and_bounded() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let fs = discover(&data, "x86-64");
        assert!(fs.len() <= MAX_FUNCS);
        let mut addrs: Vec<u64> = fs.iter().map(|f| f.addr).collect();
        addrs.dedup();
        assert_eq!(addrs.len(), fs.len(), "duplicate addresses");
        assert!(fs.iter().all(|f| f.addr < data.len() as u64 && f.size >= 1 && !f.name.is_empty()));
        assert!(!describe(&data, "x86-64").is_empty());
    }
}

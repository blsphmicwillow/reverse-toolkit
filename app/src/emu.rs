//! Native x86 / x86-64 micro-emulator for the entry point. This is the app's take on the
//! Unicorn / angr / Qiling / Speakeasy idea: decode and run a handful of instructions against a
//! tiny synthetic memory model. Nothing touches the kernel, the network or the real process.
//!
//! Supported: mov, lea, add, sub, inc, dec, imul (immediate form), and, or, xor, shl, shr,
//! cmp, test, push, pop, nop, jmp rel, jcc, call rel, ret, hlt, int3, syscall (stops).
//! Memory operands must use rsp / rbp / esp / ebp with a displacement; that covers the usual
//! prologue / stack work. Everything else stops the run with a clear reason.

use iced_x86::{ConditionCode, Decoder, DecoderOptions, Formatter, Instruction, Mnemonic, NasmFormatter, OpKind, Register};

const STACK_BASE: u64 = 0x7fff_f000;
const STACK_SIZE: usize = 0x1000;
const MAX_STEPS: usize = 20_000;
const MAX_WRITES: usize = 256;

pub struct Step {
    pub addr: u64,
    pub text: String,
    pub effect: String,
}

pub struct Run {
    pub steps: Vec<Step>,
    pub regs: Vec<(String, u64)>,
    pub memory: Vec<(u64, Vec<u8>)>,
    pub stop: String,
}

fn names(bits: u32) -> [&'static str; 8] {
    if bits == 64 {
        ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
    } else {
        ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
    }
}

fn reg_index(r: Register) -> Option<usize> {
    match r.full_register() {
        Register::RAX => Some(0),
        Register::RCX => Some(1),
        Register::RDX => Some(2),
        Register::RBX => Some(3),
        Register::RSP => Some(4),
        Register::RBP => Some(5),
        Register::RSI => Some(6),
        Register::RDI => Some(7),
        _ => None,
    }
}

const RSP: usize = 4;
const RBP: usize = 5;

struct Mem {
    buf: [u8; STACK_SIZE],
    writes: Vec<(u64, Vec<u8>)>,
}

impl Mem {
    fn new() -> Self {
        Mem { buf: [0; STACK_SIZE], writes: Vec::new() }
    }

    fn window(&self, addr: u64, w: usize) -> Option<usize> {
        let end = addr.checked_add(w as u64)?;
        if addr < STACK_BASE || end > STACK_BASE + STACK_SIZE as u64 {
            return None;
        }
        Some((addr - STACK_BASE) as usize)
    }

    fn read(&self, addr: u64, w: usize) -> Option<u64> {
        let at = self.window(addr, w)?;
        let mut v = 0u64;
        for (i, b) in self.buf[at..at + w].iter().enumerate() {
            v |= (*b as u64) << (8 * i);
        }
        Some(v)
    }

    fn write(&mut self, addr: u64, w: usize, v: u64) -> bool {
        let Some(at) = self.window(addr, w) else { return false };
        let mut bytes = Vec::with_capacity(w);
        for i in 0..w {
            let b = ((v >> (8 * i)) & 0xff) as u8;
            self.buf[at + i] = b;
            bytes.push(b);
        }
        if let Some(slot) = self.writes.iter_mut().find(|(a, _)| *a == addr) {
            slot.1 = bytes;
        } else if self.writes.len() < MAX_WRITES {
            self.writes.push((addr, bytes));
        }
        true
    }
}

struct Cpu {
    bits: u32,
    regs: [u64; 8],
    rip: u64,
    zf: bool,
    sf: bool,
    cf: bool,
}

impl Cpu {
    fn new(bits: u32, base: u64) -> Self {
        let mut regs = [0u64; 8];
        regs[RSP] = STACK_BASE + STACK_SIZE as u64;
        Cpu { bits, regs, rip: base, zf: false, sf: false, cf: false }
    }

    fn reg(&self, r: Register, w: usize) -> Option<u64> {
        let i = reg_index(r)?;
        Some(self.regs[i] & mask(w))
    }

    fn set(&mut self, r: Register, w: usize, v: u64) -> bool {
        let Some(i) = reg_index(r) else { return false };
        self.regs[i] = v & mask(w);
        true
    }

    fn stack_width(&self) -> usize {
        if self.bits == 64 {
            8
        } else {
            4
        }
    }

    fn push(&mut self, mem: &mut Mem, v: u64) -> bool {
        let w = self.stack_width();
        let sp = self.regs[RSP].wrapping_sub(w as u64);
        if !mem.write(sp, w, v) {
            return false;
        }
        self.regs[RSP] = sp;
        true
    }

    fn pop(&mut self, mem: &Mem) -> Option<u64> {
        let w = self.stack_width();
        let v = mem.read(self.regs[RSP], w)?;
        self.regs[RSP] = self.regs[RSP].wrapping_add(w as u64);
        Some(v)
    }
}

fn mask(w: usize) -> u64 {
    match w {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

/// Effective address for the stack-relative memory operands the emulator supports.
fn mem_addr(cpu: &Cpu, insn: &Instruction) -> Option<u64> {
    let base = insn.memory_base();
    let idx = reg_index(base)?;
    if idx != RSP && idx != RBP {
        return None;
    }
    if insn.memory_index() != Register::None {
        return None;
    }
    Some(cpu.regs[idx].wrapping_add(insn.memory_displacement64()))
}

/// Value of an operand: register, immediate or supported memory reference.
fn operand(cpu: &Cpu, mem: &Mem, insn: &Instruction, i: u32, w: usize) -> Option<u64> {
    match insn.op_kind(i) {
        OpKind::Register => cpu.reg(insn.op_register(i), w),
        OpKind::Memory => {
            let addr = mem_addr(cpu, insn)?;
            mem.read(addr, w)
        }
        _ => Some(insn.immediate(i)),
    }
}

fn width_of(insn: &Instruction) -> usize {
    match insn.op0_kind() {
        OpKind::Register => insn.op0_register().size(),
        OpKind::Memory => insn.memory_size().size(),
        _ => insn.memory_size().size(),
    }
}

fn set_flags(cpu: &mut Cpu, result: u64, w: usize) {
    cpu.zf = result & mask(w) == 0;
    cpu.sf = (result >> (8 * w - 1)) & 1 == 1;
}

fn hexs(v: u64) -> String {
    format!("{v:#x}")
}

fn taken(cpu: &Cpu, cc: ConditionCode) -> bool {
    match cc {
        ConditionCode::o => false,
        ConditionCode::no => true,
        ConditionCode::b => cpu.cf,
        ConditionCode::ae => !cpu.cf,
        ConditionCode::e => cpu.zf,
        ConditionCode::ne => !cpu.zf,
        ConditionCode::be => cpu.cf || cpu.zf,
        ConditionCode::a => !cpu.cf && !cpu.zf,
        ConditionCode::s => cpu.sf,
        ConditionCode::ns => !cpu.sf,
        ConditionCode::p => false,
        ConditionCode::np => true,
        ConditionCode::l => cpu.sf != cpu.cf,
        ConditionCode::ge => cpu.sf == cpu.cf,
        ConditionCode::le => cpu.zf || cpu.sf != cpu.cf,
        ConditionCode::g => !cpu.zf && cpu.sf == cpu.cf,
        _ => false,
    }
}

/// Run one instruction. Returns the new rip, the effect text and an optional stop reason.
fn exec(cpu: &mut Cpu, mem: &mut Mem, insn: &Instruction, next: u64) -> (String, Option<String>) {
    let w = width_of(insn);
    let unsupported = |what: String| (what.clone(), Some(format!("unsupported: {what}")));
    match insn.mnemonic() {
        Mnemonic::Nop => ("no effect".to_string(), None),
        Mnemonic::Mov => {
            let Some(v) = operand(cpu, mem, insn, 1, w) else {
                return (String::new(), Some("unsupported memory operand".into()));
            };
            match insn.op0_kind() {
                OpKind::Register => {
                    let r = insn.op0_register();
                    if !cpu.set(r, w, v) {
                        return unsupported("mov into this register".into());
                    }
                    (format!("{} = {}", reg_name(r), hexs(v & mask(w))), None)
                }
                OpKind::Memory => {
                    let Some(addr) = mem_addr(cpu, insn) else {
                        return (String::new(), Some("unsupported memory operand".into()));
                    };
                    if !mem.write(addr, w, v) {
                        return unsupported("write outside the stack window".into());
                    }
                    (format!("[{}] = {}", hexs(addr), hexs(v & mask(w))), None)
                }
                _ => unsupported("mov form".into()),
            }
        }
        Mnemonic::Lea => {
            let (OpKind::Register, OpKind::Memory) = (insn.op0_kind(), insn.op1_kind()) else {
                return unsupported("lea form".into());
            };
            let Some(addr) = mem_addr(cpu, insn) else {
                return (String::new(), Some("unsupported lea address mode".into()));
            };
            let r = insn.op0_register();
            if !cpu.set(r, w, addr) {
                return unsupported("lea into this register".into());
            }
            (format!("{} = {}", reg_name(r), hexs(addr & mask(w))), None)
        }
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Cmp | Mnemonic::Test => {
            let m = insn.mnemonic();
            let Some(a) = operand(cpu, mem, insn, 0, w) else {
                return (String::new(), Some("unsupported memory operand".into()));
            };
            let Some(b) = operand(cpu, mem, insn, 1, w) else {
                return (String::new(), Some("unsupported memory operand".into()));
            };
            let res = match m {
                Mnemonic::Add => a.wrapping_add(b),
                Mnemonic::Sub | Mnemonic::Cmp => a.wrapping_sub(b),
                Mnemonic::And | Mnemonic::Test => a & b,
                Mnemonic::Or => a | b,
                _ => a ^ b,
            };
            let res = res & mask(w);
            cpu.cf = match m {
                Mnemonic::Add => res < a,
                Mnemonic::Sub | Mnemonic::Cmp => a < b,
                _ => false,
            };
            set_flags(cpu, res, w);
            let text = match m {
                Mnemonic::Cmp => format!("{} - {} = {} (zf={})", hexs(a), hexs(b), hexs(res), cpu.zf as u8),
                Mnemonic::Test => format!("{} & {} = {} (zf={})", hexs(a), hexs(b), hexs(res), cpu.zf as u8),
                _ => format!("{} = {}", hexs(res), hexs(res)),
            };
            if matches!(m, Mnemonic::Cmp | Mnemonic::Test) {
                return (text, None);
            }
            if insn.op0_kind() == OpKind::Register {
                let r = insn.op0_register();
                if !cpu.set(r, w, res) {
                    return unsupported("arithmetic on this register".into());
                }
                (format!("{} = {}", reg_name(r), hexs(res)), None)
            } else {
                let Some(addr) = mem_addr(cpu, insn) else {
                    return (String::new(), Some("unsupported memory operand".into()));
                };
                if !mem.write(addr, w, res) {
                    return unsupported("write outside the stack window".into());
                }
                (format!("[{}] = {}", hexs(addr), hexs(res)), None)
            }
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            let Some(a) = operand(cpu, mem, insn, 0, w) else {
                return (String::new(), Some("unsupported memory operand".into()));
            };
            let res = if insn.mnemonic() == Mnemonic::Inc { a.wrapping_add(1) } else { a.wrapping_sub(1) } & mask(w);
            set_flags(cpu, res, w);
            match insn.op0_kind() {
                OpKind::Register => {
                    let r = insn.op0_register();
                    if !cpu.set(r, w, res) {
                        return unsupported("inc/dec on this register".into());
                    }
                    (format!("{} = {}", reg_name(r), hexs(res)), None)
                }
                OpKind::Memory => {
                    let Some(addr) = mem_addr(cpu, insn) else {
                        return (String::new(), Some("unsupported memory operand".into()));
                    };
                    if !mem.write(addr, w, res) {
                        return unsupported("write outside the stack window".into());
                    }
                    (format!("[{}] = {}", hexs(addr), hexs(res)), None)
                }
                _ => unsupported("inc/dec form".into()),
            }
        }
        Mnemonic::Imul => {
            let (OpKind::Register, _, OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64) =
                (insn.op0_kind(), insn.op1_kind(), insn.op2_kind())
            else {
                return unsupported("imul form (only register times immediate)".into());
            };
            let Some(a) = operand(cpu, mem, insn, 1, w) else {
                return (String::new(), Some("unsupported memory operand".into()));
            };
            let res = a.wrapping_mul(insn.immediate(2)) & mask(w);
            set_flags(cpu, res, w);
            let r = insn.op0_register();
            if !cpu.set(r, w, res) {
                return unsupported("imul into this register".into());
            }
            (format!("{} = {}", reg_name(r), hexs(res)), None)
        }
        Mnemonic::Shl | Mnemonic::Shr => {
            let Some(a) = operand(cpu, mem, insn, 0, w) else {
                return (String::new(), Some("unsupported memory operand".into()));
            };
            let n = (operand(cpu, mem, insn, 1, w).unwrap_or(0) & 0x3f) as u32;
            let res = if insn.mnemonic() == Mnemonic::Shl { a.wrapping_shl(n) } else { a.wrapping_shr(n) } & mask(w);
            set_flags(cpu, res, w);
            match insn.op0_kind() {
                OpKind::Register => {
                    let r = insn.op0_register();
                    if !cpu.set(r, w, res) {
                        return unsupported("shift on this register".into());
                    }
                    (format!("{} = {}", reg_name(r), hexs(res)), None)
                }
                _ => unsupported("shift form".into()),
            }
        }
        Mnemonic::Push => {
            let sw = cpu.stack_width();
            let Some(v) = operand(cpu, mem, insn, 0, sw.min(w)) else {
                return (String::new(), Some("unsupported push operand".into()));
            };
            if !cpu.push(mem, v) {
                return unsupported("push below the stack window".into());
            }
            (format!("push {} (rsp {})", hexs(v & mask(sw)), hexs(cpu.regs[RSP])), None)
        }
        Mnemonic::Pop => {
            let Some(v) = cpu.pop(mem) else {
                return unsupported("pop above the stack window".into());
            };
            let r = insn.op0_register();
            let w = if cpu.bits == 64 { 8 } else { 4 };
            if !cpu.set(r, w, v) {
                return unsupported("pop into this register".into());
            }
            (format!("{} = {} (rsp {})", reg_name(r), hexs(v), hexs(cpu.regs[RSP])), None)
        }
        Mnemonic::Jmp => {
            if !is_near_branch(insn) {
                return unsupported("indirect jump (register or memory target)".into());
            }
            let target = insn.near_branch_target();
            cpu.rip = target;
            (format!("jump to {}", hexs(target)), None)
        }
        Mnemonic::Call => {
            if !is_near_branch(insn) {
                return unsupported("indirect call (register or memory target)".into());
            }
            let target = insn.near_branch_target();
            if !cpu.push(mem, next) {
                return unsupported("call with a full stack window".into());
            }
            cpu.rip = target;
            (format!("call {} (return {})", hexs(target), hexs(next)), None)
        }
        Mnemonic::Ret => {
            let target = cpu.pop(mem).unwrap_or(0);
            cpu.rip = target;
            (format!("ret to {}", hexs(target)), Some(format!("ret to {} (outside the emulated block)", hexs(target))))
        }
        Mnemonic::Hlt => ("halt".to_string(), Some("hlt".into())),
        Mnemonic::Int3 => ("breakpoint".to_string(), Some("int3 breakpoint".into())),
        Mnemonic::Syscall | Mnemonic::Int => ("system call".to_string(), Some("syscall stopped (no kernel in the emulator)".into())),
        _ => {
            if is_near_branch(insn) && insn.condition_code() != ConditionCode::None {
                let target = insn.near_branch_target();
                let is_taken = taken(cpu, insn.condition_code());
                if is_taken {
                    cpu.rip = target;
                }
                (
                    format!("branch {} (zf={} cf={} sf={})", if is_taken { "taken" } else { "not taken" }, cpu.zf as u8, cpu.cf as u8, cpu.sf as u8),
                    None,
                )
            } else {
                (String::new(), Some(format!("unsupported instruction ({:?})", insn.mnemonic())))
            }
        }
    }
}

fn is_near_branch(insn: &Instruction) -> bool {
    matches!(insn.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
}

fn reg_name(r: Register) -> String {
    let name = match r.full_register() {
        Register::RAX => "rax",
        Register::RCX => "rcx",
        Register::RDX => "rdx",
        Register::RBX => "rbx",
        Register::RSP => "rsp",
        Register::RBP => "rbp",
        Register::RSI => "rsi",
        Register::RDI => "rdi",
        _ => return "reg".to_string(),
    };
    match r.size() {
        4 => format!("e{}", &name[1..]),
        2 => name[1..].to_string(),
        _ => name.to_string(),
    }
}

/// Emulate up to `max_steps` instructions starting at `base`, with `code` as the image.
pub fn run(code: &[u8], base: u64, arch: &str, max_steps: usize) -> Run {
    let bits = if arch.contains("x86-64") || arch.contains("x86_64") || arch.contains("amd64") {
        64
    } else if arch.starts_with("x86") || arch == "i386" || arch == "i686" {
        32
    } else {
        0
    };
    if bits == 0 {
        let n = names(64);
        return Run {
            steps: Vec::new(),
            regs: n.iter().map(|s| (s.to_string(), 0)).collect(),
            memory: Vec::new(),
            stop: format!("emulation is x86 only (arch: {arch})"),
        };
    }
    let limit = max_steps.clamp(1, MAX_STEPS);
    let mut cpu = Cpu::new(bits, base);
    let mut mem = Mem::new();
    let mut steps = Vec::new();
    let mut fmt = NasmFormatter::new();
    let mut text = String::new();
    let mut stop = format!("step limit reached ({limit} steps)");

    for _ in 0..limit {
        let Some(off) = cpu.rip.checked_sub(base).map(|o| o as usize) else {
            stop = format!("ip {} left the emulated block", hexs(cpu.rip));
            break;
        };
        if off >= code.len() {
            stop = format!("ip {} left the emulated block", hexs(cpu.rip));
            break;
        }
        let mut dec = Decoder::with_ip(bits, &code[off..], cpu.rip, DecoderOptions::NONE);
        if !dec.can_decode() {
            stop = "decode failed (truncated instruction)".into();
            break;
        }
        let insn = dec.decode();
        if insn.is_invalid() {
            stop = format!("invalid instruction at {}", hexs(insn.ip()));
            break;
        }
        text.clear();
        fmt.format(&insn, &mut text);
        let next = cpu.rip.wrapping_add(insn.len() as u64);
        cpu.rip = next;
        let (effect, halt) = exec(&mut cpu, &mut mem, &insn, next);
        steps.push(Step { addr: insn.ip(), text: text.clone(), effect });
        if let Some(reason) = halt {
            stop = reason;
            break;
        }
    }

    Run {
        steps,
        regs: names(bits).iter().zip(cpu.regs.iter()).map(|(n, v)| (n.to_string(), *v)).collect(),
        memory: mem.writes,
        stop,
    }
}

/// Human-readable trace for the UI: stop reason, steps, final registers and memory writes.
pub fn describe(r: &Run, limit: usize) -> Vec<String> {
    let mut out = vec![format!("stop: {}", r.stop)];
    out.push(String::new());
    out.push(format!("{:<10}  {:<30} effect", "addr", "instruction"));
    for s in r.steps.iter().take(limit) {
        out.push(format!("{:<10}  {:<30} {}", hexs(s.addr), s.text, s.effect));
    }
    if r.steps.len() > limit {
        out.push(format!("... {} more steps", r.steps.len() - limit));
    }
    out.push(String::new());
    for chunk in r.regs.chunks(4) {
        let line: Vec<String> = chunk.iter().map(|(n, v)| format!("{n} {}", hexs(*v))).collect();
        out.push(line.join("  "));
    }
    if !r.memory.is_empty() {
        out.push(format!("writes: {}", r.memory.len()));
        for (addr, bytes) in r.memory.iter().take(limit) {
            let h: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
            out.push(format!("{}  {}", hexs(*addr), h.join(" ")));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(r: &Run, n: &str) -> u64 {
        r.regs.iter().find(|(k, _)| k == n).map(|(_, v)| *v).unwrap_or(0)
    }

    #[test]
    fn adds_and_stops_at_ret() {
        // mov rax, 1 ; add rax, 2 ; ret
        let code = [0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x02, 0xc3];
        let r = run(&code, 0x1000, "x86-64", 64);
        assert_eq!(reg(&r, "rax"), 3, "{}", describe(&r, 10).join("\n"));
        assert!(r.stop.starts_with("ret to"), "{}", r.stop);
        assert!(r.steps.len() >= 3);
    }

    #[test]
    fn push_then_pop_restores_stack() {
        // mov rax, 0x1234 ; push rax ; pop rcx
        let code = [0x48, 0xc7, 0xc0, 0x34, 0x12, 0x00, 0x00, 0x50, 0x59];
        let r = run(&code, 0x2000, "x86-64", 64);
        assert_eq!(reg(&r, "rcx"), 0x1234);
        assert_eq!(reg(&r, "rsp"), STACK_BASE + STACK_SIZE as u64);
        assert!(!r.memory.is_empty(), "push should record a write");
    }

    #[test]
    fn loop_stops_at_step_limit() {
        // jmp -2 (spin forever)
        let r = run(&[0xeb, 0xfe], 0x1000, "x86-64", 10);
        assert_eq!(r.steps.len(), 10, "{}", r.stop);
        assert!(r.stop.contains("step limit"), "{}", r.stop);
    }

    #[test]
    fn garbage_does_not_panic() {
        let r = run(&[0xff; 16], 0x1000, "x86-64", 32);
        assert!(!r.stop.is_empty());
        let r = run(b"", 0x1000, "x86-64", 32);
        assert!(!r.stop.is_empty());
        let r = run(&[0x90], 0x1000, "arm64", 32);
        assert!(r.stop.contains("x86 only"), "{}", r.stop);
    }

    #[test]
    fn decodes_32bit_registers() {
        // mov eax, 1 ; add eax, 2 ; ret
        let code = [0xb8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x02, 0xc3];
        let r = run(&code, 0x1000, "x86", 64);
        assert_eq!(reg(&r, "eax"), 3, "{}", describe(&r, 8).join("\n"));
        assert!(r.steps[0].text.contains("eax"));
    }

    #[test]
    fn writes_stack_slot() {
        // mov [rsp-8], 0x41424344 ; nop ; ret
        let code = [0xc7, 0x44, 0x24, 0xf8, 0x44, 0x43, 0x42, 0x41, 0x90, 0xc3];
        let r = run(&code, 0x1000, "x86-64", 32);
        let want = STACK_BASE + STACK_SIZE as u64 - 8;
        assert!(r.memory.iter().any(|(a, b)| *a == want && b == &[0x44, 0x43, 0x42, 0x41]), "{:?}", r.memory);
    }
}

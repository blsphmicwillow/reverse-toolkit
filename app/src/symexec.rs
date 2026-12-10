//! Bounded x86 / x86-64 symbolic executor. Lifts the app's micro-emulator one level: registers,
//! stack bytes and flags become bit-vector expressions, conditional branches fork the state, and
//! the native SAT core solves for input bytes that reach each path. This is the angr / KLEE /
//! Triton idea with a deliberately small instruction and memory model.

use crate::symbolic::{self, BOp, Bool, Bv, Cmp, UOp};
use iced_x86::{ConditionCode, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

const STACK_BASE: u64 = 0x7fff_e000;
const STACK_SIZE: u64 = 0x2000;
const MAX_CALL_DEPTH: usize = 8;

pub struct Path {
    pub feasible: bool,
    pub steps: usize,
    pub stop: String,
    pub error: Option<String>,
    pub input: Vec<u8>,
}

pub struct Report {
    pub base: u64,
    pub bits: u32,
    pub inputs: usize,
    pub explored: usize,
    pub feasible: usize,
    pub paths: Vec<Path>,
    pub note: String,
}

#[derive(Clone)]
struct Term {
    w: u8,
    e: Bv,
}

#[derive(Clone, Default)]
struct Flags {
    zf: Option<Bool>,
    sf: Option<Bool>,
    cf: Option<Bool>,
    of: Option<Bool>,
    pf: Option<Bool>,
}

#[derive(Clone)]
struct State {
    regs: [Term; 16],
    mem: HashMap<u64, Term>,
    flags: Flags,
    rip: u64,
    steps: usize,
    constraints: Vec<Bool>,
    calls: usize,
}

enum Step {
    Continue,
    Fork(State),
    Stop(String),
}

fn mask(w: u8) -> u64 {
    if w >= 64 { u64::MAX } else { (1u64 << w) - 1 }
}

fn konst(v: u64, w: u8) -> Term {
    Term { w, e: Bv::Num(v & mask(w)) }
}

fn zext(t: &Term, to: u8) -> Term {
    if t.w == to {
        return t.clone();
    }
    Term { w: to, e: Bv::Zext(Box::new(t.e.clone()), t.w, to) }
}

fn trunc(t: &Term, to: u8) -> Term {
    if t.w == to {
        return t.clone();
    }
    Term { w: to, e: Bv::Trunc(Box::new(t.e.clone()), t.w, to) }
}

fn sext(t: &Term, to: u8) -> Term {
    if t.w >= to {
        return trunc(t, to);
    }
    let x = zext(t, to);
    let sign = konst(1u64 << (t.w - 1), to);
    let flipped = bin(BOp::Xor, &x, &sign);
    bin(BOp::Sub, &flipped, &sign)
}

fn bin(op: BOp, a: &Term, b: &Term) -> Term {
    let w = a.w.max(b.w);
    let a = if a.w == w { a.clone() } else { zext(a, w) };
    let b = if b.w == w { b.clone() } else { zext(b, w) };
    if let (Some(x), Some(y)) = (const_of(&a.e), const_of(&b.e)) {
        let mask = mask(w);
        let v = match op {
            BOp::Add => x.wrapping_add(y),
            BOp::Sub => x.wrapping_sub(y),
            BOp::Mul => x.wrapping_mul(y),
            BOp::And => x & y,
            BOp::Or => x | y,
            BOp::Xor => x ^ y,
            BOp::Shl => {
                if y >= w as u64 { 0 } else { x << y }
            }
            BOp::Shr => {
                if y >= w as u64 { 0 } else { x >> y }
            }
            BOp::Sar => {
                let shift = y.min(w as u64) as u8;
                let value = if w == 64 {
                    ((x as i64) >> shift) as u64
                } else {
                    let sign = 1u64 << (w - 1);
                    let sx = if x & sign != 0 { x | !mask } else { x };
                    ((sx as i64) >> shift) as u64
                };
                value & mask
            }
        };
        return konst(v & mask, w);
    }
    if a.e == b.e {
        match op {
            BOp::Xor | BOp::Sub => return konst(0, w),
            BOp::And | BOp::Or => return a,
            _ => {}
        }
    }
    Term { w, e: Bv::Bin(op, Box::new(a.e.clone()), Box::new(b.e.clone())) }
}

fn un(op: UOp, a: &Term) -> Term {
    if let Some(x) = const_of(&a.e) {
        return match op {
            UOp::Not => konst(!x, a.w),
            UOp::Neg => konst(x.wrapping_neg(), a.w),
        };
    }
    Term { w: a.w, e: Bv::Un(op, Box::new(a.e.clone())) }
}

fn const_of(e: &Bv) -> Option<u64> {
    match e {
        Bv::Num(n) => Some(*n),
        Bv::Var(_) | Bv::Cond(_) => None,
        Bv::Bin(op, a, b) => {
            let x = const_of(a)?;
            let y = const_of(b)?;
            let w = bv_width(a).max(bv_width(b)).max(1);
            let m = mask(w);
            Some(match op {
                BOp::Add => x.wrapping_add(y) & m,
                BOp::Sub => x.wrapping_sub(y) & m,
                BOp::Mul => x.wrapping_mul(y) & m,
                BOp::And => (x & y) & m,
                BOp::Or => (x | y) & m,
                BOp::Xor => (x ^ y) & m,
                BOp::Shl => if y >= w as u64 { 0 } else { (x << y) & m },
                BOp::Shr => if y >= w as u64 { 0 } else { (x >> y) & m },
                BOp::Sar => {
                    let shift = y.min(w as u64) as u8;
                    let sx = if x & (1u64 << (w - 1)) != 0 { x | !m } else { x };
                    (((sx as i64) >> shift) as u64) & m
                }
            })
        }
        Bv::Un(UOp::Not, a) => Some(!const_of(a)?),
        Bv::Un(UOp::Neg, a) => Some(const_of(a)?.wrapping_neg()),
        Bv::Zext(a, _, to) => Some(const_of(a)? & mask(*to)),
        Bv::Trunc(a, _, to) => Some(const_of(a)? & mask(*to)),
    }
}

fn bv_width(e: &Bv) -> u8 {
    match e {
        Bv::Var(_) => 8,
        Bv::Num(_) => 0,
        Bv::Bin(_, a, b) => bv_width(a).max(bv_width(b)),
        Bv::Un(_, a) => bv_width(a),
        Bv::Zext(_, _, to) | Bv::Trunc(_, _, to) => *to,
        Bv::Cond(_) => 1,
    }
}

fn bool_const(b: &Bool) -> Option<bool> {
    match b {
        Bool::Cmp(op, a, c) => {
            let x = const_of(a)?;
            let y = const_of(c)?;
            let w = bv_width(a).max(bv_width(c)).max(1);
            let m = mask(w);
            let (x, y) = (x & m, y & m);
            Some(match op {
                Cmp::Eq => x == y,
                Cmp::Ne => x != y,
                Cmp::Lt => x < y,
                Cmp::Le => x <= y,
                Cmp::Gt => x > y,
                Cmp::Ge => x >= y,
            })
        }
        Bool::And(a, c) => Some(bool_const(a)? && bool_const(c)?),
        Bool::Or(a, c) => Some(bool_const(a)? || bool_const(c)?),
        Bool::Not(a) => Some(!bool_const(a)?),
    }
}

fn bit(t: &Term, k: u8) -> Term {
    let shifted = Term { w: t.w, e: Bv::Bin(BOp::Shr, Box::new(t.e.clone()), Box::new(Bv::Num(k as u64))) };
    trunc(&shifted, 1)
}

fn flag_bit(t: &Term) -> Bool {
    Bool::Cmp(Cmp::Eq, bit(t, t.w.saturating_sub(1)).e, Bv::Num(1))
}

fn parity(t: &Term) -> Bool {
    let low = trunc(t, 8);
    let mut x = bit(&low, 0);
    for k in 1..8 {
        x = bin(BOp::Xor, &x, &bit(&low, k));
    }
    Bool::Cmp(Cmp::Eq, x.e, Bv::Num(0))
}

impl Flags {
    fn logic(&mut self, res: &Term) {
        self.zf = Some(Bool::Cmp(Cmp::Eq, res.e.clone(), Bv::Num(0)));
        self.sf = Some(flag_bit(res));
        self.cf = Some(Bool::Cmp(Cmp::Eq, Bv::Num(0), Bv::Num(0)));
        self.of = Some(Bool::Cmp(Cmp::Eq, Bv::Num(0), Bv::Num(0)));
        self.pf = Some(parity(res));
    }

    fn add(&mut self, a: &Term, b: &Term, res: &Term) {
        self.zf = Some(Bool::Cmp(Cmp::Eq, res.e.clone(), Bv::Num(0)));
        self.sf = Some(flag_bit(res));
        self.cf = Some(Bool::Cmp(Cmp::Lt, res.e.clone(), a.e.clone()));
        self.pf = Some(parity(res));
        let not_ab = un(UOp::Not, &bin(BOp::Xor, a, b));
        let ar = bin(BOp::Xor, a, res);
        self.of = Some(flag_bit(&bin(BOp::And, &not_ab, &ar)));
    }

    fn sub(&mut self, a: &Term, b: &Term, res: &Term) {
        self.zf = Some(Bool::Cmp(Cmp::Eq, res.e.clone(), Bv::Num(0)));
        self.sf = Some(flag_bit(res));
        self.cf = Some(Bool::Cmp(Cmp::Lt, a.e.clone(), b.e.clone()));
        self.pf = Some(parity(res));
        let ab = bin(BOp::Xor, a, b);
        let ar = bin(BOp::Xor, a, res);
        self.of = Some(flag_bit(&bin(BOp::And, &ab, &ar)));
    }
}

fn condition(st: &State, cc: ConditionCode) -> Result<Bool, String> {
    let f = &st.flags;
    let get = |v: &Option<Bool>, name: &str| v.clone().ok_or_else(|| format!("condition needs {name}, which this run did not set"));
    let not = |b: Bool| Bool::Not(Box::new(b));
    let and = |a: Bool, b: Bool| Bool::And(Box::new(a), Box::new(b));
    let or = |a: Bool, b: Bool| Bool::Or(Box::new(a), Box::new(b));
    let xor = |a: Bool, b: Bool| or(and(a.clone(), not(b.clone())), and(not(a), b));
    Ok(match cc {
        ConditionCode::o => get(&f.of, "OF")?,
        ConditionCode::no => not(get(&f.of, "OF")?),
        ConditionCode::b => get(&f.cf, "CF")?,
        ConditionCode::ae => not(get(&f.cf, "CF")?),
        ConditionCode::e => get(&f.zf, "ZF")?,
        ConditionCode::ne => not(get(&f.zf, "ZF")?),
        ConditionCode::be => or(get(&f.cf, "CF")?, get(&f.zf, "ZF")?),
        ConditionCode::a => not(or(get(&f.cf, "CF")?, get(&f.zf, "ZF")?)),
        ConditionCode::s => get(&f.sf, "SF")?,
        ConditionCode::ns => not(get(&f.sf, "SF")?),
        ConditionCode::p => get(&f.pf, "PF")?,
        ConditionCode::np => not(get(&f.pf, "PF")?),
        ConditionCode::l => xor(get(&f.sf, "SF")?, get(&f.of, "OF")?),
        ConditionCode::ge => not(xor(get(&f.sf, "SF")?, get(&f.of, "OF")?)),
        ConditionCode::le => or(get(&f.zf, "ZF")?, xor(get(&f.sf, "SF")?, get(&f.of, "OF")?)),
        ConditionCode::g => not(or(get(&f.zf, "ZF")?, xor(get(&f.sf, "SF")?, get(&f.of, "OF")?))),
        ConditionCode::None => return Err("instruction has no condition code".into()),
    })
}

fn gpr_index(r: Register) -> Option<usize> {
    Some(match r.full_register() {
        Register::RAX => 0,
        Register::RCX => 1,
        Register::RDX => 2,
        Register::RBX => 3,
        Register::RSP => 4,
        Register::RBP => 5,
        Register::RSI => 6,
        Register::RDI => 7,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ => return None,
    })
}

fn reg_read(st: &State, r: Register, w: u8) -> Result<Term, String> {
    let i = gpr_index(r).ok_or_else(|| format!("unsupported register {r:?}"))?;
    Ok(trunc(&st.regs[i], w))
}

fn reg_write(st: &mut State, r: Register, w: u8, val: &Term) -> Result<(), String> {
    let i = gpr_index(r).ok_or_else(|| format!("unsupported register {r:?}"))?;
    if w == 64 {
        st.regs[i] = val.clone();
    } else if w == 32 {
        st.regs[i] = zext(val, 64);
    } else {
        let keep = bin(BOp::And, &st.regs[i], &konst(!mask(w), 64));
        st.regs[i] = bin(BOp::Or, &keep, &zext(val, 64));
    }
    Ok(())
}

fn read_mem_byte(st: &State, addr: u64, code: &[u8], base: u64) -> Term {
    if let Some(t) = st.mem.get(&addr) {
        return trunc(t, 8);
    }
    let v = addr.checked_sub(base).and_then(|o| code.get(o as usize)).copied().unwrap_or(0);
    konst(v as u64, 8)
}

fn read_mem(st: &State, addr: u64, w: u8, code: &[u8], base: u64) -> Term {
    let bytes = w / 8;
    let mut out = konst(0, w);
    for i in 0..bytes {
        let b = read_mem_byte(st, addr.wrapping_add(i as u64), code, base);
        let shifted = bin(BOp::Shl, &zext(&b, w), &konst((i * 8) as u64, w));
        out = bin(BOp::Or, &out, &shifted);
    }
    out
}

fn write_mem(st: &mut State, addr: u64, val: &Term) {
    let bytes = val.w / 8;
    for i in 0..bytes {
        let shifted = bin(BOp::Shr, val, &konst((i * 8) as u64, val.w));
        let b = trunc(&shifted, 8);
        if let Some(v) = const_of(&b.e) {
            if v == 0 {
                st.mem.remove(&addr.wrapping_add(i as u64));
            } else {
                st.mem.insert(addr.wrapping_add(i as u64), konst(v, 8));
            }
        } else {
            st.mem.insert(addr.wrapping_add(i as u64), b);
        }
    }
}

fn mem_addr(st: &State, instr: &Instruction) -> Result<Term, String> {
    if instr.is_ip_rel_memory_operand() {
        return Ok(konst(instr.ip_rel_memory_address(), 64));
    }
    let seg = instr.memory_segment();
    if seg == Register::FS || seg == Register::GS {
        return Err("segment-relative memory is not modelled".into());
    }
    let mut addr = konst(instr.memory_displacement64(), 64);
    let base = instr.memory_base();
    if base != Register::None {
        let w = (base.size() * 8) as u8;
        if !matches!(w, 32 | 64) {
            return Err(format!("unsupported address register {base:?}"));
        }
        let b = reg_read(st, base, w)?;
        addr = bin(BOp::Add, &addr, &zext(&b, 64));
    }
    let index = instr.memory_index();
    if index != Register::None {
        let w = (index.size() * 8) as u8;
        if !matches!(w, 32 | 64) {
            return Err(format!("unsupported index register {index:?}"));
        }
        let i = zext(&reg_read(st, index, w)?, 64);
        let scale = instr.memory_index_scale();
        let scaled = if scale == 1 { i } else { bin(BOp::Shl, &i, &konst((scale.trailing_zeros()) as u64, 64)) };
        addr = bin(BOp::Add, &addr, &scaled);
    }
    Ok(addr)
}

fn op_width(instr: &Instruction, i: u32) -> Result<u8, String> {
    match instr.op_kind(i) {
        OpKind::Register => {
            let w = (instr.op_register(i).size() * 8) as u8;
            if matches!(w, 8 | 16 | 32 | 64) {
                Ok(w)
            } else {
                Err(format!("unsupported register width {w}"))
            }
        }
        OpKind::Memory => {
            let w = (instr.memory_size().size() * 8) as u8;
            if matches!(w, 8 | 16 | 32 | 64) {
                Ok(w)
            } else {
                Err(format!("unsupported memory width {w}"))
            }
        }
        _ => Err("operand has no fixed width".into()),
    }
}

fn immediate(instr: &Instruction, i: u32, w: u8) -> Term {
    let v = match instr.op_kind(i) {
        OpKind::Immediate8 => instr.immediate8() as u64,
        OpKind::Immediate16 => instr.immediate16() as u64,
        OpKind::Immediate32 => instr.immediate32() as u64,
        OpKind::Immediate64 => instr.immediate64(),
        OpKind::Immediate8to16 => instr.immediate8to16() as i64 as u64,
        OpKind::Immediate8to32 => instr.immediate8to32() as i64 as u64,
        OpKind::Immediate8to64 => instr.immediate8to64() as u64,
        OpKind::Immediate32to64 => instr.immediate32to64() as u64,
        _ => instr.immediate(i),
    };
    konst(v, w)
}

fn read_op(st: &State, instr: &Instruction, i: u32, hint: Option<u8>, code: &[u8], base: u64) -> Result<Term, String> {
    match instr.op_kind(i) {
        OpKind::Register => {
            let r = instr.op_register(i);
            let w = (r.size() * 8) as u8;
            reg_read(st, r, w)
        }
        OpKind::Memory => {
            let w = (instr.memory_size().size() * 8) as u8;
            if !matches!(w, 8 | 16 | 32 | 64) {
                return Err(format!("unsupported memory width {w}"));
            }
            let addr = mem_addr(st, instr)?;
            let Some(a) = const_of(&addr.e) else {
                return Err("memory operand uses a symbolic address".into());
            };
            Ok(read_mem(st, a, w, code, base))
        }
        _ => {
            let w = hint.ok_or_else(|| "immediate operand needs a width".to_string())?;
            Ok(immediate(instr, i, w))
        }
    }
}

fn write_op(st: &mut State, instr: &Instruction, i: u32, val: &Term) -> Result<(), String> {
    match instr.op_kind(i) {
        OpKind::Register => {
            let r = instr.op_register(i);
            let w = (r.size() * 8) as u8;
            reg_write(st, r, w, val)
        }
        OpKind::Memory => {
            let addr = mem_addr(st, instr)?;
            let Some(a) = const_of(&addr.e) else {
                return Err("memory operand uses a symbolic address".into());
            };
            write_mem(st, a, val);
            Ok(())
        }
        _ => Err("cannot write an immediate operand".into()),
    }
}

fn push_value(st: &mut State, val: &Term, bits: u32) -> Result<(), String> {
    let rsp = reg_read(st, Register::RSP, 64)?;
    let Some(sp) = const_of(&rsp.e) else { return Err("stack pointer became symbolic".into()) };
    let step = if bits == 64 { 8 } else { 4 };
    let new_sp = sp.wrapping_sub(step);
    let stored = if bits == 64 { val.clone() } else { trunc(val, 32) };
    write_mem(st, new_sp, &stored);
    reg_write(st, Register::RSP, 64, &konst(new_sp, 64))
}

fn pop_value(st: &mut State, w: u8, bits: u32) -> Result<Term, String> {
    let rsp = reg_read(st, Register::RSP, 64)?;
    let Some(sp) = const_of(&rsp.e) else { return Err("stack pointer became symbolic".into()) };
    let v = read_mem(st, sp, w, &[], 0);
    let step = if bits == 64 { 8 } else { 4 };
    reg_write(st, Register::RSP, 64, &konst(sp.wrapping_add(step), 64))?;
    Ok(v)
}

fn within(addr: u64, base: u64, len: usize) -> bool {
    addr >= base && addr - base < len as u64
}

fn run_instr(st: &mut State, instr: &Instruction, code: &[u8], base: u64, bits: u32) -> Result<Step, String> {
    let next = instr.next_ip();
    st.rip = next;
    if instr.is_jcc_short_or_near() {
        let cond = condition(st, instr.condition_code())?;
        let target = instr.near_branch_target();
        return Ok(match bool_const(&cond) {
            Some(true) => {
                st.rip = target;
                Step::Continue
            }
            Some(false) => Step::Continue,
            None => {
                let mut other = st.clone();
                other.constraints.push(Bool::Not(Box::new(cond.clone())));
                st.rip = target;
                st.constraints.push(cond);
                Step::Fork(other)
            }
        });
    }
    let m = instr.mnemonic();
    match m {
        Mnemonic::Nop | Mnemonic::Pause | Mnemonic::Endbr64 | Mnemonic::Endbr32 => Ok(Step::Continue),
        Mnemonic::Hlt | Mnemonic::Int3 | Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 | Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int => {
            Ok(Step::Stop(format!("stopped at {m:?}")))
        }
        Mnemonic::Jmp => {
            let target = if matches!(instr.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                instr.near_branch_target()
            } else {
                let t = read_op(st, instr, 0, Some(64), code, base)?;
                const_of(&t.e).ok_or_else(|| "indirect jump target is symbolic".to_string())?
            };
            if !within(target, base, code.len()) {
                return Ok(Step::Stop(format!("jump leaves the code at {target:#x}")));
            }
            st.rip = target;
            Ok(Step::Continue)
        }
        Mnemonic::Call => {
            if !matches!(instr.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                return Ok(Step::Stop("indirect call target is not modelled".into()));
            }
            if st.calls >= MAX_CALL_DEPTH {
                return Ok(Step::Stop("call depth limit".into()));
            }
            let target = instr.near_branch_target();
            if !within(target, base, code.len()) {
                return Ok(Step::Stop(format!("call leaves the code at {target:#x}")));
            }
            push_value(st, &konst(next, if bits == 64 { 64 } else { 32 }), bits)?;
            st.calls += 1;
            st.rip = target;
            Ok(Step::Continue)
        }
        Mnemonic::Ret => {
            let v = pop_value(st, if bits == 64 { 64 } else { 32 }, bits)?;
            let Some(target) = const_of(&v.e) else {
                return Ok(Step::Stop("return address is symbolic".into()));
            };
            if !within(target, base, code.len()) {
                return Ok(Step::Stop(format!("return leaves the code at {target:#x}")));
            }
            st.rip = target;
            Ok(Step::Continue)
        }
        Mnemonic::Leave => {
            let rbp = reg_read(st, Register::RBP, 64)?;
            reg_write(st, Register::RSP, 64, &rbp)?;
            let v = pop_value(st, if bits == 64 { 64 } else { 32 }, bits)?;
            reg_write(st, Register::RBP, if bits == 64 { 64 } else { 32 }, &v)?;
            Ok(Step::Continue)
        }
        Mnemonic::Mov => {
            let w = op_width(instr, 0)?;
            let src = read_op(st, instr, 1, Some(w), code, base)?;
            write_op(st, instr, 0, &trunc(&src, w))?;
            Ok(Step::Continue)
        }
        Mnemonic::Movzx => {
            let w = op_width(instr, 0)?;
            let src = read_op(st, instr, 1, None, code, base)?;
            write_op(st, instr, 0, &zext(&src, w))?;
            Ok(Step::Continue)
        }
        Mnemonic::Movsx | Mnemonic::Movsxd => {
            let w = op_width(instr, 0)?;
            let src = read_op(st, instr, 1, None, code, base)?;
            write_op(st, instr, 0, &sext(&src, w))?;
            Ok(Step::Continue)
        }
        Mnemonic::Lea => {
            let w = op_width(instr, 0)?;
            let addr = mem_addr(st, instr)?;
            write_op(st, instr, 0, &trunc(&addr, w))?;
            Ok(Step::Continue)
        }
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor => {
            let w = op_width(instr, 0)?;
            let a = read_op(st, instr, 0, Some(w), code, base)?;
            let b = read_op(st, instr, 1, Some(w), code, base)?;
            let op = match m {
                Mnemonic::Add => BOp::Add,
                Mnemonic::Sub => BOp::Sub,
                Mnemonic::And => BOp::And,
                Mnemonic::Or => BOp::Or,
                _ => BOp::Xor,
            };
            let res = bin(op, &a, &b);
            match m {
                Mnemonic::Add => st.flags.add(&a, &b, &res),
                Mnemonic::Sub => st.flags.sub(&a, &b, &res),
                _ => st.flags.logic(&res),
            }
            write_op(st, instr, 0, &res)?;
            Ok(Step::Continue)
        }
        Mnemonic::Cmp => {
            let w = op_width(instr, 0)?;
            let a = read_op(st, instr, 0, Some(w), code, base)?;
            let b = read_op(st, instr, 1, Some(w), code, base)?;
            let res = bin(BOp::Sub, &a, &b);
            st.flags.sub(&a, &b, &res);
            Ok(Step::Continue)
        }
        Mnemonic::Test => {
            let w = op_width(instr, 0)?;
            let a = read_op(st, instr, 0, Some(w), code, base)?;
            let b = read_op(st, instr, 1, Some(w), code, base)?;
            let res = bin(BOp::And, &a, &b);
            st.flags.logic(&res);
            Ok(Step::Continue)
        }
        Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg | Mnemonic::Not => {
            let w = op_width(instr, 0)?;
            let a = read_op(st, instr, 0, Some(w), code, base)?;
            let res = match m {
                Mnemonic::Inc => bin(BOp::Add, &a, &konst(1, w)),
                Mnemonic::Dec => bin(BOp::Sub, &a, &konst(1, w)),
                Mnemonic::Neg => un(UOp::Neg, &a),
                _ => un(UOp::Not, &a),
            };
            match m {
                Mnemonic::Inc => {
                    let cf = st.flags.cf.clone();
                    st.flags.add(&a, &konst(1, w), &res);
                    st.flags.cf = cf;
                }
                Mnemonic::Dec => {
                    let cf = st.flags.cf.clone();
                    st.flags.sub(&a, &konst(1, w), &res);
                    st.flags.cf = cf;
                }
                Mnemonic::Neg => {
                    st.flags.sub(&konst(0, w), &a, &res);
                    st.flags.cf = Some(Bool::Cmp(Cmp::Ne, a.e.clone(), Bv::Num(0)));
                }
                _ => st.flags.logic(&res),
            }
            write_op(st, instr, 0, &res)?;
            Ok(Step::Continue)
        }
        Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Sal => {
            let w = op_width(instr, 0)?;
            let a = read_op(st, instr, 0, Some(w), code, base)?;
            let count = read_op(st, instr, 1, Some(8), code, base)?;
            let Some(k) = const_of(&count.e).map(|v| v as u32) else {
                return Ok(Step::Stop("symbolic shift count".into()));
            };
            let op = match m {
                Mnemonic::Shl | Mnemonic::Sal => BOp::Shl,
                Mnemonic::Shr => BOp::Shr,
                _ => BOp::Sar,
            };
            let kk = if k >= w as u32 { w as u64 } else { k as u64 };
            let res = bin(op, &a, &konst(kk, w));
            if k == 0 {
                // Flags are unchanged for a zero count.
            } else {
                st.flags.zf = Some(Bool::Cmp(Cmp::Eq, res.e.clone(), Bv::Num(0)));
                st.flags.sf = Some(flag_bit(&res));
                st.flags.pf = Some(parity(&res));
                let cf = match op {
                    BOp::Shl => {
                        if k >= w as u32 { Some(Bool::Cmp(Cmp::Eq, Bv::Num(0), Bv::Num(1))) } else { Some(Bool::Cmp(Cmp::Eq, bit(&a, (w as u32 - k) as u8).e, Bv::Num(1))) }
                    }
                    _ => {
                        if k > w as u32 { Some(Bool::Cmp(Cmp::Eq, Bv::Num(0), Bv::Num(1))) } else { Some(Bool::Cmp(Cmp::Eq, bit(&a, (k - 1) as u8).e, Bv::Num(1))) }
                    }
                };
                st.flags.cf = cf.clone();
                st.flags.of = match op {
                    BOp::Shl => Some(Bool::Cmp(Cmp::Ne, Bv::Cond(Box::new(st.flags.sf.clone().unwrap())), Bv::Cond(Box::new(cf.unwrap())))),
                    BOp::Shr => Some(flag_bit(&a)),
                    _ => Some(Bool::Cmp(Cmp::Eq, Bv::Num(0), Bv::Num(1))),
                };
            }
            write_op(st, instr, 0, &res)?;
            Ok(Step::Continue)
        }
        Mnemonic::Imul => {
            let w = op_width(instr, 0)?;
            if w > 32 {
                return Ok(Step::Stop("64-bit symbolic multiply is not bit-blasted".into()));
            }
            let a = read_op(st, instr, 0, Some(w), code, base)?;
            let b = if instr.op_count() >= 2 { read_op(st, instr, 1, Some(w), code, base)? } else { a.clone() };
            let res = bin(BOp::Mul, &a, &b);
            st.flags.logic(&res);
            st.flags.cf = Some(Bool::Cmp(Cmp::Eq, Bv::Num(0), Bv::Num(1)));
            st.flags.of = st.flags.cf.clone();
            write_op(st, instr, 0, &res)?;
            Ok(Step::Continue)
        }
        Mnemonic::Push => {
            let w = if bits == 64 { 64 } else { 32 };
            let v = read_op(st, instr, 0, Some(w), code, base)?;
            push_value(st, &v, bits)?;
            Ok(Step::Continue)
        }
        Mnemonic::Pop => {
            let w = if bits == 64 { 64 } else { 32 };
            let v = pop_value(st, w, bits)?;
            write_op(st, instr, 0, &v)?;
            Ok(Step::Continue)
        }
        Mnemonic::Xchg => {
            let w = op_width(instr, 0)?;
            let a = read_op(st, instr, 0, Some(w), code, base)?;
            let b = read_op(st, instr, 1, Some(w), code, base)?;
            write_op(st, instr, 0, &trunc(&b, w))?;
            write_op(st, instr, 1, &trunc(&a, w))?;
            Ok(Step::Continue)
        }
        Mnemonic::Cdqe => {
            let a = reg_read(st, Register::RAX, 32)?;
            reg_write(st, Register::RAX, 64, &sext(&a, 64))?;
            Ok(Step::Continue)
        }
        Mnemonic::Cwde => {
            let a = reg_read(st, Register::RAX, 16)?;
            reg_write(st, Register::RAX, 32, &sext(&a, 32))?;
            Ok(Step::Continue)
        }
        Mnemonic::Cdq | Mnemonic::Cqo => {
            let w = if m == Mnemonic::Cdq { 32 } else { 64 };
            let a = reg_read(st, Register::RAX, w)?;
            let sign = sext(&trunc(&a, 1), w);
            reg_write(st, Register::RDX, w, &sign)?;
            Ok(Step::Continue)
        }
        _ => Ok(Step::Stop(format!("unsupported instruction {m:?} at {:#x}", instr.ip()))),
    }
}

fn initial_state(base: u64, bits: u32, inputs: usize) -> State {
    let mut regs = std::array::from_fn(|_| konst(0, 64));
    let rsp = STACK_BASE + STACK_SIZE - 0x100;
    regs[4] = konst(rsp, 64);
    regs[5] = konst(rsp, 64);
    let mut mem = HashMap::new();
    let arg_off = if bits == 64 { 8 } else { 4 };
    for i in 0..inputs {
        mem.insert(rsp + arg_off + i as u64, Term { w: 8, e: Bv::Var(format!("in{i}")) });
    }
    State { regs, mem, flags: Flags::default(), rip: base, steps: 0, constraints: Vec::new(), calls: 0 }
}

fn solve_path(st: &State, inputs: usize) -> (bool, Option<String>, Vec<u8>) {
    let mut decls = BTreeMap::new();
    for i in 0..inputs {
        decls.insert(format!("in{i}"), 8u8);
    }
    let constraint = st.constraints.iter().cloned().reduce(|a, b| Bool::And(Box::new(a), Box::new(b)));
    let Some(constraint) = constraint else {
        return (true, None, vec![0; inputs]);
    };
    match symbolic::solve_constraint(&decls, &constraint) {
        Ok(Some(model)) => {
            let bytes = (0..inputs).map(|i| *model.get(&format!("in{i}")).unwrap_or(&0) as u8).collect();
            (true, None, bytes)
        }
        Ok(None) => (false, None, Vec::new()),
        Err(e) => (false, Some(e), Vec::new()),
    }
}

/// Explore bounded paths from `base`, with `inputs` symbolic bytes placed at rsp+8.
pub fn run(code: &[u8], base: u64, bits: u32, inputs: usize, max_steps: usize, max_paths: usize) -> Report {
    let inputs = inputs.min(64);
    let max_steps = max_steps.clamp(8, 200_000);
    let max_paths = max_paths.clamp(1, 256);
    let mut work = vec![initial_state(base, bits, inputs)];
    let mut done: Vec<(State, String)> = Vec::new();
    let mut budget = max_steps;
    let start = Instant::now();
    while let Some(mut st) = work.pop() {
        let stop;
        loop {
            if st.steps >= max_steps {
                stop = "per-path step limit".to_string();
                break;
            }
            if start.elapsed() > Duration::from_millis(2500) {
                stop = "time budget".to_string();
                break;
            }
            if budget == 0 {
                stop = "global step budget".to_string();
                break;
            }
            if !within(st.rip, base, code.len()) {
                stop = format!("instruction pointer leaves the code at {:#x}", st.rip);
                break;
            }
            budget -= 1;
            st.steps += 1;
            let instr = decode(st.rip, code, base, bits);
            if instr.is_invalid() {
                stop = format!("invalid instruction at {:#x}", st.rip);
                break;
            }
            match run_instr(&mut st, &instr, code, base, bits) {
                Err(e) => {
                    stop = e;
                    break;
                }
                Ok(Step::Continue) => {}
                Ok(Step::Stop(s)) => {
                    stop = s;
                    break;
                }
                Ok(Step::Fork(other)) => {
                    if work.len() + done.len() >= max_paths {
                        stop = "path limit".to_string();
                        break;
                    }
                    work.push(other);
                }
            }
        }
        done.push((st, stop));
        if done.len() >= max_paths {
            break;
        }
    }
    let mut paths = Vec::new();
    let mut feasible = 0usize;
    for (st, stop) in &done {
        let (ok, err, input) = solve_path(st, inputs);
        if ok {
            feasible += 1;
        }
        paths.push(Path { feasible: ok, steps: st.steps, stop: stop.clone(), error: err, input });
    }
    Report {
        base,
        bits,
        inputs,
        explored: paths.len(),
        feasible,
        paths,
        note: if inputs == 0 { "No symbolic bytes were requested, so every path is concrete.".into() } else { String::new() },
    }
}

pub fn describe(r: &Report, max_paths: usize) -> Vec<String> {
    let mut out = vec![
        format!("Code base   {:#x}  {}-bit", r.base, r.bits),
        format!("Inputs      {} symbolic stack bytes at rsp+{}", r.inputs, if r.bits == 32 { 4 } else { 8 }),
        format!("Paths       {} explored, {} feasible", r.explored, r.feasible),
    ];
    if !r.note.is_empty() {
        out.push(format!("Note        {}", r.note));
    }
    for (i, p) in r.paths.iter().take(max_paths).enumerate() {
        let state = if p.feasible { "feasible" } else if p.error.is_some() { "error" } else { "infeasible" };
        out.push(String::new());
        out.push(format!("Path {:<3} {:<10} steps {:<5} stop: {}", i + 1, state, p.steps, p.stop));
        if let Some(e) = &p.error {
            out.push(format!("  solver   {e}"));
        }
        if p.feasible && !p.input.is_empty() {
            out.push(format!("  input    {}", p.input.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")));
            out.push(format!("  text     {}", p.input.iter().map(|b| if b.is_ascii_graphic() { *b as char } else { '.' }).collect::<String>()));
        }
    }
    if r.paths.len() > max_paths {
        out.push(format!("... {} more paths", r.paths.len() - max_paths));
    }
    out.push(String::new());
    out.push("Bounded model: mov, lea, add/sub, logic, inc/dec/neg/not, shifts, imul (32-bit), cmp/test, push/pop, call/ret for code inside the blob, jcc, and direct jumps.".into());
    out.push("Memory reads resolve to concrete code bytes, the zero page, or the symbolic stack bytes. Symbolic addresses, calls outside the blob, syscalls and vectors stop the path.".into());
    out
}

fn decode(rip: u64, code: &[u8], base: u64, bits: u32) -> Instruction {
    let off = rip.checked_sub(base).unwrap_or(u64::MAX);
    if off as usize >= code.len() {
        return Instruction::default();
    }
    let mut dec = Decoder::with_ip(bits, &code[off as usize..], rip, DecoderOptions::NONE);
    dec.decode()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(code: &[u8], bits: u32) -> Report {
        run(code, 0x1000, bits, 8, 400, 16)
    }

    #[test]
    fn solves_branch_input() {
        // cmp byte ptr [rsp+8], 0x41 ; jne +3 ; mov al,1 ; ret ; mov al,2 ; ret
        let code = [0x80, 0x7c, 0x24, 0x08, 0x41, 0x75, 0x03, 0xb0, 0x01, 0xc3, 0xb0, 0x02, 0xc3];
        let r = report(&code, 64);
        assert!(r.explored >= 2, "paths={}", r.explored);
        let inputs: Vec<Vec<u8>> = r.paths.iter().filter(|p| p.feasible).map(|p| p.input.clone()).collect();
        assert!(inputs.iter().any(|i| i.first() == Some(&0x41)), "{inputs:?}");
        assert!(inputs.iter().any(|i| i.first() != Some(&0x41)), "{inputs:?}");
        for i in inputs {
            assert!(i.len() >= 1);
        }
    }

    #[test]
    fn concrete_function() {
        // mov eax, 7 ; add eax, 5 ; ret
        let code = [0xb8, 0x07, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x05, 0xc3];
        let r = report(&code, 64);
        assert_eq!(r.feasible, 1);
        assert_eq!(r.paths[0].input.len(), 8);
    }

    #[test]
    fn call_and_compare() {
        // cmp byte ptr [rsp+8], 2 ; jne fail ; call ok ; ret ; ok: mov eax,1 ; ret ; fail: mov eax,0 ; ret
        // layout: 0: 80 7c 24 08 02 (cmp) ; 5: 75 05 (jne +5 -> 12) ; 7: e8 04 00 00 00 (call 16) ; 12: c3
        // 13: b8 01 00 00 00 (mov eax,1) ; 18: c3 ; 19: b8 00 00 00 00 ; 24: c3
        let mut code = vec![0x80, 0x7c, 0x24, 0x08, 0x02, 0x75, 0x05, 0xe8, 0x04, 0x00, 0x00, 0x00, 0xc3];
        code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
        code.extend_from_slice(&[0xb8, 0x00, 0x00, 0x00, 0x00, 0xc3]);
        let r = report(&code, 64);
        assert!(r.explored >= 2);
        assert!(r.paths.iter().any(|p| p.feasible && p.input.first() == Some(&2)));
    }

    #[test]
    fn x86_32_stack_argument() {
        // cmp byte ptr [esp+4], 0x7f ; jne +3 ; mov al,1 ; ret ; mov al,2 ; ret
        let code = [0x80, 0x7c, 0x24, 0x04, 0x7f, 0x75, 0x03, 0xb0, 0x01, 0xc3, 0xb0, 0x02, 0xc3];
        let r = report(&code, 32);
        assert!(r.feasible >= 2);
    }
}

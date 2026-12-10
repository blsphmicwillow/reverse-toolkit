//! Small bit-vector symbolic solver over a pure-Rust SAT backend (varisat). Supports declared
//! u8/u16/u32/u64 variables, + - * & | ^ ~ << >>, comparisons, && || !, and returns a model.
//! This is the Z3/KLEE/Triton-style constraint core, not a full binary symbolic executor yet.

use std::collections::{BTreeMap, HashMap};
use varisat::{ExtendFormula, Lit, Solver, Var};

pub fn run(input: &str) -> Vec<String> {
    match solve(input) {
        Ok(lines) => lines,
        Err(e) => vec![format!("error: {e}")],
    }
}

fn solve(input: &str) -> Result<Vec<String>, String> {
    let parsed = parse(input)?;
    let mut b = Builder::new();
    for (name, width) in &parsed.decls {
        b.declare(name, *width);
    }
    let lit = b.eval_bool(&parsed.constraint, &parsed.decls)?;
    b.s.add_clause(&[lit]);
    let sat = b.s.solve().map_err(|e| format!("SAT solver: {e}"))?;
    let mut out = vec![
        format!("Expression   {}", parsed.source),
        format!("Variables    {}", parsed.decls.iter().map(|(k, v)| format!("{k}:u{v}")).collect::<Vec<_>>().join(", ")),
    ];
    if !sat {
        out.push("Result       UNSAT (no assignment satisfies the constraints)".into());
        return Ok(out);
    }
    let model: HashMap<Var, bool> = b.s.model().unwrap_or_default().into_iter().map(|l| (l.var(), l.is_positive())).collect();
    out.push("Result       SAT".into());
    for (name, (width, bits)) in &b.vars {
        let mut value = 0u64;
        for (i, lit) in bits.iter().enumerate() {
            if *model.get(&lit.var()).unwrap_or(&false) {
                value |= 1u64 << i;
            }
        }
        let mask = if *width == 64 { u64::MAX } else { (1u64 << width) - 1 };
        out.push(format!("{name:<12} = {} ({:#x})", value & mask, value & mask));
    }
    out.push(String::new());
    out.push("One model is returned. All constraints are bit-vector operations; arithmetic wraps at the declared width.".into());
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Bit-blasting

struct Builder {
    s: Solver<'static>,
    vars: BTreeMap<String, (u8, Vec<Lit>)>,
    t: Lit,
    f: Lit,
}

impl Builder {
    fn new() -> Self {
        let mut s = Solver::new();
        let t = Lit::positive(s.new_var());
        let f = Lit::positive(s.new_var());
        s.add_clause(&[t]);
        s.add_clause(&[!f]);
        Builder { s, vars: BTreeMap::new(), t, f }
    }

    fn lit(&mut self) -> Lit {
        Lit::positive(self.s.new_var())
    }

    fn declare(&mut self, name: &str, width: u8) {
        let bits: Vec<Lit> = (0..width).map(|_| self.lit()).collect();
        self.vars.insert(name.to_string(), (width, bits));
    }

    fn const_bv(&self, value: u64, width: u8) -> Vec<Lit> {
        (0..width).map(|i| if (value >> i) & 1 != 0 { self.t } else { self.f }).collect()
    }

    fn resize(&self, bits: &[Lit], width: u8) -> Vec<Lit> {
        (0..width).map(|i| bits.get(i as usize).copied().unwrap_or(self.f)).collect()
    }

    fn xor(&mut self, a: Lit, b: Lit) -> Lit {
        let c = self.lit();
        // c <-> a xor b
        self.s.add_clause(&[!a, !b, !c]);
        self.s.add_clause(&[a, b, !c]);
        self.s.add_clause(&[a, !b, c]);
        self.s.add_clause(&[!a, b, c]);
        c
    }

    fn and(&mut self, a: Lit, b: Lit) -> Lit {
        let c = self.lit();
        self.s.add_clause(&[!a, !b, c]);
        self.s.add_clause(&[a, !c]);
        self.s.add_clause(&[b, !c]);
        c
    }

    fn or(&mut self, a: Lit, b: Lit) -> Lit {
        let c = self.lit();
        self.s.add_clause(&[a, b, !c]);
        self.s.add_clause(&[!a, c]);
        self.s.add_clause(&[!b, c]);
        c
    }

    fn add_carry(&mut self, a: &[Lit], b: &[Lit], mut carry: Lit) -> Vec<Lit> {
        let mut out = Vec::with_capacity(a.len());
        for i in 0..a.len() {
            let (x, y) = (a[i], b.get(i).copied().unwrap_or(self.f));
            let t = self.xor(x, y);
            let sum = self.xor(t, carry);
            let ab = self.and(x, y);
            let tc = self.and(t, carry);
            carry = self.or(ab, tc);
            out.push(sum);
        }
        out
    }

    fn add(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        let carry = self.f;
        self.add_carry(a, b, carry)
    }

    fn sub(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        let nb: Vec<Lit> = b.iter().map(|x| !*x).collect();
        let carry = self.t;
        self.add_carry(a, &nb, carry)
    }

    fn mul(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        let w = a.len();
        let mut acc = self.const_bv(0, w as u8);
        for i in 0..w {
            let mut partial = vec![self.f; w];
            for j in 0..w {
                if i + j < w {
                    partial[i + j] = self.and(a[j], b[i]);
                }
            }
            acc = self.add(&acc, &partial);
        }
        acc
    }

    fn eq_lit(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        let mut e = self.t;
        for i in 0..a.len().max(b.len()) {
            let x = a.get(i).copied().unwrap_or(self.f);
            let y = b.get(i).copied().unwrap_or(self.f);
            let eq = !self.xor(x, y);
            e = self.and(e, eq);
        }
        e
    }

    fn ult(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        let w = a.len().max(b.len());
        let mut lt = self.f;
        let mut eq = self.t;
        for i in (0..w).rev() {
            let x = a.get(i).copied().unwrap_or(self.f);
            let y = b.get(i).copied().unwrap_or(self.f);
            let less = self.and(!x, y);
            let this = self.and(eq, less);
            lt = self.or(lt, this);
            let xr = self.xor(x, y);
            eq = self.and(eq, !xr);
        }
        lt
    }

    fn eval_bv(&mut self, e: &Bv, width: u8, decls: &BTreeMap<String, u8>) -> Result<Vec<Lit>, String> {
        match e {
            Bv::Num(n) => Ok(self.const_bv(*n, width)),
            Bv::Var(name) => {
                let (w, bits) = self.vars.get(name).ok_or_else(|| format!("undeclared variable {name}"))?;
                if *w != width {
                    return Err(format!("variable {name} is u{w}, expression is u{width}"));
                }
                Ok(bits.clone())
            }
            Bv::Bin(op, a, b) => {
                let av = self.eval_bv(a, width, decls)?;
                match op {
                    BOp::Shl | BOp::Shr | BOp::Sar => {
                        let Bv::Num(k) = **b else {
                            return Err("shift amount must be a constant number".into());
                        };
                        let k = k as usize;
                        Ok((0..width as usize)
                            .map(|i| {
                                if *op == BOp::Shl {
                                    if i >= k { av[i - k] } else { self.f }
                                } else if i + k < width as usize {
                                    av[i + k]
                                } else if *op == BOp::Sar && width > 0 {
                                    av[width as usize - 1]
                                } else {
                                    self.f
                                }
                            })
                            .collect())
                    }
                    _ => {
                        let bv = self.eval_bv(b, width, decls)?;
                        let r = match op {
                            BOp::Add => self.add(&av, &bv),
                            BOp::Sub => self.sub(&av, &bv),
                            BOp::Mul => {
                                if width > 32 {
                                    return Err("multiplication is limited to 32-bit widths".into());
                                }
                                self.mul(&av, &bv)
                            }
                            BOp::And => av.iter().zip(&bv).map(|(x, y)| self.and(*x, *y)).collect(),
                            BOp::Or => av.iter().zip(&bv).map(|(x, y)| self.or(*x, *y)).collect(),
                            BOp::Xor => av.iter().zip(&bv).map(|(x, y)| self.xor(*x, *y)).collect(),
                            BOp::Shl | BOp::Shr | BOp::Sar => unreachable!(),
                        };
                        Ok(r)
                    }
                }
            }
            Bv::Un(UOp::Not, a) => Ok(self.eval_bv(a, width, decls)?.iter().map(|x| !*x).collect()),
            Bv::Un(UOp::Neg, a) => {
                let av = self.eval_bv(a, width, decls)?;
                let zero = self.const_bv(0, width);
                Ok(self.sub(&zero, &av))
            }
            Bv::Zext(a, from, _) => {
                let bits = self.eval_bv(a, *from, decls)?;
                Ok(self.resize(&bits, width))
            }
            Bv::Trunc(a, from, _) => {
                let bits = self.eval_bv(a, *from, decls)?;
                Ok(self.resize(&bits, width))
            }
            Bv::Cond(c) => {
                let lit = self.eval_bool(c, decls)?;
                Ok(self.resize(&[lit], width))
            }
        }
    }

    fn eval_bool(&mut self, e: &Bool, decls: &BTreeMap<String, u8>) -> Result<Lit, String> {
        match e {
            Bool::Cmp(op, a, b) => {
                let width = bv_width(a, decls).max(bv_width(b, decls)).max(1);
                let av = self.eval_bv(a, width, decls)?;
                let bv = self.eval_bv(b, width, decls)?;
                Ok(match op {
                    Cmp::Eq => self.eq_lit(&av, &bv),
                    Cmp::Ne => !self.eq_lit(&av, &bv),
                    Cmp::Lt => self.ult(&av, &bv),
                    Cmp::Le => {
                        let eq = self.eq_lit(&av, &bv);
                        let lt = self.ult(&av, &bv);
                        self.or(eq, lt)
                    }
                    Cmp::Gt => {
                        let le = {
                            let eq = self.eq_lit(&av, &bv);
                            let lt = self.ult(&av, &bv);
                            self.or(eq, lt)
                        };
                        !le
                    }
                    Cmp::Ge => !self.ult(&av, &bv),
                })
            }
            Bool::And(a, b) => {
                let x = self.eval_bool(a, decls)?;
                let y = self.eval_bool(b, decls)?;
                Ok(self.and(x, y))
            }
            Bool::Or(a, b) => {
                let x = self.eval_bool(a, decls)?;
                let y = self.eval_bool(b, decls)?;
                Ok(self.or(x, y))
            }
            Bool::Not(a) => Ok(!self.eval_bool(a, decls)?),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Parser

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Bv {
    Var(String),
    Num(u64),
    Bin(BOp, Box<Bv>, Box<Bv>),
    Un(UOp, Box<Bv>),
    /// Zero-extend from the first width to the second.
    Zext(Box<Bv>, u8, u8),
    /// Keep the low bits, from the first width to the second.
    Trunc(Box<Bv>, u8, u8),
    /// A boolean condition as a 1-bit value.
    Cond(Box<Bool>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum BOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum UOp {
    Not,
    Neg,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Bool {
    Cmp(Cmp, Bv, Bv),
    And(Box<Bool>, Box<Bool>),
    Or(Box<Bool>, Box<Bool>),
    Not(Box<Bool>),
}

struct Parsed {
    source: String,
    decls: BTreeMap<String, u8>,
    constraint: Bool,
}

fn bv_width(e: &Bv, decls: &BTreeMap<String, u8>) -> u8 {
    match e {
        Bv::Var(n) => *decls.get(n).unwrap_or(&8),
        Bv::Num(_) => 0,
        Bv::Bin(_, a, b) => bv_width(a, decls).max(bv_width(b, decls)),
        Bv::Un(_, a) => bv_width(a, decls),
        Bv::Zext(_, _, to) | Bv::Trunc(_, _, to) => *to,
        Bv::Cond(_) => 1,
    }
}

/// Solve a bit-vector constraint built by the binary symbolic executor. Returns one model
/// per declared variable, or None when the constraint is unsatisfiable.
pub(crate) fn solve_constraint(decls: &BTreeMap<String, u8>, constraint: &Bool) -> Result<Option<BTreeMap<String, u64>>, String> {
    let mut b = Builder::new();
    for (name, width) in decls {
        b.declare(name, *width);
    }
    let lit = b.eval_bool(constraint, decls)?;
    b.s.add_clause(&[lit]);
    if !b.s.solve().map_err(|e| format!("SAT solver: {e}"))? {
        return Ok(None);
    }
    let model: HashMap<Var, bool> = b.s.model().unwrap_or_default().into_iter().map(|l| (l.var(), l.is_positive())).collect();
    let mut out = BTreeMap::new();
    for (name, (width, bits)) in &b.vars {
        let mut value = 0u64;
        for (i, lit) in bits.iter().enumerate() {
            if *model.get(&lit.var()).unwrap_or(&false) {
                value |= 1u64 << i;
            }
        }
        let mask = if *width == 64 { u64::MAX } else { (1u64 << width) - 1 };
        out.insert(name.clone(), value & mask);
    }
    Ok(Some(out))
}

fn parse(input: &str) -> Result<Parsed, String> {
    let source = input.trim().to_string();
    let mut rest = source.as_str();
    let mut decls = BTreeMap::new();
    loop {
        let t = rest.trim_start();
        let mut consumed = 0usize;
        for (kw, width) in [("u8", 8u8), ("u16", 16), ("u32", 32), ("u64", 64), ("i8", 8), ("i16", 16), ("i32", 32), ("i64", 64)] {
            if let Some(after) = t.strip_prefix(kw) {
                if after.starts_with(char::is_whitespace) {
                    let after = after.trim_start();
                    let Some(semi) = after.find(';') else { break };
                    let name = after[..semi].trim();
                    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        return Err(format!("bad declaration {name:?}"));
                    }
                    decls.insert(name.to_string(), width);
                    consumed = t.len() - after[semi + 1..].len();
                    break;
                }
            }
        }
        if consumed == 0 {
            break;
        }
        rest = &t[consumed..];
    }
    let expr = rest.trim();
    if expr.is_empty() {
        return Err("no constraint expression after the declarations".into());
    }
    let toks = lex(expr)?;
    let mut p = Parser { toks, pos: 0, decls: decls.clone() };
    let constraint = p.parse_bool()?;
    if p.pos != p.toks.len() {
        return Err(format!("unexpected token {:?}", p.toks[p.pos]));
    }
    Ok(Parsed { source, decls, constraint })
}

fn lex(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let two: String = b[i..(i + 2).min(b.len())].iter().collect();
        if ["==", "!=", "<=", ">=", "<<", ">>", "&&", "||"].contains(&two.as_str()) {
            out.push(two);
            i += 2;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_hexdigit() || b[i] == 'x' || b[i] == 'X' || b[i] == '_') {
                i += 1;
            }
            out.push(b[start..i].iter().collect());
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            out.push(b[start..i].iter().collect());
            continue;
        }
        if "+-*&|^~<>()!".contains(c) {
            out.push(c.to_string());
            i += 1;
            continue;
        }
        return Err(format!("unexpected character {c:?}"));
    }
    Ok(out)
}

struct Parser {
    toks: Vec<String>,
    pos: usize,
    decls: BTreeMap<String, u8>,
}

impl Parser {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }
    fn eat(&mut self, t: &str) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn parse_bool(&mut self) -> Result<Bool, String> {
        let mut left = self.parse_and()?;
        while self.eat("||") {
            let right = self.parse_and()?;
            left = Bool::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_and(&mut self) -> Result<Bool, String> {
        let mut left = self.parse_not()?;
        while self.eat("&&") {
            let right = self.parse_not()?;
            left = Bool::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_not(&mut self) -> Result<Bool, String> {
        if self.eat("!") {
            return Ok(Bool::Not(Box::new(self.parse_not()?)));
        }
        self.parse_cmp()
    }
    fn parse_cmp(&mut self) -> Result<Bool, String> {
        let left = self.parse_bv()?;
        let op = match self.peek() {
            Some("==") => Cmp::Eq,
            Some("!=") => Cmp::Ne,
            Some("<") => Cmp::Lt,
            Some("<=") => Cmp::Le,
            Some(">") => Cmp::Gt,
            Some(">=") => Cmp::Ge,
            _ => return Err("expected a comparison (==, !=, <, <=, >, >=)".into()),
        };
        self.pos += 1;
        let right = self.parse_bv()?;
        Ok(Bool::Cmp(op, left, right))
    }
    fn parse_bv(&mut self) -> Result<Bv, String> {
        self.parse_or_bv()
    }
    fn parse_or_bv(&mut self) -> Result<Bv, String> {
        let mut l = self.parse_xor()?;
        while self.eat("|") {
            let r = self.parse_xor()?;
            l = Bv::Bin(BOp::Or, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn parse_xor(&mut self) -> Result<Bv, String> {
        let mut l = self.parse_and_bv()?;
        while self.eat("^") {
            let r = self.parse_and_bv()?;
            l = Bv::Bin(BOp::Xor, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn parse_and_bv(&mut self) -> Result<Bv, String> {
        let mut l = self.parse_shift()?;
        while self.eat("&") {
            let r = self.parse_shift()?;
            l = Bv::Bin(BOp::And, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn parse_shift(&mut self) -> Result<Bv, String> {
        let mut l = self.parse_add()?;
        loop {
            if self.eat("<<") {
                let r = self.parse_add()?;
                l = Bv::Bin(BOp::Shl, Box::new(l), Box::new(r));
            } else if self.eat(">>") {
                let r = self.parse_add()?;
                l = Bv::Bin(BOp::Shr, Box::new(l), Box::new(r));
            } else {
                break;
            }
        }
        Ok(l)
    }
    fn parse_add(&mut self) -> Result<Bv, String> {
        let mut l = self.parse_mul()?;
        loop {
            if self.eat("+") {
                let r = self.parse_mul()?;
                l = Bv::Bin(BOp::Add, Box::new(l), Box::new(r));
            } else if self.eat("-") {
                let r = self.parse_mul()?;
                l = Bv::Bin(BOp::Sub, Box::new(l), Box::new(r));
            } else {
                break;
            }
        }
        Ok(l)
    }
    fn parse_mul(&mut self) -> Result<Bv, String> {
        let mut l = self.parse_unary()?;
        while self.eat("*") {
            let r = self.parse_unary()?;
            l = Bv::Bin(BOp::Mul, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn parse_unary(&mut self) -> Result<Bv, String> {
        if self.eat("~") {
            return Ok(Bv::Un(UOp::Not, Box::new(self.parse_unary()?)));
        }
        if self.eat("-") {
            return Ok(Bv::Un(UOp::Neg, Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }
    fn parse_primary(&mut self) -> Result<Bv, String> {
        if self.eat("(") {
            let e = self.parse_bv()?;
            if !self.eat(")") {
                return Err("missing )".into());
            }
            return Ok(e);
        }
        let Some(t) = self.peek().map(str::to_string) else { return Err("unexpected end of expression".into()) };
        self.pos += 1;
        if t.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let n = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(&hex.replace('_', ""), 16)
            } else {
                t.replace('_', "").parse::<u64>()
            }
            .map_err(|_| format!("bad number {t:?}"))?;
            return Ok(Bv::Num(n));
        }
        if !self.decls.contains_key(&t) {
            return Err(format!("undeclared variable {t:?}; declare it as u8/u16/u32/u64 NAME;"));
        }
        Ok(Bv::Var(t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solves_addition() {
        let out = solve("u8 x; x + 3 == 10").unwrap();
        assert!(out.iter().any(|l| l.contains("SAT")));
        assert!(out.iter().any(|l| l.contains("= 7")));
    }

    #[test]
    fn solves_xor() {
        let out = solve("u8 x; x ^ 0x13 == 0x2a").unwrap();
        assert!(out.iter().any(|l| l.contains("= 57")), "{out:?}");
    }

    #[test]
    fn solves_two_vars() {
        let out = solve("u8 x; u8 y; x > y && x + y == 10").unwrap();
        assert!(out.iter().any(|l| l.contains("SAT")));
    }

    #[test]
    fn unsat() {
        let out = solve("u8 x; x == 1 && x == 2").unwrap();
        assert!(out.iter().any(|l| l.contains("UNSAT")));
    }

    #[test]
    fn subtraction_mul_shift() {
        assert!(solve("u8 x; x - 1 == 0").unwrap().iter().any(|l| l.contains("= 1")));
        assert!(solve("u8 x; x * 3 == 9").unwrap().iter().any(|l| l.contains("= 3")));
        assert!(solve("u8 x; x << 1 == 0x10").unwrap().iter().any(|l| l.contains("= 8")));
        assert!(solve("u8 x; x & 0x0f == 0x0a && x >> 4 == 3").unwrap().iter().any(|l| l.contains("= 58")), "x should be 0x3a");
    }

    #[test]
    fn width_wrap() {
        let out = solve("u16 x; x + 1 == 0").unwrap();
        assert!(out.iter().any(|l| l.contains("0xffff") || l.contains("= 65535")), "{out:?}");
    }
}

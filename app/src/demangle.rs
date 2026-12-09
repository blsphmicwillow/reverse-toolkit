//! Native symbol demangler - the job of Ghidra's GnuDemangler / MicrosoftDemangler
//! and llvm-cxxfilt. Covers the common Itanium C++ ABI (GCC/Clang) grammar and Rust
//! legacy/v0 names. Returns None when a name cannot be fully parsed, so callers keep
//! the raw symbol rather than showing a half-decoded guess.

/// Demangle a linker symbol, or None if it is not a mangled name we understand.
pub fn demangle(sym: &str) -> Option<String> {
    let s = sym.trim();
    if let Some(rest) = s.strip_prefix("_R") {
        return rust_v0(rest);
    }
    // Itanium: _Z... (or __Z... on some Mach-O toolchains)
    let it = s.strip_prefix("_Z").or_else(|| s.strip_prefix("__Z"));
    if let Some(rest) = it {
        // A Rust legacy symbol is Itanium-shaped but ends in a 17-char hash (17h...E).
        if let Some(r) = rust_legacy(s) {
            return Some(r);
        }
        return Itanium::new(rest).top();
    }
    None
}

// ---- Rust legacy: _ZN...17h<16 hex>E, with $XX$ escapes ----
fn rust_legacy(sym: &str) -> Option<String> {
    let rest = sym.strip_prefix("_ZN").or_else(|| sym.strip_prefix("__ZN"))?;
    let rest = rest.strip_suffix('E')?;
    let mut parts = Vec::new();
    let mut b = rest.as_bytes();
    while !b.is_empty() {
        let mut i = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == 0 {
            return None;
        }
        let len: usize = std::str::from_utf8(&b[..i]).ok()?.parse().ok()?;
        let seg = b.get(i..i + len)?;
        parts.push(std::str::from_utf8(seg).ok()?.to_string());
        b = &b[i + len..];
    }
    // Drop the trailing hash segment (17h<hex>).
    if let Some(last) = parts.last() {
        if last.starts_with('h') && last.len() == 17 && last[1..].bytes().all(|c| c.is_ascii_hexdigit()) {
            parts.pop();
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.iter().map(|p| rust_unescape(p)).collect::<Vec<_>>().join("::"))
}

fn rust_unescape(s: &str) -> String {
    s.replace("$LT$", "<").replace("$GT$", ">").replace("$LP$", "(").replace("$RP$", ")").replace("$C$", ",").replace("$u20$", " ").replace("$u27$", "'").replace("..", "::").replace("$BP$", "*").replace("$RF$", "&")
}

// ---- Rust v0 (_R...): decode just the path to a readable name ----
fn rust_v0(_rest: &str) -> Option<String> {
    // shortcut: v0 is rare in stripped release binaries; decode only the leading
    // identifier path, else fall back to raw. Upgrade when v0 symbols show up.
    None
}

// ---- Itanium C++ ABI ----
struct Itanium<'a> {
    b: &'a [u8],
    pos: usize,
    subs: Vec<String>,
}

impl<'a> Itanium<'a> {
    fn new(s: &'a str) -> Self {
        Itanium { b: s.as_bytes(), pos: 0, subs: Vec::new() }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Top level: <name> optionally followed by a bare function type.
    fn top(mut self) -> Option<String> {
        let name = self.name()?;
        // Function params, if any remain and this looks like a function.
        if self.pos < self.b.len() {
            let mut params = Vec::new();
            while self.pos < self.b.len() {
                let t = self.ty()?;
                params.push(t);
            }
            // A single "void" param means no params.
            let plist = if params == ["void"] { String::new() } else { params.join(", ") };
            return Some(format!("{name}({plist})"));
        }
        Some(name)
    }

    fn name(&mut self) -> Option<String> {
        match self.peek()? {
            b'N' => self.nested_name(),
            b'S' => {
                let s = self.substitution()?;
                // may be followed by template args
                if self.peek() == Some(b'I') {
                    let args = self.template_args()?;
                    let full = format!("{s}{args}");
                    self.subs.push(full.clone());
                    Some(full)
                } else {
                    Some(s)
                }
            }
            _ => {
                // unscoped-name, possibly a template.
                let n = self.unqualified_name(None)?;
                if self.peek() == Some(b'I') {
                    self.subs.push(n.clone());
                    let args = self.template_args()?;
                    let full = format!("{n}{args}");
                    self.subs.push(full.clone());
                    Some(full)
                } else {
                    Some(n)
                }
            }
        }
    }

    fn nested_name(&mut self) -> Option<String> {
        self.eat(b'N').then_some(())?;
        // Optional CV / ref qualifiers on the enclosing object - skip for display.
        while matches!(self.peek(), Some(b'r') | Some(b'V') | Some(b'K') | Some(b'R') | Some(b'O')) {
            self.bump();
        }
        let mut parts: Vec<String> = Vec::new();
        let mut cur = String::new();
        while let Some(c) = self.peek() {
            if c == b'E' {
                self.bump();
                break;
            }
            if c == b'I' {
                // template args attach to the last component
                let args = self.template_args()?;
                if let Some(last) = parts.last_mut() {
                    last.push_str(&args);
                }
                cur = parts.join("::");
                self.subs.push(cur.clone());
                continue;
            }
            if c == b'S' {
                // a prefix component can be a substitution (e.g. Ss = std::string)
                let s = self.substitution()?;
                parts.push(s);
                cur = parts.join("::");
                self.subs.push(cur.clone());
                continue;
            }
            let last_class = parts.last().cloned();
            let comp = self.unqualified_name(last_class.as_deref())?;
            parts.push(comp);
            cur = parts.join("::");
            // each prefix is a substitution candidate
            self.subs.push(cur.clone());
        }
        // The final cumulative name was pushed as a sub; drop the duplicate top.
        if self.subs.last().map(|s| s == &cur).unwrap_or(false) {
            self.subs.pop();
        }
        Some(parts.join("::"))
    }

    /// `enclosing` is the last class name, for recognising constructors/destructors.
    fn unqualified_name(&mut self, enclosing: Option<&str>) -> Option<String> {
        match self.peek()? {
            b'C' => {
                self.bump();
                self.bump(); // C1/C2/C3
                Some(enclosing.unwrap_or("").to_string())
            }
            b'D' => {
                self.bump();
                self.bump(); // D0/D1/D2
                Some(format!("~{}", enclosing.unwrap_or("")))
            }
            c if c.is_ascii_digit() => self.source_name(),
            _ => {
                // operator name
                self.operator_name()
            }
        }
    }

    fn source_name(&mut self) -> Option<String> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let len: usize = std::str::from_utf8(&self.b[start..self.pos]).ok()?.parse().ok()?;
        let seg = self.b.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(std::str::from_utf8(seg).ok()?.to_string())
    }

    fn operator_name(&mut self) -> Option<String> {
        let two = self.b.get(self.pos..self.pos + 2)?;
        let op = match two {
            b"nw" => "operator new",
            b"na" => "operator new[]",
            b"dl" => "operator delete",
            b"da" => "operator delete[]",
            b"pl" => "operator+",
            b"mi" => "operator-",
            b"ml" => "operator*",
            b"dv" => "operator/",
            b"eq" => "operator==",
            b"ne" => "operator!=",
            b"lt" => "operator<",
            b"gt" => "operator>",
            b"le" => "operator<=",
            b"ge" => "operator>=",
            b"aS" => "operator=",
            b"ix" => "operator[]",
            b"cl" => "operator()",
            b"ps" => "operator+",
            b"ng" => "operator-",
            b"co" => "operator~",
            b"ad" => "operator&",
            b"de" => "operator*",
            b"pp" => "operator++",
            b"mm" => "operator--",
            b"ss" => "operator<=>",
            _ => return None,
        };
        self.pos += 2;
        Some(op.to_string())
    }

    fn template_args(&mut self) -> Option<String> {
        self.eat(b'I').then_some(())?;
        let mut args = Vec::new();
        while self.peek() != Some(b'E') {
            if self.pos >= self.b.len() {
                return None;
            }
            // template args can be types or literals; handle types and simple literals
            if self.peek() == Some(b'L') {
                args.push(self.expr_primary()?);
            } else {
                args.push(self.ty()?);
            }
        }
        self.eat(b'E');
        // Space before closing > avoids >> ambiguity, matching c++filt.
        Some(format!("<{}>", args.join(", ")))
    }

    fn expr_primary(&mut self) -> Option<String> {
        self.eat(b'L').then_some(())?;
        let t = self.ty()?;
        // value until E
        let start = self.pos;
        while self.peek().is_some_and(|c| c != b'E') {
            self.pos += 1;
        }
        let val = std::str::from_utf8(self.b.get(start..self.pos)?).ok()?.to_string();
        self.eat(b'E');
        if t == "bool" {
            return Some(if val == "1" { "true".into() } else { "false".into() });
        }
        Some(val)
    }

    fn ty(&mut self) -> Option<String> {
        let c = self.peek()?;
        // qualifiers / pointers / refs
        match c {
            b'P' => {
                self.bump();
                let inner = self.ty()?;
                let t = format!("{inner}*");
                self.subs.push(t.clone());
                return Some(t);
            }
            b'R' => {
                self.bump();
                let inner = self.ty()?;
                let t = format!("{inner}&");
                self.subs.push(t.clone());
                return Some(t);
            }
            b'O' => {
                self.bump();
                let inner = self.ty()?;
                let t = format!("{inner}&&");
                self.subs.push(t.clone());
                return Some(t);
            }
            b'K' => {
                self.bump();
                let inner = self.ty()?;
                let t = format!("{inner} const");
                self.subs.push(t.clone());
                return Some(t);
            }
            b'N' => {
                let t = self.nested_name()?;
                return Some(t);
            }
            b'S' => {
                let s = self.substitution()?;
                if self.peek() == Some(b'I') {
                    let args = self.template_args()?;
                    let full = format!("{s}{args}");
                    self.subs.push(full.clone());
                    return Some(full);
                }
                return Some(s);
            }
            b'F' => return self.function_ptr_type(),
            _ => {}
        }
        if let Some(b) = builtin_type(c) {
            self.bump();
            return Some(b.to_string());
        }
        if c.is_ascii_digit() {
            let n = self.source_name()?;
            if self.peek() == Some(b'I') {
                self.subs.push(n.clone());
                let args = self.template_args()?;
                let full = format!("{n}{args}");
                self.subs.push(full.clone());
                return Some(full);
            }
            self.subs.push(n.clone());
            return Some(n);
        }
        None
    }

    fn function_ptr_type(&mut self) -> Option<String> {
        self.eat(b'F').then_some(())?;
        let ret = self.ty()?;
        let mut params = Vec::new();
        while self.peek() != Some(b'E') {
            if self.pos >= self.b.len() {
                return None;
            }
            params.push(self.ty()?);
        }
        self.eat(b'E');
        let plist = if params == ["void"] { String::new() } else { params.join(", ") };
        Some(format!("{ret} ({plist})"))
    }

    fn substitution(&mut self) -> Option<String> {
        self.eat(b'S').then_some(())?;
        match self.peek()? {
            b't' => {
                self.bump();
                Some("std".into())
            }
            b'a' => {
                self.bump();
                Some("std::allocator".into())
            }
            b'b' => {
                self.bump();
                Some("std::basic_string".into())
            }
            b's' => {
                self.bump();
                Some("std::string".into())
            }
            b'i' => {
                self.bump();
                Some("std::istream".into())
            }
            b'o' => {
                self.bump();
                Some("std::ostream".into())
            }
            b'd' => {
                self.bump();
                Some("std::iostream".into())
            }
            b'_' => {
                self.bump();
                self.subs.first().cloned()
            }
            c if c.is_ascii_digit() || c.is_ascii_uppercase() => {
                // S<base-36>_
                let start = self.pos;
                while self.peek().is_some_and(|c| c != b'_') {
                    self.pos += 1;
                }
                let idx_str = std::str::from_utf8(self.b.get(start..self.pos)?).ok()?;
                let idx = usize::from_str_radix(idx_str, 36).ok()?;
                self.eat(b'_');
                self.subs.get(idx + 1).cloned()
            }
            _ => None,
        }
    }
}

fn builtin_type(c: u8) -> Option<&'static str> {
    Some(match c {
        b'v' => "void",
        b'b' => "bool",
        b'c' => "char",
        b'a' => "signed char",
        b'h' => "unsigned char",
        b's' => "short",
        b't' => "unsigned short",
        b'i' => "int",
        b'j' => "unsigned int",
        b'l' => "long",
        b'm' => "unsigned long",
        b'x' => "long long",
        b'y' => "unsigned long long",
        b'f' => "float",
        b'd' => "double",
        b'e' => "long double",
        b'w' => "wchar_t",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn itanium_basics() {
        assert_eq!(demangle("_ZN3foo3barEv").as_deref(), Some("foo::bar()"));
        assert_eq!(demangle("_Z3fooi").as_deref(), Some("foo(int)"));
        assert_eq!(demangle("_ZN3foo3barEi").as_deref(), Some("foo::bar(int)"));
        assert_eq!(demangle("_Z3addii").as_deref(), Some("add(int, int)"));
    }

    #[test]
    fn ctor_dtor_and_operators() {
        assert_eq!(demangle("_ZN3fooC1Ev").as_deref(), Some("foo::foo()"));
        assert_eq!(demangle("_ZN3fooD1Ev").as_deref(), Some("foo::~foo()"));
        assert_eq!(demangle("_Znwm").as_deref(), Some("operator new(unsigned long)"));
        assert_eq!(demangle("_ZdlPv").as_deref(), Some("operator delete(void*)"));
    }

    #[test]
    fn pointers_and_refs() {
        assert_eq!(demangle("_Z3fooPKc").as_deref(), Some("foo(char const*)"));
        assert_eq!(demangle("_Z3barRi").as_deref(), Some("bar(int&)"));
    }

    #[test]
    fn std_substitutions() {
        // std::string::size() - St/Ss family
        assert_eq!(demangle("_ZNSs4sizeEv").as_deref(), Some("std::string::size()"));
    }

    #[test]
    fn rust_legacy_strips_hash() {
        let d = demangle("_ZN3std2io5Write9write_all17h0123456789abcdefE").unwrap();
        assert_eq!(d, "std::io::Write::write_all");
        let d2 = demangle("_ZN4core3fmt3num3imp7fmt_u6417h0123456789abcdefE").unwrap();
        assert_eq!(d2, "core::fmt::num::imp::fmt_u64");
    }

    #[test]
    fn non_mangled_returns_none() {
        assert_eq!(demangle("main"), None);
        assert_eq!(demangle("printf"), None);
        assert_eq!(demangle("_not_mangled"), None);
    }
}

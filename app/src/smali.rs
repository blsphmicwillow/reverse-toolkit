//! Native Android DEX method reader and Smali disassembler, built on the pure-Rust `dex` parser
//! and `dalvik` instruction decoder. This is the read side of JADX / Apktool / Androguard / GDA.

use dalvik::decode::{decode_one, Error as DecodeError};
use dalvik::{Instruction, PrettyPrint};
use ::dex::{Dex, DexReader};
use std::collections::HashMap;

pub struct SmaliMethod {
    pub class: String,
    pub name: String,
    pub proto: String,
    pub access: u64,
    pub registers: u16,
    pub ins: u16,
    pub outs: u16,
    pub code_size: usize,
    pub lines: Vec<String>,
}

pub fn methods(data: &[u8], max: usize) -> Result<Vec<SmaliMethod>, String> {
    let dex = DexReader::from_vec(data.to_vec()).map_err(|e| format!("{e:?}"))?;
    let mut params_by_shorty: HashMap<(String, String, String), String> = HashMap::new();
    for class in dex.classes() {
        let class = class.map_err(|e| format!("{e:?}"))?;
        let cname = class.jtype().type_descriptor().to_string();
        for m in class.methods() {
            let key = (cname.clone(), m.name().to_string(), m.shorty().to_string());
            let params = m.params().iter().map(|t| t.type_descriptor().to_string()).collect::<Vec<_>>().join(", ");
            params_by_shorty.insert(key, params);
        }
    }
    let printer = Printer { dex: &dex, params: &params_by_shorty };
    let mut out = Vec::new();
    for class in dex.classes() {
        let class = class.map_err(|e| format!("{e:?}"))?;
        let class_name = class.jtype().type_descriptor().to_string();
        for m in class.methods() {
            if out.len() >= max {
                return Ok(out);
            }
            let params: Vec<String> = m.params().iter().map(|t| t.type_descriptor().to_string()).collect();
            let ret = m.return_type().type_descriptor().to_string();
            let proto = format!("({}){}", params.join(", "), ret);
            let mut lines = Vec::new();
            let (registers, ins, outs, code_size) = if let Some(code) = m.code() {
                let insns = code.insns();
                let mut rest: &[u16] = insns;
                let mut pc = 0usize;
                while !rest.is_empty() && lines.len() < 3000 {
                    if let Some(len) = payload_len(rest) {
                        let adv = len.min(rest.len()).max(1);
                        lines.push(format!("{:04x}: # payload ({} code units)", pc, adv));
                        rest = &rest[adv..];
                        pc += adv;
                        continue;
                    }
                    let before = rest.len();
                    match decode_one(&mut rest) {
                        Ok(inst) => {
                            let consumed = before.saturating_sub(rest.len());
                            lines.push(format!("{:04x}: {}", pc, fix_field_register(&printer.print(&inst))));
                            pc += consumed.max(1);
                        }
                        Err(DecodeError::Metadata { length }) => {
                            let adv = length.min(rest.len()).max(1);
                            lines.push(format!("{:04x}: # metadata ({} code units)", pc, adv));
                            rest = &rest[adv..];
                            pc += adv;
                        }
                        Err(_) => {
                            lines.push(format!("{:04x}: # undecodable instruction", pc));
                            break;
                        }
                    }
                }
                (code.registers_size(), code.ins_size(), code.outs_size(), insns.len() * 2)
            } else {
                (0, 0, 0, 0)
            };
            out.push(SmaliMethod {
                class: class_name.clone(),
                name: m.name().to_string(),
                proto,
                access: m.access_flags().bits(),
                registers,
                ins,
                outs,
                code_size,
                lines,
            });
        }
    }
    Ok(out)
}

fn payload_len(units: &[u16]) -> Option<usize> {
    let ident = *units.first()?;
    match ident {
        0x0100 => Some(4 + 2 * (*units.get(1)? as usize)),
        0x0200 => Some(2 + 4 * (*units.get(1)? as usize)),
        0x0300 => {
            let width = *units.get(1)? as usize;
            let size = *units.get(2)? as usize | ((*units.get(3)? as usize) << 16);
            Some(4 + (width.saturating_mul(size) + 1) / 2)
        }
        _ => None,
    }
}

fn type_str<S: AsRef<[u8]>>(dex: &Dex<S>, id: u32) -> String {
    dex.get_type(id).map(|t| t.type_descriptor().to_string()).unwrap_or_else(|_| format!("type_{id}"))
}

struct Printer<'a, S: AsRef<[u8]>> {
    dex: &'a Dex<S>,
    params: &'a HashMap<(String, String, String), String>,
}

fn fix_field_register(line: &str) -> String {
    for verb in [
        "iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char", "iget-short",
        "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short",
    ] {
        let Some(rest) = line.strip_prefix(verb) else { continue };
        let Some(c1) = rest.find(", ") else { continue };
        let after = &rest[c1 + 2..];
        let Some(c2) = after.find(", ") else { continue };
        let reg = &after[..c2];
        if !reg.is_empty() && reg.chars().all(|c| c.is_ascii_digit()) {
            return format!("{verb}{}, v{}, {}", &rest[..c1], reg, &after[c2 + 2..]);
        }
    }
    line.to_string()
}

impl<S: AsRef<[u8]>> PrettyPrint for Printer<'_, S> {
    fn method(&self, index: u16) -> (String, String, String, String) {
        let Ok(m) = self.dex.get_method_item(u64::from(index)) else {
            return (format!("method_{index}"), "?".into(), "...".into(), "?".into());
        };
        let class = type_str(self.dex, u32::from(m.class_idx()));
        let name = self.dex.get_string(m.name_idx()).map(|s| s.to_string()).unwrap_or_else(|_| "?".into());
        let proto = self.dex.get_proto_item(u64::from(m.proto_idx())).ok();
        let ret = proto
            .as_ref()
            .and_then(|p| self.dex.get_type(p.return_type()).ok())
            .map(|t| t.type_descriptor().to_string())
            .unwrap_or_else(|| "?".into());
        let shorty = proto
            .as_ref()
            .and_then(|p| self.dex.get_string(p.shorty()).ok())
            .map(|s| s.to_string())
            .unwrap_or_default();
        let params = self.params.get(&(class.clone(), name.clone(), shorty)).cloned().unwrap_or_else(|| "...".into());
        (class, name, params, ret)
    }

    fn field(&self, index: u16) -> (String, String, String) {
        let Ok(f) = self.dex.get_field_item(u64::from(index)) else {
            return (format!("field_{index}"), "?".into(), "?".into());
        };
        let class = type_str(self.dex, u32::from(*f.class_idx()));
        let name = self.dex.get_string(*f.name_idx()).map(|s| s.to_string()).unwrap_or_else(|_| "?".into());
        (class, name, type_str(self.dex, u32::from(*f.type_idx())))
    }

    fn string(&self, index: u32) -> String {
        self.dex.get_string(index).map(|s| s.to_string()).unwrap_or_default()
    }

    fn type_name(&self, index: u16) -> String {
        type_str(self.dex, u32::from(index))
    }
}

/// A JADX-style class/signature skeleton from the DEX metadata. Method bodies are represented by
/// their Smali line count; this is not a full Java decompiler.
pub fn java_source(methods: &[SmaliMethod], max_classes: usize) -> Vec<String> {
    let mut by_class: std::collections::BTreeMap<String, Vec<&SmaliMethod>> = std::collections::BTreeMap::new();
    for m in methods {
        by_class.entry(m.class.clone()).or_default().push(m);
    }
    let mut out = Vec::new();
    for (class, ms) in by_class.iter().take(max_classes) {
        let fq = class_to_java(class);
        let simple = fq.rsplit('.').next().unwrap_or(&fq);
        if let Some((pkg, _)) = fq.rsplit_once('.') {
            if out.is_empty() || !out.iter().any(|l: &String| l == &format!("package {pkg};")) {
                out.push(format!("package {pkg};"));
                out.push(String::new());
            }
        }
        out.push(format!("public class {simple} {{"));
        for m in ms.iter().take(120) {
            let (ret, params) = proto_java(&m.proto);
            let access = access_java(m.access);
            if m.name == "<clinit>" {
                out.push(format!("    static {{ /* {} Smali lines */ }}", m.lines.len()));
            } else if m.name == "<init>" {
                out.push(format!("    {access}{simple}({}) {{ /* {} Smali lines */ }}", params.join(", "), m.lines.len()));
            } else {
                out.push(format!("    {access}{ret} {}({}) {{ /* {} Smali lines */ }}", m.name, params.join(", "), m.lines.len()));
            }
        }
        out.push("}".into());
        out.push(String::new());
    }
    if out.is_empty() {
        out.push("(no methods to render)".into());
    }
    out.push("// Signatures only: bodies are Smali. Fields, annotations and nested classes are not expanded yet.".into());
    out
}

fn class_to_java(desc: &str) -> String {
    let s = desc.trim_start_matches('L').trim_end_matches(';').replace('/', ".");
    s.strip_prefix("java.lang.").unwrap_or(&s).to_string()
}

fn access_java(flags: u64) -> String {
    let mut s = String::new();
    for (bit, word) in [(0x1u64, "public "), (0x2, "private "), (0x4, "protected "), (0x8, "static "), (0x10, "final "), (0x20, "synchronized "), (0x400, "abstract ")] {
        if flags & bit != 0 {
            s.push_str(word);
        }
    }
    s
}

fn desc_java(d: &str) -> String {
    if let Some(rest) = d.strip_prefix('[') {
        return format!("{}[]", desc_java(rest));
    }
    match d {
        "V" => "void".into(),
        "Z" => "boolean".into(),
        "B" => "byte".into(),
        "S" => "short".into(),
        "C" => "char".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "F" => "float".into(),
        "D" => "double".into(),
        _ => class_to_java(d),
    }
}

fn split_descriptors(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let start = i;
        while i < b.len() && b[i] == b'[' {
            i += 1;
        }
        if i < b.len() && b[i] == b'L' {
            while i < b.len() && b[i] != b';' {
                i += 1;
            }
            if i < b.len() {
                i += 1;
            }
        } else if i < b.len() {
            i += 1;
        }
        if i > start {
            out.push(&s[start..i]);
        }
    }
    out
}

fn proto_java(proto: &str) -> (String, Vec<String>) {
    let (params, ret) = match proto.split_once(')') {
        Some((p, r)) => (p.trim_start_matches('('), r),
        None => ("", "V"),
    };
    let params: Vec<String> = split_descriptors(params)
        .iter()
        .enumerate()
        .map(|(i, p)| format!("{} p{i}", desc_java(p)))
        .collect();
    (desc_java(ret), params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_skeleton_signatures() {
        let m = SmaliMethod { class: "Lcom/example/Main;".into(), name: "run".into(), proto: "(ILjava/lang/String;)V".into(), access: 0x1, registers: 1, ins: 1, outs: 0, code_size: 2, lines: vec![] };
        let out = java_source(&[m], 5).join("\n");
        assert!(out.contains("package com.example;"));
        assert!(out.contains("public void run(int p0, String p1)"));
    }

    #[test]
    fn payload_lengths() {
        assert_eq!(payload_len(&[0x0100, 2, 0, 0]), Some(8));
        assert_eq!(payload_len(&[0x0200, 2]), Some(10));
        assert_eq!(payload_len(&[0x0300, 4, 2, 0]), Some(8));
        assert_eq!(payload_len(&[0x0001]), None);
    }
}

#[cfg(test)]
mod sample_tests {
    /// RT_DEX=/path/to/classes.dex cargo test -- --ignored smali_sample --nocapture
    #[test]
    #[ignore]
    fn smali_sample() {
        let Ok(p) = std::env::var("RT_DEX") else { return };
        let data = std::fs::read(p).expect("read dex");
        let methods = super::methods(&data, 10).expect("parse dex");
        println!("methods={}", methods.len());
        for m in methods.iter().take(4) {
            println!("{}{} -> {} ({} bytes, {} regs)", m.class, m.name, m.proto, m.code_size, m.registers);
            for line in m.lines.iter().take(12) {
                println!("  {line}");
            }
        }
    }
}

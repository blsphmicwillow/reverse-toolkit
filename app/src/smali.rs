//! Native Android DEX method reader and Smali disassembler, built on the pure-Rust `dex` parser
//! and `dalvik` instruction decoder. This is the read side of JADX / Apktool / Androguard / GDA.

use dalvik::decode::{decode_one, Error as DecodeError};
use dalvik::PrettyPrint;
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

/// A JADX-style class/signature view from the DEX metadata with a linear Java expression body
/// for common opcodes. Control flow is rendered as labels and gotos, not structured blocks.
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
                out.push("    static {".into());
                out.extend(java_body(m).into_iter().map(|l| format!("        {l}")));
                out.push("    }".into());
            } else if m.name == "<init>" {
                out.push(format!("    {access}{simple}({}) {{", params.join(", ")));
                out.extend(java_body(m).into_iter().map(|l| format!("        {l}")));
                out.push("    }".into());
            } else {
                out.push(format!("    {access}{ret} {}({}) {{", m.name, params.join(", ")));
                out.extend(java_body(m).into_iter().map(|l| format!("        {l}")));
                out.push("    }".into());
            }
        }
        out.push("}".into());
        out.push(String::new());
    }
    if out.is_empty() {
        out.push("(no methods to render)".into());
    }
    out.push("// Linear expression view: common opcodes are lifted to Java-style statements, branches keep labels, and unsupported opcodes stay as comments. Not a structured JADX decompiler.".into());
    out
}

fn branch_offset(rest: &str) -> Option<i32> {
    if let Some((_, off)) = rest.rsplit_once(' ') {
        if let Ok(v) = off.trim().trim_start_matches('+').parse::<i32>() {
            return Some(v);
        }
    }
    rest.rsplit(',').next().and_then(|x| x.trim().trim_start_matches('+').parse::<i32>().ok())
}

fn java_body(m: &SmaliMethod) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut out = Vec::new();
    let mut regs: BTreeMap<String, String> = BTreeMap::new();
    let mut pending: Option<String> = None;
    let mut first_init = m.name == "<init>";
    let mut targets: BTreeSet<usize> = BTreeSet::new();
    for line in &m.lines {
        let Some((pc_s, text)) = line.split_once(':') else { continue };
        let Ok(pc) = usize::from_str_radix(pc_s.trim(), 16) else { continue };
        let text = text.trim();
        if text.starts_with('#') || text.is_empty() {
            continue;
        }
        let (op, rest) = text.split_once(' ').unwrap_or((text, ""));
        if op.starts_with("if-") || op == "goto" {
            if let Some(off) = branch_offset(rest) {
                targets.insert((pc as i32 + off) as usize);
            }
        }
    }
    let label = |pc: usize| format!("label_{pc:04x}");
    for line in &m.lines {
        let Some((pc_s, text)) = line.split_once(':') else { continue };
        let Ok(pc) = usize::from_str_radix(pc_s.trim(), 16) else { continue };
        let text = text.trim();
        if text.starts_with('#') || text.is_empty() {
            continue;
        }
        if targets.contains(&pc) {
            out.push(format!("{}:", label(pc)));
        }
        let (op, rest) = text.split_once(' ').unwrap_or((text, ""));
        let reg = |r: &str| regs.get(r.trim()).cloned().unwrap_or_else(|| r.trim().to_string());
        let receiver = |r: &str| {
            let e = reg(r);
            if e.chars().all(|c| c.is_ascii_alphanumeric() || "_$.<>".contains(c)) { e } else { r.trim().to_string() }
        };
        let mut statement = String::new();
        match op {
            "const/4" | "const/16" | "const" | "const/high16" | "const-wide/16" | "const-wide/32" | "const-wide" | "const-wide/high16" => {
                if let Some((dst, val)) = rest.split_once(',') {
                    let dst = dst.trim();
                    let v = val.trim();
                    regs.insert(dst.to_string(), v.to_string());
                    statement = format!("{dst} = {v};");
                }
            }
            "const-string" | "const-string/jumbo" => {
                if let Some((dst, val)) = rest.split_once(',') {
                    let dst = dst.trim();
                    let v = val.trim();
                    regs.insert(dst.to_string(), v.to_string());
                    statement = format!("{dst} = {v};");
                }
            }
            "move" | "move/from16" | "move/16" | "move-object" | "move-object/from16" | "move-object/16" | "move-wide" | "move-wide/from16" | "move-wide/16" => {
                if let Some((dst, src)) = rest.split_once(',') {
                    let dst = dst.trim();
                    let e = reg(src);
                    regs.insert(dst.to_string(), e.clone());
                    statement = format!("{dst} = {e};");
                }
            }
            "move-result" | "move-result-wide" | "move-result-object" => {
                if let Some(dst) = rest.split(',').next() {
                    let dst = dst.trim();
                    let e = pending.take().unwrap_or_else(|| format!("result_of_{}", op.replace('-', "_")));
                    if let Some(last) = out.last() {
                        if last.trim() == format!("{e};") {
                            out.pop();
                        }
                    }
                    regs.insert(dst.to_string(), e.clone());
                    statement = format!("{dst} = {e};");
                }
            }
            "new-instance" => {
                if let Some((dst, ty)) = rest.split_once(',') {
                    let dst = dst.trim();
                    let e = format!("new {}()", desc_java(ty.trim()));
                    regs.insert(dst.to_string(), e.clone());
                    statement = format!("{dst} = {e};");
                }
            }
            "new-array" => {
                if let Some((dst, tail)) = rest.split_once(',') {
                    if let Some((size, ty)) = tail.split_once(',') {
                        let dst = dst.trim();
                        let tj = desc_java(ty.trim());
                        let base = tj.strip_suffix("[]").unwrap_or(&tj);
                        let e = format!("new {base}[{}]", reg(size));
                        regs.insert(dst.to_string(), e.clone());
                        statement = format!("{dst} = {e};");
                    }
                }
            }
            "iget" | "iget-wide" | "iget-object" | "iget-boolean" | "iget-byte" | "iget-char" | "iget-short" => {
                if let Some((dst, tail)) = rest.split_once(',') {
                    if let Some((obj, field)) = tail.split_once(',') {
                        let dst = dst.trim();
                        let e = format!("{}.{}", receiver(obj), field_name(field));
                        regs.insert(dst.to_string(), e.clone());
                        statement = format!("{dst} = {e};");
                    }
                }
            }
            "iput" | "iput-wide" | "iput-object" | "iput-boolean" | "iput-byte" | "iput-char" | "iput-short" => {
                if let Some((src, tail)) = rest.split_once(',') {
                    if let Some((obj, field)) = tail.split_once(',') {
                        statement = format!("{}.{} = {};", receiver(obj), field_name(field), reg(src));
                    }
                }
            }
            "sget" | "sget-wide" | "sget-object" | "sget-boolean" | "sget-byte" | "sget-char" | "sget-short" => {
                if let Some((dst, field)) = rest.split_once(',') {
                    let dst = dst.trim();
                    let e = static_field(field);
                    regs.insert(dst.to_string(), e.clone());
                    statement = format!("{dst} = {e};");
                }
            }
            "sput" | "sput-wide" | "sput-object" | "sput-boolean" | "sput-byte" | "sput-char" | "sput-short" => {
                if let Some((src, field)) = rest.split_once(',') {
                    statement = format!("{} = {};", static_field(field), reg(src));
                }
            }
            "invoke-virtual" | "invoke-super" | "invoke-direct" | "invoke-static" | "invoke-interface"
            | "invoke-virtual/range" | "invoke-super/range" | "invoke-direct/range" | "invoke-static/range" | "invoke-interface/range" => {
                if let Some((args, target)) = rest.split_once("},") {
                    let args: Vec<String> = args.trim_start_matches('{').split(',').map(|a| reg(a)).filter(|a| !a.is_empty()).collect();
                    let (cls, name, ret) = method_parts(target.trim());
                    let call = match op {
                        "invoke-static" | "invoke-static/range" => format!("{}.{}({})", cls, name, args.join(", ")),
                        "invoke-super" | "invoke-super/range" => format!("super.{}({})", name, args.iter().skip(1).cloned().collect::<Vec<_>>().join(", ")),
                        _ if name == "<init>" && first_init => {
                            first_init = false;
                            format!("super({})", args.iter().skip(1).cloned().collect::<Vec<_>>().join(", "))
                        }
                        _ if name == "<init>" => format!("new {}({})", cls, args.join(", ")),
                        _ if args.is_empty() => format!("{}.{}()", cls, name),
                        _ => format!("{}.{}({})", args[0], name, args.iter().skip(1).cloned().collect::<Vec<_>>().join(", ")),
                    };
                    if ret != "V" {
                        pending = Some(call.clone());
                    }
                    statement = format!("{call};");
                }
            }
            "add-int" | "sub-int" | "mul-int" | "div-int" | "rem-int" | "and-int" | "or-int" | "xor-int" | "shl-int" | "shr-int" | "ushr-int"
            | "add-long" | "sub-long" | "mul-long" | "and-long" | "or-long" | "xor-long" | "add-int/lit8" | "add-int/lit16" | "sub-int/lit8" | "rsub-int" => {
                if let Some((dst, tail)) = rest.split_once(',') {
                    if let Some((a, b)) = tail.split_once(',') {
                        let sym = if op.contains("add") { "+" } else if op.contains("sub") { "-" } else if op.contains("mul") { "*" } else if op.contains("div") { "/" } else if op.contains("rem") { "%" } else if op.contains("and") { "&" } else if op.contains("or") { "|" } else if op.contains("xor") { "^" } else if op.contains("shl") { "<<" } else if op.contains("ushr") { ">>>" } else if op.contains("shr") { ">>" } else { "+" };
                        let dst = dst.trim();
                        let e = format!("{} {sym} {}", reg(a), reg(b));
                        regs.insert(dst.to_string(), e.clone());
                        statement = format!("{dst} = {e};");
                    }
                }
            }
            "if-eq" | "if-ne" | "if-lt" | "if-ge" | "if-gt" | "if-le" | "if-eqz" | "if-nez" | "if-ltz" | "if-gez" | "if-gtz" | "if-lez" => {
                if let Some((a, tail)) = rest.split_once(',') {
                    let sym = match op.trim_end_matches('z') {
                        "if-eq" => "==", "if-ne" => "!=", "if-lt" => "<", "if-ge" => ">=", "if-gt" => ">", "if-le" => "<=", _ => "==",
                    };
                    if op.ends_with('z') {
                        if let Ok(off) = tail.trim().parse::<i32>() {
                            statement = format!("if ({} {sym} 0) goto {};", reg(a), label((pc as i32 + off) as usize));
                        }
                    } else {
                        let tail = tail.trim();
                        let pieces = tail.rsplit_once(' ').or_else(|| tail.rsplit_once(','));
                        if let Some((b, off)) = pieces {
                            if let Ok(off) = off.trim().trim_start_matches('+').parse::<i32>() {
                                let b = b.trim().trim_end_matches(',');
                                statement = format!("if ({} {sym} {}) goto {};", reg(a), reg(b), label((pc as i32 + off) as usize));
                            }
                        }
                    }
                }
            }
            "goto" => {
                if let Ok(off) = rest.trim().trim_start_matches('+').parse::<i32>() {
                    statement = format!("goto {};", label((pc as i32 + off) as usize));
                }
            }
            "return-void" => statement = "return;".into(),
            "return" | "return-wide" | "return-object" => {
                statement = format!("return {};", rest.split(',').next().map(|r| reg(r)).unwrap_or_default());
            }
            "check-cast" => {
                if let Some((r, ty)) = rest.split_once(',') {
                    statement = format!("{} = ({}) {};", r.trim(), desc_java(ty.trim()), r.trim());
                }
            }
            "instance-of" => {
                if let Some((dst, tail)) = rest.split_once(',') {
                    if let Some((src, ty)) = tail.split_once(',') {
                        statement = format!("{} = {} instanceof {};", dst.trim(), reg(src), desc_java(ty.trim()));
                    }
                }
            }
            "array-length" => {
                if let Some((dst, src)) = rest.split_once(',') {
                    statement = format!("{} = {}.length;", dst.trim(), reg(src));
                }
            }
            "aget" | "aget-wide" | "aget-object" | "aget-boolean" | "aget-byte" | "aget-char" | "aget-short" => {
                if let Some((dst, tail)) = rest.split_once(',') {
                    if let Some((arr, idx)) = tail.split_once(',') {
                        statement = format!("{} = {}[{}];", dst.trim(), receiver(arr), reg(idx));
                    }
                }
            }
            "aput" | "aput-wide" | "aput-object" | "aput-boolean" | "aput-byte" | "aput-char" | "aput-short" => {
                if let Some((src, tail)) = rest.split_once(',') {
                    if let Some((arr, idx)) = tail.split_once(',') {
                        statement = format!("{}[{}] = {};", receiver(arr), reg(idx), reg(src));
                    }
                }
            }
            "throw" => statement = format!("throw {};", reg(rest)),
            "monitor-enter" | "monitor-exit" => statement = format!("// {op} {}", reg(rest)),
            _ => {}
        }
        if statement.is_empty() {
            statement = format!("// {text}");
        }
        out.push(statement);
        if out.len() >= 90 {
            out.push("// ... body truncated".into());
            break;
        }
    }
    if out.is_empty() {
        out.push("// no decodable body".into());
    }
    structure_forward_ifs(out)
}

/// Turn simple forward branches into Java blocks. Supports `if (cond) { ... }` and the
/// `if (cond) goto L1; then; goto L2; L1: else; L2:` if/else form. Everything else stays in
/// the linear label form.
fn structure_forward_ifs(lines: Vec<String>) -> Vec<String> {
    let clean = |body: &[String]| !body.iter().any(|l| l.starts_with("label_") || l.contains(" goto ") || l.starts_with("if ("));
    let at = |line: &str, text: &str| line == text;
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        if let Some(label) = line.strip_suffix(':').filter(|l| l.starts_with("label_")) {
            // while (!cond) { body } from `label: if (cond) goto exit; body; goto label; exit:`
            if let Some(next) = lines.get(i + 1) {
                if let Some((cond, exit)) = next.strip_prefix("if (").and_then(|x| x.split_once(") goto ")) {
                    let exit = exit.trim_end_matches(';');
                    let back = (i + 2..lines.len()).find(|&k| lines[k] == format!("goto {label};"));
                    if let Some(k) = back {
                        let body = &lines[i + 2..k];
                        let refs = lines.iter().filter(|l| l.contains(&format!("goto {label};"))).count();
                        if k > i + 2 && refs == 1 && clean(body) && lines.get(k + 1) == Some(&format!("{exit}:")) {
                            // Prefer `for (init; cond; increment)` when the previous statement initializes
                            // the same register that the last body statement increments.
                            let init: Option<(&str, &str)> = out.last().and_then(|l: &String| l.strip_suffix(';')).and_then(|l: &str| l.split_once(" = "));
                            let inc: Option<(&str, &str)> = body.last().and_then(|l: &String| l.strip_suffix(';')).and_then(|l: &str| l.split_once(" = "));
                            if let (Some((il, _)), Some((sl, _))) = (init, inc) {
                                if il.trim() == sl.trim() && !il.trim().is_empty() {
                                    let init_line = out.pop().unwrap_or_default();
                                    out.push(format!("for ({}; !({cond}); {}) {{", init_line.trim_end_matches(';'), body.last().unwrap().trim_end_matches(';')));
                                    out.extend(body[..body.len() - 1].iter().map(|l| format!("  {l}")));
                                    out.push("}".into());
                                    i = k + 1;
                                    continue;
                                }
                            }
                            out.push(format!("while (!({cond})) {{"));
                            out.extend(body.iter().map(|l| format!("  {l}")));
                            out.push("}".into());
                            i = k + 1;
                            continue;
                        }
                    }
                }
            }
            // do { body } while (cond); from `label: body if (cond) goto label;`
            let branch = (i + 1..lines.len()).find(|&k| lines[k].starts_with("if (") && lines[k].contains(&format!("goto {label};")));
            if let Some(k) = branch {
                let body = &lines[i + 1..k];
                let refs = lines.iter().filter(|l| l.contains(&format!("goto {label};"))).count();
                if k > i + 1 && refs == 1 && clean(body) {
                    if let Some(rest) = lines[k].strip_prefix("if (").and_then(|x| x.split_once(") goto ")) {
                        out.push("do {".into());
                        out.extend(body.iter().map(|l| format!("  {l}")));
                        out.push(format!("}} while ({});", rest.0));
                        i = k + 1;
                        continue;
                    }
                }
            }
        }
        let Some(rest) = line.strip_prefix("if (") else {
            out.push(line.clone());
            i += 1;
            continue;
        };
        let Some((cond, target)) = rest.split_once(") goto ") else {
            out.push(line.clone());
            i += 1;
            continue;
        };
        let target = target.trim_end_matches(';');
        let Some(j) = (i + 1..lines.len()).find(|&j| at(&lines[j], &format!("{target}:"))) else {
            out.push(line.clone());
            i += 1;
            continue;
        };
        if j == i + 1 {
            out.push(line.clone());
            i += 1;
            continue;
        }
        // if/else: then block, goto L2, L1:, else block, L2:
        if let Some(k) = (i + 1..j).find(|&k| lines[k].starts_with("goto ")) {
            let l2 = lines[k].trim_start_matches("goto ").trim_end_matches(';');
            if let Some(l2_end) = (j + 1..lines.len()).find(|&x| at(&lines[x], &format!("{l2}:"))) {
                let then_body = &lines[i + 1..k];
                let else_body = &lines[j + 1..l2_end];
                let target_refs = lines.iter().enumerate().filter(|(idx, l)| *idx != i && l.contains(&format!("goto {target};"))).count();
                if target_refs == 0 && clean(then_body) && clean(else_body) {
                    out.push(format!("if ({cond}) {{"));
                    out.extend(else_body.iter().map(|l| format!("  {l}")));
                    out.push("} else {".into());
                    out.extend(then_body.iter().map(|l| format!("  {l}")));
                    out.push("}".into());
                    i = l2_end;
                    continue;
                }
            }
        }
        let body = &lines[i + 1..j];
        if !clean(body) {
            out.push(line.clone());
            i += 1;
            continue;
        }
        out.push(format!("if (!({cond})) {{"));
        out.extend(body.iter().map(|l| format!("  {l}")));
        out.push("}".into());
        i = j;
    }
    out
}

fn field_name(field: &str) -> String {
    field.split("->").nth(1).and_then(|x| x.split(':').next()).unwrap_or(field.trim()).to_string()
}

fn static_field(field: &str) -> String {
    let field = field.trim();
    match field.split_once("->") {
        Some((cls, rest)) => format!("{}.{}", class_to_java(cls), rest.split(':').next().unwrap_or(rest)),
        None => field.to_string(),
    }
}

fn method_parts(target: &str) -> (String, String, String) {
    let target = target.trim();
    let (cls, rest) = target.split_once("->").unwrap_or(("", target));
    let name = rest.split('(').next().unwrap_or(rest).to_string();
    let ret = rest.rsplit(')').next().unwrap_or("V").to_string();
    (class_to_java(cls), name, ret)
}

/// Method-level cross references from the decoded Smali: top callees and their callers.
pub fn xrefs(methods: &[SmaliMethod], max: usize) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut callees: BTreeMap<String, usize> = BTreeMap::new();
    let mut callers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in methods {
        let caller = format!("{}->{}{}", m.class, m.name, m.proto);
        for line in &m.lines {
            if !line.contains("invoke-") {
                continue;
            }
            let Some((_, target)) = line.split_once("}, ") else { continue };
            let target = target.split_whitespace().next().unwrap_or("").trim();
            if target.is_empty() || target.starts_with('#') {
                continue;
            }
            *callees.entry(target.to_string()).or_default() += 1;
            callers.entry(target.to_string()).or_default().insert(caller.clone());
        }
    }
    let mut rows: Vec<(String, usize, usize)> = callees.into_iter().map(|(k, n)| {
        let c = callers.get(&k).map(|s| s.len()).unwrap_or(0);
        (k, n, c)
    }).collect();
    rows.sort_by_key(|(_, calls, callers)| (std::cmp::Reverse(*calls), std::cmp::Reverse(*callers)));
    let mut out = vec![format!("{:<58} {:>6} {:>8}", "callee", "calls", "callers")];
    for (target, calls, callers) in rows.iter().take(max) {
        out.push(format!("{:<58} {calls:>6} {callers:>8}", target.chars().take(58).collect::<String>()));
    }
    out.push(String::new());
    out.push("Top callee caller detail".into());
    let mut shown = 0usize;
    for (target, _, _) in rows.iter().take(12) {
        if let Some(set) = callers.get(target) {
            if !set.is_empty() {
                out.push(format!("  {target}"));
                for c in set.iter().take(6) {
                    out.push(format!("    <- {c}"));
                }
                shown += 1;
            }
        }
    }
    if shown == 0 {
        out.push("  (no call sites)".into());
    }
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
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t' || b[i] == b',') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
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
        let (ret, params) = proto_java("(Landroid/content/Context;, Landroid/util/AttributeSet;)V");
        assert_eq!(ret, "void");
        assert_eq!(params.len(), 2, "{params:?}");
    }

    #[test]
    fn branch_offsets_without_comma() {
        assert_eq!(branch_offset("v0, v2 +7"), Some(7));
        assert_eq!(branch_offset("v0, +7"), Some(7));
        assert_eq!(branch_offset("v0, -5"), Some(-5));
        assert_eq!(branch_offset("+7"), Some(7));
    }

    #[test]
    fn structures_for() {
        let lines = vec![
            "v0 = 0x0;".into(),
            "label_0000:".into(),
            "if (v0 >= 10) goto label_0008;".into(),
            "v1 = v1 + 1;".into(),
            "v0 = v0 + 1;".into(),
            "goto label_0000;".into(),
            "label_0008:".into(),
            "return;".into(),
        ];
        let out = structure_forward_ifs(lines).join("\n");
        assert!(out.contains("for (v0 = 0x0; !(v0 >= 10); v0 = v0 + 1) {"), "{out}");
        assert!(out.contains("  v1 = v1 + 1;"), "{out}");
        assert!(out.contains("label_0008:"), "{out}");
    }

    #[test]
    fn structures_while() {
        let lines = vec![
            "label_0000:".into(),
            "if (v0 >= 10) goto label_0008;".into(),
            "v0 = v0 + 1;".into(),
            "goto label_0000;".into(),
            "label_0008:".into(),
            "return;".into(),
        ];
        let out = structure_forward_ifs(lines).join("\n");
        assert!(out.contains("while (!(v0 >= 10)) {"), "{out}");
        assert!(out.contains("  v0 = v0 + 1;"), "{out}");
        assert!(out.contains("label_0008:"), "{out}");
    }

    #[test]
    fn structures_do_while() {
        let lines = vec![
            "label_0000:".into(),
            "v0 = v0 + 1;".into(),
            "if (v0 < 10) goto label_0000;".into(),
            "return;".into(),
        ];
        let out = structure_forward_ifs(lines).join("\n");
        assert!(out.contains("do {"), "{out}");
        assert!(out.contains("  v0 = v0 + 1;"), "{out}");
        assert!(out.contains("} while (v0 < 10);"), "{out}");
        assert!(out.contains("return;"), "{out}");
    }

    #[test]
    fn structures_if_else() {
        let lines = vec![
            "if (v0 == 0) goto label_0008;".into(),
            "v1 = 1;".into(),
            "goto label_000a;".into(),
            "label_0008:".into(),
            "v1 = 2;".into(),
            "label_000a:".into(),
            "return;".into(),
        ];
        let out = structure_forward_ifs(lines).join("\n");
        assert!(out.contains("if (v0 == 0) {"), "{out}");
        assert!(out.contains("  v1 = 2;"), "{out}");
        assert!(out.contains("} else {"), "{out}");
        assert!(out.contains("  v1 = 1;"), "{out}");
        assert!(out.contains("label_000a:"), "{out}");
    }

    #[test]
    fn structures_simple_forward_if() {
        let lines = vec![
            "if (v0 == 0) goto label_0004;".into(),
            "v1 = 1;".into(),
            "label_0004:".into(),
            "return;".into(),
        ];
        let out = structure_forward_ifs(lines).join("\n");
        assert!(out.contains("if (!(v0 == 0)) {"), "{out}");
        assert!(out.contains("  v1 = 1;"), "{out}");
        assert!(out.contains("label_0004:"), "{out}");
        let guarded = vec![
            "if (v0 == 0) goto label_0004;".into(),
            "goto label_0009;".into(),
            "label_0004:".into(),
        ];
        assert!(structure_forward_ifs(guarded).iter().any(|l| l.starts_with("if (")));
    }

    #[test]
    fn method_xrefs() {
        let caller = SmaliMethod { class: "Lcom/example/Main;".into(), name: "run".into(), proto: "()V".into(), access: 0, registers: 2, ins: 1, outs: 1, code_size: 4, lines: vec!["0000: invoke-virtual {v0}, Lcom/example/Worker;->work()V".into()] };
        let out = xrefs(&[caller], 10).join("\n");
        assert!(out.contains("Lcom/example/Worker;->work()V"), "{out}");
        assert!(out.contains("<- Lcom/example/Main;->run()V"), "{out}");
    }

    #[test]
    fn java_body_lifts_common_ops() {
        let m = SmaliMethod {
            class: "Lcom/example/Main;".into(),
            name: "check".into(),
            proto: "()Z".into(),
            access: 0x1,
            registers: 3,
            ins: 1,
            outs: 0,
            code_size: 8,
            lines: vec![
                "0000: const/4 v0, 0x1".into(),
                "0001: new-array v0, v0, [I".into(),
                "0003: const v1, 0x2a".into(),
                "0006: aput v1, v0, v1".into(),
                "0008: if-eqz v0, +4".into(),
                "000a: return v0".into(),
                "000c: return-void".into(),
            ],
        };
        let body = java_body(&m).join("\n");
        assert!(body.contains("new int[0x1]"), "{body}");
        assert!(body.contains("v0[0x2a] = 0x2a;"), "{body}");
        assert!(body.contains("label_000c:") && body.contains("if ("), "{body}");
        assert!(body.contains("return;"), "{body}");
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
        println!("\nJAVA");
        for line in super::java_source(&methods, 2) {
            println!("{line}");
        }
    }
}

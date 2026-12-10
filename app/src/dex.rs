//! Native Android DEX reader: header, string table, type table and class definitions with
//! per-class field and method counts. This is the first pass that JADX / Androguard / Apktool
//! / MobSF do before they decompile. Static only, no code is run.

pub struct DexClass {
    pub name: String,
    pub super_name: String,
    pub access: u32,
    pub fields: usize,
    pub methods: usize,
}

pub struct DexInfo {
    pub version: String,
    pub file_size: usize,
    pub strings: usize,
    pub types: usize,
    pub prototypes: usize,
    pub fields: usize,
    pub methods: usize,
    pub classes: Vec<DexClass>,
    pub smali: Vec<crate::smali::SmaliMethod>,
    pub notes: Vec<String>,
}

pub fn is_dex(data: &[u8]) -> bool {
    data.len() > 0x70 && data.starts_with(b"dex\n") && data[7] == 0
}

fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Unsigned LEB128 (the encoding DEX uses for lengths and index deltas).
fn uleb(d: &[u8], mut o: usize) -> Option<(u32, usize)> {
    let mut v = 0u32;
    let mut shift = 0;
    loop {
        let b = *d.get(o)?;
        o += 1;
        v |= ((b & 0x7f) as u32) << shift;
        if b & 0x80 == 0 {
            return Some((v, o));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

/// A string_data_item: uleb128 utf16 length, then NUL terminated MUTF-8 bytes.
fn string_at(data: &[u8], ids_off: usize, idx: usize) -> Option<String> {
    let off = u32le(data, ids_off + idx * 4)? as usize;
    let (_, mut p) = uleb(data, off)?;
    let start = p;
    while *data.get(p)? != 0 {
        p += 1;
    }
    Some(String::from_utf8_lossy(&data[start..p]).into_owned())
}

fn type_name(data: &[u8], sids_off: usize, types_off: usize, idx: usize) -> String {
    u32le(data, types_off + idx * 4)
        .and_then(|sidx| string_at(data, sids_off, sidx as usize))
        .map(|d| java_name(&d))
        .unwrap_or_else(|| format!("type_{idx}"))
}

/// "Lcom/example/Main;" -> "com.example.Main", "[I" stays as a descriptor.
fn java_name(desc: &str) -> String {
    if let Some(inner) = desc.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        if !desc.starts_with('[') {
            return inner.replace('/', ".");
        }
    }
    desc.to_string()
}

fn flags(access: u32) -> String {
    let mut v: Vec<&str> = Vec::new();
    if access & 0x1 != 0 {
        v.push("public");
    }
    if access & 0x10 != 0 {
        v.push("final");
    }
    if access & 0x200 != 0 {
        v.push("interface");
    }
    if access & 0x400 != 0 {
        v.push("abstract");
    }
    if access & 0x2000 != 0 {
        v.push("annotation");
    }
    if access & 0x4000 != 0 {
        v.push("enum");
    }
    if v.is_empty() {
        return "(none)".into();
    }
    v.join("|")
}

/// field and method counts from a class_data_item.
fn member_counts(data: &[u8], off: usize) -> Option<(usize, usize)> {
    let (static_fields, p) = uleb(data, off)?;
    let (instance_fields, p2) = uleb(data, p)?;
    let (direct_methods, p3) = uleb(data, p2)?;
    let (virtual_methods, mut p) = uleb(data, p3)?;
    for _ in 0..(static_fields as usize + instance_fields as usize) {
        let (_, q) = uleb(data, p)?;
        let (_, q2) = uleb(data, q)?;
        p = q2;
    }
    for _ in 0..(direct_methods as usize + virtual_methods as usize) {
        let (_, q) = uleb(data, p)?;
        let (_, q2) = uleb(data, q)?;
        let (_, q3) = uleb(data, q2)?;
        p = q3;
    }
    Some(((static_fields + instance_fields) as usize, (direct_methods + virtual_methods) as usize))
}

pub fn parse(data: &[u8], limit: usize) -> Result<DexInfo, String> {
    if !is_dex(data) {
        return Err("not a DEX file (bad magic or header)".into());
    }
    let version = String::from_utf8_lossy(&data[4..7]).into_owned();
    let h = |o: usize| u32le(data, o).ok_or_else(|| "truncated DEX header".to_string());
    let strings = h(0x38)? as usize;
    let sids_off = h(0x3c)? as usize;
    let types = h(0x40)? as usize;
    let types_off = h(0x44)? as usize;
    let prototypes = h(0x48)? as usize;
    let fields = h(0x50)? as usize;
    let methods = h(0x58)? as usize;
    let class_count = h(0x60)? as usize;
    let class_off = h(0x64)? as usize;

    let mut classes = Vec::new();
    for i in 0..class_count.min(limit) {
        let base = class_off + i * 32;
        let class_idx = u32le(data, base).ok_or("truncated class_defs")? as usize;
        let access = u32le(data, base + 4).unwrap_or(0);
        let super_idx = u32le(data, base + 8).unwrap_or(u32::MAX) as usize;
        let class_data_off = u32le(data, base + 24).unwrap_or(0) as usize;
        let (f, m) = if class_data_off == 0 { (0, 0) } else { member_counts(data, class_data_off).unwrap_or((0, 0)) };
        classes.push(DexClass {
            name: type_name(data, sids_off, types_off, class_idx),
            super_name: if super_idx == u32::MAX as usize { "(none)".into() } else { type_name(data, sids_off, types_off, super_idx) },
            access,
            fields: f,
            methods: m,
        });
    }
    let mut notes = Vec::new();
    if class_count > limit {
        notes.push(format!("{class_count} classes total, showing {limit}"));
    }
    if classes.iter().any(|c| c.methods == 0) {
        notes.push("Classes with 0 methods have no class_data (calls are in the code item)".into());
    }
    let smali = match crate::smali::methods(data, limit.min(2000)) {
        Ok(m) => m,
        Err(e) => {
            notes.push(format!("Smali decode unavailable: {e}"));
            Vec::new()
        }
    };
    Ok(DexInfo {
        version,
        file_size: h(0x20)? as usize,
        strings,
        types,
        prototypes,
        fields,
        methods,
        classes,
        smali,
        notes,
    })
}

pub fn describe(info: &DexInfo, limit: usize) -> Vec<String> {
    let mut out = vec![
        format!("DEX version {}  {} bytes", info.version, info.file_size),
        format!(
            "{} strings, {} types, {} prototypes, {} fields, {} methods, {} classes",
            info.strings,
            info.types,
            info.prototypes,
            info.fields,
            info.methods,
            info.classes.len()
        ),
    ];
    out.extend(info.notes.iter().map(|n| format!("note: {n}")));
    out.push(String::new());
    out.push(format!("{:<52} {:>7} {:>7}  {:<24} extends", "class", "methods", "fields", "flags"));
    for c in info.classes.iter().take(limit) {
        out.push(format!("{:<52} {:>7} {:>7}  {:<24} {}", c.name, c.methods, c.fields, flags(c.access), c.super_name));
    }
    if info.classes.len() > limit {
        out.push(format!("... {} more classes", info.classes.len() - limit));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal DEX: two types, one class with one field and one method.
    fn synth_dex() -> Vec<u8> {
        let strings = ["Lcom/example/Main;", "Ljava/lang/Object;", "name", "run"];
        let mut d = vec![0u8; 0x70];
        d[..8].copy_from_slice(b"dex\n035\0");
        let mut str_offs = Vec::new();
        for s in strings {
            str_offs.push(d.len() as u32);
            d.push(s.len() as u8);
            d.extend_from_slice(s.as_bytes());
            d.push(0);
        }
        let sid_off = d.len() as u32;
        for o in &str_offs {
            d.extend_from_slice(&o.to_le_bytes());
        }
        let tid_off = d.len() as u32;
        d.extend_from_slice(&0u32.to_le_bytes()); // class descriptor
        d.extend_from_slice(&1u32.to_le_bytes()); // superclass descriptor
        let cdef_off = d.len() as u32;
        d.extend_from_slice(&[0u8; 32]); // patched below
        let cdata_off = d.len() as u32;
        d.extend_from_slice(&[0, 1, 1, 0]); // 0 static fields, 1 instance field, 1 direct method, 0 virtual
        d.extend_from_slice(&[0, 0x02]); // field delta 0, private
        d.extend_from_slice(&[0, 0x01, 0x00]); // method delta 0, public, code off 0
        let cd = cdef_off as usize;
        d[cd..cd + 4].copy_from_slice(&0u32.to_le_bytes()); // class_idx
        d[cd + 4..cd + 8].copy_from_slice(&1u32.to_le_bytes()); // access: public
        d[cd + 8..cd + 12].copy_from_slice(&1u32.to_le_bytes()); // superclass_idx
        d[cd + 24..cd + 28].copy_from_slice(&cdata_off.to_le_bytes());
        let file_size = d.len() as u32;
        d[0x20..0x24].copy_from_slice(&file_size.to_le_bytes());
        d[0x24..0x28].copy_from_slice(&0x70u32.to_le_bytes());
        d[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        d[0x38..0x3c].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        d[0x3c..0x40].copy_from_slice(&sid_off.to_le_bytes());
        d[0x40..0x44].copy_from_slice(&2u32.to_le_bytes());
        d[0x44..0x48].copy_from_slice(&tid_off.to_le_bytes());
        d[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes());
        d[0x60..0x64].copy_from_slice(&1u32.to_le_bytes());
        d[0x64..0x68].copy_from_slice(&cdef_off.to_le_bytes());
        d
    }

    #[test]
    fn parses_minimal_dex() {
        let d = synth_dex();
        assert!(is_dex(&d));
        let i = parse(&d, 100).unwrap();
        assert_eq!(i.version, "035");
        assert_eq!(i.strings, 4);
        assert_eq!(i.classes.len(), 1);
        assert_eq!(i.classes[0].name, "com.example.Main");
        assert_eq!(i.classes[0].super_name, "java.lang.Object");
        assert_eq!(i.classes[0].methods, 1);
        assert_eq!(i.classes[0].fields, 1);
        assert!(describe(&i, 10).iter().any(|l| l.contains("com.example.Main")));
    }

    #[test]
    fn rejects_non_dex_and_truncated() {
        assert!(!is_dex(b"PK\x03\x04"));
        assert!(parse(b"not a dex file at all", 10).is_err());
        let mut d = synth_dex();
        d.truncate(0x60);
        assert!(parse(&d, 10).is_err() || parse(&d, 10).unwrap().classes.is_empty());
    }

    #[test]
    fn descriptor_names_are_readable() {
        assert_eq!(java_name("Landroid/app/Activity;"), "android.app.Activity");
        assert_eq!(java_name("[I"), "[I");
    }
}

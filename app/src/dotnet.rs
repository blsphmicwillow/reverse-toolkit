//! Native .NET / CLI reader and CIL disassembler: PE CLI header, ECMA-335 metadata tables,
//! assembly/type/method/field listings, method signatures with resolved type names, and IL
//! bodies with token resolution. This is the read side of ILSpy / dnSpy, in Rust, no runtime.

use goblin::pe::PE;

// ---------------------------------------------------------------------------------------------
// ECMA-335 coded indexes

#[derive(Clone, Copy)]
struct Coded {
    bits: u8,
    tables: &'static [u8],
}

const TYPE_DEF_OR_REF: Coded = Coded { bits: 2, tables: &[0x02, 0x01, 0x1B] };
const HAS_CONSTANT: Coded = Coded { bits: 2, tables: &[0x04, 0x08, 0x17] };
const HAS_CUSTOM_ATTRIBUTE: Coded = Coded {
    bits: 5,
    tables: &[
        0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
        0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
    ],
};
const HAS_FIELD_MARSHAL: Coded = Coded { bits: 1, tables: &[0x04, 0x08] };
const HAS_DECL_SECURITY: Coded = Coded { bits: 2, tables: &[0x02, 0x06, 0x20] };
const MEMBER_REF_PARENT: Coded = Coded { bits: 3, tables: &[0x02, 0x01, 0x1A, 0x06, 0x1B] };
const HAS_SEMANTICS: Coded = Coded { bits: 1, tables: &[0x14, 0x17] };
const METHOD_DEF_OR_REF: Coded = Coded { bits: 1, tables: &[0x06, 0x0A] };
const MEMBER_FORWARDED: Coded = Coded { bits: 1, tables: &[0x04, 0x06] };
const IMPLEMENTATION: Coded = Coded { bits: 2, tables: &[0x26, 0x23, 0x27] };
const CUSTOM_ATTRIBUTE_TYPE: Coded = Coded { bits: 3, tables: &[0xFF, 0xFF, 0x06, 0x0A, 0xFF] };
const RESOLUTION_SCOPE: Coded = Coded { bits: 2, tables: &[0x00, 0x1A, 0x23, 0x01] };
const TYPE_OR_METHOD_DEF: Coded = Coded { bits: 1, tables: &[0x02, 0x06] };

// ---------------------------------------------------------------------------------------------
// Row schemas

#[derive(Clone, Copy)]
enum Col {
    U8,
    U16,
    U32,
    Str,
    Guid,
    Blob,
    Us,
    Table(u8),
    Coded(Coded),
}

use Col::*;

const MODULE_COLS: &[Col] = &[U16, Str, Guid, Guid, Guid];
const TYPEREF_COLS: &[Col] = &[Coded(RESOLUTION_SCOPE), Str, Str];
const TYPEDEF_COLS: &[Col] = &[U32, Str, Str, Coded(TYPE_DEF_OR_REF), Table(0x04), Table(0x06)];
const FIELDPTR_COLS: &[Col] = &[Table(0x04)];
const FIELD_COLS: &[Col] = &[U16, Str, Blob];
const METHODPTR_COLS: &[Col] = &[Table(0x06)];
const METHODDEF_COLS: &[Col] = &[U32, U16, U16, Str, Blob, Table(0x08)];
const PARAMPTR_COLS: &[Col] = &[Table(0x08)];
const PARAM_COLS: &[Col] = &[U16, U16, Str];
const INTERFACEIMPL_COLS: &[Col] = &[Table(0x02), Coded(TYPE_DEF_OR_REF)];
const MEMBERREF_COLS: &[Col] = &[Coded(MEMBER_REF_PARENT), Str, Blob];
const CONSTANT_COLS: &[Col] = &[U8, U8, Coded(HAS_CONSTANT), Blob];
const CUSTOMATTRIBUTE_COLS: &[Col] = &[Coded(HAS_CUSTOM_ATTRIBUTE), Coded(CUSTOM_ATTRIBUTE_TYPE), Blob];
const FIELDMARSHAL_COLS: &[Col] = &[Coded(HAS_FIELD_MARSHAL), Blob];
const DECLSECURITY_COLS: &[Col] = &[U16, Coded(HAS_DECL_SECURITY), Blob];
const CLASSLAYOUT_COLS: &[Col] = &[U16, U32, Table(0x02)];
const FIELDLAYOUT_COLS: &[Col] = &[U32, Table(0x04)];
const STANDALONESIG_COLS: &[Col] = &[Blob];
const EVENTMAP_COLS: &[Col] = &[Table(0x02), Table(0x14)];
const EVENTPTR_COLS: &[Col] = &[Table(0x14)];
const EVENT_COLS: &[Col] = &[U16, Str, Coded(TYPE_DEF_OR_REF)];
const PROPERTYMAP_COLS: &[Col] = &[Table(0x02), Table(0x17)];
const PROPERTYPTR_COLS: &[Col] = &[Table(0x17)];
const PROPERTY_COLS: &[Col] = &[U16, Str, Blob];
const METHODSEMANTICS_COLS: &[Col] = &[U16, Table(0x06), Coded(HAS_SEMANTICS)];
const METHODIMPL_COLS: &[Col] = &[Table(0x02), Coded(METHOD_DEF_OR_REF), Coded(METHOD_DEF_OR_REF)];
const MODULEREF_COLS: &[Col] = &[Str];
const TYPESPEC_COLS: &[Col] = &[Blob];
const IMPLMAP_COLS: &[Col] = &[U16, Coded(MEMBER_FORWARDED), Str, Table(0x1A)];
const FIELDRVA_COLS: &[Col] = &[U32, Table(0x04)];
const ENCLOG_COLS: &[Col] = &[U32, U32];
const ENCMAP_COLS: &[Col] = &[U32];
const ASSEMBLY_COLS: &[Col] = &[U32, U16, U16, U16, U16, U32, Blob, Str, Str];
const ASSEMBLYPROCESSOR_COLS: &[Col] = &[U32];
const ASSEMBLYOS_COLS: &[Col] = &[U32, U32, U32];
const ASSEMBLYREF_COLS: &[Col] = &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob];
const ASSEMBLYREFPROCESSOR_COLS: &[Col] = &[U32, Table(0x23)];
const ASSEMBLYREFOS_COLS: &[Col] = &[U32, U32, U32, Table(0x23)];
const FILE_COLS: &[Col] = &[U32, Str, Blob];
const EXPORTEDTYPE_COLS: &[Col] = &[U32, U32, Str, Str, Coded(IMPLEMENTATION)];
const MANIFESTRESOURCE_COLS: &[Col] = &[U32, U32, Str, Coded(IMPLEMENTATION)];
const NESTEDCLASS_COLS: &[Col] = &[Table(0x02), Table(0x02)];
const GENERICPARAM_COLS: &[Col] = &[U16, U16, Coded(TYPE_OR_METHOD_DEF), Str];
const METHODSPEC_COLS: &[Col] = &[Coded(METHOD_DEF_OR_REF), Blob];
const GENERICPARAMCONSTRAINT_COLS: &[Col] = &[Table(0x2A), Coded(TYPE_DEF_OR_REF)];

fn schema(t: u8) -> &'static [Col] {
    match t {
        0x00 => MODULE_COLS,
        0x01 => TYPEREF_COLS,
        0x02 => TYPEDEF_COLS,
        0x03 => FIELDPTR_COLS,
        0x04 => FIELD_COLS,
        0x05 => METHODPTR_COLS,
        0x06 => METHODDEF_COLS,
        0x07 => PARAMPTR_COLS,
        0x08 => PARAM_COLS,
        0x09 => INTERFACEIMPL_COLS,
        0x0A => MEMBERREF_COLS,
        0x0B => CONSTANT_COLS,
        0x0C => CUSTOMATTRIBUTE_COLS,
        0x0D => FIELDMARSHAL_COLS,
        0x0E => DECLSECURITY_COLS,
        0x0F => CLASSLAYOUT_COLS,
        0x10 => FIELDLAYOUT_COLS,
        0x11 => STANDALONESIG_COLS,
        0x12 => EVENTMAP_COLS,
        0x13 => EVENTPTR_COLS,
        0x14 => EVENT_COLS,
        0x15 => PROPERTYMAP_COLS,
        0x16 => PROPERTYPTR_COLS,
        0x17 => PROPERTY_COLS,
        0x18 => METHODSEMANTICS_COLS,
        0x19 => METHODIMPL_COLS,
        0x1A => MODULEREF_COLS,
        0x1B => TYPESPEC_COLS,
        0x1C => IMPLMAP_COLS,
        0x1D => FIELDRVA_COLS,
        0x1E => ENCLOG_COLS,
        0x1F => ENCMAP_COLS,
        0x20 => ASSEMBLY_COLS,
        0x21 => ASSEMBLYPROCESSOR_COLS,
        0x22 => ASSEMBLYOS_COLS,
        0x23 => ASSEMBLYREF_COLS,
        0x24 => ASSEMBLYREFPROCESSOR_COLS,
        0x25 => ASSEMBLYREFOS_COLS,
        0x26 => FILE_COLS,
        0x27 => EXPORTEDTYPE_COLS,
        0x28 => MANIFESTRESOURCE_COLS,
        0x29 => NESTEDCLASS_COLS,
        0x2A => GENERICPARAM_COLS,
        0x2B => METHODSPEC_COLS,
        0x2C => GENERICPARAMCONSTRAINT_COLS,
        _ => &[],
    }
}

// ---------------------------------------------------------------------------------------------
// Bounds-checked readers

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64le(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

fn read_uint(d: &[u8], o: usize, size: usize) -> Option<u32> {
    match size {
        1 => d.get(o).map(|b| u32::from(*b)),
        2 => u16le(d, o).map(u32::from),
        4 => u32le(d, o),
        _ => None,
    }
}

/// ECMA-335 compressed unsigned integer.
fn compressed(d: &[u8], o: usize) -> Option<(usize, usize)> {
    let b0 = *d.get(o)?;
    if b0 & 0x80 == 0 {
        Some((b0 as usize, 1))
    } else if b0 & 0xC0 == 0x80 {
        let b1 = *d.get(o + 1)?;
        Some(((((b0 & 0x3F) as usize) << 8) | b1 as usize, 2))
    } else if b0 & 0xE0 == 0xC0 {
        let b1 = *d.get(o + 1)?;
        let b2 = *d.get(o + 2)?;
        let b3 = *d.get(o + 3)?;
        Some(((((b0 & 0x1F) as usize) << 24) | ((b1 as usize) << 16) | ((b2 as usize) << 8) | b3 as usize, 4))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------------
// Tables stream

struct Tables<'a> {
    d: &'a [u8],
    rows: [u32; 64],
    offs: [usize; 64],
    heap: u8,
}

fn coded_size(c: Coded, rows: &[u32; 64]) -> usize {
    let mut max = 0u32;
    for &t in c.tables {
        if t != 0xFF {
            max = max.max(rows[t as usize]);
        }
    }
    if max < (1u32 << (16u32.saturating_sub(c.bits as u32))) {
        2
    } else {
        4
    }
}

fn col_size(c: Col, rows: &[u32; 64], heap: u8) -> usize {
    match c {
        U8 => 1,
        U16 => 2,
        U32 => 4,
        Str => {
            if heap & 1 != 0 {
                4
            } else {
                2
            }
        }
        Guid => {
            if heap & 2 != 0 {
                4
            } else {
                2
            }
        }
        Blob => {
            if heap & 4 != 0 {
                4
            } else {
                2
            }
        }
        Us => 4,
        Table(t) => {
            if rows[t as usize] < 0x10000 {
                2
            } else {
                4
            }
        }
        Coded(c) => coded_size(c, rows),
    }
}

fn row_size(t: u8, rows: &[u32; 64], heap: u8) -> usize {
    schema(t).iter().map(|c| col_size(*c, rows, heap)).sum()
}

impl<'a> Tables<'a> {
    fn new(d: &'a [u8]) -> Result<Self, String> {
        if d.len() < 24 {
            return Err("metadata tables stream is too short".into());
        }
        let heap = d[6];
        let valid = u64le(d, 8).ok_or("truncated tables header")?;
        let mut rows = [0u32; 64];
        let mut p = 24usize;
        for (t, slot) in rows.iter_mut().enumerate() {
            if valid & (1u64 << t) != 0 {
                *slot = u32le(d, p).ok_or("truncated row counts")?;
                p += 4;
            }
            if t > 0x2C && valid & (1u64 << t) != 0 {
                return Err(format!("unknown metadata table 0x{t:02x}"));
            }
        }
        let mut offs = [0usize; 64];
        for t in 0..64 {
            offs[t] = p;
            let rs = row_size(t as u8, &rows, heap);
            let bytes = (rows[t] as usize).checked_mul(rs).ok_or("metadata table size overflow")?;
            p = p.checked_add(bytes).ok_or("metadata table offset overflow")?;
        }
        if p > d.len() {
            return Err("metadata tables run past the end of the stream".into());
        }
        Ok(Tables { d, rows, offs, heap })
    }

    fn row_off(&self, t: u8, row: u32) -> Option<usize> {
        if row == 0 || row > self.rows[t as usize] {
            return None;
        }
        let rs = row_size(t, &self.rows, self.heap);
        self.offs[t as usize].checked_add((row as usize - 1).checked_mul(rs)?)
    }

    fn col_off(&self, t: u8, col: usize) -> usize {
        let mut off = 0;
        for (i, c) in schema(t).iter().enumerate() {
            if i == col {
                break;
            }
            off += col_size(*c, &self.rows, self.heap);
        }
        off
    }

    fn uint(&self, t: u8, row: u32, col: usize) -> Option<u32> {
        let schema = schema(t);
        let c = *schema.get(col)?;
        let size = col_size(c, &self.rows, self.heap);
        let off = self.row_off(t, row)?.checked_add(self.col_off(t, col))?;
        read_uint(self.d, off, size)
    }

    fn str(&self, strings: &'a [u8], t: u8, row: u32, col: usize) -> Option<String> {
        let idx = self.uint(t, row, col)? as usize;
        if idx == 0 {
            return Some(String::new());
        }
        let s = strings.get(idx..)?;
        let end = s.iter().position(|b| *b == 0).unwrap_or(s.len());
        Some(String::from_utf8_lossy(&s[..end]).into_owned())
    }

    fn blob(&self, blob: &'a [u8], t: u8, row: u32, col: usize) -> Option<&'a [u8]> {
        let idx = self.uint(t, row, col)? as usize;
        if idx == 0 || idx >= blob.len() {
            return Some(&[]);
        }
        let (len, n) = compressed(blob, idx)?;
        blob.get(idx + n..idx + n + len)
    }


    fn coded(&self, t: u8, row: u32, col: usize) -> Option<(u8, u32)> {
        let c = match schema(t).get(col)? {
            Coded(c) => *c,
            _ => return None,
        };
        let v = self.uint(t, row, col)?;
        let mask = (1u32 << c.bits) - 1;
        Some(((v & mask) as u8, v >> c.bits))
    }
}

// ---------------------------------------------------------------------------------------------
// Metadata root + heaps

struct Meta<'a> {
    tables: Tables<'a>,
    strings: &'a [u8],
    us: &'a [u8],
    blob: &'a [u8],
    version: String,
}

impl<'a> Meta<'a> {
    fn parse(data: &'a [u8], off: usize, size: usize) -> Result<Self, String> {
        let root = data.get(off..off.checked_add(size).ok_or("metadata size overflow")?).ok_or("metadata root is outside the file")?;
        if u32le(root, 0) != Some(0x424A5342) {
            return Err("bad metadata signature (expected BSJB)".into());
        }
        let ver_len = u32le(root, 12).ok_or("truncated metadata version")? as usize;
        let ver = root.get(16..16 + ver_len).ok_or("truncated metadata version string")?;
        let version = String::from_utf8_lossy(ver.split(|b| *b == 0).next().unwrap_or(ver)).into_owned();
        let mut p = 16 + ver_len;
        p = (p + 3) & !3;
        let _flags = u16le(root, p).ok_or("truncated metadata header")?;
        let nstreams = u16le(root, p + 2).ok_or("truncated stream count")?;
        p += 4;
        let mut tables_data: Option<&[u8]> = None;
        let (mut strings, mut us, mut blob) = (&[][..], &[][..], &[][..]);
        for _ in 0..nstreams {
            let soff = u32le(root, p).ok_or("truncated stream header")? as usize;
            let ssize = u32le(root, p + 4).ok_or("truncated stream header")? as usize;
            p += 8;
            let name_start = p;
            while *root.get(p).ok_or("unterminated stream name")? != 0 {
                p += 1;
                if p - name_start > 32 {
                    return Err("stream name too long".into());
                }
            }
            let name = String::from_utf8_lossy(&root[name_start..p]).into_owned();
            p = (p + 1 + 3) & !3;
            let stream = root.get(soff..soff.checked_add(ssize).ok_or("stream size overflow")?).ok_or("stream outside metadata root")?;
            match name.as_str() {
                "#~" | "#-" => tables_data = Some(stream),
                "#Strings" => strings = stream,
                "#US" => us = stream,
                "#Blob" => blob = stream,
                _ => {}
            }
        }
        let tables_data = tables_data.ok_or("no #~ or #- metadata tables stream")?;
        Ok(Meta { tables: Tables::new(tables_data)?, strings, us, blob, version })
    }

    fn type_def_name(&self, row: u32) -> Option<(String, String)> {
        let name = self.tables.str(self.strings, 0x02, row, 1)?;
        let ns = self.tables.str(self.strings, 0x02, row, 2)?;
        Some((ns, name))
    }

    fn type_ref_name(&self, row: u32) -> Option<(String, String)> {
        let name = self.tables.str(self.strings, 0x01, row, 1)?;
        let ns = self.tables.str(self.strings, 0x01, row, 2)?;
        Some((ns, name))
    }

    fn full(ns: &str, name: &str) -> String {
        if ns.is_empty() {
            name.to_string()
        } else {
            format!("{ns}.{name}")
        }
    }

    fn type_def_or_ref(&self, tag: u8, row: u32) -> String {
        match tag {
            0 => self.type_def_name(row).map(|(n, s)| Self::full(&n, &s)).unwrap_or_else(|| format!("TypeDef#{row}")),
            1 => self.type_ref_name(row).map(|(n, s)| Self::full(&n, &s)).unwrap_or_else(|| format!("TypeRef#{row}")),
            2 => format!("TypeSpec#{row}"),
            _ => format!("Type#{tag}:{row}"),
        }
    }

    fn assembly_ref(&self, row: u32) -> String {
        self.tables.str(self.strings, 0x23, row, 6).unwrap_or_else(|| format!("AssemblyRef#{row}"))
    }

    fn user_string(&self, idx: u32) -> Option<String> {
        let idx = idx as usize;
        if idx == 0 || idx >= self.us.len() {
            return None;
        }
        let (len, n) = compressed(self.us, idx)?;
        let bytes = self.us.get(idx + n..idx + n + len)?;
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&units))
    }

    fn member_ref_parent(&self, tag: u8, row: u32) -> String {
        match tag {
            0 => self.type_def_name(row).map(|(n, s)| Self::full(&n, &s)).unwrap_or_else(|| format!("TypeDef#{row}")),
            1 => self.type_ref_name(row).map(|(n, s)| Self::full(&n, &s)).unwrap_or_else(|| format!("TypeRef#{row}")),
            2 => self.tables.str(self.strings, 0x1A, row, 0).unwrap_or_else(|| format!("ModuleRef#{row}")),
            3 => self.tables.str(self.strings, 0x06, row, 3).unwrap_or_else(|| format!("MethodDef#{row}")),
            4 => format!("TypeSpec#{row}"),
            _ => format!("MemberRefParent#{tag}:{row}"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Public model

#[derive(Clone, Debug)]
pub struct Assembly {
    pub name: String,
    pub version: String,
    pub culture: String,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub flags: u16,
    pub signature: String,
}

#[derive(Clone, Debug)]
pub struct Method {
    pub name: String,
    pub rva: u32,
    pub flags: u16,
    pub impl_flags: u16,
    pub display: String,
    pub body: Option<Body>,
}

#[derive(Clone, Debug)]
pub struct Body {
    pub max_stack: u16,
    pub local_var_sig: u32,
    pub code_size: usize,
    pub insns: Vec<Insn>,
}

#[derive(Clone, Debug)]
pub struct Insn {
    pub offset: usize,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Type {
    pub namespace: String,
    pub name: String,
    pub flags: u32,
    pub base: Option<String>,
    pub field_rows: Vec<u32>,
    pub method_rows: Vec<u32>,
}

impl Type {
    pub fn full_name(&self) -> String {
        Meta::full(&self.namespace, &self.name)
    }
}

pub struct Image {
    pub runtime: String,
    pub assembly: Option<Assembly>,
    pub module: String,
    pub entry: Option<String>,
    pub cli_flags: u32,
    pub types: Vec<Type>,
    pub methods: Vec<Method>,
    pub fields: Vec<Field>,
    pub type_refs: Vec<String>,
    pub notes: Vec<String>,
}

pub fn is_dotnet(data: &[u8]) -> bool {
    PE::parse(data)
        .ok()
        .and_then(|pe| pe.header.optional_header.and_then(|h| h.data_directories.get_clr_runtime_header().copied()))
        .is_some()
}

fn rva_to_off(pe: &PE, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let va = u64::from(s.virtual_address);
        let vs = u64::from(s.virtual_size.max(s.size_of_raw_data));
        let r = u64::from(rva);
        if r >= va && r < va.saturating_add(vs) {
            let delta = r - va;
            if delta < u64::from(s.size_of_raw_data) {
                return usize::try_from(u64::from(s.pointer_to_raw_data) + delta).ok();
            }
        }
    }
    None
}

fn err_string(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub fn parse(data: &[u8], max_bodies: usize) -> Result<Image, String> {
    let pe = PE::parse(data).map_err(err_string)?;
    let dd = pe
        .header
        .optional_header
        .and_then(|h| h.data_directories.get_clr_runtime_header().copied())
        .ok_or("no CLI header: this PE is not a .NET assembly")?;
    let cor_off = rva_to_off(&pe, dd.virtual_address).ok_or("CLI header RVA is not backed by file data")?;
    let cor = data.get(cor_off..cor_off + 72).ok_or("truncated CLI header")?;
    let meta_rva = u32le(cor, 8).ok_or("truncated CLI header")?;
    let meta_size = u32le(cor, 12).ok_or("truncated CLI header")? as usize;
    let cli_flags = u32le(cor, 16).unwrap_or(0);
    let entry_token = u32le(cor, 20).unwrap_or(0);
    let meta_off = rva_to_off(&pe, meta_rva).ok_or("metadata RVA is not backed by file data")?;
    let meta = Meta::parse(data, meta_off, meta_size)?;
    let t = &meta.tables;

    let module = t.str(meta.strings, 0x00, 1, 1).unwrap_or_default();

    let assembly = if t.rows[0x20] > 0 {
        let major = t.uint(0x20, 1, 1).unwrap_or(0);
        let minor = t.uint(0x20, 1, 2).unwrap_or(0);
        let build = t.uint(0x20, 1, 3).unwrap_or(0);
        let rev = t.uint(0x20, 1, 4).unwrap_or(0);
        Some(Assembly {
            name: t.str(meta.strings, 0x20, 1, 7).unwrap_or_default(),
            version: format!("{major}.{minor}.{build}.{rev}"),
            culture: t.str(meta.strings, 0x20, 1, 8).unwrap_or_default(),
            flags: t.uint(0x20, 1, 5).unwrap_or(0),
        })
    } else {
        None
    };

    let mut notes = Vec::new();

    // TypeRefs (for the "references" list and token rendering)
    let mut type_refs = Vec::new();
    for r in 1..=t.rows[0x01] {
        if let Some((ns, n)) = meta.type_ref_name(r) {
            type_refs.push(Meta::full(&ns, &n));
        }
        if type_refs.len() >= 4000 {
            notes.push("type reference list capped at 4000".into());
            break;
        }
    }

    // Fields, with a readable primitive signature.
    let mut fields = Vec::with_capacity(t.rows[0x04] as usize);
    for r in 1..=t.rows[0x04] {
        let name = t.str(meta.strings, 0x04, r, 1).unwrap_or_else(|| format!("field_{r}"));
        let sig = t.blob(meta.blob, 0x04, r, 2).unwrap_or(&[]);
        fields.push(Field { name, flags: t.uint(0x04, r, 0).unwrap_or(0) as u16, signature: field_sig(&meta, sig) });
    }

    // Types and their member ranges.
    let mut types = Vec::with_capacity(t.rows[0x02] as usize);
    for r in 1..=t.rows[0x02] {
        let (ns, name) = meta.type_def_name(r).unwrap_or_default();
        let flags = t.uint(0x02, r, 0).unwrap_or(0);
        let base = t.coded(0x02, r, 3).and_then(|(tag, row)| if row == 0 { None } else { Some(meta.type_def_or_ref(tag, row)) });
        let field_list = t.uint(0x02, r, 4).unwrap_or(0);
        let method_list = t.uint(0x02, r, 5).unwrap_or(0);
        types.push(Type { namespace: ns, name, flags, base, field_rows: vec![field_list], method_rows: vec![method_list] });
    }
    // Convert the start indices to row ranges. The lists are ordered and 1-based.
    for i in 0..types.len() {
        let field_start = types[i].field_rows[0];
        let method_start = types[i].method_rows[0];
        let field_end = types.get(i + 1).map(|t| t.field_rows[0]).unwrap_or(t.rows[0x04] + 1);
        let method_end = types.get(i + 1).map(|t| t.method_rows[0]).unwrap_or(t.rows[0x06] + 1);
        let fr = if field_start == 0 || field_start > t.rows[0x04] { Vec::new() } else { (field_start..field_end.min(t.rows[0x04] + 1)).collect() };
        let mr = if method_start == 0 || method_start > t.rows[0x06] { Vec::new() } else { (method_start..method_end.min(t.rows[0x06] + 1)).collect() };
        types[i].field_rows = fr;
        types[i].method_rows = mr;
    }

    // Method metadata, signatures and parameter names.
    let mut methods = Vec::with_capacity(t.rows[0x06] as usize);
    for r in 1..=t.rows[0x06] {
        let name = t.str(meta.strings, 0x06, r, 3).unwrap_or_else(|| format!("method_{r}"));
        let sig = t.blob(meta.blob, 0x06, r, 4).unwrap_or(&[]);
        let param_start = t.uint(0x06, r, 5).unwrap_or(0);
        let param_end = if r < t.rows[0x06] { t.uint(0x06, r + 1, 5).unwrap_or(t.rows[0x08] + 1) } else { t.rows[0x08] + 1 };
        let mut names: Vec<String> = Vec::new();
        if param_start > 0 && param_start <= t.rows[0x08] {
            for p in param_start..param_end.min(t.rows[0x08] + 1) {
                let seq = t.uint(0x08, p, 1).unwrap_or(0) as usize;
                if seq == 0 {
                    continue;
                }
                let pn = t.str(meta.strings, 0x08, p, 2).unwrap_or_default();
                while names.len() < seq {
                    names.push(String::new());
                }
                names[seq - 1] = pn;
            }
        }
        let (ret, ptypes) = method_sig(&meta, sig);
        let params: Vec<String> = ptypes
            .iter()
            .enumerate()
            .map(|(i, ty)| {
                let n = names.get(i).map(String::as_str).unwrap_or("");
                if n.is_empty() {
                    format!("{ty} arg{i}")
                } else {
                    format!("{ty} {n}")
                }
            })
            .collect();
        let display = format!("{ret} {name}({})", params.join(", "));
        methods.push(Method {
            name,
            rva: t.uint(0x06, r, 0).unwrap_or(0),
            flags: t.uint(0x06, r, 2).unwrap_or(0) as u16,
            impl_flags: t.uint(0x06, r, 1).unwrap_or(0) as u16,
            display,
            body: None,
        });
    }

    // Ownership maps, used by the IL token formatter.
    let mut method_owner = vec![None; methods.len() + 1];
    let mut field_owner = vec![None; fields.len() + 1];
    for (ti, ty) in types.iter().enumerate() {
        for &r in &ty.method_rows {
            if let Some(slot) = method_owner.get_mut(r as usize) {
                *slot = Some(ti);
            }
        }
        for &r in &ty.field_rows {
            if let Some(slot) = field_owner.get_mut(r as usize) {
                *slot = Some(ti);
            }
        }
    }

    // IL bodies. Keep a names table separate so the resolver can borrow it while methods are
    // filled in.
    let method_names: Vec<String> = methods.iter().map(|m| m.display.clone()).collect();
    let field_names: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
    let resolver = Resolver { meta: &meta, types: &types, methods: &method_names, fields: &field_names, method_owner: &method_owner, field_owner: &field_owner };
    let sections: Vec<(u32, u32, u32, u32)> = pe
        .sections
        .iter()
        .map(|s| (s.virtual_address, s.virtual_size.max(s.size_of_raw_data), s.pointer_to_raw_data, s.size_of_raw_data))
        .collect();
    let mut parsed = 0usize;
    for m in &mut methods {
        if m.rva == 0 || parsed >= max_bodies {
            continue;
        }
        m.body = parse_body(data, m.rva, &sections, &resolver);
        parsed += 1;
    }
    if t.rows[0x06] as usize > max_bodies {
        notes.push(format!("IL bodies parsed for the first {max_bodies} methods"));
    }

    let entry = match entry_token {
        0 => None,
        tok => Some(resolver.token(tok)),
    };

    Ok(Image {
        runtime: meta.version,
        assembly,
        module,
        entry,
        cli_flags,
        types,
        methods,
        fields,
        type_refs,
        notes,
    })
}

// ---------------------------------------------------------------------------------------------
// Signatures

fn type_name_from_sig(meta: &Meta, tok: usize) -> String {
    let tag = (tok & 3) as u8;
    let row = (tok >> 2) as u32;
    meta.type_def_or_ref(tag, row)
}

fn field_sig(meta: &Meta, sig: &[u8]) -> String {
    if sig.len() < 2 {
        return "?".into();
    }
    let mut s = Sig { d: sig, p: 1, meta };
    let ty = s.ty(0);
    format!("{ty}")
}

fn method_sig(meta: &Meta, sig: &[u8]) -> (String, Vec<String>) {
    if sig.is_empty() {
        return ("?".into(), Vec::new());
    }
    let mut s = Sig { d: sig, p: 1, meta };
    let cc = sig[0];
    if cc & 0x10 != 0 {
        let _ = s.compressed();
    }
    let count = s.compressed().unwrap_or(0).min(64);
    let ret = s.ty(0);
    let params = (0..count).map(|_| s.ty(0)).collect();
    (ret, params)
}

struct Sig<'a, 'b> {
    d: &'a [u8],
    p: usize,
    meta: &'b Meta<'a>,
}

impl<'a, 'b> Sig<'a, 'b> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.d.get(self.p)?;
        self.p += 1;
        Some(b)
    }

    fn compressed(&mut self) -> Option<usize> {
        let (v, n) = compressed(self.d, self.p)?;
        self.p += n;
        Some(v)
    }

    fn token(&mut self) -> Option<usize> {
        self.compressed()
    }

    fn ty(&mut self, depth: usize) -> String {
        if depth > 16 {
            return "...".into();
        }
        let Some(b) = self.byte() else { return "?".into() };
        match b {
            0x01 => "void".into(),
            0x02 => "bool".into(),
            0x03 => "char".into(),
            0x04 => "int8".into(),
            0x05 => "uint8".into(),
            0x06 => "int16".into(),
            0x07 => "uint16".into(),
            0x08 => "int32".into(),
            0x09 => "uint32".into(),
            0x0A => "int64".into(),
            0x0B => "uint64".into(),
            0x0C => "float32".into(),
            0x0D => "float64".into(),
            0x0E => "string".into(),
            0x0F => format!("{}*", self.ty(depth + 1)),
            0x10 => format!("ref {}", self.ty(depth + 1)),
            0x11 | 0x12 => self.token().map(|t| type_name_from_sig(self.meta, t)).unwrap_or_else(|| "?".into()),
            0x13 => self.compressed().map(|n| format!("!{n}")).unwrap_or_else(|| "!?".into()),
            0x14 => {
                let elem = self.ty(depth + 1);
                let rank = self.compressed().unwrap_or(1);
                let _ = self.compressed();
                let _ = self.compressed();
                let _ = self.compressed();
                format!("{elem}[{}]", ",".repeat(rank.saturating_sub(1)))
            }
            0x15 => {
                let _kind = self.byte();
                let name = self.token().map(|t| type_name_from_sig(self.meta, t)).unwrap_or_else(|| "?".into());
                let n = self.compressed().unwrap_or(0).min(32);
                let args: Vec<String> = (0..n).map(|_| self.ty(depth + 1)).collect();
                format!("{name}<{}>", args.join(", "))
            }
            0x16 => "typedref".into(),
            0x18 => "native int".into(),
            0x19 => "native uint".into(),
            0x1B => {
                let _ = self.token();
                "fnptr".into()
            }
            0x1C => "object".into(),
            0x1D => format!("{}[]", self.ty(depth + 1)),
            0x1E => self.compressed().map(|n| format!("!!{n}")).unwrap_or_else(|| "!!?".into()),
            0x1F | 0x20 => {
                let _ = self.token();
                self.ty(depth + 1)
            }
            0x21 => "?".into(),
            0x41 => self.ty(depth + 1),
            0x45 => self.ty(depth + 1),
            _ => format!("type(0x{b:02x})"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// IL disassembly

struct Resolver<'a, 'b> {
    meta: &'b Meta<'a>,
    types: &'b [Type],
    methods: &'b [String],
    fields: &'b [String],
    method_owner: &'b [Option<usize>],
    field_owner: &'b [Option<usize>],
}

impl<'a, 'b> Resolver<'a, 'b> {
    fn method_name(&self, row: u32) -> String {
        let name = self.methods.get(row as usize - 1).cloned().unwrap_or_else(|| format!("method#{row}"));
        match self.method_owner.get(row as usize).copied().flatten() {
            Some(ti) => format!("{}::{name}", self.types.get(ti).map(Type::full_name).unwrap_or_default()),
            None => name,
        }
    }

    fn member_ref(&self, row: u32) -> String {
        let name = self.meta.tables.str(self.meta.strings, 0x0A, row, 1).unwrap_or_else(|| format!("memberref#{row}"));
        match self.meta.tables.coded(0x0A, row, 0) {
            Some((tag, parent)) => format!("{}::{name}", self.meta.member_ref_parent(tag, parent)),
            None => name,
        }
    }

    fn token(&self, tok: u32) -> String {
        let table = (tok >> 24) as u8;
        let row = tok & 0x00FF_FFFF;
        match table {
            0x70 => self.meta.user_string(row).map(|s| format!("{s:?}")).unwrap_or_else(|| format!("str#{row}")),
            0x01 | 0x02 | 0x1B => {
                let tag = match table {
                    0x02 => 0,
                    0x01 => 1,
                    _ => 2,
                };
                self.meta.type_def_or_ref(tag, row)
            }
            0x04 => {
                let name = self.fields.get(row as usize - 1).cloned().unwrap_or_else(|| format!("field#{row}"));
                match self.field_owner.get(row as usize).copied().flatten() {
                    Some(ti) => format!("{}::{name}", self.types.get(ti).map(Type::full_name).unwrap_or_default()),
                    None => name,
                }
            }
            0x06 => self.method_name(row),
            0x0A => self.member_ref(row),
            0x23 => self.meta.assembly_ref(row),
            0x11 => format!("sig#0x{tok:08x}"),
            0x2B => {
                // MethodSpec: a generic instantiation of a MethodDef or MemberRef.
                match self.meta.tables.coded(0x2B, row, 0) {
                    Some((0, m)) => self.method_name(m),
                    Some((1, m)) => self.member_ref(m),
                    _ => format!("methodspec#{row}"),
                }
            }
            _ => format!("0x{tok:08x}"),
        }
    }
}

#[derive(Clone, Copy)]
enum Operand {
    None,
    I1,
    I4,
    I8,
    R4,
    R8,
    Str,
    Method,
    Field,
    Type,
    Tok,
    Sig,
    Var1,
    Var2,
    Br1,
    Br4,
    Switch,
}

fn opcode(b: u8) -> Option<(&'static str, Operand)> {
    use Operand::*;
    Some(match b {
        0x00 => ("nop", None),
        0x01 => ("break", None),
        0x02 => ("ldarg.0", None),
        0x03 => ("ldarg.1", None),
        0x04 => ("ldarg.2", None),
        0x05 => ("ldarg.3", None),
        0x06 => ("ldloc.0", None),
        0x07 => ("ldloc.1", None),
        0x08 => ("ldloc.2", None),
        0x09 => ("ldloc.3", None),
        0x0A => ("stloc.0", None),
        0x0B => ("stloc.1", None),
        0x0C => ("stloc.2", None),
        0x0D => ("stloc.3", None),
        0x0E => ("ldarg.s", Var1),
        0x0F => ("ldarga.s", Var1),
        0x10 => ("starg.s", Var1),
        0x11 => ("ldloc.s", Var1),
        0x12 => ("ldloca.s", Var1),
        0x13 => ("stloc.s", Var1),
        0x14 => ("ldnull", None),
        0x15 => ("ldc.i4.m1", None),
        0x16 => ("ldc.i4.0", None),
        0x17 => ("ldc.i4.1", None),
        0x18 => ("ldc.i4.2", None),
        0x19 => ("ldc.i4.3", None),
        0x1A => ("ldc.i4.4", None),
        0x1B => ("ldc.i4.5", None),
        0x1C => ("ldc.i4.6", None),
        0x1D => ("ldc.i4.7", None),
        0x1E => ("ldc.i4.8", None),
        0x1F => ("ldc.i4.s", I1),
        0x20 => ("ldc.i4", I4),
        0x21 => ("ldc.i8", I8),
        0x22 => ("ldc.r4", R4),
        0x23 => ("ldc.r8", R8),
        0x25 => ("dup", None),
        0x26 => ("pop", None),
        0x27 => ("jmp", Method),
        0x28 => ("call", Method),
        0x29 => ("calli", Sig),
        0x2A => ("ret", None),
        0x2B => ("br.s", Br1),
        0x2C => ("brfalse.s", Br1),
        0x2D => ("brtrue.s", Br1),
        0x2E => ("beq.s", Br1),
        0x2F => ("bge.s", Br1),
        0x30 => ("bgt.s", Br1),
        0x31 => ("ble.s", Br1),
        0x32 => ("blt.s", Br1),
        0x33 => ("bne.un.s", Br1),
        0x34 => ("bge.un.s", Br1),
        0x35 => ("bgt.un.s", Br1),
        0x36 => ("ble.un.s", Br1),
        0x37 => ("blt.un.s", Br1),
        0x38 => ("br", Br4),
        0x39 => ("brfalse", Br4),
        0x3A => ("brtrue", Br4),
        0x3B => ("beq", Br4),
        0x3C => ("bge", Br4),
        0x3D => ("bgt", Br4),
        0x3E => ("ble", Br4),
        0x3F => ("blt", Br4),
        0x40 => ("bne.un", Br4),
        0x41 => ("bge.un", Br4),
        0x42 => ("bgt.un", Br4),
        0x43 => ("ble.un", Br4),
        0x44 => ("blt.un", Br4),
        0x45 => ("switch", Switch),
        0x46 => ("ldind.i1", None),
        0x47 => ("ldind.u1", None),
        0x48 => ("ldind.i2", None),
        0x49 => ("ldind.u2", None),
        0x4A => ("ldind.i4", None),
        0x4B => ("ldind.u4", None),
        0x4C => ("ldind.i8", None),
        0x4D => ("ldind.i", None),
        0x4E => ("ldind.r4", None),
        0x4F => ("ldind.r8", None),
        0x50 => ("ldind.ref", None),
        0x51 => ("stind.ref", None),
        0x52 => ("stind.i1", None),
        0x53 => ("stind.i2", None),
        0x54 => ("stind.i4", None),
        0x55 => ("stind.i8", None),
        0x56 => ("stind.r4", None),
        0x57 => ("stind.r8", None),
        0x58 => ("add", None),
        0x59 => ("sub", None),
        0x5A => ("mul", None),
        0x5B => ("div", None),
        0x5C => ("div.un", None),
        0x5D => ("rem", None),
        0x5E => ("rem.un", None),
        0x5F => ("and", None),
        0x60 => ("or", None),
        0x61 => ("xor", None),
        0x62 => ("shl", None),
        0x63 => ("shr", None),
        0x64 => ("shr.un", None),
        0x65 => ("neg", None),
        0x66 => ("not", None),
        0x67 => ("conv.i1", None),
        0x68 => ("conv.i2", None),
        0x69 => ("conv.i4", None),
        0x6A => ("conv.i8", None),
        0x6B => ("conv.r4", None),
        0x6C => ("conv.r8", None),
        0x6D => ("conv.u4", None),
        0x6E => ("conv.u8", None),
        0x6F => ("callvirt", Method),
        0x70 => ("cpobj", Type),
        0x71 => ("ldobj", Type),
        0x72 => ("ldstr", Str),
        0x73 => ("newobj", Method),
        0x74 => ("castclass", Type),
        0x75 => ("isinst", Type),
        0x76 => ("conv.r.un", None),
        0x79 => ("unbox", Type),
        0x7A => ("throw", None),
        0x7B => ("ldfld", Field),
        0x7C => ("ldflda", Field),
        0x7D => ("stfld", Field),
        0x7E => ("ldsfld", Field),
        0x7F => ("ldsflda", Field),
        0x80 => ("stsfld", Field),
        0x81 => ("stobj", Type),
        0x82 => ("conv.ovf.i1.un", None),
        0x83 => ("conv.ovf.i2.un", None),
        0x84 => ("conv.ovf.i4.un", None),
        0x85 => ("conv.ovf.i8.un", None),
        0x86 => ("conv.ovf.u1.un", None),
        0x87 => ("conv.ovf.u2.un", None),
        0x88 => ("conv.ovf.u4.un", None),
        0x89 => ("conv.ovf.u8.un", None),
        0x8A => ("conv.ovf.i.un", None),
        0x8B => ("conv.ovf.u.un", None),
        0x8C => ("box", Type),
        0x8D => ("newarr", Type),
        0x8E => ("ldlen", None),
        0x8F => ("ldelema", Type),
        0x90 => ("ldelem.i1", None),
        0x91 => ("ldelem.u1", None),
        0x92 => ("ldelem.i2", None),
        0x93 => ("ldelem.u2", None),
        0x94 => ("ldelem.i4", None),
        0x95 => ("ldelem.u4", None),
        0x96 => ("ldelem.i8", None),
        0x97 => ("ldelem.i", None),
        0x98 => ("ldelem.r4", None),
        0x99 => ("ldelem.r8", None),
        0x9A => ("ldelem.ref", None),
        0x9B => ("stelem.i", None),
        0x9C => ("stelem.i1", None),
        0x9D => ("stelem.i2", None),
        0x9E => ("stelem.i4", None),
        0x9F => ("stelem.i8", None),
        0xA0 => ("stelem.r4", None),
        0xA1 => ("stelem.r8", None),
        0xA2 => ("stelem.ref", None),
        0xA3 => ("ldelem", Type),
        0xA4 => ("stelem", Type),
        0xA5 => ("unbox.any", Type),
        0xB3 => ("conv.ovf.i1", None),
        0xB4 => ("conv.ovf.u1", None),
        0xB5 => ("conv.ovf.i2", None),
        0xB6 => ("conv.ovf.u2", None),
        0xB7 => ("conv.ovf.i4", None),
        0xB8 => ("conv.ovf.u4", None),
        0xB9 => ("conv.ovf.i8", None),
        0xBA => ("conv.ovf.u8", None),
        0xC2 => ("refanyval", Type),
        0xC3 => ("ckfinite", None),
        0xC6 => ("mkrefany", Type),
        0xD0 => ("ldtoken", Tok),
        0xD1 => ("conv.u2", None),
        0xD2 => ("conv.u1", None),
        0xD3 => ("conv.i", None),
        0xD4 => ("conv.ovf.i", None),
        0xD5 => ("conv.ovf.u", None),
        0xD6 => ("add.ovf", None),
        0xD7 => ("add.ovf.un", None),
        0xD8 => ("mul.ovf", None),
        0xD9 => ("mul.ovf.un", None),
        0xDA => ("sub.ovf", None),
        0xDB => ("sub.ovf.un", None),
        0xDC => ("endfinally", None),
        0xDD => ("leave", Br4),
        0xDE => ("leave.s", Br1),
        0xDF => ("stind.i", None),
        0xE0 => ("conv.u", None),
        _ => return std::option::Option::None,
    })
}

fn opcode_fe(b: u8) -> Option<(&'static str, Operand)> {
    use Operand::*;
    Some(match b {
        0x00 => ("arglist", None),
        0x01 => ("ceq", None),
        0x02 => ("cgt", None),
        0x03 => ("cgt.un", None),
        0x04 => ("clt", None),
        0x05 => ("clt.un", None),
        0x06 => ("ldftn", Method),
        0x07 => ("ldvirtftn", Method),
        0x09 => ("ldarg", Var2),
        0x0A => ("ldarga", Var2),
        0x0B => ("starg", Var2),
        0x0C => ("ldloc", Var2),
        0x0D => ("ldloca", Var2),
        0x0E => ("stloc", Var2),
        0x0F => ("localloc", None),
        0x11 => ("endfilter", None),
        0x12 => ("unaligned.", I1),
        0x13 => ("volatile.", None),
        0x14 => ("tail.", None),
        0x15 => ("initobj", Type),
        0x16 => ("constrained.", Type),
        0x17 => ("cpblk", None),
        0x18 => ("initblk", None),
        0x19 => ("no.", I1),
        0x1A => ("rethrow", None),
        0x1C => ("sizeof", Type),
        0x1D => ("refanytype", None),
        0x1E => ("readonly.", None),
        _ => return std::option::Option::None,
    })
}

fn parse_body(data: &[u8], rva: u32, sections: &[(u32, u32, u32, u32)], res: &Resolver) -> Option<Body> {
    let off = sections.iter().find_map(|&(va, vs, ptr, size)| {
        if rva >= va && rva - va < vs && rva - va < size {
            Some((ptr + (rva - va)) as usize)
        } else {
            None
        }
    })?;
    let head = *data.get(off)?;
    let (max_stack, local_var_sig, code_off, code_size) = if head & 3 == 2 {
        (8, 0, off + 1, (head >> 2) as usize)
    } else if head & 3 == 3 {
        let flags = u16le(data, off)?;
        let max_stack = u16le(data, off + 2)?;
        let code_size = u32le(data, off + 4)? as usize;
        let local_var_sig = u32le(data, off + 8)?;
        let _ = flags;
        (max_stack, local_var_sig, off + 12, code_size)
    } else {
        return None;
    };
    if code_size == 0 || code_size > 1 << 20 {
        return None;
    }
    let code = data.get(code_off..code_off.checked_add(code_size)?)?;
    Some(Body { max_stack, local_var_sig, code_size, insns: disasm(code, res) })
}

fn disasm(code: &[u8], res: &Resolver) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < code.len() && out.len() < 4000 {
        let start = p;
        let (name, operand) = if code[p] == 0xFE {
            p += 1;
            match code.get(p).and_then(|b| opcode_fe(*b)) {
                Some(x) => {
                    p += 1;
                    x
                }
                None => {
                    out.push(Insn { offset: start, text: format!(".byte 0xfe, 0x{:02x}", code.get(p).copied().unwrap_or(0)) });
                    p += 1;
                    continue;
                }
            }
        } else {
            match opcode(code[p]) {
                Some(x) => {
                    p += 1;
                    x
                }
                None => {
                    out.push(Insn { offset: start, text: format!(".byte 0x{:02x}", code[p]) });
                    p += 1;
                    continue;
                }
            }
        };
        let mut text = name.to_string();
        match operand {
            Operand::None => {}
            Operand::I1 => {
                if let Some(v) = code.get(p) {
                    text.push_str(&format!(" {}", *v as i8));
                    p += 1;
                }
            }
            Operand::I4 => {
                if let Some(b) = code.get(p..p + 4) {
                    text.push_str(&format!(" {}", i32::from_le_bytes([b[0], b[1], b[2], b[3]])));
                    p += 4;
                }
            }
            Operand::I8 => {
                if let Some(b) = code.get(p..p + 8) {
                    text.push_str(&format!(" {}", i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])));
                    p += 8;
                }
            }
            Operand::R4 => {
                if let Some(b) = code.get(p..p + 4) {
                    text.push_str(&format!(" {}", f32::from_le_bytes([b[0], b[1], b[2], b[3]])));
                    p += 4;
                }
            }
            Operand::R8 => {
                if let Some(b) = code.get(p..p + 8) {
                    text.push_str(&format!(" {}", f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])));
                    p += 8;
                }
            }
            Operand::Var1 => {
                if let Some(v) = code.get(p) {
                    text.push_str(&format!(" {v}"));
                    p += 1;
                }
            }
            Operand::Var2 => {
                if let Some(v) = u16le(code, p) {
                    text.push_str(&format!(" {v}"));
                    p += 2;
                }
            }
            Operand::Br1 => {
                if let Some(v) = code.get(p) {
                    p += 1;
                    let target = p as i64 + *v as i8 as i64;
                    text.push_str(&format!(" IL_{target:04X}"));
                }
            }
            Operand::Br4 => {
                if let Some(b) = code.get(p..p + 4) {
                    p += 4;
                    let rel = i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64;
                    let target = p as i64 + rel;
                    text.push_str(&format!(" IL_{target:04X}"));
                }
            }
            Operand::Switch => {
                if let Some(n) = u32le(code, p) {
                    p += 4;
                    let n = n as usize;
                    let base = p as i64 + (n * 4) as i64;
                    let mut targets = Vec::new();
                    for i in 0..n.min(256) {
                        if let Some(b) = code.get(p + i * 4..p + i * 4 + 4) {
                            let rel = i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64;
                            targets.push(format!("IL_{:04X}", base + rel));
                        }
                    }
                    p += (n * 4).min(code.len().saturating_sub(p));
                    text.push_str(&format!(" ({}) {}", n, targets.join(", ")));
                }
            }
            Operand::Str | Operand::Method | Operand::Field | Operand::Type | Operand::Tok | Operand::Sig => {
                if let Some(tok) = u32le(code, p) {
                    p += 4;
                    text.push_str(&format!(" {}", res.token(tok)));
                }
            }
        }
        out.push(Insn { offset: start, text });
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Public formatting helpers

pub fn type_flags(flags: u32) -> String {
    let mut v = Vec::new();
    match flags & 7 {
        1 => v.push("public"),
        2 => v.push("private"),
        3 => v.push("family"),
        4 => v.push("assembly"),
        5 => v.push("family-and-assembly"),
        6 => v.push("family-or-assembly"),
        _ => {}
    }
    if flags & 0x20 != 0 {
        v.push("interface");
    }
    if flags & 0x40 != 0 {
        v.push("abstract");
    }
    if flags & 0x80 != 0 {
        v.push("sealed");
    }
    if flags & 0x100 != 0 {
        v.push("specialname");
    }
    if v.is_empty() {
        "(none)".into()
    } else {
        v.join("|")
    }
}

pub fn describe(img: &Image, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    match &img.assembly {
        Some(a) => out.push(format!("Assembly   {}  {}  culture={}  flags={:#x}", a.name, a.version, if a.culture.is_empty() { "neutral" } else { &a.culture }, a.flags)),
        None => out.push("Assembly   (module, no assembly manifest)".into()),
    }
    out.push(format!("Module     {}", if img.module.is_empty() { "-" } else { &img.module }));
    out.push(format!("Runtime    {}", img.runtime));
    out.push(format!("CLI flags  {:#010x}", img.cli_flags));
    out.push(format!("Entry      {}", img.entry.as_deref().unwrap_or("(none)")));
    out.push(format!("Types      {}", img.types.len()));
    out.push(format!("Methods    {}", img.methods.len()));
    out.push(format!("Fields     {}", img.fields.len()));
    if !img.notes.is_empty() {
        out.push(format!("Notes      {}", img.notes.join("; ")));
    }
    out.push(String::new());
    if max > 0 {
        out.push(format!("{:<58} {:>6} {:>6}  base", "type", "meth", "field"));
        for (i, t) in img.types.iter().take(max).enumerate() {
            let name = format!("[{}] {}", i, t.full_name());
            out.push(format!(
                "{:<58} {:>6} {:>6}  {}",
                name.chars().take(58).collect::<String>(),
                t.method_rows.len(),
                t.field_rows.len(),
                t.base.as_deref().unwrap_or("-")
            ));
        }
        if img.types.len() > max {
            out.push(format!("... {} more types", img.types.len() - max));
        }
    }
    out
}

pub fn il_lines(img: &Image, method: &Method, max: usize) -> Vec<String> {
    let Some(b) = &method.body else {
        return vec![format!("{}: no IL body (abstract, P/Invoke, or outside the parsed limit).", method.name)];
    };
    let mut out = vec![
        format!("// {} @ RVA {:#x}", method.display, method.rva),
        format!("// flags 0x{:04x}  impl 0x{:04x}  max stack {}  locals 0x{:08x}  {} bytes", method.flags, method.impl_flags, b.max_stack, b.local_var_sig, b.code_size),
    ];
    for insn in b.insns.iter().take(max) {
        out.push(format!("IL_{:04X}: {}", insn.offset, insn.text));
    }
    if b.insns.len() > max {
        out.push(format!("... {} more instructions", b.insns.len() - max));
    }
    let _ = img;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_ints() {
        assert_eq!(compressed(&[0x03], 0), Some((3, 1)));
        assert_eq!(compressed(&[0x7f], 0), Some((127, 1)));
        assert_eq!(compressed(&[0x80, 0x80], 0), Some((128, 2)));
        assert_eq!(compressed(&[0xbf, 0xff], 0), Some((0x3fff, 2)));
        assert_eq!(compressed(&[0xc0, 0x00, 0x00, 0x01], 0), Some((1, 4)));
        assert_eq!(compressed(&[0xe0], 0), None);
    }

    #[test]
    fn opcode_sizes_are_known() {
        assert!(matches!(opcode(0x28), Some(("call", Operand::Method))));
        assert!(matches!(opcode(0x72), Some(("ldstr", Operand::Str))));
        assert!(matches!(opcode(0x20), Some(("ldc.i4", Operand::I4))));
        assert!(matches!(opcode(0x2b), Some(("br.s", Operand::Br1))));
        assert!(matches!(opcode(0x45), Some(("switch", Operand::Switch))));
        assert!(matches!(opcode_fe(0x06), Some(("ldftn", Operand::Method))));
        assert!(opcode(0x24).is_none());
    }

    #[test]
    fn non_pe_is_not_dotnet() {
        assert!(!is_dotnet(b""));
        assert!(!is_dotnet(b"not a pe file"));
    }
}

#[cfg(test)]
mod sample_tests {
    /// RT_DOTNET=/path/to/assembly.dll cargo test -- --ignored dotnet_sample --nocapture
    #[test]
    #[ignore]
    fn dotnet_sample() {
        let Ok(p) = std::env::var("RT_DOTNET") else { return };
        let data = std::fs::read(&p).expect("read sample");
        let img = super::parse(&data, 50).expect("parse sample");
        println!("runtime={} module={} types={} methods={} fields={}", img.runtime, img.module, img.types.len(), img.methods.len(), img.fields.len());
        for t in img.types.iter().take(8) {
            println!("type {} : {} methods, {} fields", t.full_name(), t.method_rows.len(), t.field_rows.len());
            if let Some(r) = t.method_rows.first() {
                if let Some(m) = img.methods.get(*r as usize - 1) {
                    println!("  method: {}", m.display);
                    for line in super::il_lines(&img, m, 20) {
                        println!("    {line}");
                    }
                }
            }
        }
    }
}

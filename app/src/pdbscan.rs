//! Native PDB reader: modules, public symbols and RVAs from a Microsoft Program Database.
//! This is the symbol side of Windows debugging, implemented with the pure-Rust `pdb` crate.

use pdb::{FallibleIterator, PDB};
use std::path::Path;

pub fn is_pdb(data: &[u8]) -> bool {
    data.starts_with(b"Microsoft C/C++ MSF")
}

pub fn parse(data: &[u8]) -> Result<Vec<String>, String> {
    let mut pdb = PDB::open(std::io::Cursor::new(data)).map_err(|e| format!("PDB: {e}"))?;
    let info = pdb.debug_information().map_err(|e| format!("DBI: {e}"))?;
    let mut lines = vec![format!("PDB          {} bytes", data.len())];
    let mut modules = info.modules().map_err(|e| format!("modules: {e}"))?;
    let mut module_rows = Vec::new();
    while let Some(m) = modules.next().map_err(|e| format!("module: {e}"))? {
        module_rows.push(format!("  {:<52} {}", m.module_name(), m.object_file_name()));
        if module_rows.len() >= 40 {
            break;
        }
    }
    lines.push(format!("Modules      {}", module_rows.len()));
    lines.extend(module_rows);
    lines.push(String::new());
    let address_map = pdb.address_map().map_err(|e| format!("address map: {e}"))?;
    let symbols = pdb.global_symbols().map_err(|e| format!("publics: {e}"))?;
    let mut iter = symbols.iter();
    let mut rows = Vec::new();
    while let Some(sym) = iter.next().map_err(|e| format!("symbol: {e}"))? {
        let Ok(pdb::SymbolData::Public(public)) = sym.parse() else { continue };
        if let Some(rva) = public.offset.to_rva(&address_map) {
            rows.push(format!("  {:#010x}  {}{}", rva.0, public.name, if public.function { "  [function]" } else { "" }));
            if rows.len() >= 240 {
                break;
            }
        }
    }
    lines.push(format!("Public symbols ({})", rows.len()));
    if rows.is_empty() {
        lines.push("  (no public symbols with RVAs)".into());
    }
    lines.extend(rows);
    lines.push(String::new());
    lines.push("Read-only PDB pass: DBI modules and public symbols with section-relative RVAs. Private symbols, types and source lines are not expanded yet.".into());
    Ok(lines)
}

pub fn scan(path: &Path) -> Result<Vec<String>, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = parse(&data)?;
    out.insert(0, format!("File         {}", path.display()));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fixture_symbols() {
        let data = include_bytes!("testdata/test.pdb");
        assert!(is_pdb(data));
        let lines = parse(data).expect("pdb");
        let text = lines.join("\n");
        assert!(text.contains("Public symbols"), "{text}");
        assert!(text.contains("add") || text.contains("main"), "{text}");
    }

    #[test]
    fn rejects_other_files() {
        assert!(!is_pdb(b"not a pdb"));
    }
}

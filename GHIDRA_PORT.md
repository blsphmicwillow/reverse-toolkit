# Ghidra -> native Rust porting tracker

Goal: reimplement Ghidra's **analysis capabilities** natively in Rust inside this
app, one feature at a time, each complete and tested. Reference: Ghidra 12.2
(38 feature modules, 39 SLEIGH processor architectures).

This is not a line-for-line port of Ghidra's Java/C++ (that is a multi-year effort
and some parts - the native decompiler engine, the Swing GUI, the collaboration
server - are out of scope). It is a working native equivalent of what each feature
does, built incrementally.

Status key: [x] done and tested  ·  [~] partial/approximate  ·  [ ] not started

## Done (native engines)
- [x] Overview / hashes / entropy / sections (`analyze`) - Base program info
- [x] Disassembly, x86/x64 (`analyze`, `functions`) - Disassembler
- [x] Function discovery: symbols + prologue sweep (`functions`) - FunctionID-ish
- [x] Cross-references / callers (`functions::callers`) - xref navigation
- [~] Decompiler, pseudo-C (`functions::pseudo_c`) - Decompiler (approximate)
- [x] Micro-emulator (`emu`) - SystemEmulation (subset)
- [x] Strings, ASCII + UTF-16 (`analyze`) - Base strings
- [x] Detect / checksec / capa / imphash (`detect`) - Recognizers
- [x] Carve + entropy map (`carve`) - BytePatterns / embedded files
- [x] YARA rules (`yara`)
- [x] Secrets scan (`secrets`)
- [x] Indicators / ATT&CK / Sigma-ish (`ioc`)
- [x] Packets / pcap (`pcap`) - FileFormats (pcap)
- [x] Archive / APK / DEX / Office / UEFI triage (`archive`, `dex`, `office`, `uefi`)
- [x] CyberChef transforms (`transforms`)
- [x] Hash cracking (`crack`)
- [x] RSA crypto attacks (`crypto`)
- [x] Exploit kit / pwntools-ish (`exploit`)
- [x] **Symbol demangling: Itanium C++ + Rust legacy (`demangle`)** - GnuDemangler

## Next up (feasible, ordered by value)
1. [ ] Whole-program **call graph** (roots, leaves, most-called, depth) - GraphFunctionCalls / FunctionGraph
2. [ ] **MSVC demangler** (`?name@class@@...`) - MicrosoftDemangler
3. [ ] **Data cross-references** (which code reads a given data address/string) - xref to data
4. [ ] **Function signatures / FID**: hash function bytes, match a small known-library DB - FunctionID
5. [ ] **Relocation + PLT/GOT resolution** so indirect calls name the imported function
6. [ ] **Switch/jump-table recovery** in disassembly
7. [ ] **Struct / data-type layout view** from offsets touched in a function - Data type manager (subset)
8. [ ] **PE/ELF/Mach-O load-config & rich header** parsing - Base importers (deeper)
9. [ ] Multi-arch disassembly: ARM64 / ARM / RISC-V (pure-Rust `yaxpeax-*`) - Processors (subset)
10. [ ] **Binary diff / similarity** (function hashing) - ProgramDiff / BSim (approximate)
11. [ ] GNU **Gnu v3 demangler** edge cases (templates, substitutions coverage)
12. [ ] Swift / Objective-C name demangling - Swift / Objective-C modules

## Approximate (improve over time)
- [~] Decompiler: the pseudo-C is a heuristic, not P-code based. A real port would
  need a P-code IR + the decompiler's dataflow/structuring. Tracked as long-term.

## Out of scope (not a native port)
- Native C++ decompiler binary (Features/Decompiler/decompile) - separate engine
- Swing GUI, Eclipse plugins, SLEIGH editor
- GhidraServer (multi-user collaboration), Version Tracking, BSim DB server
- PyGhidra / Jython scripting host
- Full 39-architecture SLEIGH processor coverage (we add arches selectively)

Each release moves items from "Next up" into "Done". See CHANGELOG via git log.

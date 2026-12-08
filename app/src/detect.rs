//! Native detection: packer/compiler identification (Detect It Easy style), binary hardening
//! (pwntools checksec), capability tagging (capa style) and PE imphash (pefile). All in-process.

use goblin::Object;
use md5::{Digest, Md5};

pub struct Detections {
    pub packers: Vec<String>,    // DIE-style: packer / compiler / installer signatures
    pub checksec: Vec<(String, String)>, // pwntools checksec: property -> value
    pub capabilities: Vec<String>, // capa-style behaviour tags
    pub imphash: Option<String>,   // PE import hash (pefile)
}

/// (label, needle). Matched against the raw bytes; order roughly most-specific first.
const SIGS: &[(&str, &[u8])] = &[
    ("UPX packer", b"UPX!"),
    ("UPX packer", b"UPX0"),
    ("ASPack packer", b".aspack"),
    ("FSG packer", b"FSG!"),
    ("MPRESS packer", b".MPRESS1"),
    ("PECompact packer", b"PEC2"),
    ("Themida/WinLicense protector", b".themida"),
    ("VMProtect protector", b".vmp0"),
    ("Enigma protector", b".enigma1"),
    ("Petite packer", b".petite"),
    ("NSIS installer", b"Nullsoft"),
    ("Inno Setup installer", b"Inno Setup"),
    ("InstallShield installer", b"InstallShield"),
    ("PyInstaller (Python)", b"pyi-"),
    ("PyInstaller (Python)", b"_MEIPASS"),
    ("py2exe (Python)", b"py2exe"),
    ("Nuitka (Python)", b"Nuitka"),
    ("Go runtime", b"Go build ID:"),
    ("Go runtime", b"go1."),
    ("Rust binary", b"rustc/"),
    ("Rust binary", b"cargo/registry"),
    (".NET / Mono assembly", b"BSJB"),
    ("UPX (Electron/asar)", b"<asar>"),
    ("Electron app", b"electron.asar"),
    ("GCC compiler", b"GCC: ("),
    ("Clang/LLVM compiler", b"clang version"),
    ("MSVC runtime", b"Microsoft Visual C++ Runtime"),
    ("MinGW toolchain", b"Mingw-w64 runtime"),
    ("Borland Delphi", b"Borland"),
    ("Visual Basic 6", b"VB5!"),
    ("Nim binary", b"@nim"),
    ("AutoIt script", b"AU3!"),
    ("WASM module", b"\0asm"),
];

fn scan_signatures(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for (label, needle) in SIGS {
        if find(data, needle) {
            let s = label.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
}

/// capa-style behaviour tags from imported symbols and in-binary strings.
const CAPA: &[(&str, &[&str])] = &[
    ("Networking / sockets", &["socket", "connect", "WSAStartup", "InternetOpen", "recv", "send", "getaddrinfo", "curl_easy"]),
    ("HTTP client", &["HttpSendRequest", "WinHttp", "URLDownloadToFile", "http://", "https://", "User-Agent"]),
    ("Process injection", &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtMapViewOfSection", "QueueUserAPC"]),
    ("Dynamic API resolution", &["GetProcAddress", "LoadLibrary", "dlopen", "dlsym", "GetModuleHandle"]),
    ("Registry access (Windows)", &["RegOpenKey", "RegSetValue", "RegQueryValue", "RegCreateKey"]),
    ("Filesystem write", &["CreateFile", "WriteFile", "fopen", "fwrite", "ofstream", "open64"]),
    ("Process / command execution", &["CreateProcess", "ShellExecute", "WinExec", "system", "execve", "popen", "/bin/sh", "cmd.exe"]),
    ("Persistence (autorun)", &["CurrentVersion\\Run", "schtasks", "crontab", "LaunchAgents", "systemd"]),
    ("Cryptography", &["CryptEncrypt", "CryptAcquireContext", "BCryptEncrypt", "AES", "EVP_", "RC4", "ChaCha20"]),
    ("Anti-debugging", &["IsDebuggerPresent", "CheckRemoteDebugger", "NtQueryInformationProcess", "ptrace", "OutputDebugString"]),
    ("Keylogging / input capture", &["GetAsyncKeyState", "SetWindowsHookEx", "GetKeyState", "GetForegroundWindow"]),
    ("Screenshot capture", &["BitBlt", "GetDC", "CreateCompatibleBitmap", "gdi32"]),
    ("Privilege / token access", &["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValue", "setuid", "seteuid"]),
    ("Service control (Windows)", &["OpenSCManager", "CreateService", "StartService", "ControlService"]),
    ("Clipboard access", &["OpenClipboard", "GetClipboardData", "SetClipboardData"]),
    ("Base64 / encoding", &["CryptStringToBinary", "b64decode", "base64", "FromBase64"]),
];

fn capabilities(symbols: &[String], strings: &[String]) -> Vec<String> {
    let mut hay: Vec<String> = symbols.iter().chain(strings).map(|s| s.to_lowercase()).collect();
    hay.sort();
    hay.dedup();
    let blob = hay.join("\n");
    CAPA.iter()
        .filter(|(_, needles)| needles.iter().any(|n| blob.contains(&n.to_lowercase())))
        .map(|(tag, _)| tag.to_string())
        .collect()
}

/// pefile-compatible imphash: md5 of lowercased "dll.func" import names, ordinals as "dll.ord<n>".
fn imphash(pe: &goblin::pe::PE) -> Option<String> {
    if pe.imports.is_empty() {
        return None;
    }
    let parts: Vec<String> = pe
        .imports
        .iter()
        .map(|i| {
            let dll = i.dll.rsplit('.').last().unwrap_or(&i.dll).to_lowercase();
            format!("{dll}.{}", i.name.to_lowercase())
        })
        .collect();
    Some(hex(&Md5::digest(parts.join(",").as_bytes())))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn yn(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

pub fn detect(data: &[u8], symbols: &[String], strings: &[String]) -> Detections {
    let mut d = Detections { packers: scan_signatures(data), checksec: vec![], capabilities: capabilities(symbols, strings), imphash: None };

    match Object::parse(data) {
        Ok(Object::Elf(elf)) => {
            use goblin::elf::dynamic::*;
            use goblin::elf::program_header::*;
            let dynamic = elf.dynamic.as_ref();
            let has = |tag: u64| dynamic.is_some_and(|d| d.dyns.iter().any(|e| e.d_tag == tag));
            let flags1 = dynamic.and_then(|d| d.dyns.iter().find(|e| e.d_tag == DT_FLAGS_1)).map(|e| e.d_val).unwrap_or(0);
            let nx = !elf.program_headers.iter().any(|p| p.p_type == PT_GNU_STACK && p.p_flags & 1 != 0);
            let pie = elf.header.e_type == goblin::elf::header::ET_DYN;
            let relro_seg = elf.program_headers.iter().any(|p| p.p_type == PT_GNU_RELRO);
            let full_relro = relro_seg && (flags1 & DF_1_NOW != 0 || has(DT_BIND_NOW));
            let canary = elf.dynsyms.iter().any(|s| matches!(elf.dynstrtab.get_at(s.st_name), Some("__stack_chk_fail" | "__stack_chk_guard")));
            let fortify = elf.dynsyms.iter().any(|s| elf.dynstrtab.get_at(s.st_name).is_some_and(|n| n.ends_with("_chk")));
            d.checksec = vec![
                ("Arch".into(), format!("{}-bit", if elf.is_64 { 64 } else { 32 })),
                ("RELRO".into(), if full_relro { "Full".into() } else if relro_seg { "Partial".into() } else { "No".into() }),
                ("Stack canary".into(), yn(canary)),
                ("NX (no-exec stack)".into(), yn(nx)),
                ("PIE".into(), yn(pie)),
                ("FORTIFY_SOURCE".into(), yn(fortify)),
                ("Stripped".into(), yn(elf.syms.is_empty())),
            ];
        }
        Ok(Object::PE(pe)) => {
            d.imphash = imphash(&pe);
            if let Some(oh) = pe.header.optional_header {
                let dll = oh.windows_fields.dll_characteristics;
                let aslr = dll & 0x0040 != 0; // DYNAMIC_BASE
                let dep = dll & 0x0100 != 0; // NX_COMPAT
                let seh = dll & 0x0400 == 0; // not NO_SEH
                let cfg = dll & 0x4000 != 0; // GUARD_CF
                let high = dll & 0x0020 != 0; // HIGH_ENTROPY_VA
                let signed = oh.data_directories.get_certificate_table().is_some();
                let canary = pe.imports.iter().any(|i| i.name.contains("__security_cookie") || i.name.contains("_stack_chk"));
                d.checksec = vec![
                    ("Arch".into(), format!("{}-bit", if pe.is_64 { 64 } else { 32 })),
                    ("ASLR (DynamicBase)".into(), yn(aslr)),
                    ("High-entropy ASLR".into(), yn(high)),
                    ("DEP (NXCompat)".into(), yn(dep)),
                    ("SafeSEH".into(), yn(seh)),
                    ("Control Flow Guard".into(), yn(cfg)),
                    ("Stack cookie".into(), yn(canary)),
                    ("Authenticode signed".into(), yn(signed)),
                ];
            }
        }
        Ok(Object::Mach(goblin::mach::Mach::Binary(m))) => {
            let f = m.header.flags;
            let pie = f & goblin::mach::header::MH_PIE != 0;
            let restrict = m.load_commands.iter().any(|lc| matches!(lc.command, goblin::mach::load_command::CommandVariant::Segment64(s) if s.segname.starts_with(b"__RESTRICT")));
            let has_canary = m.imports().unwrap_or_default().iter().any(|i| i.name.contains("stack_chk"));
            let encrypted = m.load_commands.iter().any(|lc| matches!(lc.command, goblin::mach::load_command::CommandVariant::EncryptionInfo32(_) | goblin::mach::load_command::CommandVariant::EncryptionInfo64(_)));
            d.checksec = vec![
                ("Arch".into(), format!("{}-bit", if m.is_64 { 64 } else { 32 })),
                ("PIE".into(), yn(pie)),
                ("Stack canary".into(), yn(has_canary)),
                ("Restrict segment".into(), yn(restrict)),
                ("Encrypted (FairPlay)".into(), yn(encrypted)),
            ];
        }
        _ => {}
    }
    d
}

/// Identify a hash by length/charset (hashid / hash-identifier style). Input is one token.
pub fn identify_hash(s: &str) -> Vec<&'static str> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("$") {
        return match rest.split('$').next().unwrap_or("") {
            "1" => vec!["md5crypt ($1$)"],
            "2a" | "2b" | "2y" => vec!["bcrypt"],
            "5" => vec!["sha256crypt ($5$)"],
            "6" => vec!["sha512crypt ($6$)"],
            "y" => vec!["yescrypt"],
            "argon2id" | "argon2i" | "argon2d" => vec!["Argon2"],
            _ => vec!["crypt(3) scheme"],
        };
    }
    let hexish = !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit());
    if !hexish {
        return if s.len() == 44 && s.ends_with('=') { vec!["SHA-256 (base64)"] } else { vec![] };
    }
    match s.len() {
        32 => vec!["MD5", "NTLM", "MD4", "LM (half)"],
        40 => vec!["SHA-1", "RIPEMD-160"],
        56 => vec!["SHA-224", "SHA3-224"],
        64 => vec!["SHA-256", "SHA3-256", "BLAKE2s"],
        96 => vec!["SHA-384", "SHA3-384"],
        128 => vec!["SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool"],
        16 => vec!["CRC-64 / MySQL<4.1"],
        8 => vec!["CRC-32 / Adler-32"],
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_and_capabilities() {
        let data = b"....UPX!....Go build ID: abc....socket....VirtualAllocEx....";
        let p = scan_signatures(data);
        assert!(p.contains(&"UPX packer".to_string()) && p.contains(&"Go runtime".to_string()));
        let caps = capabilities(&["VirtualAllocEx".into()], &["connect to socket".into()]);
        assert!(caps.iter().any(|c| c.contains("injection")) && caps.iter().any(|c| c.contains("Networking")));
    }

    #[test]
    fn hash_identification() {
        assert!(identify_hash("5f4dcc3b5aa765d61d8327deb882cf99").contains(&"MD5"));
        assert!(identify_hash(&"a".repeat(64)).contains(&"SHA-256"));
        assert!(identify_hash("$2b$12$abcdefghijklmnopqrstuv").contains(&"bcrypt"));
        assert!(identify_hash("$6$salt$hash").contains(&"sha512crypt ($6$)"));
        assert!(identify_hash("not a hash!").is_empty());
    }

    #[test]
    fn checksec_runs_on_self() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let d = detect(&data, &[], &[]);
        assert!(!d.checksec.is_empty());
        assert!(d.checksec.iter().any(|(k, _)| k == "NX (no-exec stack)" || k.contains("DEP") || k == "PIE"));
    }
}

//! Tool catalog: every row names the native engine in this app that covers the tool.
//! No network, no external binaries; the UI turns an Engine into a view.

#[derive(Clone, Copy, PartialEq)]
pub enum Engine {
    Overview,
    Functions,
    Decompile,
    Dotnet,
    Evtx,
    Disassembly,
    Emulate,
    Strings,
    Detect,
    Carve,
    Yara,
    Secrets,
    Indicators,
    Packets,
    Archive,
    Chef,
    Crack,
    Crypto,
    Exploit,
    Recon,
    ThreatIntel,
    PortScan,
}

impl Engine {
    pub fn label(self) -> &'static str {
        match self {
            Engine::Overview => "Overview / hex",
            Engine::Functions => "Functions",
            Engine::Decompile => "Decompiler (pseudo-C)",
            Engine::Dotnet => ".NET IL / metadata",
            Engine::Evtx => "Event logs (EVTX / Sigma-style)",
            Engine::Disassembly => "Disassembly",
            Engine::Emulate => "Micro-emulator",
            Engine::Strings => "Strings",
            Engine::Detect => "Detect / checksec / capa",
            Engine::Carve => "Carve / entropy",
            Engine::Yara => "YARA rules",
            Engine::Secrets => "Secrets scan",
            Engine::Indicators => "Indicators / ATT&CK",
            Engine::Packets => "Packets",
            Engine::Archive => "Archive / mobile triage",
            Engine::Chef => "CyberChef",
            Engine::Crack => "Crack hash",
            Engine::Crypto => "RSA crypto attacks",
            Engine::Exploit => "Exploit kit",
            Engine::Recon => "Recon (live DNS/HTTP)",
            Engine::ThreatIntel => "Threat intel (live feeds)",
            Engine::PortScan => "Port scan (live)",
        }
    }
}

pub struct Tool {
    pub name: String,
    pub url: String,      // gitreverse base URL to start from
    pub desc: String,     // what the tool does
    pub note: String,     // optional caveat (e.g. proprietary)
    pub engine: Option<Engine>, // native engine that covers this tool's job
}

pub struct Category {
    pub name: String,
    pub tools: Vec<Tool>,
}

/// Every catalog tool row maps to a native engine. Only the reference sections
/// (practice environments, link collections, research organisations) keep plain links,
/// because they are not tools.
pub fn engine_for(cat: &str, name: &str) -> Option<Engine> {
    use Engine::*;
    let engine = match name {
        "Ghidra" | "radare2" | "Cutter" | "Rizin" | "x64dbg" | "Binary Ninja API" => Functions,
        "Capstone" => Disassembly,
        "RetDec" => Decompile,
        "ILSpy" => Dotnet,
        "Frida" | "angr" | "Unicorn" | "Qiling Framework" | "Speakeasy" | "Triton" | "Z3" | "KLEE" => Emulate,
        "Keystone" | "Metasploit" | "PwnTools" | "PEDA" | "Pwndbg" | "GEF" => Exploit,
        "AFL++" | "LibAFL" | "Honggfuzz" | "OSS-Fuzz" | "Fuzzilli" | "Boofuzz" | "Syzkaller" => Exploit,
        "ImHex" | "PEfile" | "LIEF" => Overview,
        "Detect It Easy" => Detect,
        "Capa" | "Sigma" | "MITRE ATT&CK" => Detect,
        "Binwalk" | "UEFITool" | "CHIPSEC" | "FirmAE" | "Firmadyne" => Carve,
        "YARA" | "YARA-X" => Yara,
        "CyberChef" | "Ciphey" => Chef,
        "RsaCtfTool" | "SageMath" => Crypto,
        "Hashcat" | "John the Ripper" | "OpenSSL" | "libsodium" => Crack,
        "JADX" | "Apktool" | "MobSF" | "Androguard" | "GDA" | "Objection" | "Oletools" => Archive,
        "Mobile Verification Toolkit" | "libimobiledevice" | "OWASP MASTG" => Archive,
        "FLOSS" => Strings,
        "Gitleaks" | "Trivy" | "Grype" | "Syft" | "Checkov" | "Prowler" | "ScoutSuite" | "Kubescape" | "Kube-bench" => Secrets,
        "MISP" | "OpenCTI" => ThreatIntel,
        "Nmap" | "RustScan" => PortScan,
        "Chainsaw" | "Hayabusa" => Evtx,
        "Wazuh" | "Osquery" | "Falco" | "CrowdSec" | "ClamAV" => Indicators,
        _ => match cat {
            "Reverse engineering" => Functions,
            "Pentest frameworks" => Exploit,
            "Malware analysis" => Detect,
            "Network analysis" => Packets,
            "OSINT and recon" => Recon,
            "Forensics and IR" => Indicators,
            "Crypto and passwords" => Crack,
            "Hardware, firmware, IoT" => Carve,
            "Mobile" => Archive,
            "Fuzzing and vuln research" => Exploit,
            "Blue team and threat intel" => Indicators,
            "Cloud and containers" => Secrets,
            _ => return None,
        },
    };
    Some(engine)
}

pub fn parse_catalog(text: &str) -> Vec<Category> {
    let mut cats: Vec<Category> = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("## ") {
            cats.push(Category { name: name.into(), tools: Vec::new() });
        } else if !line.is_empty() && !line.starts_with('#') {
            let mut parts = line.splitn(4, '|').map(str::trim);
            let (name, url) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let desc = parts.next().unwrap_or("");
            let note = parts.next().unwrap_or("");
            let cat = cats.last_mut().expect("catalog entry before first category");
            let engine = engine_for(&cat.name, name);
            cat.tools.push(Tool { name: name.into(), url: url.into(), desc: desc.into(), note: note.into(), engine });
        }
    }
    cats
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Vec<Category> {
        parse_catalog(include_str!("../catalog.txt"))
    }

    #[test]
    fn catalog_is_complete() {
        let cats = catalog();
        assert_eq!(cats.len(), 15);
        let all: Vec<&Tool> = cats.iter().flat_map(|c| &c.tools).collect();
        assert_eq!(all.len(), 148);
        for t in &all {
            assert!(!t.name.is_empty());
            assert!(t.url.starts_with("https://"), "{}", t.url);
            assert!(!t.desc.is_empty(), "{} has no description", t.name);
        }
    }

    #[test]
    fn every_tool_row_has_a_native_engine() {
        let cats = catalog();
        for cat in &cats {
            if matches!(cat.name.as_str(), "Practice environments" | "Tool collections" | "Research orgs") {
                continue;
            }
            for t in &cat.tools {
                assert!(t.engine.is_some(), "{} in {} has no native engine", t.name, cat.name);
            }
        }
        let all: Vec<&Tool> = cats.iter().flat_map(|c| &c.tools).collect();
        let native = all.iter().filter(|t| t.engine.is_some()).count();
        assert_eq!(native, 116, "native rows");
    }

    #[test]
    fn all_engines_are_reachable_from_the_catalog() {
        let cats = catalog();
        let all: Vec<&Tool> = cats.iter().flat_map(|c| &c.tools).collect();
        for e in [
            Engine::Overview,
            Engine::Functions,
            Engine::Decompile,
            Engine::Dotnet,
            Engine::Evtx,
            Engine::Disassembly,
            Engine::Emulate,
            Engine::Strings,
            Engine::Detect,
            Engine::Carve,
            Engine::Yara,
            Engine::Secrets,
            Engine::Indicators,
            Engine::Packets,
            Engine::Archive,
            Engine::Chef,
            Engine::Crack,
            Engine::Crypto,
            Engine::Exploit,
            Engine::Recon,
            Engine::ThreatIntel,
            Engine::PortScan,
        ] {
            assert!(all.iter().any(|t| t.engine == Some(e)), "no catalog row maps to {}", e.label());
        }
    }
}

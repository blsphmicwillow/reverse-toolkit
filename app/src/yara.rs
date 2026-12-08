//! Native YARA-lite: match built-in rules (text and hex-byte patterns) against a file.
//! Not full YARA syntax; it is the common "any of these strings" rule shape.

pub struct Rule {
    pub name: &'static str,
    pub meta: &'static str,
    pub any: &'static [Pattern],
    pub min_hits: usize, // rule fires when at least this many distinct patterns match
}

pub enum Pattern {
    Text(&'static str),
    Hex(&'static [u8]),
}

pub struct Match {
    pub rule: &'static str,
    pub meta: &'static str,
    pub strings: Vec<(String, usize)>, // (what matched, first offset)
}

const fn t(s: &'static str) -> Pattern {
    Pattern::Text(s)
}
const fn h(b: &'static [u8]) -> Pattern {
    Pattern::Hex(b)
}

pub const RULES: &[Rule] = &[
    Rule {
        name: "suspicious_windows_api",
        meta: "process-injection / self-modifying API combo",
        any: &[t("VirtualAlloc"), t("WriteProcessMemory"), t("CreateRemoteThread"), t("SetThreadContext"), t("NtUnmapViewOfSection")],
        min_hits: 2,
    },
    Rule {
        name: "embedded_pe",
        meta: "an MZ/PE header inside the file (dropper?)",
        any: &[h(b"MZ\x90\x00"), t("This program cannot be run in DOS mode")],
        min_hits: 1,
    },
    Rule {
        name: "shellcode_prologue",
        meta: "common x86 GetPC / API-hashing stub bytes",
        any: &[h(b"\xfc\xe8"), h(b"\x64\xa1\x30"), h(b"\x65\x48\x8b\x04\x25"), h(b"\xe8\x00\x00\x00\x00\x58")],
        min_hits: 1,
    },
    Rule {
        name: "base64_powershell",
        meta: "encoded PowerShell command",
        any: &[t("powershell"), t("-enc"), t("-EncodedCommand"), t("FromBase64String"), t("IEX")],
        min_hits: 2,
    },
    Rule {
        name: "url_or_c2",
        meta: "network indicators / possible C2",
        any: &[t("http://"), t("https://"), t("User-Agent:"), t("POST /"), t(".onion")],
        min_hits: 1,
    },
    Rule {
        name: "ransomware_notes",
        meta: "typical ransom-note / crypto wording",
        any: &[t("your files have been encrypted"), t("bitcoin"), t("decrypt"), t(".onion"), t("ransom")],
        min_hits: 2,
    },
    Rule {
        name: "credential_access",
        meta: "credential-store access strings",
        any: &[t("mimikatz"), t("sekurlsa"), t("lsass"), t("SAM\\SAM"), t("/etc/shadow"), t("Login Data")],
        min_hits: 1,
    },
    Rule {
        name: "upx_packed",
        meta: "UPX packer signature",
        any: &[t("UPX!"), t("UPX0"), t("UPX1")],
        min_hits: 2,
    },
    Rule {
        name: "anti_analysis",
        meta: "sandbox / debugger evasion strings",
        any: &[t("IsDebuggerPresent"), t("VBOX"), t("VMware"), t("vboxservice"), t("Sandboxie"), t("wine_get_unix")],
        min_hits: 1,
    },
    Rule {
        name: "sql_injection_strings",
        meta: "SQL-injection / webshell markers",
        any: &[t("UNION SELECT"), t("' OR '1'='1"), t("eval($_POST"), t("c99shell"), t("system($_GET")],
        min_hits: 1,
    },
    Rule {
        name: "private_key_material",
        meta: "embedded private key",
        any: &[t("-----BEGIN RSA PRIVATE KEY"), t("-----BEGIN PRIVATE KEY"), t("-----BEGIN OPENSSH PRIVATE KEY"), t("PuTTY-User-Key")],
        min_hits: 1,
    },
];

fn find_all(hay: &[u8], needle: &[u8]) -> Option<usize> {
    (needle.len() <= hay.len()).then(|| hay.windows(needle.len()).position(|w| w == needle)).flatten()
}

pub fn scan(data: &[u8], rules: &[Rule]) -> Vec<Match> {
    let mut matches = Vec::new();
    for rule in rules {
        let mut hits = Vec::new();
        for pat in rule.any {
            let (label, off) = match pat {
                Pattern::Text(s) => (format!("\"{s}\""), find_all(data, s.as_bytes())),
                Pattern::Hex(b) => (format!("hex {}", b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")), find_all(data, b)),
            };
            if let Some(off) = off {
                hits.push((label, off));
            }
        }
        if hits.len() >= rule.min_hits {
            matches.push(Match { rule: rule.name, meta: rule.meta, strings: hits });
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fires_on_injection_combo() {
        let data = b"....VirtualAlloc....WriteProcessMemory....http://evil.test/c2....";
        let m = scan(data, RULES);
        assert!(m.iter().any(|x| x.rule == "suspicious_windows_api"));
        assert!(m.iter().any(|x| x.rule == "url_or_c2"));
    }

    #[test]
    fn respects_min_hits() {
        // single VirtualAlloc should not fire the 2-of rule
        let m = scan(b"just VirtualAlloc here", RULES);
        assert!(!m.iter().any(|x| x.rule == "suspicious_windows_api"));
    }

    #[test]
    fn matches_hex_pattern() {
        let m = scan(b"\xfc\xe8\x82\x00\x00\x00 shellcode", RULES);
        assert!(m.iter().any(|x| x.rule == "shellcode_prologue"));
    }
}

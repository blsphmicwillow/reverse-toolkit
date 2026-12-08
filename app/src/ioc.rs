//! Native indicator extraction: the job of the OSINT and threat-intel tools in the catalog
//! (SpiderFoot, theHarvester, Sherlock, Amass, Subfinder, MISP, OpenCTI) done offline on the
//! bytes you already have. Also tags MITRE ATT&CK techniques (ATT&CK / Sigma / Chainsaw style)
//! and scans a raw memory image for page-aligned modules (Volatility / MemProcFS style).

pub struct Indicators {
    pub domains: Vec<String>,
    pub emails: Vec<String>,
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub cves: Vec<String>,
    pub handles: Vec<String>,
    pub modules: Vec<String>,              // embedded PE/ELF images found in the data
    pub techniques: Vec<(String, String)>, // MITRE ATT&CK id -> technique name
}

/// (needle in symbols/strings, ATT&CK id, technique name)
const ATTACK: &[(&str, &str, &str)] = &[
    ("VirtualAllocEx", "T1055", "Process Injection"),
    ("WriteProcessMemory", "T1055", "Process Injection"),
    ("CreateRemoteThread", "T1055", "Process Injection"),
    ("QueueUserAPC", "T1055.004", "Asynchronous Procedure Call"),
    ("NtMapViewOfSection", "T1055.008", "Ptrace System Calls / section mapping"),
    ("SetWindowsHookEx", "T1056.001", "Keylogging"),
    ("GetAsyncKeyState", "T1056.001", "Keylogging"),
    ("IsDebuggerPresent", "T1622", "Debugger Evasion"),
    ("CheckRemoteDebugger", "T1622", "Debugger Evasion"),
    ("ptrace", "T1622", "Debugger Evasion"),
    ("CurrentVersion\\Run", "T1547.001", "Registry Run Keys / Startup Folder"),
    ("schtasks", "T1053.005", "Scheduled Task"),
    ("crontab", "T1053.003", "Cron"),
    ("LaunchAgents", "T1543.001", "Launch Agent"),
    ("systemd", "T1543.002", "Systemd Service"),
    ("CreateService", "T1543.003", "Windows Service"),
    ("OpenProcessToken", "T1134", "Access Token Manipulation"),
    ("AdjustTokenPrivileges", "T1134", "Access Token Manipulation"),
    ("lsass", "T1003.001", "LSASS Memory"),
    ("/etc/shadow", "T1003.008", "/etc/passwd and /etc/shadow"),
    ("URLDownloadToFile", "T1105", "Ingress Tool Transfer"),
    ("HttpSendRequest", "T1071.001", "Web Protocols"),
    ("WSAStartup", "T1071", "Application Layer Protocol"),
    ("CryptEncrypt", "T1486", "Data Encrypted for Impact"),
    ("FromBase64", "T1027", "Obfuscated Files or Information"),
    ("VBox", "T1497.001", "System Checks"),
    ("vmware", "T1497.001", "System Checks"),
    ("GetDC", "T1113", "Screen Capture"),
];

const BAD_LAST: &[&str] = &[
    "exe", "dll", "sys", "so", "dylib", "bin", "dat", "png", "jpg", "jpeg", "gif", "css", "html", "htm", "js", "txt", "xml", "json",
    "rs", "py", "c", "h", "cpp", "md", "log", "ini", "cfg", "yml", "yaml", "local", "arpa",
];

fn is_domain(s: &str) -> bool {
    if s.len() < 4 || s.len() > 253 || !s.contains('.') || s.starts_with('.') || s.ends_with('.') {
        return false;
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        return false;
    }
    if s.split('.').all(|p| p.chars().all(|c| c.is_ascii_digit())) {
        return false; // dotted quad, not a domain
    }
    let last = s.rsplit('.').next().unwrap_or("");
    (2..=24).contains(&last.len()) && last.chars().all(|c| c.is_ascii_alphabetic()) && !BAD_LAST.contains(&last.to_ascii_lowercase().as_str())
}

fn is_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

fn is_email(s: &str) -> bool {
    match s.split_once('@') {
        Some((local, domain)) => !local.is_empty() && local.len() <= 64 && is_domain(domain),
        None => false,
    }
}

fn is_cve(s: &str) -> bool {
    match s.strip_prefix("CVE-") {
        Some(rest) => {
            let mut it = rest.split('-');
            let (Some(year), Some(num)) = (it.next(), it.next()) else { return false };
            year.len() == 4 && year.chars().all(|c| c.is_ascii_digit()) && (4..=7).contains(&num.len()) && num.chars().all(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

fn tokens(s: &str) -> Vec<&str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '@' || c == '/')).filter(|t| !t.is_empty()).collect()
}

fn urls(s: &str, out: &mut Vec<String>) {
    for scheme in ["https://", "http://", "ftp://"] {
        let mut rest = s;
        while let Some(i) = rest.find(scheme) {
            let tail = &rest[i..];
            let end = tail.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ',' )).unwrap_or(tail.len());
            let url = &tail[..end.min(300)];
            if url.len() > scheme.len() && !out.iter().any(|u| u == url) {
                out.push(url.to_string());
            }
            rest = &rest[i + end..];
            if rest.is_empty() {
                break;
            }
        }
    }
}

fn module_name(window: &[u8]) -> String {
    for marker in [".dll", ".exe", ".sys", ".so", ".dylib"] {
        let m = marker.as_bytes();
        let mut i = 0;
        while i + m.len() <= window.len() {
            if &window[i..i + m.len()] == m {
                let end = i + m.len();
                let mut start = i;
                while start > 0 && (0x20..0x7f).contains(&window[start - 1]) && window[start - 1] != b'\\' && window[start - 1] != b'/' {
                    start -= 1;
                }
                let s = String::from_utf8_lossy(&window[start..end]).into_owned();
                if s.len() > 3 {
                    return s;
                }
            }
            i += 1;
        }
    }
    "(name not in window)".into()
}

/// Scan for page-aligned PE / ELF images inside a raw memory dump.
fn scan_modules(data: &[u8], limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 0x40 < data.len() && out.len() < limit {
        if data[off..].starts_with(b"MZ") {
            let lfanew = u32::from_le_bytes([data[off + 0x3c], data[off + 0x3d], data[off + 0x3e], data[off + 0x3f]]) as usize;
            if let Some(sig) = data.get(off + lfanew..off + lfanew + 4) {
                if sig == b"PE\0\0" {
                    let win = &data[off..(off + 0x2000).min(data.len())];
                    out.push(format!("{off:#010x}  PE module   {}", module_name(win)));
                }
            }
        } else if data[off..].starts_with(b"\x7fELF") {
            let win = &data[off..(off + 0x2000).min(data.len())];
            out.push(format!("{off:#010x}  ELF module  {}", module_name(win)));
        }
        off += 0x1000;
    }
    out
}

fn push_unique(v: &mut Vec<String>, s: &str, limit: usize) {
    if v.len() < limit && !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

pub fn techniques(symbols: &[String], strings: &[String]) -> Vec<(String, String)> {
    let mut hay: String = strings.join("\n").to_lowercase();
    hay.push('\n');
    hay.push_str(&symbols.join("\n").to_lowercase());
    let mut out: Vec<(String, String)> = Vec::new();
    for (needle, id, name) in ATTACK {
        if hay.contains(&needle.to_lowercase()) && !out.iter().any(|(i, _)| i == id) {
            out.push(((*id).to_string(), (*name).to_string()));
        }
    }
    out
}

pub fn scan(data: &[u8], symbols: &[String], strings: &[String], limit: usize) -> Indicators {
    let mut out = Indicators {
        domains: vec![],
        emails: vec![],
        urls: vec![],
        ips: vec![],
        cves: vec![],
        handles: vec![],
        modules: scan_modules(data, limit.min(64)),
        techniques: techniques(symbols, strings),
    };
    for s in strings {
        urls(s, &mut out.urls);
        for t in tokens(s) {
            if is_email(t) {
                push_unique(&mut out.emails, t, limit);
                if let Some((_, d)) = t.split_once('@') {
                    push_unique(&mut out.domains, d, limit);
                }
            } else if is_cve(t) {
                push_unique(&mut out.cves, t, limit);
            } else if is_ip(t) {
                push_unique(&mut out.ips, t, limit);
            } else if is_domain(t) {
                push_unique(&mut out.domains, t, limit);
            } else if t.len() > 2 && t.starts_with('@') && !t[1..].contains('.') {
                push_unique(&mut out.handles, t, limit);
            }
        }
        if out.domains.len() >= limit && out.emails.len() >= limit && out.ips.len() >= limit {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_indicators() {
        let blob = "beacon https://evil.example.com/a?b=1 mail bob@corp.example.org c2 203.0.113.9 bug CVE-2021-44228 handle @operator";
        let s = crate::analyze::strings(blob.as_bytes(), 4);
        let r = scan(blob.as_bytes(), &[], &s, 100);
        assert!(r.urls.iter().any(|u| u == "https://evil.example.com/a?b=1"), "{:?}", r.urls);
        assert!(r.emails.iter().any(|e| e == "bob@corp.example.org"), "{:?}", r.emails);
        assert!(r.domains.iter().any(|d| d == "corp.example.org"));
        assert!(r.ips.iter().any(|i| i == "203.0.113.9"));
        assert!(r.cves.iter().any(|c| c == "CVE-2021-44228"));
        assert!(r.handles.iter().any(|h| h == "@operator"));
    }

    #[test]
    fn rejects_noise() {
        assert!(!is_domain("kernel32.dll"));
        assert!(!is_domain("1.2.3.4"));
        assert!(!is_email("a@b"));
        assert!(!is_cve("CVE-21-1"));
        assert!(is_ip("255.255.255.255"));
        assert!(!is_ip("999.1.1.1"));
    }

    #[test]
    fn finds_page_aligned_pe_images() {
        let mut data = vec![0u8; 0x2000];
        data[0x1000] = b'M';
        data[0x1001] = b'Z';
        data[0x103c..0x1040].copy_from_slice(&0x40u32.to_le_bytes());
        data[0x1040..0x1044].copy_from_slice(b"PE\0\0");
        let name = b"C:\\Windows\\System32\\kernel32.dll";
        data[0x1200..0x1200 + name.len()].copy_from_slice(name);
        let m = scan_modules(&data, 10);
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(m[0].contains("kernel32.dll"), "{:?}", m);
    }

    #[test]
    fn maps_attack_techniques() {
        let t = techniques(&["VirtualAllocEx".into()], &["schtasks /create".into()]);
        assert!(t.iter().any(|(id, _)| id == "T1055"), "{t:?}");
        assert!(t.iter().any(|(id, _)| id == "T1053.005"), "{t:?}");
    }
}

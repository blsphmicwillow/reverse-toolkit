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
    Sdr,
    Rfid,
    Disk,
    Memory,
    Proc,
    Fuzz,
    Sigma,
    WebCheck,
    Plist,
    Cloud,
    Symbolic,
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
            Engine::Sdr => "SDR / IQ analysis",
            Engine::Rfid => "RFID / Proxmark decode",
            Engine::Disk => "Disk image / filesystem",
            Engine::Memory => "Memory image scan",
            Engine::Proc => "Live process / ptrace",
            Engine::Fuzz => "Mutation fuzzer",
            Engine::Sigma => "Sigma rule matching",
            Engine::WebCheck => "Web security checks",
            Engine::Plist => "Plist / iOS backup",
            Engine::Cloud => "Cloud posture",
            Engine::Symbolic => "Symbolic solver",
        }
    }

    pub fn capability(self) -> &'static str {
        match self {
            Engine::Overview => "format, sections, entropy, hex",
            Engine::Functions => "ELF/PE/Mach-O symbols, call graph, x86 disassembly, pseudo-C",
            Engine::Decompile => "approximate pseudo-C from machine code",
            Engine::Dotnet => "CLI metadata, types, methods, IL",
            Engine::Evtx => "EVTX events, timeline, detections",
            Engine::Disassembly => "x86/x64 instruction listing",
            Engine::Emulate => "bounded x86/x64 micro-emulator",
            Engine::Strings => "ASCII and UTF-16 extraction",
            Engine::Detect => "checksec, packer, capa-style and signature checks",
            Engine::Carve => "embedded files and entropy map",
            Engine::Yara => "YARA rules",
            Engine::Secrets => "keys and tokens with redaction",
            Engine::Indicators => "URLs, domains, IPs, CVEs, ATT&CK",
            Engine::Packets => "pcap/pcapng, DNS/HTTP/TLS, flow log",
            Engine::Archive => "zip/apk/jar/OLE, DEX Smali",
            Engine::Chef => "CyberChef pipeline",
            Engine::Crack => "hash identification and cracking",
            Engine::Crypto => "RSA attacks, TLS and certificates",
            Engine::Exploit => "patterns, encoders, staged payloads",
            Engine::Recon => "DoH, HTTP banner, crt.sh, usernames",
            Engine::ThreatIntel => "CISA KEV and Feodo feeds",
            Engine::PortScan => "TCP connect, versions, OS/TTL",
            Engine::Sdr => "IQ, FFT, carriers, waterfall",
            Engine::Rfid => "EM4100, Wiegand, Mifare UID",
            Engine::Disk => "MBR/GPT, FAT/ext/exFAT/NTFS, extraction",
            Engine::Memory => "module and string scan",
            Engine::Proc => "/proc, ptrace registers and stack",
            Engine::Fuzz => "mutation, crash dedupe",
            Engine::Sigma => "rules, modifiers, aggregation",
            Engine::WebCheck => "headers, cookies, CORS, paths",
            Engine::Plist => "XML/binary plist, Manifest.db",
            Engine::Cloud => "offline audit, live AWS/Azure/GCP",
            Engine::Symbolic => "SAT constraints and bounded x86 paths",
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
        "Ghidra" | "radare2" | "Cutter" | "Rizin" | "Binary Ninja API" => Functions,
        "Capstone" => Disassembly,
        "RetDec" => Decompile,
        "ILSpy" => Dotnet,
        "angr" | "Unicorn" | "Qiling Framework" | "Speakeasy" => Emulate,
        "Triton" | "Z3" | "KLEE" => Symbolic,
        "Frida" | "x64dbg" => Proc,
        "Keystone" | "Metasploit" | "PwnTools" | "PEDA" | "Pwndbg" | "GEF" => Exploit,
        "AFL++" | "LibAFL" | "Honggfuzz" | "OSS-Fuzz" | "Fuzzilli" | "Boofuzz" | "Syzkaller" => Fuzz,
        "ImHex" | "PEfile" | "LIEF" => Overview,
        "Detect It Easy" => Detect,
        "Capa" | "MITRE ATT&CK" => Detect,
        "Sigma" => Sigma,
        "Binwalk" | "UEFITool" | "CHIPSEC" | "FirmAE" | "Firmadyne" => Carve,
        "GNU Radio" | "HackRF" | "Universal Radio Hacker" => Sdr,
        "Proxmark3" => Rfid,
        "The Sleuth Kit" | "Autopsy" | "Plaso" => Disk,
        "Volatility 3" | "MemProcFS" => Memory,
        "OWASP ZAP" | "Nuclei" => WebCheck,
        "Mobile Verification Toolkit" | "libimobiledevice" => Plist,
        "Prowler" | "ScoutSuite" => Cloud,
        "YARA" | "YARA-X" => Yara,
        "CyberChef" | "Ciphey" => Chef,
        "RsaCtfTool" | "SageMath" => Crypto,
        "Hashcat" | "John the Ripper" | "OpenSSL" | "libsodium" => Crack,
        "JADX" | "Apktool" | "MobSF" | "Androguard" | "GDA" | "Objection" | "Oletools" => Archive,
        "OWASP MASTG" => Archive,
        "FLOSS" => Strings,
        "Gitleaks" | "Trivy" | "Grype" | "Syft" | "Checkov" | "Kubescape" | "Kube-bench" => Secrets,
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

/// One row from the extended BlackArch/Kali catalog. Category is the functional group shown
/// in the catalog, not the raw upstream category.
pub struct ExtTool {
    pub category: String,
    pub tool: Tool,
}

/// Functional grouping used by the extended catalog. Engine coverage wins, then upstream
/// BlackArch category, then Kali name keywords, then a utility bucket.
pub fn functional_category(cat: &str, name: &str, desc: &str) -> &'static str {
    use Engine::*;
    let c = cat.to_ascii_lowercase();
    if c == "code-audit" {
        return "Code audit";
    }
    if let Some(e) = engine_for_ext(cat, name, desc) {
        return match e {
            Overview | Functions | Decompile | Disassembly | Emulate | Strings | Symbolic | Dotnet => "Binary analysis",
            WebCheck => "Web",
            Packets | PortScan | Recon | ThreatIntel => "Network and recon",
            Sdr | Rfid => "Wireless and RF",
            Crack | Crypto | Secrets => "Crypto and credentials",
            Detect | Carve | Yara | Indicators | Evtx | Sigma | Disk | Memory | Proc => "Defensive and forensics",
            Cloud => "Cloud and identity",
            Exploit | Fuzz => "Exploitation",
            Archive | Plist => "Mobile and archives",
            Chef => "Encoding and utilities",
        };
    }
    match c.as_str() {
        "webapp" => "Web",
        "scanner" | "fingerprint" | "recon" | "social" | "database" | "proxy" | "tunnel" | "networking" | "sniffer" | "voip" => "Network and recon",
        "cracker" | "crypto" => "Crypto and credentials",
        "forensic" | "defensive" | "malware" | "honeypot" => "Defensive and forensics",
        "wireless" | "radio" | "bluetooth" | "drone" | "hardware" => "Wireless and RF",
        "exploitation" | "backdoor" | "dos" | "fuzzer" | "keylogger" => "Exploitation",
        "mobile" => "Mobile and archives",
        "windows" => "Cloud and identity",
        "binary" | "reversing" | "decompiler" | "packer" => "Binary analysis",
        "code-audit" => "Code audit",
        _ => {
            let n = name.to_ascii_lowercase();
            let d = desc.to_ascii_lowercase();
            let hay = format!("{n} {d}");
            let has = |words: &[&str]| words.iter().any(|w| hay.contains(w));
            if has(&["sql", "http", "web", "burp", "zap", "dirb", "gobuster", "nikto", "nuclei"]) {
                "Web"
            } else if has(&["wifi", "wpa", "bluetooth", "sdr", "rfid", "nfc", "radio", "zigbee"]) {
                "Wireless and RF"
            } else if has(&["forensic", "sleuth", "volatility", "memory", "disk", "recover", "carve", "evtx", "registry"]) {
                "Defensive and forensics"
            } else if has(&["crack", "hash", "password", "john", "hydra", "credential", "token"]) {
                "Crypto and credentials"
            } else if has(&["exploit", "metasploit", "payload", "shellcode", "backdoor", "c2"]) {
                "Exploitation"
            } else if has(&["android", "apk", "ios", "mobile", "plist", "ipa"]) {
                "Mobile and archives"
            } else if has(&["cloud", "aws", "azure", "gcp", "kubernetes", "docker", "active directory", "kerberos", "ldap"]) {
                "Cloud and identity"
            } else if has(&["reverse", "debug", "disassem", "decompil", "binary", "elf", "pe "]) {
                "Binary analysis"
            } else if has(&["osint", "recon", "dns", "whois", "subdomain", "scanner", "port", "network", "packet", "sniff"]) {
                "Network and recon"
            } else if has(&["code", "audit", "sast", "secret", "semgrep", "snyk"]) {
                "Code audit"
            } else {
                "Utilities and automation"
            }
        }
    }
}

/// Parse the generated BlackArch/Kali files: Name | URL | description | category.
pub fn parse_extended(text: &str) -> Vec<ExtTool> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(4, '|').map(str::trim);
        let name = parts.next().unwrap_or("");
        let url = parts.next().unwrap_or("");
        let desc = parts.next().unwrap_or("");
        let cat = parts.next().unwrap_or("");
        if name.is_empty() || !url.starts_with("http") {
            continue;
        }
        let engine = engine_for_ext(cat, name, desc);
        let category = functional_category(cat, name, desc).to_string();
        out.push(ExtTool { category, tool: Tool { name: name.into(), url: url.into(), desc: desc.into(), note: String::new(), engine } });
    }
    out
}

pub struct ExtStats {
    pub total: usize,
    pub mapped: usize,
    pub by_engine: Vec<(String, usize)>,
    pub by_category: Vec<(String, usize, usize)>,
}

pub fn ext_stats(tools: &[ExtTool]) -> ExtStats {
    let mut by_engine: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut by_category: std::collections::BTreeMap<String, (usize, usize)> = std::collections::BTreeMap::new();
    let mut mapped = 0usize;
    for t in tools {
        let e = by_category.entry(t.category.clone()).or_default();
        e.1 += 1;
        if let Some(engine) = t.tool.engine {
            mapped += 1;
            e.0 += 1;
            *by_engine.entry(engine.label().to_string()).or_default() += 1;
        }
    }
    let mut by_engine: Vec<(String, usize)> = by_engine.into_iter().collect();
    by_engine.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let mut by_category: Vec<(String, usize, usize)> = by_category.into_iter().map(|(k, (m, n))| (k, m, n)).collect();
    by_category.sort_by_key(|(_, _, n)| std::cmp::Reverse(*n));
    ExtStats { total: tools.len(), mapped, by_engine, by_category }
}

/// Family-level mapping for the extended catalogs. This is a category/keyword classifier, not a
/// claim that the upstream tool was ported function for function.
pub fn engine_for_ext(cat: &str, name: &str, desc: &str) -> Option<Engine> {
    use Engine::*;
    let c = cat.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    let d = desc.to_ascii_lowercase();
    let hay = format!("{n} {d}");
    for prefix in ["python2-", "python-", "perl-", "ruby-"] {
        if let Some(rest) = n.strip_prefix(prefix) {
            if !rest.is_empty() {
                if let Some(e) = engine_for_ext(cat, rest, desc) {
                    return Some(e);
                }
            }
        }
    }
    // Exact-name families first: Kali's generated rows only have a generic description.
    match n.as_str() {
        "nmap" | "amap" | "arp-scan" | "fping" | "masscan" | "unicornscan" | "pnscan" | "dscan" | "ike-scan" | "netdiscover" | "arpwatch" | "0trace" | "traceroute" | "hping3" | "rustscan" | "naabu" => return Some(PortScan),
        "sqlmap" | "nikto" | "dirb" | "wapiti" | "zaproxy" | "uniscan" | "eyewitness" | "whatweb" | "wpscan" | "joomscan" | "dalfox" | "xsser" | "jaeles" | "nuclei" | "ffuf" | "gobuster" | "dirbuster" | "wfuzz" | "commix" | "jsql" | "beef-xss" | "w3af" | "skipfish" | "httrack" | "wget" | "curl" | "hurl" => return Some(WebCheck),
        "hashcat" | "john" | "hydra" | "medusa" | "ophcrack" | "rainbowcrack" | "rcracki-mt" | "fcrackzip" | "crunch" | "maskprocessor" | "statsprocessor" | "name-that-hash" | "patator" | "bruteshark" | "sprayingtoolkit" | "passdetective" | "cewl" | "pskr Noble" => return Some(Crack),
        "openssl" | "cryptolyzer" | "cryptsetup" | "cryptsetup-nuke-password" | "ccrypt" | "gtkhash" | "cryptcat" | "testssl.sh" => return Some(Crypto),
        "binwalk" | "binwalk3" | "firmware-mod-kit" | "flashrom" | "gparted" | "parted" | "ddrescue" | "testdisk" | "magicrescue" | "myrescue" | "recoverdm" | "recoverjpeg" | "afflib" | "libewf" | "gdisk" | "dislocker" | "sleuthkit" | "plaso" | "forensic-artifacts" | "hivex" | "reglookup" | "dfvfs" | "dfwinreg" | "grokevt" | "exifprobe" | "libimage-exiftool-perl" => return Some(Disk),
        "yara" | "clamav" | "chkrootkit" | "tiger" | "quark-engine" | "detect-it-easy" | "peass-ng" | "readpe" | "ssdeep" | "hashdeep" | "nsrl" => return Some(Detect),
        "gdb" | "gdb-peda" | "radare2" | "rizin" | "rizin-cutter" | "rz-ghidra" | "edb-debugger" | "imhex" | "capstone" | "distorm3" | "ghidra" | "frida" | "frida-tools" | "hotpatch" | "hyperion" => return Some(Functions),
        "aflplusplus" | "sfuzz" | "spike" | "pyinstaller" | "donut-shellcode" | "pack" | "pack2" => return Some(Fuzz),
        "wireshark" | "tcpflow" | "tcpreplay" | "netsniff-ng" | "dsniff" | "ettercap" | "responder" | "bettercap-ui" | "mitmproxy" | "proxychains-ng" | "sslh" | "stunnel" | "snort" | "sniffjoke" | "p0f" | "net-snmp" | "socat" => return Some(Packets),
        "aircrack-ng" | "kismet" | "hostapd-mana" | "hostapd-wpe" | "reaver" | "hcxtools" | "sparrow-wifi" | "wifipumpkin3" | "ubertooth" | "hackrf" | "sdrangel" | "uhd" | "kalibrate-rtl" | "chirp" | "bluez" | "bluetooth" | "vwifi-dkms" | "ruby-pedump" | "blue-hydra" => return Some(Sdr),
        "proxmark3" | "rfcat" | "rfid" | "mifare" => return Some(Rfid),
        "jadx" | "dex2jar" | "android-sdk-meta" | "google-nexus-tools" | "libsmali-java" | "apktool" | "apksigner" | "zxing" => return Some(Archive),
        "metasploit-framework" | "exploitdb" | "exploitdb-bin-sploits" | "armitage" | "routersploit" | "pocsuite3" | "sliver" | "merlin" | "merlin-agent" | "powershell-empire" | "poshc2" | "cisco-global-exploiter" | "cisco-auditing-tool" | "jboss-autopwn" | "ysoserial" => return Some(Exploit),
        "theharvester" | "recon-ng" | "spiderfoot" | "maltego-teeth" | "osrframework" | "cloud-enum" | "dnsmap" | "dnscat2" | "dns2tcp" | "whois" | "dnsrecon" | "amass" | "sublist3r" | "maigret" | "sherlock" => return Some(Recon),
        "azurehound" | "bloodhound" | "bloodhound.py" | "snaffler-ng" | "netexec" | "crackmapexec" | "impacket" | "impacket-scripts" | "evil-winrm-py" | "dploot" | "krbrelayx" | "wmi" | "passing-the-hash" | "chntpw" => return Some(Indicators),
        "kubernetes-helm" | "kustomize" | "cri-tools" | "cilium-cli" | "calico" | "spire" | "cosign" | "slimtoolkit" | "gitleaks" | "docker" => return Some(Cloud),
        "steghide" | "ciphey" | "cyberchef" | "exe2hexbat" | "snowdrop" | "base64dump" | "der-ascii" | "hex2bin" | "aurebeshjs" | "hurl-encoder" | "invoke-obfuscation" | "invoke-cradlecrafter" | "jsfuck" | "pyfuscation" | "qrgen" | "exrex" | "intensio-obfuscator" | "vbsmin" => return Some(Chef),
        "de4dot" | "de4dotex" | "ghostpack" | "cpp2il" => return Some(Dotnet),
        "ncurses-hexedit" | "winhex" | "wxhexeditor" => return Some(Overview),
        "wcc" | "zelos" | "soot" | "sasm" | "veles" => return Some(Functions),
        "trufflehog" | "tell-me-your-secrets" | "whispers" => return Some(Secrets),
        "plutil" => return Some(Plist),
        "packerid" | "peid" | "hyperion-crypter" | "quicksand-lite" | "semgrep" | "snyk" | "spotbugs" | "slither" | "wpbullet" | "yasca" | "zarn" | "sooty" | "scap-security-guide" | "wscript" => return Some(Detect),
        "oledump" | "pdfwalker" | "python-oletools" | "whapa" => return Some(Archive),
        "amoco" | "barf" | "bindead" | "binflow" | "bvi" | "bgrep" | "bsdiff" | "ecfs" | "eresi" | "expimp-lookup" | "dynamorio" | "cflow" | "agafi" | "bless" | "metame" | "patchkit" | "petools" | "qbdi" | "pin" | "hxd" => return Some(Functions),
        "h2spec" | "blindsql" | "cms-explorer" | "dorkscout" | "gooscan" | "pastejacker" | "proxify" => return Some(WebCheck),
        "imagegrep" | "jpegdump" | "pixd" | "imagejs" => return Some(Carve),
        "githubcloner" | "httprint" | "mwebfp" | "nerva" | "ntp-fingerprint" | "ipcountry" | "mapcidr" | "ipobfuscator" | "sinfp" | "xprobe2" | "spartan" | "rebind" | "unfurl" | "urlview" | "whatportis" | "uatester" => return Some(Recon),
        "apt2" | "autopwn" | "brutex" | "autonessus" | "fport" | "ftpmap" | "ddosify" | "bonesi" | "httpbog" | "hulk" | "iaxflood" | "impulse" | "inviteflood" | "nkiller2" | "ntpdos" | "phpstress" | "pwnloris" | "slowloris" | "slowloris-py" | "torshammer" | "shitflood" | "synflood" | "wreckuests" | "upnp-pentest-toolkit" | "wpsweep" => return Some(PortScan),
        "dhcpf" | "dhcdrop" | "mibble" | "mrtparse" | "netripper" | "nfspy" | "nfsshell" | "tpcat" | "vlan-hopping" | "winrelay" | "ligolo-mp" => return Some(Packets),
        "evilgrade" | "evilpdf" | "debinject" | "golang-github-binject-go-donut" | "sgn" | "shellerator" | "shellpop" | "shellz" | "webacoo" | "webspa" | "set" => return Some(Exploit),
        "githound" => return Some(Secrets),
        "gene" => return Some(Sigma),
        "fred" | "eraser" | "streamfinder" => return Some(Disk),
        "dumpacl" | "gsd" | "gplist" | "gpowned" | "handle" | "dumpusers" | "bloodhound-cli" | "bqm" | "hexodus" | "hekatomb" | "finduncommonshares" | "mimikatz" | "kekeo" | "juicy-potato" | "ldapmonitor" | "pingcastle" | "nishang" | "powershdll" | "powerlessshell" | "pre2k" | "pstoreview" | "msvpwn" | "mssqlrelay" | "lethalhta" | "pygpoabuse" | "netexec-pingcastle" | "crackmapexec-pingcastle" | "nxcrypt" | "persistencesniper" | "minikerberos" | "winpwn" | "sccmhunter" | "rpctools" | "windows-privesc-check" | "uacme" | "setowner" | "spade" | "sqldict" | "smbrelay" | "syringe" | "villain" | "shad0w" => return Some(Indicators),
        "dsd" | "fakeap" | "minimodem" | "uhd-images" => return Some(Sdr),
        "bopscrk" | "lyricpass" | "mentalist" | "mutator" | "narthex" | "pydictor" | "pass-station" | "pskracker" | "rsmangler" | "token-reverser" | "wikigen" | "wordlistctl" | "wordlister" => return Some(Crack),
        "ent" => return Some(Crypto),
        "minidump" | "procdump" => return Some(Memory),
        "proctal" | "plumber.py" | "pyrasite" => return Some(Proc),
        "lorg" | "malice" | "pulledpork" => return Some(Sigma),
        "intelmq" | "vfeed" | "valhalla-api" => return Some(ThreatIntel),
        "ms-sys" => return Some(Disk),
        "local-php-security-checker" | "njsscan" | "phpstan" | "mosca" => return Some(Detect),
        "7zip" | "unar" | "unrar-nonfree" | "msitools" | "oletools" => return Some(Archive),
        "asleap" | "cowpatty" | "cupid-wpa" | "wpa-sycophant" | "redfang" | "berate-ap" | "routerkeygenpc" => return Some(Sdr),
        "adaptixc2" | "cymothoa" | "isr-evilgrade" | "starkiller" | "atomic-operator" => return Some(Exploit),
        "bulk-extractor" | "dfdatetime" | "dumpsterdiver" | "exiv2" | "lvm2" | "mdbtools" | "rifiuti2" | "winregfs" | "vboot-utils" => return Some(Disk),
        "gvm" | "sidguesser" | "ivre" => return Some(PortScan),
        "scapy" | "dhcpig" | "ftester" | "hexinject" | "iodine" | "ipv6toolkit" | "irpas" | "libfindrtp" | "ligolo-ng" | "miredo" | "netcat" | "snmpcheck" | "thc-ipv6" | "vpnc" | "xplico" | "gsocket" | "tailscale" | "secure-socket-funneling" => return Some(Packets),
        "colly" | "gophish" | "robotstxt" | "scrappy" | "siege" | "wig-ng" | "witnessme" | "wsgidav" => return Some(WebCheck),
        "lsof" | "pspy" | "tetragon" | "unhide" => return Some(Proc),
        "patchleaks" => return Some(Functions),
        "multiforcer" | "oclgausscrack" | "pskcracker" | "crack" => return Some(Crack),
        "hexwalk" => return Some(Carve),
        "python-ldapdomaindump" => return Some(Indicators),
        _ => {}
    }
    let has = |words: &[&str]| words.iter().any(|w| c.contains(w) || hay.contains(w));
    if has(&["reversing", "disassembl", "decompil", "ghidra", "radare", "rizin", "binary ninja", "ida "]) {
        return Some(Functions);
    }
    if has(&["debugger", "frida", "gdb", "ptrace", "x64dbg", "windbg"]) {
        return Some(Proc);
    }
    if has(&["symbolic", "smt", "z3", "klee", "angr", "triton"]) {
        return Some(Symbolic);
    }
    if has(&["fuzz", "afl", "honggfuzz", "boofuzz", "syzkaller", "libfuzzer"]) {
        return Some(Fuzz);
    }
    if has(&["webapp", "web application", "sqlmap", "burp", "nikto", "zap", "nuclei", "gobuster", "ffuf", "dirb", "wpscan", "joomscan", "dalfox", "xsser"]) {
        return Some(WebCheck);
    }
    if has(&["scanner", "port scan", "nmap", "masscan", "rustscan", "naabu", "netdiscover", "arp-scan"]) {
        return Some(PortScan);
    }
    if has(&["cracker", "password", "hashcat", "john", "hydra", "medusa", "patator", "crunch"]) {
        return Some(Crack);
    }
    if has(&["crypto", "cipher", "openssl", "rsa", "aes", "hash", "certificate", "tls", "ssl"]) {
        return Some(Crypto);
    }
    if has(&["forensic", "sleuth", "autopsy", "volatility", "memory", "plaso", "timeline", "carver", "recover", "ddrescue"]) {
        if has(&["memory", "volatility", "memprocfs", "ram "]) {
            return Some(Memory);
        }
        return Some(Disk);
    }
    if has(&["malware", "yara", "clamav", "antivirus", "capa", "detect", "pe ", "elf "]) {
        return Some(Detect);
    }
    if has(&["sniffer", "packet", "wireshark", "tcpdump", "zeek", "suricata", "spoof", "tunnel", "proxy", "mitm", "voip", "sip", "dns", "network"]) {
        return Some(Packets);
    }
    if has(&["rfid", "proxmark", "nfc", "mifare", "em4100"]) {
        return Some(Rfid);
    }
    if has(&["sdr", "radio", "hackrf", "gnuradio", "wireless", "wifi", "bluetooth", "zigbee", "sdrangel", "urh"]) {
        return Some(Sdr);
    }
    if has(&["mobile", "android", "apk", "ios", "ipa", "jadx", "apktool", "dex"]) {
        return Some(Archive);
    }
    if has(&["hardware", "firmware", "uefi", "binwalk", "jtag", "openocd", "chipsec", "bios"]) {
        return Some(Carve);
    }
    if has(&["stego", "steganography", "encoding", "cyberchef"]) {
        return Some(Chef);
    }
    if has(&["cloud", "aws", "azure", "gcp", "kubernetes", "docker", "container", "iac"]) {
        return Some(Cloud);
    }
    if has(&["osint", "recon", "harvest", "subdomain", "sherlock", "maigret", "social", "username", "email", "dnsenum", "amass"]) {
        return Some(Recon);
    }
    if has(&["exploit", "metasploit", "payload", "shellcode", "msf", "cobalt", "empire", "beef"]) {
        return Some(Exploit);
    }
    if has(&["yara", "sigma", "detection", "ids", "siem", "threat", "ioc", "mitre"]) {
        return Some(Yara);
    }
    None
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
            Engine::Sdr,
            Engine::Rfid,
            Engine::Disk,
            Engine::Memory,
            Engine::Proc,
            Engine::Fuzz,
            Engine::Sigma,
            Engine::WebCheck,
            Engine::Plist,
            Engine::Cloud,
            Engine::Symbolic,
        ] {
            assert!(all.iter().any(|t| t.engine == Some(e)), "no catalog row maps to {}", e.label());
        }
    }

    #[test]
    #[ignore]
    fn dump_unmapped_kali() {
        let kali = parse_extended(include_str!("../catalog-kali.txt"));
        let un: Vec<&ExtTool> = kali.iter().filter(|t| t.tool.engine.is_none()).collect();
        println!("unmapped {} / {}", un.len(), kali.len());
        for t in un.iter().take(400) {
            println!("{} | {}", t.tool.name, t.tool.desc.chars().take(90).collect::<String>());
        }
        let ba = parse_extended(include_str!("../catalog-blackarch.txt"));
        let unm: Vec<&ExtTool> = ba.iter().filter(|t| t.tool.engine.is_none()).collect();
        println!("BLACKARCH unmapped {} / {}", unm.len(), ba.len());
        for t in unm.iter().take(250) {
            println!("{} | {} | {}", t.tool.name, t.category, t.tool.desc.chars().take(70).collect::<String>());
        }
    }

    #[test]
    fn extended_catalogs_parse() {
        let ba = parse_extended(include_str!("../catalog-blackarch.txt"));
        let kali = parse_extended(include_str!("../catalog-kali.txt"));
        assert!(ba.len() > 2800, "blackarch {}", ba.len());
        assert!(kali.len() > 300, "kali {}", kali.len());
        assert!(ba.iter().filter(|t| t.tool.engine.is_some()).count() > 1000, "mapped blackarch");
        assert!(kali.iter().filter(|t| t.tool.engine.is_some()).count() > 220, "mapped kali");
        let s = ext_stats(&ba);
        assert!(s.mapped > 1000 && s.total > 2800);
        assert!(s.by_engine.iter().any(|(name, _)| name.contains("Functions")));
        let groups: std::collections::BTreeSet<&str> = ba.iter().chain(kali.iter()).map(|t| t.category.as_str()).collect();
        assert!(groups.len() <= 12, "{groups:?}");
        assert!(groups.contains("Binary analysis") && groups.contains("Network and recon"));
        assert_eq!(functional_category("kali", "nmap", ""), "Network and recon");
        assert_eq!(functional_category("kali", "vim", ""), "Utilities and automation");
        assert_eq!(functional_category("wireless", "kismet", ""), "Wireless and RF");
    }
}

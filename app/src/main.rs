#![cfg_attr(windows, windows_subsystem = "windows")] // no console window on Windows

mod analyze;
mod apksign;
mod archive;
mod axml;
mod callgraph;
mod carve;
mod catalog;
mod crack;
mod crypto;
mod cryptoprim;
mod hashid;
mod checksum;
mod cidr;
mod epoch;
mod flights;
mod fuzz;
mod hostaudit;
mod osint;
mod numbase;
mod pem;
mod plistscan;
mod proc;
mod uuid;
mod oauth;
mod jwt;
mod demangle;
mod detect;
mod dex;
mod disk;
mod dotnet;
mod emu;
mod evtx;
mod exploit;
mod fingerprint;
mod functions;
mod ioc;
mod claude;
mod clippy;
mod cloud;
mod chatimport;
mod providers;
mod knowledge;
mod llm;
mod mem;
mod net;
mod recon;
mod registry;
mod rfid;
mod sdr;
mod threatintel;
mod office;
mod pcap;
mod pdbscan;
mod portscan;
mod reverse;
mod secrets;
mod settings;
mod sigma;
mod smali;
mod supply;
mod symbolic;
mod symexec;
mod terminal;
mod theme;
mod webcheck;
mod tlsinspect;
mod transforms;
mod uefi;
mod vlinux;
mod webdisco;
mod update;
mod yara;

use gpui::{
    AnyElement, App, Application, Bounds, ClipboardItem, Context, CursorStyle, ExternalPaths, FocusHandle, Image, ImageFormat,
    KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PathPromptOptions, SharedString, Task, TitlebarOptions, Window, WindowBounds, WindowOptions, div,
    img, prelude::*, px, rgb, size,
};
use catalog::{parse_catalog, Category, Engine, Tool};
use settings::Settings;
use std::path::PathBuf;
use std::sync::Arc;
use theme::th;
use transforms::Op;

const MONO: &str = "Noto Sans Mono"; // bundled (assets/fonts, OFL) so tables align on every OS
const MAX_ROWS: usize = 600; // shortcut: plain divs per list; switch to uniform_list for bigger lists
const INPUT_PREVIEW: usize = 8192; // bytes of a loaded file pulled into the CyberChef input
const BUILDS_URL: &str = "https://github.com/blsphmicwillow/reverse-toolkit/actions/workflows/release.yml";

// The sidebar splitter: the catalog list can be widened, but only within sane bounds.
const SIDEBAR_MIN: f32 = 190.0;
const SIDEBAR_MAX: f32 = 380.0;

/// Standalone engines that are not a row in catalog.txt. They live inside the catalog as a
/// first-class category so every tool and every engine is searchable in one place.
struct Builtin {
    name: &'static str,
    desc: &'static str,
    group: &'static str,
    key: &'static str,
}

const BUILTINS: &[Builtin] = &[
    Builtin { name: "Analyze file", desc: "Static analysis: overview, functions, call graph, disassembly, emulator, symbolic paths, strings, detect, carve, YARA, secrets, packets and flow logs, archives, APK signing, .NET IL, event logs, registry hives, PDB symbols.", group: "Analysis", key: "analyze" },
    Builtin { name: "CyberChef", desc: "Live encoding and decoding recipe with Magic and single-byte XOR brute-force.", group: "Encoding and crypto", key: "chef" },
    Builtin { name: "Crack hash", desc: "Dictionary and incremental cracking for MD5, SHA-1, SHA-256 and NTLM.", group: "Encoding and crypto", key: "crack" },
    Builtin { name: "RSA crypto", desc: "Weak-key attacks: factorisation, small exponent, common modulus, plaintext recovery.", group: "Encoding and crypto", key: "crypto" },
    Builtin { name: "Crypto primitives", desc: "AES-GCM, ChaCha20-Poly1305, HMAC, PBKDF2/scrypt/Argon2, RSA sign/verify, CSR generation, X25519, Ed25519 and random.", group: "Encoding and crypto", key: "cryptoprim" },
    Builtin { name: "JWT inspector", desc: "Decode header and claims, check the signing shape and expiry.", group: "Encoding and crypto", key: "jwt" },
    Builtin { name: "Hash identifier", desc: "Identify a hash by its shape and length.", group: "Encoding and crypto", key: "hashid" },
    Builtin { name: "Base converter", desc: "Hex, decimal, octal, binary, endian bytes and ASCII in one view.", group: "Encoding and crypto", key: "numbase" },
    Builtin { name: "Checksums (CRC/Adler/FNV)", desc: "CRC-32, CRC-32C, CRC-16/CCITT, Adler-32 and FNV-1a.", group: "Encoding and crypto", key: "checksum" },
    Builtin { name: "UUID / ULID decoder", desc: "Version, variant and embedded timestamp from UUIDs and ULIDs.", group: "Encoding and crypto", key: "uuid" },
    Builtin { name: "Certificate decoder (PEM)", desc: "Decode an X.509 certificate, its fields and fingerprints.", group: "Encoding and crypto", key: "pem" },
    Builtin { name: "Port scan (live)", desc: "TCP connect scan with service versions, OS hints and a best-effort TTL probe.", group: "Network", key: "scan" },
    Builtin { name: "Web content discovery", desc: "Probe common paths and rank responses by status and size.", group: "Network", key: "web" },
    Builtin { name: "Web fingerprint / WAF", desc: "Headers, cookies, framework, server and WAF signatures.", group: "Network", key: "fp" },
    Builtin { name: "TLS / certificate scan", desc: "Handshake, certificate chain, ciphers and protocol details.", group: "Network", key: "tls" },
    Builtin { name: "Web security checks", desc: "Headers, cookie/token hygiene, CORS, methods, sensitive paths and Nuclei-style YAML templates.", group: "Network", key: "webcheck" },
    Builtin { name: "Recon (live)", desc: "DNS-over-HTTPS A/AAAA/MX/NS/TXT, reverse DNS, subdomains and HTTP banner.", group: "Network", key: "recon" },
    Builtin { name: "Username search", desc: "Sherlock / Maigret style username enumeration across 30 public sites, with blocked-vs-absent reporting.", group: "OSINT and live data", key: "username" },
    Builtin { name: "Threat intel (live)", desc: "CVE and IP reputation from keyless public feeds.", group: "Network", key: "ti" },
    Builtin { name: "Flights nearby (live)", desc: "Live ADS-B aircraft with a radar scope and world map.", group: "OSINT and live data", key: "flights" },
    Builtin { name: "SBOM / dependency audit", desc: "Build a CycloneDX SBOM from Cargo, npm, pip, Go, Maven, NuGet and OS package manifests, with offline advisory hints.", group: "Supply chain", key: "sbom" },
    Builtin { name: "IaC / cloud misconfig", desc: "Scan Dockerfiles, Compose, Kubernetes, Terraform and GitHub Actions for privileged containers, public storage and wildcard IAM.", group: "Supply chain", key: "iac" },
    Builtin { name: "Cloud posture", desc: "AWS/GCP/Azure/Kubernetes/Docker audit, live identity, S3 encryption and public-access, IAM policy, EC2/NSG exposure and storage posture.", group: "Cloud", key: "cloud" },
    Builtin { name: "Host audit", desc: "Endpoint checks: accounts, SSH keys/policy, sudoers, preload, systemd units, listeners, processes, cron, SUID, kernel and Docker.", group: "Blue team", key: "host" },
    Builtin { name: "Sigma rules", desc: "Load Sigma YAML rules and match them against an EVTX timeline.", group: "Blue team", key: "sigma" },
    Builtin { name: "Disk image / filesystem", desc: "MBR and GPT partition tables, FAT12/16/32 directory listing, long names, deleted entries and a file timeline.", group: "Forensics", key: "disk" },
    Builtin { name: "Memory image", desc: "Raw, crash-dump and ELF-core scanner for PE/ELF modules, registry hives, autoruns and high-signal strings.", group: "Forensics", key: "memory" },
    Builtin { name: "Process / debugger", desc: "Live /proc process list, maps, threads, fds and sockets; read-only ptrace attach with registers, RIP and stack.", group: "Forensics", key: "proc" },
    Builtin { name: "Plist / iOS backup", desc: "XML/binary plists, Manifest.db inventory, encryption/passcode/keybag metadata and MVT-style indicators.", group: "Mobile", key: "plist" },
    Builtin { name: "SDR / IQ analyser", desc: "Read cu8, cs8, cs16, cf32 and WAV IQ captures: FFT carriers, occupied bandwidth, spectrum, waterfall and modulation hints.", group: "Hardware", key: "sdr" },
    Builtin { name: "RFID decoder (Proxmark)", desc: "Decode EM4100, HID Wiegand 26/34 and Mifare/DESFire UIDs from raw bits or hex.", group: "Hardware", key: "rfid" },
    Builtin { name: "OSINT location (cameras)", desc: "Reverse geocode and nearby surveillance / ALPR cameras.", group: "OSINT and live data", key: "osint" },
    Builtin { name: "Exploit kit", desc: "De Bruijn pattern, offset finder, bad characters, shellcode and corpus mutations.", group: "Exploitation", key: "exploit" },
    Builtin { name: "Fuzzer", desc: "Black-box mutation fuzzer with output novelty, crash dedupe and delta-minimized reproducers.", group: "Exploitation", key: "fuzz" },
    Builtin { name: "Symbolic solver", desc: "Bit-vector constraints over u8/u16/u32/u64 with a pure-Rust SAT backend: arithmetic, bitwise, shifts and comparisons.", group: "Exploitation", key: "symbolic" },
];

const BUILTIN_GROUPS: &[&str] = &["Analysis", "Encoding and crypto", "Network", "Supply chain", "Cloud", "Blue team", "Forensics", "Mobile", "Hardware", "OSINT and live data", "Exploitation"];

#[derive(Clone, Copy, PartialEq)]
enum ExtSource {
    BlackArch,
    Kali,
    All,
}

fn builtin_matches(b: &Builtin, q: &str) -> bool {
    q.is_empty() || b.name.to_lowercase().contains(q) || b.desc.to_lowercase().contains(q) || b.group.to_lowercase().contains(q)
}

/// Which analysis tab an engine lives in. The three workbench engines are separate views.
fn tab_for(engine: Engine) -> Option<Tab> {
    Some(match engine {
        Engine::Overview => Tab::Overview,
        Engine::Functions | Engine::Decompile => Tab::Functions,
        Engine::Dotnet => Tab::Dotnet,
        Engine::Evtx => Tab::Evtx,
        Engine::Disassembly => Tab::Disasm,
        Engine::Emulate => Tab::Emulate,
        Engine::Strings => Tab::Strings,
        Engine::Detect => Tab::Detect,
        Engine::Carve => Tab::Carve,
        Engine::Yara => Tab::Yara,
        Engine::Secrets => Tab::Secrets,
        Engine::Indicators => Tab::Indicators,
        Engine::Packets => Tab::Packets,
        Engine::Archive => Tab::Archive,
        Engine::Chef | Engine::Crack | Engine::Crypto | Engine::Exploit | Engine::Recon | Engine::ThreatIntel | Engine::PortScan
        | Engine::Sdr | Engine::Rfid | Engine::Disk | Engine::Memory | Engine::Proc | Engine::Fuzz | Engine::Sigma
        | Engine::WebCheck | Engine::Plist | Engine::Cloud | Engine::Symbolic => return None,
    })
}

const KEEP_DATA_MAX: usize = 64 << 20; // file bytes kept for on-demand disassembly

/// Everything the native engines compute for one file, produced off the UI thread.
struct Bundle {
    report: analyze::Report,
    det: detect::Detections,
    carve: Vec<carve::Hit>,
    emap: Vec<(usize, f64)>,
    yara: Vec<yara::Match>,
    secrets: Vec<secrets::Finding>,
    funcs: Vec<functions::Function>,
    cg: callgraph::CallGraph, // call graph over `funcs`
    dex: Option<Result<dex::DexInfo, String>>, // Some only when the file is a DEX
    dotnet: Option<Result<dotnet::Image, String>>, // Some only when the file is a .NET assembly
    evtx: Option<Result<evtx::Log, String>>,      // Some only when the file is a Windows event log
    registry: Option<Result<registry::Report, String>>, // Some only when the file is a registry hive
    pdb: Option<Result<Vec<String>, String>>, // Some only when the file is a PDB
    office: Option<Result<office::Document, String>>, // Some only when the file is an OLE document
    uefi: Option<uefi::Firmware>, // Some only when the file holds UEFI firmware volumes
    ioc: ioc::Indicators,
    emu: Result<emu::Run, String>,
    sym: symexec::Report,
    data: Vec<u8>, // empty when the file is bigger than KEEP_DATA_MAX
    pcap: Option<Result<pcap::Capture, String>>, // Some only when the file is a pcap
    archive: Option<Result<archive::Archive, String>>, // Some only when the file is a zip/apk
    archive_deep: Vec<(String, Vec<String>)>,          // manifest/DEX/JAR/VBA found inside the archive
}

/// A compact, Clippy-ready summary of a file analysis: the fields most useful for
/// explaining, decoding, or translating what a binary is doing.
fn analysis_summary(b: &Bundle) -> String {
    let r = &b.report;
    let name = r.path.rsplit(['/', '\\']).next().unwrap_or("file");
    let mut s = format!(
        "File: {name}\nFormat: {}  Arch: {}  Size: {} bytes  Entropy: {:.2}/8\n",
        r.format,
        if r.arch.is_empty() { "-" } else { &r.arch },
        r.size,
        r.entropy
    );
    if !r.notes.is_empty() {
        s.push_str(&format!("Notes: {}\n", r.notes.join("; ")));
    }
    if !r.imports.is_empty() {
        s.push_str(&format!("Imports: {}\n", r.imports.iter().take(40).map(|x| pretty_sym(x)).collect::<Vec<_>>().join(", ")));
    }
    if !r.strings.is_empty() {
        s.push_str("Strings (sample):\n");
        for st in r.strings.iter().take(60) {
            s.push_str(st);
            s.push('\n');
        }
    }
    s
}

fn va_to_off(sections: &[analyze::Section], va: u64) -> Option<u64> {
    sections.iter().find(|s| s.size > 0 && va >= s.vaddr && va < s.vaddr + s.size).map(|s| va - s.vaddr + s.offset)
}

fn build_bundle(path: PathBuf) -> Result<Bundle, String> {
    let report = analyze::analyze(&path)?;
    let mut data = std::fs::read(&path).map_err(|e| e.to_string())?;
    let symbols: Vec<String> = report.imports.iter().chain(&report.exports).cloned().collect();
    let funcs = functions::discover(&data, &report.arch);
    let ioc = ioc::scan(&data, &symbols, &report.strings, 400);
    let emu = match report.entry {
        Some(entry) if report.arch.starts_with("x86") => {
            let off = va_to_off(&report.sections, entry).unwrap_or(entry);
            match data.get(off as usize..).filter(|c| !c.is_empty()) {
                Some(code) => {
                    let n = code.len().min(4096);
                    let code = code[..n].to_vec();
                    Ok(emu::run(&code, entry, &report.arch, 500))
                }
                None => Err("Entry point is not backed by file data.".into()),
            }
        }
        Some(_) => Err(format!(
            "The micro-emulator handles x86 and x64; this file is {}.",
            if report.arch.is_empty() { "an unknown architecture" } else { &report.arch }
        )),
        None => Err("No entry point: the micro-emulator needs an executable.".into()),
    };
    let sym = match report.entry {
        Some(entry) if report.arch.starts_with("x86") => {
            let off = va_to_off(&report.sections, entry).unwrap_or(entry);
            match data.get(off as usize..).filter(|c| !c.is_empty()) {
                Some(code) => {
                    let n = code.len().min(2048);
                    symexec::run(&code[..n], entry, if report.arch.contains("64") { 64 } else { 32 }, 16, 1500, 12)
                }
                None => symexec::Report {
                    base: entry,
                    bits: 0,
                    inputs: 0,
                    explored: 0,
                    feasible: 0,
                    paths: Vec::new(),
                    note: "Entry point is not backed by file data.".into(),
                },
            }
        }
        Some(entry) => symexec::Report {
            base: entry,
            bits: 0,
            inputs: 0,
            explored: 0,
            feasible: 0,
            paths: Vec::new(),
            note: format!("The symbolic executor handles x86 and x64; this file is {}.", report.arch),
        },
        None => symexec::Report {
            base: 0,
            bits: 0,
            inputs: 0,
            explored: 0,
            feasible: 0,
            paths: Vec::new(),
            note: "No entry point: symbolic execution needs an executable image.".into(),
        },
    };
    let det = detect::detect(&data, &symbols, &report.strings);
    let carve = carve::scan(&data, 400);
    let emap = carve::entropy_map(&data, (data.len() / 256).max(256));
    let yara = yara::scan(&data, yara::RULES);
    let secrets = secrets::scan(&data, 500);
    let pcap = pcap::is_pcap(&data).then(|| pcap::parse(&data, 1000));
    let archive = archive::is_zip(&data).then(|| archive::parse(&data, 100_000));
    let archive_deep = match &archive {
        Some(Ok(a)) => archive::deep(&data, a),
        _ if axml::is_axml(&data) => match axml::decode(&data) {
            Ok(m) => vec![("Manifest analysis".into(), m.summary), ("AndroidManifest.xml (decoded)".into(), m.xml)],
            Err(e) => vec![("AndroidManifest.xml".into(), vec![e])],
        },
        _ => Vec::new(),
    };
    let dex = dex::is_dex(&data).then(|| dex::parse(&data, 2000));
    let dotnet = dotnet::is_dotnet(&data).then(|| dotnet::parse(&data, 6000));
    let evtx = evtx::is_evtx(&data).then(|| evtx::parse(&data, 3000));
    let registry = data.starts_with(b"regf").then(|| registry::parse_with_logs(&data, &path, 6000));
    let pdb = pdbscan::is_pdb(&data).then(|| pdbscan::scan(&path));
    let office = office::is_ole(&data).then(|| office::parse(&data, 500));
    let uefi = uefi::is_firmware(&data).then(|| uefi::scan(&data, 200));
    let cg = callgraph::build(&data, &funcs);
    if data.len() > KEEP_DATA_MAX {
        data = Vec::new();
    }
    Ok(Bundle { report, det, carve, emap, yara, secrets, funcs, cg, dex, dotnet, evtx, registry, pdb, office, uefi, ioc, emu, sym, data, pcap, archive, archive_deep })
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Overview,
    Functions,
    CallGraph,
    Disasm,
    Emulate,
    Symbolic,
    Strings,
    Detect,
    Carve,
    Yara,
    Secrets,
    Indicators,
    Packets,
    Archive,
    Dotnet,
    Evtx,
    Registry,
    Pdb,
}
const TABS: &[(Tab, &str)] = &[
    (Tab::Overview, "Overview"),
    (Tab::Functions, "Functions"),
    (Tab::CallGraph, "Call graph"),
    (Tab::Disasm, "Disassembly"),
    (Tab::Emulate, "Emulate"),
    (Tab::Symbolic, "Symbolic"),
    (Tab::Strings, "Strings"),
    (Tab::Detect, "Detect"),
    (Tab::Carve, "Carve"),
    (Tab::Yara, "YARA"),
    (Tab::Secrets, "Secrets"),
    (Tab::Indicators, "Indicators"),
    (Tab::Packets, "Packets"),
    (Tab::Archive, "Archive"),
    (Tab::Dotnet, ".NET IL"),
    (Tab::Evtx, "Event log"),
    (Tab::Registry, "Registry"),
    (Tab::Pdb, "PDB"),
];

enum View {
    Catalog,
    Reverse(String, Option<Result<reverse::Reversed, String>>),
    Analysis(Option<Result<Bundle, String>>, Tab),
    Chef,
    Crack,
    Crypto,
    Exploit,
    Recon,
    PortScan,
    WebDisco,
    Fingerprint,
    Tls,
    Terminal,
    Jwt,
    HashId,
    NumBase,
    Checksum,
    Uuid,
    Pem,
    Cidr,
    Epoch,
    Flights,
    Osint,
    ThreatIntel,
    SupplyChain,
    HostAudit,
    Rfid,
    Sdr,
    Disk,
    Memory,
    Proc,
    Fuzz,
    Plist,
    WebCheck,
    Sigma,
    CryptoPrim,
    Symbolic,
    Cloud,
    Extended(ExtSource),
    ToolCategories,
    Coverage,
    Updates,
    Settings,
    Clippy,
}

struct Toolkit {
    cats: Vec<Category>,
    ext_blackarch: Vec<catalog::ExtTool>,
    ext_kali: Vec<catalog::ExtTool>,
    ext_page: usize,
    ext_category: Option<String>,
    ext_mapped_only: bool,
    ext_reference_only: bool,
    selected: Option<usize>,
    query: String,
    focus: FocusHandle,
    file: Option<PathBuf>,
    view: View,
    sidebar_width: f32,
    sidebar_drag: Option<(f32, f32)>,
    sidebar_drag_last: Option<std::time::Instant>,
    status: Option<String>,
    chef_input: String,
    recipe: Vec<Op>,
    chef_magic: Option<Vec<(Vec<Op>, String)>>, // last Magic run, None until the button is pressed
    crack_input: String,
    crack_algo: crack::Algo,
    crack_out: Option<String>,
    recon_input: String,
    recon_username: bool,
    recon_out: Option<Vec<String>>,
    recon_busy: bool,
    _recon_job: Option<Task<()>>,
    scan_input: String,
    scan_out: Option<Vec<String>>,
    scan_busy: bool,
    _scan_job: Option<Task<()>>,
    web_input: String,
    web_out: Option<Vec<String>>,
    web_busy: bool,
    _web_job: Option<Task<()>>,
    fp_input: String,
    fp_out: Option<Vec<String>>,
    fp_busy: bool,
    _fp_job: Option<Task<()>>,
    tls_input: String,
    tls_out: Option<Vec<String>>,
    tls_busy: bool,
    _tls_job: Option<Task<()>>,
    term: terminal::Term,
    term_area: std::rc::Rc<std::cell::Cell<(f32, f32)>>, // terminal body size in px, measured while painting
    term_ticking: bool,
    term_erase_armed: Option<terminal::Distro>, // first click on Erase data arms, the second erases
    term_usage: (u64, u64),                     // bytes on disk: (arch, kali), refreshed after commands
    ti_input: String,
    ti_out: Option<Vec<String>>,
    ti_busy: bool,
    _ti_job: Option<Task<()>>,
    sc_input: String,
    sc_mode: supply::Mode,
    sc_out: Option<Vec<String>>,
    sc_json: Option<String>,
    sc_busy: bool,
    _sc_job: Option<Task<()>>,
    ha_out: Option<Vec<String>>,
    ha_busy: bool,
    _ha_job: Option<Task<()>>,
    rfid_input: String,
    rfid_out: Option<Vec<String>>,
    sdr_input: String,
    sdr_out: Option<Vec<String>>,
    sdr_busy: bool,
    _sdr_job: Option<Task<()>>,
    disk_input: String,
    disk_out: Option<Vec<String>>,
    disk_busy: bool,
    _disk_job: Option<Task<()>>,
    mem_input: String,
    mem_out: Option<Vec<String>>,
    mem_busy: bool,
    _mem_job: Option<Task<()>>,
    proc_input: String,
    proc_out: Option<Vec<String>>,
    proc_busy: bool,
    _proc_job: Option<Task<()>>,
    fuzz_input: String,
    fuzz_out: Option<Vec<String>>,
    fuzz_busy: bool,
    _fuzz_job: Option<Task<()>>,
    plist_input: String,
    plist_out: Option<Vec<String>>,
    plist_busy: bool,
    _plist_job: Option<Task<()>>,
    wc_input: String,
    wc_out: Option<Vec<String>>,
    wc_busy: bool,
    _wc_job: Option<Task<()>>,
    sigma_input: String,
    sigma_out: Option<Vec<String>>,
    sigma_busy: bool,
    _sigma_job: Option<Task<()>>,
    cp_input: String,
    cp_out: Option<Vec<String>>,
    sym_input: String,
    sym_out: Option<Vec<String>>,
    cloud_input: String,
    cloud_out: Option<Vec<String>>,
    cloud_busy: bool,
    _cloud_job: Option<Task<()>>,
    crypto_input: String,
    crypto_out: Option<Vec<String>>,
    jwt_input: String,
    jwt_out: Option<Vec<String>>,
    hashid_input: String,
    hashid_out: Option<Vec<String>>,
    numbase_input: String,
    numbase_out: Option<Vec<String>>,
    checksum_input: String,
    checksum_out: Option<Vec<String>>,
    uuid_input: String,
    uuid_out: Option<Vec<String>>,
    pem_input: String,
    pem_out: Option<Vec<String>>,
    cidr_input: String,
    cidr_out: Option<Vec<String>>,
    epoch_input: String,
    epoch_out: Option<Vec<String>>,
    flights_input: String,
    flights_out: Option<Vec<String>>,
    flights_scope: Option<flights::Scope>,
    flights_busy: bool,
    _flights_job: Option<Task<()>>,
    osint_input: String,
    osint_out: Option<Vec<String>>,
    osint_busy: bool,
    _osint_job: Option<Task<()>>,
    func_sel: usize,
    dotnet_type: usize,
    dotnet_method: usize,
    dex_smali_sel: usize,
    evtx_sel: usize,
    ex_input: String,
    pending: Option<Tab>, // engine tab to open after the file picker returns
    updates: Option<Result<update::Status, String>>,
    upd_msg: Option<String>,
    settings: Settings,
    logo: Arc<Image>,
    clippy_img: Arc<Image>,
    search_icon: Arc<Image>,
    clippy_input: String,
    clippy_log: Vec<(bool, String)>, // (is_user, text), oldest first
    clippy_chat_id: String,          // id of the saved chat currently open
    clippy_chats_open: bool,         // the saved-chats picker is open
    clippy_engine: Option<Arc<llm::Engine>>,
    clippy_model: Option<String>, // explicit .gguf path, else the default download
    clippy_menu: bool,            // model picker open
    oauth_pending: Option<oauth::Pending>, // between opening the browser and pasting the code
    clippy_cpu: Option<(sysinfo::System, f32)>, // CPU meter while the local model works
    clippy_status: String,
    clippy_busy: bool,
    clippy_idle: Option<Arc<Image>>,  // real Clippy sprite, looping; None -> drawn fallback
    clippy_think: Option<Arc<Image>>, // shown while a reply is generating
    clippy_live: Option<llm::Live>,   // the reply being generated: streamed text + stop flag
    clippy_attach: Option<(String, String)>, // (title, body) sent with the next message
    last_summary: Option<(String, String)>,  // last analysed file, for the attach button
    clippy_env: [bool; 4],                   // environment Clippy sees: OS, open file, terminal, app knowledge
    clippy_used: u64,                        // context tokens the last reply reported (0 = estimate)
    clippy_voice: Option<Arc<std::sync::atomic::AtomicBool>>, // stop flag of the playing sound loop
    _job: Option<Task<()>>,
    _upd_job: Option<Task<()>>,
    _clippy_job: Option<Task<()>>,
}

/// Demangled form of a symbol for display, or the raw symbol when it is not mangled.
fn pretty_sym(s: &str) -> String {
    demangle::demangle(s).unwrap_or_else(|| s.to_string())
}

fn button(id: impl Into<SharedString>, label: impl Into<SharedString>) -> gpui::Stateful<gpui::Div> {
    div().id(id.into()).px_3().py_1().rounded_md().text_sm().bg(rgb(th().surface)).hover(|d| d.bg(rgb(th().surface_hi))).cursor_pointer().child(label.into())
}

/// A small original paperclip-ish mascot drawn from primitives (we don't ship the
/// copyrighted Clippy sprite art). Eyes widen while the model is thinking.
fn clippy_mascot(busy: bool) -> impl IntoElement {
    let eye = || div().w(px(7.)).h(if busy { px(9.) } else { px(7.) }).rounded_full().bg(rgb(th().text));
    div()
        .w(px(44.))
        .h(px(60.))
        .rounded_lg()
        .border_2()
        .border_color(rgb(th().accent))
        .bg(rgb(th().panel))
        .flex()
        .flex_col()
        .items_center()
        .child(div().mt_2().flex().gap_1().child(eye()).child(eye()))
        .child(div().mt_1().w(px(16.)).h(px(20.)).rounded_md().border_2().border_color(rgb(th().accent)))
}

/// The text a keystroke types. GPUI on Windows reports Space as the named key "space"
/// with no key_char (other platforms fill key_char), so map it here for every input.
fn typed(ks: &gpui::Keystroke) -> Option<String> {
    match ks.key_char.as_deref() {
        Some(c) if !c.chars().any(char::is_control) => Some(c.to_string()),
        Some(_) => None,
        None if ks.key == "space" && !ks.modifiers.control && !ks.modifiers.platform && !ks.modifiers.alt => Some(" ".into()),
        None => None,
    }
}

fn heading(t: impl Into<SharedString>) -> gpui::Div {
    div().pt_3().text_xs().text_color(rgb(th().accent)).child(t.into())
}

fn mono_block(lines: impl IntoIterator<Item = String>) -> gpui::Div {
    let mut d = div().flex_none().flex().flex_col().p_3().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
    for l in lines {
        d = d.child(div().min_h(px(14.)).child(l));
    }
    d
}

fn hexline(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

fn capped(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = v.iter().take(MAX_ROWS).cloned().collect();
    if v.len() > MAX_ROWS {
        out.push(format!("... {} more", v.len() - MAX_ROWS));
    }
    if out.is_empty() {
        out.push("(none)".into());
    }
    out
}

impl Toolkit {
    fn new(cats: Vec<Category>, cx: &mut Context<Self>) -> Self {
        let (chat_id, chat_log) = clippy::open_latest_chat();
        let mut ext_blackarch = catalog::parse_extended(include_str!("../catalog-blackarch.txt"));
        let mut ext_kali = catalog::parse_extended(include_str!("../catalog-kali.txt"));
        ext_blackarch.sort_by(|a, b| a.category.cmp(&b.category).then(a.tool.name.to_lowercase().cmp(&b.tool.name.to_lowercase())));
        ext_kali.sort_by(|a, b| a.tool.name.to_lowercase().cmp(&b.tool.name.to_lowercase()));
        Toolkit {
            cats,
            ext_blackarch,
            ext_kali,
            ext_page: 0,
            ext_category: None,
            ext_mapped_only: false,
            ext_reference_only: false,
            selected: None,
            query: String::new(),
            focus: cx.focus_handle(),
            file: None,
            view: View::Catalog,
            sidebar_width: 230.0,
            sidebar_drag: None,
            sidebar_drag_last: None,
            status: None,
            chef_input: String::new(),
            recipe: Vec::new(),
            chef_magic: None,
            crack_input: String::new(),
            crack_algo: crack::Algo::Md5,
            crack_out: None,
            recon_input: String::new(),
            recon_username: false,
            recon_out: None,
            recon_busy: false,
            _recon_job: None,
            scan_input: String::new(),
            scan_out: None,
            scan_busy: false,
            _scan_job: None,
            web_input: String::new(),
            web_out: None,
            web_busy: false,
            _web_job: None,
            fp_input: String::new(),
            fp_out: None,
            fp_busy: false,
            _fp_job: None,
            tls_input: String::new(),
            tls_out: None,
            tls_busy: false,
            _tls_job: None,
            term: terminal::Term::new(terminal::Distro::Kali),
            term_erase_armed: None,
            term_usage: vlinux::usage(),
            term_area: Default::default(),
            term_ticking: false,
            ti_input: String::new(),
            ti_out: None,
            ti_busy: false,
            _ti_job: None,
            sc_input: ".".into(),
            sc_mode: supply::Mode::Sbom,
            sc_out: None,
            sc_json: None,
            sc_busy: false,
            _sc_job: None,
            ha_out: None,
            ha_busy: false,
            _ha_job: None,
            rfid_input: String::new(),
            rfid_out: None,
            sdr_input: String::new(),
            sdr_out: None,
            sdr_busy: false,
            _sdr_job: None,
            disk_input: String::new(),
            disk_out: None,
            disk_busy: false,
            _disk_job: None,
            mem_input: String::new(),
            mem_out: None,
            mem_busy: false,
            _mem_job: None,
            proc_input: String::new(),
            proc_out: None,
            proc_busy: false,
            _proc_job: None,
            fuzz_input: String::new(),
            fuzz_out: None,
            fuzz_busy: false,
            _fuzz_job: None,
            plist_input: String::new(),
            plist_out: None,
            plist_busy: false,
            _plist_job: None,
            wc_input: String::new(),
            wc_out: None,
            wc_busy: false,
            _wc_job: None,
            sigma_input: String::new(),
            sigma_out: None,
            sigma_busy: false,
            _sigma_job: None,
            cp_input: String::new(),
            cp_out: None,
            sym_input: String::new(),
            sym_out: None,
            cloud_input: String::new(),
            cloud_out: None,
            cloud_busy: false,
            _cloud_job: None,
            crypto_input: String::new(),
            crypto_out: None,
            jwt_input: String::new(),
            jwt_out: None,
            hashid_input: String::new(),
            hashid_out: None,
            numbase_input: String::new(),
            numbase_out: None,
            checksum_input: String::new(),
            checksum_out: None,
            uuid_input: String::new(),
            uuid_out: None,
            pem_input: String::new(),
            pem_out: None,
            cidr_input: String::new(),
            cidr_out: None,
            epoch_input: String::new(),
            epoch_out: None,
            flights_input: String::new(),
            flights_out: None,
            flights_scope: None,
            flights_busy: false,
            _flights_job: None,
            osint_input: String::new(),
            osint_out: None,
            osint_busy: false,
            _osint_job: None,
            func_sel: 0,
            dotnet_type: 0,
            dotnet_method: 0,
            dex_smali_sel: 0,
            evtx_sel: 0,
            ex_input: String::new(),
            pending: None,
            updates: None,
            upd_msg: None,
            settings: Settings::load(),
            logo: Arc::new(Image::from_bytes(ImageFormat::Png, include_bytes!("../assets/kultura.png").to_vec())),
            clippy_img: Arc::new(Image::from_bytes(ImageFormat::Png, include_bytes!("../assets/clippy.png").to_vec())),
            search_icon: Arc::new(Image::from_bytes(ImageFormat::Png, include_bytes!("../assets/search.png").to_vec())),
            clippy_input: String::new(),
            clippy_log: chat_log,
            clippy_chat_id: chat_id,
            clippy_chats_open: false,
            clippy_engine: None,
            clippy_model: None,
            clippy_menu: false,
            oauth_pending: None,
            clippy_cpu: None,
            clippy_status: String::new(),
            clippy_busy: false,
            clippy_idle: clippy::reel(clippy::IDLE_REEL),
            clippy_think: clippy::reel(clippy::BUSY_REEL),
            clippy_live: None,
            clippy_env: [true; 4],
            clippy_used: 0,
            clippy_voice: None,
            clippy_attach: None,
            last_summary: None,
            _job: None,
            _upd_job: None,
            _clippy_job: None,
        }
    }

    fn go(&mut self, view: View, cx: &mut Context<Self>) {
        self.view = view;
        self._job = None;
        self.status = None;
        cx.notify();
    }

    fn sidebar_resize_start(&mut self, ev: &MouseDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        if ev.button == MouseButton::Left {
            self.sidebar_drag = Some((f32::from(ev.position.x), self.sidebar_width));
            self.sidebar_drag_last = None;
            cx.notify();
        }
    }

    fn sidebar_resize_move(&mut self, ev: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if let Some((start_x, start_w)) = self.sidebar_drag {
            // Mouse move events arrive far faster than a display can paint. Cap the layout work at
            // 60 Hz and ignore sub-pixel jitter, so a resize never queues a repaint per event.
            if self.sidebar_drag_last.is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(16)) {
                return;
            }
            let w = (start_w + (f32::from(ev.position.x) - start_x)).clamp(SIDEBAR_MIN, SIDEBAR_MAX);
            if (w - self.sidebar_width).abs() >= 2.0 {
                self.sidebar_width = w;
                self.sidebar_drag_last = Some(std::time::Instant::now());
                cx.notify();
            }
        }
    }

    fn sidebar_resize_end(&mut self, _: &MouseUpEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.sidebar_drag.take().is_some() {
            self.sidebar_drag_last = None;
            cx.notify();
        }
    }

    fn open_builtin(&mut self, key: &str, cx: &mut Context<Self>) {
        match key {
            "analyze" => self.start_analysis(cx),
            "chef" => self.go(View::Chef, cx),
            "crack" => self.go(View::Crack, cx),
            "crypto" => self.go(View::Crypto, cx),
            "exploit" => self.go(View::Exploit, cx),
            "recon" => {
                self.recon_username = false;
                self.go(View::Recon, cx)
            }
            "username" => {
                self.recon_username = true;
                self.go(View::Recon, cx)
            }
            "scan" => self.go(View::PortScan, cx),
            "web" => self.go(View::WebDisco, cx),
            "fp" => self.go(View::Fingerprint, cx),
            "tls" => self.go(View::Tls, cx),
            "jwt" => self.go(View::Jwt, cx),
            "hashid" => self.go(View::HashId, cx),
            "numbase" => self.go(View::NumBase, cx),
            "checksum" => self.go(View::Checksum, cx),
            "uuid" => self.go(View::Uuid, cx),
            "pem" => self.go(View::Pem, cx),
            "cidr" => self.go(View::Cidr, cx),
            "epoch" => self.go(View::Epoch, cx),
            "flights" => self.go(View::Flights, cx),
            "osint" => self.go(View::Osint, cx),
            "ti" => self.go(View::ThreatIntel, cx),
            "sbom" => {
                self.sc_mode = supply::Mode::Sbom;
                self.go(View::SupplyChain, cx)
            }
            "iac" => {
                self.sc_mode = supply::Mode::Iac;
                self.go(View::SupplyChain, cx)
            }
            "host" => {
                self.go(View::HostAudit, cx);
                self.start_hostaudit(cx);
            }
            "rfid" => self.go(View::Rfid, cx),
            "sdr" => self.go(View::Sdr, cx),
            "disk" => self.go(View::Disk, cx),
            "memory" => self.go(View::Memory, cx),
            "proc" => self.go(View::Proc, cx),
            "fuzz" => self.go(View::Fuzz, cx),
            "plist" => self.go(View::Plist, cx),
            "webcheck" => self.go(View::WebCheck, cx),
            "sigma" => self.go(View::Sigma, cx),
            "cryptoprim" => self.go(View::CryptoPrim, cx),
            "symbolic" => self.go(View::Symbolic, cx),
            "cloud" => self.go(View::Cloud, cx),
            "term" => {
                self.term.open();
                self.term_tick(cx);
                self.go(View::Terminal, cx)
            }
            _ => {}
        }
    }

    fn open_engine(&mut self, engine: Option<Engine>, url: &str, cx: &mut Context<Self>) {
        match engine {
            Some(Engine::Chef) => self.go(View::Chef, cx),
            Some(Engine::Crack) => self.go(View::Crack, cx),
            Some(Engine::Crypto) => self.go(View::Crypto, cx),
            Some(Engine::Exploit) => self.go(View::Exploit, cx),
            Some(Engine::Recon) => self.go(View::Recon, cx),
            Some(Engine::PortScan) => self.go(View::PortScan, cx),
            Some(Engine::ThreatIntel) => self.go(View::ThreatIntel, cx),
            Some(Engine::Sdr) => self.go(View::Sdr, cx),
            Some(Engine::Rfid) => self.go(View::Rfid, cx),
            Some(Engine::Disk) => self.go(View::Disk, cx),
            Some(Engine::Memory) => self.go(View::Memory, cx),
            Some(Engine::Proc) => self.go(View::Proc, cx),
            Some(Engine::Fuzz) => self.go(View::Fuzz, cx),
            Some(Engine::Sigma) => self.go(View::Sigma, cx),
            Some(Engine::WebCheck) => self.go(View::WebCheck, cx),
            Some(Engine::Plist) => self.go(View::Plist, cx),
            Some(Engine::Cloud) => self.go(View::Cloud, cx),
            Some(Engine::Symbolic) => self.go(View::Symbolic, cx),
            Some(e) => match tab_for(e) {
                Some(tab) if self.file.is_some() => self.analyze_file(tab, cx),
                Some(tab) => {
                    self.pending = Some(tab);
                    self.open_file(cx);
                }
                None => cx.open_url(url),
            },
            None => cx.open_url(url),
        }
    }

    fn builtin_row(&self, b: &'static Builtin, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id(SharedString::from(format!("builtin-{}", b.key)))
            .px_3()
            .py_2()
            .rounded_md()
            .bg(rgb(th().panel))
            .hover(|d| d.bg(rgb(th().hover)))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| this.open_builtin(b.key, cx)))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(div().text_color(rgb(th().text)).child(b.name))
                    .child(div().px_2().rounded_md().text_xs().bg(rgb(th().good_bg)).text_color(rgb(th().good)).child("built-in engine")),
            )
            .child(div().text_xs().text_color(rgb(th().text)).child(b.desc))
            .into_any_element()
    }

    fn search_bar(&self, id: &'static str, _compact: bool, cx: &mut Context<Self>) -> gpui::Stateful<gpui::Div> {
        let mut bar = div()
            .id(id)
            .px_3()
            .py_2()
            .rounded_md()
            .bg(rgb(th().panel))
            .border_1()
            .border_color(rgb(th().border))
            .flex()
            .items_center()
            .gap_2()
            .child(img(self.search_icon.clone()).w(px(15.)).h(px(15.)));
        if !self.query.is_empty() {
            bar = bar.child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .text_sm()
                    .text_color(rgb(th().text))
                    .child(format!("{}|", self.query)),
            );
            bar = bar.child(
                div()
                    .id(SharedString::from(format!("{id}-clear")))
                    .text_xs()
                    .text_color(rgb(th().dim))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.query.clear();
                        cx.notify();
                    }))
                    .child("\u{2715}"),
            );
        } else {
            bar = bar.child(div().flex_1().text_sm().text_color(rgb(th().dim)).child("Search"));
        }
        bar
    }

    fn start_reverse(&mut self, owner: String, repo: String, cx: &mut Context<Self>) {
        let name = format!("{owner}/{repo}");
        self.go(View::Reverse(name.clone(), None), cx);
        self._job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { reverse::reverse(&owner, &repo) }).await;
            this.update(cx, |this, cx| {
                this.view = View::Reverse(name, Some(res));
                cx.notify();
            })
            .ok();
        }));
    }

    fn open_file(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions { files: true, directories: false, multiple: false, prompt: None });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = rx.await {
                if let Some(p) = paths.pop() {
                    this.update(cx, |this, cx| this.set_file(p, cx)).ok();
                }
            }
        })
        .detach();
    }

    /// Forget the open file: clear it and anything derived from it, so the same file is not
    /// stuck open and attached to Clippy. Leaves standalone tools where they are.
    fn forget_file(&mut self, cx: &mut Context<Self>) {
        self.file = None;
        self.clippy_attach = None;
        if matches!(self.view, View::Analysis(..) | View::Reverse(..)) {
            self.view = View::Catalog;
        }
        cx.notify();
    }

    fn set_file(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if let Ok(data) = std::fs::read(&path) {
            self.chef_input = String::from_utf8_lossy(&data[..data.len().min(INPUT_PREVIEW)]).into_owned();
        }
        self.file = Some(path);
        let tab = self.pending.take().unwrap_or(Tab::Overview);
        self.analyze_file(tab, cx);
    }

    fn start_analysis(&mut self, cx: &mut Context<Self>) {
        self.analyze_file(Tab::Overview, cx)
    }

    fn analyze_file(&mut self, tab: Tab, cx: &mut Context<Self>) {
        let Some(path) = self.file.clone() else { return self.open_file(cx) };
        self.func_sel = 0;
        self.dotnet_type = 0;
        self.dotnet_method = 0;
        self.dex_smali_sel = 0;
        self.evtx_sel = 0;
        self.go(View::Analysis(None, tab), cx);
        self._job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { build_bundle(path) }).await;
            this.update(cx, |this, cx| {
                let chosen = if tab == Tab::Overview {
                    match &res {
                        Ok(b) if b.registry.is_some() => Tab::Registry,
                        Ok(b) if b.pdb.is_some() => Tab::Pdb,
                        Ok(b) if b.evtx.is_some() => Tab::Evtx,
                        Ok(b) if b.pcap.is_some() => Tab::Packets,
                        Ok(b) if b.archive.is_some() => Tab::Archive,
                        Ok(b) if b.dotnet.is_some() => Tab::Dotnet,
                        _ => Tab::Overview,
                    }
                } else {
                    tab
                };
                if let Ok(b) = &res {
                    let name = this.file.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    this.last_summary = Some((name, analysis_summary(b)));
                }
                this.view = View::Analysis(Some(res), chosen);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_recon(&mut self, cx: &mut Context<Self>) {
        if self.recon_busy {
            return;
        }
        let target = self.recon_input.trim().to_string();
        if target.is_empty() {
            self.recon_out = Some(vec!["Enter a domain or IP first.".into()]);
            return cx.notify();
        }
        self.recon_busy = true;
        let username = self.recon_username;
        self.recon_out = Some(vec![format!("Looking up {target} over the network...")]);
        cx.notify();
        self._recon_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { if username { recon::username(&target) } else { recon::lookup(&target) } }).await;
            this.update(cx, |this, cx| {
                this.recon_busy = false;
                this.recon_out = Some(res.lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_ti(&mut self, cx: &mut Context<Self>) {
        if self.ti_busy {
            return;
        }
        let query = self.ti_input.trim().to_string();
        if query.is_empty() {
            self.ti_out = Some(vec!["Enter a CVE id or an IPv4 first.".into()]);
            return cx.notify();
        }
        self.ti_busy = true;
        self.ti_out = Some(vec![format!("Querying live threat-intel feeds for {query}...")]);
        cx.notify();
        self._ti_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { threatintel::lookup(&query) }).await;
            this.update(cx, |this, cx| {
                this.ti_busy = false;
                this.ti_out = Some(res.lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_supply(&mut self, cx: &mut Context<Self>) {
        if self.sc_busy {
            return;
        }
        let input = self.sc_input.trim().to_string();
        if input.is_empty() {
            self.sc_out = Some(vec!["Enter a project directory or a manifest path first.".into()]);
            return cx.notify();
        }
        let mode = self.sc_mode;
        self.sc_busy = true;
        self.sc_out = Some(vec![format!("Scanning {input} ({})...", mode.label())]);
        self.sc_json = None;
        cx.notify();
        self._sc_job = Some(cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let p = std::path::PathBuf::from(input);
                    supply::scan(&p, mode)
                })
                .await;
            this.update(cx, |this, cx| {
                this.sc_busy = false;
                match res {
                    Ok(r) => {
                        this.sc_json = r.json;
                        this.sc_out = Some(r.lines);
                    }
                    Err(e) => {
                        this.sc_json = None;
                        this.sc_out = Some(vec![e]);
                    }
                }
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_hostaudit(&mut self, cx: &mut Context<Self>) {
        if self.ha_busy {
            return;
        }
        self.ha_busy = true;
        self.ha_out = Some(vec!["Reading /etc, /proc and process metadata...".into()]);
        cx.notify();
        self._ha_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { hostaudit::scan().lines }).await;
            this.update(cx, |this, cx| {
                this.ha_busy = false;
                this.ha_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_sdr(&mut self, cx: &mut Context<Self>) {
        if self.sdr_busy {
            return;
        }
        let spec = self.sdr_input.trim().to_string();
        if spec.is_empty() {
            self.sdr_out = Some(vec!["Enter: path [sample_rate_hz] [center_hz]".into()]);
            return cx.notify();
        }
        self.sdr_busy = true;
        self.sdr_out = Some(vec![format!("Analysing {spec}...")]);
        cx.notify();
        self._sdr_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { sdr::scan(&spec) }).await;
            this.update(cx, |this, cx| {
                this.sdr_busy = false;
                this.sdr_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_disk(&mut self, cx: &mut Context<Self>) {
        if self.disk_busy {
            return;
        }
        let input = self.disk_input.trim().to_string();
        if input.is_empty() {
            self.disk_out = Some(vec!["Enter a disk image path first.".into()]);
            return cx.notify();
        }
        self.disk_busy = true;
        self.disk_out = Some(vec![format!("Reading {input}...")]);
        cx.notify();
        self._disk_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move {
                let (image, inner) = match input.split_once('|') {
                    Some((a, b)) => (a.trim().to_string(), Some(b.trim().to_string())),
                    None => (input.clone(), None),
                };
                match inner {
                    Some(path) => disk::extract(std::path::Path::new(&image), &path),
                    None => disk::scan(std::path::Path::new(&image)),
                }
            }).await;
            this.update(cx, |this, cx| {
                this.disk_busy = false;
                this.disk_out = Some(match res {
                    Ok(lines) => lines,
                    Err(e) => vec![e],
                });
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_mem(&mut self, cx: &mut Context<Self>) {
        if self.mem_busy {
            return;
        }
        let input = self.mem_input.trim().to_string();
        if input.is_empty() {
            self.mem_out = Some(vec!["Enter a memory image path first.".into()]);
            return cx.notify();
        }
        self.mem_busy = true;
        self.mem_out = Some(vec![format!("Scanning {input}...")]);
        cx.notify();
        self._mem_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { mem::scan(std::path::Path::new(&input)) }).await;
            this.update(cx, |this, cx| {
                this.mem_busy = false;
                this.mem_out = Some(match res {
                    Ok(lines) => lines,
                    Err(e) => vec![e],
                });
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_proc(&mut self, cx: &mut Context<Self>) {
        if self.proc_busy {
            return;
        }
        let input = self.proc_input.trim().to_string();
        self.proc_busy = true;
        self.proc_out = Some(vec![format!("Working on {input}...")]);
        cx.notify();
        self._proc_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move {
                let parts: Vec<&str> = input.split_whitespace().collect();
                if parts.is_empty() || parts[0] == "list" {
                    return Ok(proc::list());
                }
                if parts[0] == "attach" {
                    let Some(pid) = parts.get(1).and_then(|s| s.parse().ok()) else {
                        return Err("Usage: attach PID".into());
                    };
                    return proc::attach(pid);
                }
                if parts[0] == "bp" {
                    let (Some(pid), Some(addr)) = (parts.get(1).and_then(|s| s.parse().ok()), parts.get(2).and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())) else {
                        return Err("Usage: bp PID ADDRESS".into());
                    };
                    return proc::breakpoint(pid, addr);
                }
                if parts[0] == "step" {
                    let (Some(pid), Some(n)) = (parts.get(1).and_then(|s| s.parse().ok()), parts.get(2).and_then(|s| s.parse().ok())) else {
                        return Err("Usage: step PID COUNT".into());
                    };
                    return proc::single_step(pid, n);
                }
                if parts[0] == "threads" || parts[0] == "bt" {
                    let Some(pid) = parts.get(1).and_then(|s| s.parse().ok()) else {
                        return Err("Usage: threads PID".into());
                    };
                    return proc::threads(pid);
                }
                let pid: u32 = parts[0].parse().map_err(|_| "Usage: list | PID | attach PID | bp PID ADDR | step PID N | PID ADDRESS LENGTH".to_string())?;
                if parts.len() >= 3 {
                    if parts[1] == "bp" {
                        let addr = u64::from_str_radix(parts[2].trim_start_matches("0x"), 16).map_err(|_| "Address must be hex".to_string())?;
                        return proc::breakpoint(pid, addr);
                    }
                    if parts[1] == "step" {
                        let n = parts[2].parse::<usize>().map_err(|_| "Step count must be a number".to_string())?;
                        return proc::single_step(pid, n);
                    }
                    let addr = u64::from_str_radix(parts[1].trim_start_matches("0x"), 16).map_err(|_| "Address must be hex".to_string())?;
                    let len = parts[2].parse::<usize>().map_err(|_| "Length must be a number".to_string())?;
                    proc::read_mem(pid, addr, len)
                } else {
                    proc::inspect(pid)
                }
            }).await;
            this.update(cx, |this, cx| {
                this.proc_busy = false;
                this.proc_out = Some(match res {
                    Ok(lines) => lines,
                    Err(e) => vec![e],
                });
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_fuzz(&mut self, cx: &mut Context<Self>) {
        if self.fuzz_busy {
            return;
        }
        let spec = self.fuzz_input.trim().to_string();
        if spec.is_empty() {
            self.fuzz_out = Some(vec!["Enter: target | args | iterations | timeout_ms".into()]);
            return cx.notify();
        }
        self.fuzz_busy = true;
        self.fuzz_out = Some(vec![format!("Fuzzing {spec}...")]);
        cx.notify();
        self._fuzz_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { fuzz::run(&spec) }).await;
            this.update(cx, |this, cx| {
                this.fuzz_busy = false;
                this.fuzz_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_plist(&mut self, cx: &mut Context<Self>) {
        if self.plist_busy {
            return;
        }
        let input = self.plist_input.trim().to_string();
        if input.is_empty() {
            self.plist_out = Some(vec!["Enter a plist, Manifest.db or iOS backup directory.".into()]);
            return cx.notify();
        }
        self.plist_busy = true;
        self.plist_out = Some(vec![format!("Reading {input}...")]);
        cx.notify();
        self._plist_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { plistscan::scan(std::path::Path::new(&input)) }).await;
            this.update(cx, |this, cx| {
                this.plist_busy = false;
                this.plist_out = Some(match res {
                    Ok(lines) => lines,
                    Err(e) => vec![e],
                });
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_webcheck(&mut self, cx: &mut Context<Self>) {
        if self.wc_busy {
            return;
        }
        let target = self.wc_input.trim().to_string();
        if target.is_empty() {
            self.wc_out = Some(vec!["Enter a URL or host first.".into()]);
            return cx.notify();
        }
        self.wc_busy = true;
        self.wc_out = Some(vec![format!("Checking {target}...")]);
        cx.notify();
        self._wc_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { webcheck::scan(&target) }).await;
            this.update(cx, |this, cx| {
                this.wc_busy = false;
                this.wc_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_sigma(&mut self, cx: &mut Context<Self>) {
        if self.sigma_busy {
            return;
        }
        let spec = self.sigma_input.trim().to_string();
        if spec.is_empty() {
            self.sigma_out = Some(vec!["Enter: rules-directory | evtx-file".into()]);
            return cx.notify();
        }
        self.sigma_busy = true;
        self.sigma_out = Some(vec![format!("Loading Sigma rules from {spec}...")]);
        cx.notify();
        self._sigma_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { sigma::scan(&spec) }).await;
            this.update(cx, |this, cx| {
                this.sigma_busy = false;
                this.sigma_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_cloud(&mut self, cx: &mut Context<Self>) {
        if self.cloud_busy {
            return;
        }
        let input = self.cloud_input.trim().to_string();
        self.cloud_busy = true;
        self.cloud_out = Some(vec!["Reading cloud configuration...".into()]);
        cx.notify();
        self._cloud_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move {
                let p = if input.is_empty() { None } else { Some(std::path::PathBuf::from(input)) };
                cloud::scan(p.as_deref())
            }).await;
            this.update(cx, |this, cx| {
                this.cloud_busy = false;
                this.cloud_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_cloud_live(&mut self, cx: &mut Context<Self>) {
        if self.cloud_busy {
            return;
        }
        self.cloud_busy = true;
        self.cloud_out = Some(vec!["Signing AWS STS and S3 requests with SigV4...".into()]);
        cx.notify();
        self._cloud_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { cloud::live_aws() }).await;
            this.update(cx, |this, cx| {
                this.cloud_busy = false;
                this.cloud_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_cloud_azure(&mut self, cx: &mut Context<Self>) {
        if self.cloud_busy {
            return;
        }
        self.cloud_busy = true;
        self.cloud_out = Some(vec!["Exchanging Azure client credentials...".into()]);
        cx.notify();
        self._cloud_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { cloud::live_azure() }).await;
            this.update(cx, |this, cx| {
                this.cloud_busy = false;
                this.cloud_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_cloud_gcp(&mut self, cx: &mut Context<Self>) {
        if self.cloud_busy {
            return;
        }
        self.cloud_busy = true;
        self.cloud_out = Some(vec!["Refreshing GCP ADC token...".into()]);
        cx.notify();
        self._cloud_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { cloud::live_gcp() }).await;
            this.update(cx, |this, cx| {
                this.cloud_busy = false;
                this.cloud_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_crack(&mut self, cx: &mut Context<Self>) {
        let target = self.crack_input.trim().to_string();
        if target.is_empty() {
            self.crack_out = Some("Enter a hash first.".into());
            return cx.notify();
        }
        let algo = self.crack_algo;
        // use the loaded file as an extra wordlist (one candidate per line)
        let extra: Vec<String> = self.file.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).map(|s| s.lines().map(str::to_string).take(2_000_000).collect()).unwrap_or_default();
        self.crack_out = Some(format!("Cracking {} as {}...", &target[..target.len().min(16)], algo.name()));
        cx.notify();
        self._job = Some(cx.spawn(async move |this, cx| {
            let rep = cx.background_executor().spawn(async move { crack::crack(&target, algo, &extra, 4) }).await;
            this.update(cx, |this, cx| {
                this.crack_out = Some(match rep.result {
                    Some(w) => format!("FOUND via {}: {:?}   ({} candidates)", rep.method, w, rep.tried),
                    None => format!("Not found. {} ({} candidates tried)", rep.method, rep.tried),
                });
                cx.notify();
            })
            .ok();
        }));
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.view, View::Terminal) {
            return self.term_key(ev, cx);
        }
        let ks = &ev.keystroke;
        let edit_target = match self.view {
            View::Chef => Some(&mut self.chef_input),
            View::Crack => Some(&mut self.crack_input),
            View::Crypto => Some(&mut self.crypto_input),
            View::Jwt => Some(&mut self.jwt_input),
            View::HashId => Some(&mut self.hashid_input),
            View::NumBase => Some(&mut self.numbase_input),
            View::Checksum => Some(&mut self.checksum_input),
            View::Uuid => Some(&mut self.uuid_input),
            View::Pem => Some(&mut self.pem_input),
            View::Cidr => Some(&mut self.cidr_input),
            View::Epoch => Some(&mut self.epoch_input),
            View::Flights => Some(&mut self.flights_input),
            View::Osint => Some(&mut self.osint_input),
            View::Exploit => Some(&mut self.ex_input),
            View::Recon => Some(&mut self.recon_input),
            View::PortScan => Some(&mut self.scan_input),
            View::WebDisco => Some(&mut self.web_input),
            View::Fingerprint => Some(&mut self.fp_input),
            View::Tls => Some(&mut self.tls_input),
            View::ThreatIntel => Some(&mut self.ti_input),
            View::SupplyChain => Some(&mut self.sc_input),
            View::Rfid => Some(&mut self.rfid_input),
            View::Sdr => Some(&mut self.sdr_input),
            View::Disk => Some(&mut self.disk_input),
            View::Memory => Some(&mut self.mem_input),
            View::Proc => Some(&mut self.proc_input),
            View::Fuzz => Some(&mut self.fuzz_input),
            View::Plist => Some(&mut self.plist_input),
            View::WebCheck => Some(&mut self.wc_input),
            View::Sigma => Some(&mut self.sigma_input),
            View::CryptoPrim => Some(&mut self.cp_input),
            View::Symbolic => Some(&mut self.sym_input),
            View::Cloud => Some(&mut self.cloud_input),
            View::Clippy => Some(&mut self.clippy_input),
            _ => None,
        };
        let is_edit = edit_target.is_some();
        let buf = edit_target.unwrap_or(&mut self.query);
        if ks.modifiers.control || ks.modifiers.platform {
            match ks.key.as_str() {
                "v" => {
                    if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                        buf.push_str(if is_edit { &t } else { t.trim() });
                    }
                }
                "o" => return self.open_file(cx),
                _ => return,
            }
            return cx.notify();
        }
        match ks.key.as_str() {
            "backspace" => drop(buf.pop()),
            "enter" if matches!(self.view, View::Crack) => return self.start_crack(cx),
            "enter" if matches!(self.view, View::Crypto) => return self.solve_crypto(cx),
            "enter" if matches!(self.view, View::Jwt) && ks.modifiers.shift => buf.push('\n'),
            "enter" if matches!(self.view, View::Jwt) => return self.run_jwt(cx),
            "enter" if matches!(self.view, View::HashId) => return self.run_hashid(cx),
            "enter" if matches!(self.view, View::NumBase) => return self.run_numbase(cx),
            "enter" if matches!(self.view, View::Checksum) => return self.run_checksum(cx),
            "enter" if matches!(self.view, View::Uuid) => return self.run_uuid(cx),
            "enter" if matches!(self.view, View::Pem) && ks.modifiers.shift => buf.push('\n'),
            "enter" if matches!(self.view, View::Pem) => return self.run_pem(cx),
            "enter" if matches!(self.view, View::Cidr) => return self.run_cidr(cx),
            "enter" if matches!(self.view, View::Epoch) => return self.run_epoch(cx),
            "enter" if matches!(self.view, View::Flights) => return self.run_flights(cx),
            "enter" if matches!(self.view, View::Osint) => return self.run_osint(cx),
            "enter" if matches!(self.view, View::Clippy) && ks.modifiers.shift => buf.push('\n'),
            "enter" if matches!(self.view, View::Clippy) => return self.send_clippy(cx),
            "enter" if matches!(self.view, View::Recon) => return self.start_recon(cx),
            "enter" if matches!(self.view, View::PortScan) => return self.start_scan(cx),
            "enter" if matches!(self.view, View::WebDisco) => return self.start_web(cx),
            "enter" if matches!(self.view, View::Fingerprint) => return self.start_fp(cx),
            "enter" if matches!(self.view, View::Tls) => return self.start_tls(cx),
            "enter" if matches!(self.view, View::ThreatIntel) => return self.start_ti(cx),
            "enter" if matches!(self.view, View::SupplyChain) => return self.start_supply(cx),
            "enter" if matches!(self.view, View::HostAudit) => return self.start_hostaudit(cx),
            "enter" if matches!(self.view, View::Rfid) => return self.run_rfid(cx),
            "enter" if matches!(self.view, View::Sdr) => return self.start_sdr(cx),
            "enter" if matches!(self.view, View::Disk) => return self.start_disk(cx),
            "enter" if matches!(self.view, View::Memory) => return self.start_mem(cx),
            "enter" if matches!(self.view, View::Proc) => return self.start_proc(cx),
            "enter" if matches!(self.view, View::Fuzz) => return self.start_fuzz(cx),
            "enter" if matches!(self.view, View::Plist) => return self.start_plist(cx),
            "enter" if matches!(self.view, View::WebCheck) => return self.start_webcheck(cx),
            "enter" if matches!(self.view, View::Sigma) => return self.start_sigma(cx),
            "enter" if matches!(self.view, View::CryptoPrim) => return self.run_cryptoprim(cx),
            "enter" if matches!(self.view, View::Symbolic) => return self.run_symbolic(cx),
            "enter" if matches!(self.view, View::Cloud) => return self.start_cloud(cx),
            "enter" if is_edit => buf.push('\n'),
            "escape" if !matches!(self.view, View::Catalog | View::Chef | View::Crack | View::Crypto | View::Exploit | View::Recon | View::PortScan | View::WebDisco | View::Fingerprint | View::Tls | View::ThreatIntel | View::SupplyChain | View::HostAudit | View::Rfid | View::Sdr | View::Disk | View::Memory | View::Proc | View::Fuzz | View::Plist | View::WebCheck | View::Sigma | View::CryptoPrim | View::Symbolic | View::Cloud | View::ToolCategories | View::Coverage | View::Clippy | View::Jwt | View::HashId | View::NumBase | View::Checksum | View::Uuid | View::Pem | View::Cidr | View::Epoch | View::Flights | View::Osint) => return self.go(View::Catalog, cx),
            "escape" if is_edit => {}
            "escape" => self.query.clear(),
            "enter" => match reverse::parse_repo(&self.query) {
                Some((o, r)) => return self.start_reverse(o, r, cx),
                None => return,
            },
            _ => match typed(ks) {
                Some(c) => buf.push_str(&c),
                _ => return,
            },
        }
        cx.notify();
    }

    fn back(&self, cx: &mut Context<Self>) -> impl IntoElement {
        button("back", "<- Back (Esc)").on_click(cx.listener(|this, _, _, cx| this.go(View::Catalog, cx)))
    }

    /// A "Send to Clippy" button that pipes `body` into the local assistant for
    /// analysis / decoding / translation. Used on every result.
    fn clippy_btn(&self, id: impl Into<SharedString>, title: &str, body: String, cx: &mut Context<Self>) -> gpui::Stateful<gpui::Div> {
        let title = title.to_string();
        button(id, "Send to Clippy")
            .bg(rgb(th().nav))
            .on_click(cx.listener(move |this, _, _, cx| this.clippy_analyze(title.clone(), body.clone(), cx)))
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let total: usize = self.cats.iter().map(|c| c.tools.len()).sum();
        let clippy_active = matches!(self.view, View::Clippy);
        let clippy_top = div().id("clippy-top").flex_none().px_2().pt_2().child(
            div()
                .id("clippy-card")
                .p_2()
                .rounded_lg()
                .bg(rgb(if clippy_active { th().surface_hi } else { th().surface }))
                .flex()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .hover(|d| d.bg(rgb(th().hover)))
                .on_click(cx.listener(|this, _, _, cx| this.go(View::Clippy, cx)))
                .child(img(self.clippy_img.clone()).w(px(24.)).h(px(46.)))
                .child(div().flex().flex_col().child(div().text_sm().text_color(rgb(th().text_hi)).child("Clippy")).child(div().text_xs().text_color(rgb(th().dim)).child("Local assistant"))),
        );
        let term_active = matches!(self.view, View::Terminal);
        let terminal_top = div().flex_none().px_2().pt_1().child(
            div()
                .id("terminal-top")
                .px_2()
                .py_2()
                .rounded_lg()
                .bg(rgb(if term_active { th().surface_hi } else { th().surface }))
                .flex()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .hover(|d| d.bg(rgb(th().hover)))
                .on_click(cx.listener(|this, _, _, cx| this.open_builtin("term", cx)))
                .child(div().w(px(28.)).h(px(46.)).flex().items_center().justify_center().font_family(MONO).text_xl().text_color(rgb(th().accent)).child(">_"))
                .child(div().flex().flex_col().child(div().text_sm().text_color(rgb(th().text_hi)).child("Terminal")).child(div().text_xs().text_color(rgb(th().dim)).child("Arch / Kali"))),
        );
        let mut side = div().id("sidebar-content").flex_1().min_h(px(0.)).overflow_y_scroll().p_2().gap_1().flex().flex_col();
        side = side.child(
            heading("CATALOG")
                .id("catalog-heading")
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.selected = None;
                    this.go(View::Catalog, cx);
                })),
        );
        side = side.child(self.search_bar("nav-search", true, cx));
        let entries = std::iter::once((None, "All tools".to_string(), total + BUILTINS.len()))
            .chain(std::iter::once((Some(self.cats.len()), "Built-in engines".to_string(), BUILTINS.len())))
            .chain(self.cats.iter().enumerate().map(|(i, c)| (Some(i), c.name.clone(), c.tools.len())));
        for (sel, name, n) in entries {
            let active = self.selected == sel && matches!(self.view, View::Catalog);
            let id = SharedString::from(format!("cat-{}", sel.map_or_else(|| "all".to_string(), |i| i.to_string())));
            side = side.child(
                div()
                    .id(id)
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .cursor_pointer()
                    .flex()
                    .justify_between()
                    .text_sm()
                    .text_color(rgb(if active { th().text_hi } else { th().muted }))
                    .when(active, |d| d.bg(rgb(th().surface)))
                    .hover(|d| d.bg(rgb(th().hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected = sel;
                        this.go(View::Catalog, cx);
                    }))
                    .child(name)
                    .child(div().text_color(rgb(th().dim)).child(n.to_string())),
            );
        }
        side = side.child(heading("EXTENDED CATEGORIES").pt_3());
        let total_ext = self.ext_blackarch.len() + self.ext_kali.len();
        side = side.child(
            button("ext-all", format!("All extended tools  ({total_ext})"))
                .bg(rgb(if matches!(self.view, View::Extended(ExtSource::All)) && self.ext_category.is_none() { th().surface_hi } else { th().nav }))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.ext_page = 0;
                    this.ext_category = None;
                    this.ext_mapped_only = false;
                    this.ext_reference_only = false;
                    this.go(View::Extended(ExtSource::All), cx);
                })),
        );
        let mut ext_counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for t in self.ext_blackarch.iter().chain(self.ext_kali.iter()) {
            *ext_counts.entry(t.category.clone()).or_default() += 1;
        }
        let mut ext_counts: Vec<(String, usize)> = ext_counts.into_iter().collect();
        ext_counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        for (i, (cat, n)) in ext_counts.iter().enumerate() {
            let c = cat.clone();
            let active = self.ext_category.as_ref() == Some(cat) && matches!(self.view, View::Extended(_));
            side = side.child(
                button(SharedString::from(format!("side-ext-cat-{i}")), format!("{cat}  ({n})"))
                    .bg(rgb(if active { th().surface_hi } else { th().nav }))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.ext_page = 0;
                        this.ext_category = Some(c.clone());
                        this.ext_mapped_only = false;
                        this.ext_reference_only = false;
                        this.go(View::Extended(ExtSource::All), cx);
                    })),
            );
        }
        let cats_active = matches!(self.view, View::ToolCategories);
        side = side.child(
            button("nav-cats", "Tool categories")
                .bg(rgb(if cats_active { th().surface_hi } else { th().nav }))
                .on_click(cx.listener(|this, _, _, cx| this.go(View::ToolCategories, cx))),
        );
        side = side.child(heading("SYSTEM").pt_3());
        for (label, id) in [("Engine coverage", "nav-cov"), ("Check updates", "nav-upd"), ("Settings", "nav-set")] {
            side = side.child(button(id, label).bg(rgb(th().nav)).on_click(cx.listener(move |this, _, _, cx| match id {
                "nav-cov" => this.go(View::Coverage, cx),
                "nav-upd" => this.check_updates(true, cx),
                _ => this.go(View::Settings, cx),
            })));
        }
        let footer = div()
            .flex_none()
            .px_3()
            .py_3()
            .border_t_1()
            .border_color(rgb(th().border))
            .flex()
            .flex_col()
            .gap_1()
            .child(div().text_xs().text_color(rgb(th().dim)).child("Powered by"))
            .child(img(self.logo.clone()).w(px(150.)).h(px(22.)));
        div().id("sidebar").w(px(self.sidebar_width)).h_full().flex_none().bg(rgb(th().bg1)).flex().flex_col().child(clippy_top).child(terminal_top).child(side).child(footer)
    }

    fn render_tool_categories(&self, cx: &mut Context<Self>) -> AnyElement {
        use std::collections::BTreeMap;
        let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for t in &self.ext_blackarch {
            counts.entry(t.category.as_str()).or_default().0 += 1;
        }
        for t in &self.ext_kali {
            counts.entry(t.category.as_str()).or_default().1 += 1;
        }
        let mut rows = div().flex().flex_col().gap_1();
        for (i, (group, (ba, kali))) in counts.iter().enumerate() {
            let g1 = group.to_string();
            let g2 = group.to_string();
            rows = rows.child(
                div()
                    .id(SharedString::from(format!("tool-cat-{i}")))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(rgb(th().panel))
                    .flex()
                    .gap_3()
                    .items_center()
                    .child(div().flex_1().text_color(rgb(th().text)).child(group.to_string()))
                    .child(div().text_xs().text_color(rgb(th().dim)).child(format!("BlackArch {ba}  Kali {kali}")))
                    .child(button(SharedString::from(format!("cat-ba-{i}")), "BlackArch").on_click(cx.listener(move |this, _, _, cx| {
                        this.ext_category = Some(g1.clone());
                        this.ext_page = 0;
                        this.ext_mapped_only = false;
                        this.ext_reference_only = false;
                        this.go(View::Extended(ExtSource::BlackArch), cx);
                    })))
                    .child(button(SharedString::from(format!("cat-kali-{i}")), "Kali").on_click(cx.listener(move |this, _, _, cx| {
                        this.ext_category = Some(g2.clone());
                        this.ext_page = 0;
                        this.ext_mapped_only = false;
                        this.ext_reference_only = false;
                        this.go(View::Extended(ExtSource::Kali), cx);
                    }))),
            );
        }
        div()
            .id("tool-categories")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)))
            .child(div().text_lg().child("Tool categories"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Functional groups across the BlackArch and Kali catalogs. Open a group to see its tools, native engine mapping and reference rows.",
            ))
            .child(rows)
            .into_any_element()
    }

    fn render_extended(&self, src: ExtSource, cx: &mut Context<Self>) -> AnyElement {
        let (title, all): (&str, Vec<&catalog::ExtTool>) = match src {
            ExtSource::BlackArch => ("BlackArch tools", self.ext_blackarch.iter().collect()),
            ExtSource::Kali => ("Kali tools", self.ext_kali.iter().collect()),
            ExtSource::All => ("All extended tools", self.ext_blackarch.iter().chain(self.ext_kali.iter()).collect()),
        };
        let q = self.query.to_lowercase();
        let mut cats: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for t in all.iter() {
            *cats.entry(t.category.clone()).or_default() += 1;
        }
        let mut cat_list: Vec<(String, usize)> = cats.into_iter().collect();
        cat_list.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let hits: Vec<&catalog::ExtTool> = all
            .iter()
            .copied()
            .filter(|t| q.is_empty() || t.tool.name.to_lowercase().contains(&q) || t.tool.desc.to_lowercase().contains(&q) || t.category.to_lowercase().contains(&q))
            .filter(|t| self.ext_category.as_ref().map_or(true, |c| &t.category == c))
            .filter(|t| !self.ext_mapped_only || t.tool.engine.is_some())
            .filter(|t| !self.ext_reference_only || t.tool.engine.is_none())
            .collect();
        let per = 80usize;
        let pages = (hits.len() + per - 1) / per;
        let page = self.ext_page.min(pages.saturating_sub(1));
        let mapped = hits.iter().filter(|t| t.tool.engine.is_some()).count();
        let mut top = div().flex().flex_wrap().gap_2().items_center().child(self.back(cx));
        for (label, source) in [("All sources", ExtSource::All), ("BlackArch", ExtSource::BlackArch), ("Kali", ExtSource::Kali)] {
            let active = src == source;
            top = top.child(
                button(SharedString::from(format!("ext-src-{label}")), label)
                    .when(active, |d| d.bg(rgb(th().good_bg)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.ext_page = 0;
                        this.go(View::Extended(source), cx);
                    })),
            );
        }
        if pages > 1 {
            top = top
                .child(button("ext-prev", "<- Prev").on_click(cx.listener(|this, _, _, cx| {
                    this.ext_page = this.ext_page.saturating_sub(1);
                    cx.notify();
                })))
                .child(button("ext-next", "Next ->").on_click(cx.listener(|this, _, _, cx| {
                    this.ext_page = this.ext_page.saturating_add(1);
                    cx.notify();
                })));
        }
        let mut rows = div().id("ext-list").flex().flex_col().gap_1();
        if hits.is_empty() {
            rows = rows.child(div().p_4().text_color(rgb(th().dim)).child("No tools match that search."));
        }
        for t in hits.iter().skip(page * per).take(per) {
            let name = t.tool.name.clone();
            let desc = t.tool.desc.clone();
            let url = t.tool.url.clone();
            let url_click = url.clone();
            let cat = t.category.clone();
            let engine = t.tool.engine;
            let id = SharedString::from(format!("ext-{}-{}", page, name));
            rows = rows.child(
                div()
                    .id(id)
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(rgb(th().panel))
                    .hover(|d| d.bg(rgb(th().hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| this.open_engine(engine, &url_click, cx)))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .items_center()
                            .child(div().text_color(rgb(th().text)).child(name))
                            .when_some(engine, |d, e| d.child(div().px_2().rounded_md().text_xs().bg(rgb(th().good_bg)).text_color(rgb(th().good)).child(format!("mapped: {}", e.label()))))
                            .when(engine.is_none(), |d| d.child(div().px_2().rounded_md().text_xs().bg(rgb(th().surface)).text_color(rgb(th().dim)).child("reference"))),
                    )
                    .when_some(engine, |d, e| d.child(div().text_xs().text_color(rgb(th().dim)).child(format!("native coverage: {}", e.capability()))))
                    .when(!desc.is_empty(), |d| d.child(div().text_xs().text_color(rgb(th().text)).child(desc)))
                    .child(div().text_xs().text_color(rgb(th().dim)).child(format!("{cat}   {url}"))),
            );
        }
        div()
            .id("extended")
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .px_4()
                    .pt_4()
                    .pb_2()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(div().text_lg().child(format!("{title}  ({} tools)", all.len())))
                    .child(div().text_sm().text_color(rgb(th().muted)).child(format!(
                        "Page {} of {}   {} results   {mapped} with a mapped native engine family. Tools are grouped by function across BlackArch and Kali; this is family mapping, not a byte-for-byte port of every upstream tool.",
                        page + 1,
                        pages.max(1),
                        hits.len(),
                    )))
                    .child(top)
                    .child(self.search_bar("ext-search", false, cx))
                    .child({
                        let mut chips = div().flex().flex_wrap().gap_1();
                        chips = chips.child(button("ext-cat-all", format!("All ({})", all.len())).when(self.ext_category.is_none(), |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(|this, _, _, cx| {
                            this.ext_category = None;
                            this.ext_page = 0;
                            cx.notify();
                        })));
                        for (cat, n) in cat_list.iter().take(18) {
                            let c = cat.clone();
                            let active = self.ext_category.as_ref() == Some(cat);
                            chips = chips.child(button(SharedString::from(format!("ext-cat-{cat}")), format!("{cat} ({n})")).when(active, |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(move |this, _, _, cx| {
                                this.ext_category = Some(c.clone());
                                this.ext_page = 0;
                                cx.notify();
                            })));
                        }
                        chips = chips.child(button("ext-mapped", "Mapped only").when(self.ext_mapped_only, |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(|this, _, _, cx| {
                            this.ext_mapped_only = !this.ext_mapped_only;
                            if this.ext_mapped_only {
                                this.ext_reference_only = false;
                            }
                            this.ext_page = 0;
                            cx.notify();
                        })));
                        chips = chips.child(button("ext-ref", "Reference only").when(self.ext_reference_only, |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(|this, _, _, cx| {
                            this.ext_reference_only = !this.ext_reference_only;
                            if this.ext_reference_only {
                                this.ext_mapped_only = false;
                            }
                            this.ext_page = 0;
                            cx.notify();
                        })));
                        chips
                    }),
            )
            .child(div().id("ext-scroll").flex_1().min_h(px(0.)).overflow_y_scroll().px_3().pb_3().child(rows))
            .into_any_element()
    }

    fn render_catalog(&self, cx: &mut Context<Self>) -> (AnyElement, usize) {
        let q = self.query.to_lowercase();
        let total: usize = self.cats.iter().map(|c| c.tools.len()).sum();
        let header = div()
            .px_4()
            .pt_4()
            .pb_2()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().text_lg().child("Catalog")),
            )
            .child(div().text_sm().text_color(rgb(th().muted)).child(format!(
                "{total} catalog tools and {} built-in engines. Every row opens its native engine; reference rows open their project page.",
                BUILTINS.len()
            )))
            .child(self.search_bar("catalog-search", false, cx));
        let mut list = div().id("tools").flex_1().min_h(px(0.)).overflow_y_scroll().px_3().pb_3().flex().flex_col().gap_1();
        let mut shown = 0;
        let show_builtins = self.selected.is_none() || self.selected == Some(self.cats.len());
        if show_builtins {
            let hits: Vec<&'static Builtin> = BUILTINS.iter().filter(|b| builtin_matches(b, &q)).collect();
            if !hits.is_empty() {
                list = list.child(heading("BUILT-IN ENGINES"));
                for group in BUILTIN_GROUPS {
                    let group_hits: Vec<&'static Builtin> = hits.iter().copied().filter(|b| b.group == *group).collect();
                    if group_hits.is_empty() {
                        continue;
                    }
                    list = list.child(div().pt_2().text_xs().text_color(rgb(th().dim)).child(*group));
                    for b in group_hits {
                        shown += 1;
                        list = list.child(self.builtin_row(b, cx));
                    }
                }
            }
        }
        for (ci, cat) in self.cats.iter().enumerate() {
            if self.selected.is_some_and(|s| s != ci) {
                continue;
            }
            let hits: Vec<&Tool> = cat.tools.iter().filter(|t| q.is_empty() || t.name.to_lowercase().contains(&q) || t.url.to_lowercase().contains(&q) || t.desc.to_lowercase().contains(&q)).collect();
            if hits.is_empty() {
                continue;
            }
            list = list.child(heading(cat.name.to_uppercase()));
            for t in hits {
                shown += 1;
                let url = t.url.clone();
                let engine = t.engine;
                list = list.child(
                    div()
                        .id(SharedString::from(format!("{ci}-{}", t.url)))
                        .px_3()
                        .py_2()
                        .rounded_md()
                        .bg(rgb(th().panel))
                        .hover(|d| d.bg(rgb(th().hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| this.open_engine(engine, &url, cx)))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .items_center()
                                .child(div().text_color(rgb(th().text)).child(t.name.clone()))
                                .when_some(t.engine, |d, e| d.child(div().px_2().rounded_md().text_xs().bg(rgb(th().good_bg)).text_color(rgb(th().good)).child(format!("native: {}", e.label()))))
                                .when(t.engine.is_none(), |d| d.child(div().px_2().rounded_md().text_xs().bg(rgb(th().surface)).text_color(rgb(th().dim)).child("reference"))),
                        )
                        .when(!t.desc.is_empty(), |d| d.child(div().text_xs().text_color(rgb(th().text)).child(t.desc.clone())))
                        .child(div().text_xs().text_color(rgb(th().dim)).child(t.url.clone()))
                        .when(!t.note.is_empty(), |d| d.child(div().text_xs().text_color(rgb(th().warn)).child(t.note.clone()))),
                );
            }
        }
        if shown == 0 {
            list = list.child(div().p_4().text_color(rgb(th().dim)).child("No tools or engines match that search."));
        }
        (div().id("catalog-pane").flex_1().min_h(px(0.)).flex().flex_col().child(header).child(list).into_any_element(), shown)
    }

    fn render_reverse(&self, name: &str, res: Option<&Result<reverse::Reversed, String>>, cx: &mut Context<Self>) -> AnyElement {
        let pane = div().id("reverse").flex_1().overflow_y_scroll().p_4().flex().flex_col().gap_3();
        let muted = |t: String| div().text_sm().text_color(rgb(th().dim)).child(t);
        match res {
            None => pane.child(div().flex().child(self.back(cx))).child(div().text_lg().child(name.to_string())).child(muted("Fetching metadata, README and file tree, then writing the prompt...".into())),
            Some(Err(e)) => pane.child(div().flex().child(self.back(cx))).child(div().text_lg().child(name.to_string())).child(div().text_color(rgb(th().error)).child(e.clone())),
            Some(Ok(r)) => {
                let (prompt, gh) = (r.prompt.clone(), format!("https://github.com/{}", r.repo.full_name));
                let gr = gh.replacen("github.com", "gitreverse.com", 1);
                let facts: Vec<String> = [
                    (!r.repo.language.is_empty()).then(|| r.repo.language.clone()),
                    (!r.repo.license.is_empty()).then(|| r.repo.license.clone()),
                    Some(format!("* {}", r.repo.stars)),
                    Some(format!("{} files", r.repo.tree.len())),
                ]
                .into_iter()
                .flatten()
                .collect();
                let mut text = div().flex().flex_col().p_3().rounded_md().bg(rgb(th().panel)).text_sm();
                for line in r.prompt.lines() {
                    text = text.child(div().min_h(px(14.)).child(line.to_string()));
                }
                pane.child(
                    div()
                        .flex()
                        .gap_2()
                        .child(self.back(cx))
                        .child(button("copy", "Copy prompt").on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(prompt.clone()))))
                        .child(button("gh", "GitHub").on_click(move |_, _, cx| cx.open_url(&gh)))
                        .child(button("gr", "gitreverse.com").on_click(move |_, _, cx| cx.open_url(&gr))),
                )
                .child(div().text_lg().child(format!("{} -> reverse-engineered prompt", r.repo.full_name)))
                .child(muted(r.repo.description.clone()))
                .child(muted(facts.join("  .  ")))
                .child(div().text_xs().text_color(rgb(th().warn)).child(r.source.clone()))
                .child(text)
            }
        }
        .into_any_element()
    }

    fn render_analysis(&self, res: Option<&Result<Bundle, String>>, tab: Tab, cx: &mut Context<Self>) -> AnyElement {
        let pane = div().id("analysis").flex_1().overflow_y_scroll().p_4().flex().flex_col().gap_2();
        let top = div().flex().gap_2().child(self.back(cx)).child(button("open2", "Open file...").on_click(cx.listener(|this, _, _, cx| this.open_file(cx))));
        let b = match res {
            None => return pane.child(top).child("Analyzing...").into_any_element(),
            Some(Err(e)) => return pane.child(top).child(div().text_color(rgb(th().error)).child(e.clone())).into_any_element(),
            Some(Ok(b)) => b,
        };
        let mut tabs = div().flex().flex_wrap().gap_1().py_1();
        for (t, label) in TABS {
            let relevant = match t {
                Tab::Dotnet => b.dotnet.is_some(),
                Tab::Evtx => b.evtx.is_some(),
                Tab::Packets => b.pcap.is_some(),
                Tab::Archive => b.archive.is_some(),
                Tab::Registry => b.registry.is_some(),
                Tab::Pdb => b.pdb.is_some(),
                _ => true,
            };
            if !relevant {
                continue;
            }
            let (t, active) = (*t, *t == tab);
            tabs = tabs.child(
                button(format!("tab-{label}"), *label)
                    .when(active, |d| d.bg(rgb(th().surface_hi)).text_color(rgb(th().text_hi)))
                    .when(!active, |d| d.bg(rgb(th().panel)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let View::Analysis(_, cur) = &mut this.view {
                            *cur = t;
                            cx.notify();
                        }
                    })),
            );
        }
        let body = match tab {
            Tab::Overview => self.tab_overview(b),
            Tab::Functions => self.tab_functions(b, cx),
            Tab::CallGraph => self.tab_callgraph(b, cx),
            Tab::Disasm => mono_block(capped(&b.report.disasm)).into_any_element(),
            Tab::Emulate => self.tab_emulate(b),
            Tab::Symbolic => self.tab_symbolic(b),
            Tab::Strings => mono_block(capped(&b.report.strings)).into_any_element(),
            Tab::Detect => self.tab_detect(b),
            Tab::Indicators => self.tab_indicators(b),
            Tab::Carve => self.tab_carve(b),
            Tab::Yara => self.tab_yara(b),
            Tab::Secrets => self.tab_secrets(b),
            Tab::Packets => self.tab_packets(b, cx),
            Tab::Archive => self.tab_archive(b, cx),
            Tab::Dotnet => self.tab_dotnet(b, cx),
            Tab::Evtx => self.tab_evtx(b, cx),
            Tab::Registry => self.tab_registry(b),
            Tab::Pdb => self.tab_pdb(b),
        };
        let name = b.report.path.rsplit(['/', '\\']).next().unwrap_or("file").to_string();
        pane.child(top)
            .child(div().flex().gap_2().items_center().child(div().text_lg().child(name.clone())).child(self.clippy_btn("an-clip", &name, analysis_summary(b), cx)))
            .child(tabs)
            .child(body)
            .into_any_element()
    }

    fn tab_overview(&self, b: &Bundle) -> AnyElement {
        let r = &b.report;
        let overview = vec![
            format!("Size      {} bytes", r.size),
            format!("Format    {}", r.format),
            format!("Arch      {}", if r.arch.is_empty() { "-" } else { &r.arch }),
            format!("Entry     {}", r.entry.map_or("-".into(), |e| format!("{e:#x}"))),
            format!("Entropy   {:.3} / 8", r.entropy),
            format!("MD5       {}", r.md5),
            format!("SHA-1     {}", r.sha1),
            format!("SHA-256   {}", r.sha256),
        ];
        let sections: Vec<String> = std::iter::once(format!("{:<24} {:>18} {:>12} {:>10} {:>8}", "name", "vaddr", "size", "offset", "entropy"))
            .chain(r.sections.iter().map(|s| format!("{:<24} {:>#18x} {:>#12x} {:>#10x} {:>8.3}", s.name, s.vaddr, s.size, s.offset, s.entropy)))
            .collect();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(mono_block(overview))
            .when(!r.notes.is_empty(), |d| d.child(div().text_sm().text_color(rgb(th().warn)).children(r.notes.iter().map(|n| div().child(format!("- {n}"))))))
            .child(heading(format!("Sections ({})", r.sections.len())))
            .child(mono_block(sections))
            .child(heading(format!("Libraries ({})", r.libraries.len())))
            .child(mono_block(capped(&r.libraries)))
            .child(heading(format!("Imports ({})", r.imports.len())))
            .child(mono_block(capped(&r.imports.iter().map(|s| pretty_sym(s)).collect::<Vec<_>>())))
            .child(heading(format!("Exports ({})", r.exports.len())))
            .child(mono_block(capped(&r.exports.iter().map(|s| pretty_sym(s)).collect::<Vec<_>>())))
            .child(heading("Hex (first 512 bytes)"))
            .child(mono_block(r.hex.clone()))
            .into_any_element()
    }

    fn tab_callgraph(&self, b: &Bundle, cx: &mut Context<Self>) -> AnyElement {
        if b.funcs.is_empty() {
            return mono_block(vec!["No functions discovered, so no call graph.".into()]).into_any_element();
        }
        let cg = &b.cg;
        let n = b.funcs.len();
        let roots = (0..n).filter(|&i| cg.is_root(i)).count();
        let leaves = (0..n).filter(|&i| cg.is_leaf(i)).count();
        let recursive = (0..n).filter(|&i| cg.is_recursive(i)).count();
        let mut summary = vec![
            format!("Functions   {n}"),
            format!("Call edges  {}", cg.edges),
            format!("Roots       {roots}   (no callers - entry points / unreferenced)"),
            format!("Leaves      {leaves}   (call nothing)"),
            format!("Recursive   {recursive}"),
        ];
        summary.extend(cg.notes.iter().cloned());

        // Most-called functions (by number of callers).
        let mut by_callers: Vec<usize> = (0..n).collect();
        by_callers.sort_by_key(|&i| std::cmp::Reverse(cg.nodes[i].callers.len()));
        let hot: Vec<usize> = by_callers.into_iter().filter(|&i| !cg.nodes[i].callers.is_empty()).take(20).collect();

        let row = |this_sel: usize, i: usize, prefix: String| {
            let name = pretty_sym(&b.funcs[i].name);
            let addr = b.funcs[i].addr;
            div()
                .id(SharedString::from(format!("cg-{prefix}-{i}")))
                .px_1()
                .min_h(px(14.))
                .cursor_pointer()
                .when(i == this_sel, |d| d.bg(rgb(th().surface)).text_color(rgb(th().text_hi)))
                .hover(|d| d.bg(rgb(th().hover)))
                .on_click(cx.listener(move |t, _, _, cx| {
                    t.func_sel = i;
                    cx.notify();
                }))
                .child(format!("{prefix}{addr:>#12x}  {name}"))
        };

        let sel = self.func_sel.min(n - 1);
        let mut hot_block = div().flex().flex_none().flex_col().p_2().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
        if hot.is_empty() {
            hot_block = hot_block.child(div().child("(no resolved call targets)".to_string()));
        }
        for &i in &hot {
            hot_block = hot_block.child(row(sel, i, format!("{:>4}x  ", cg.nodes[i].callers.len())));
        }

        let sel_name = pretty_sym(&b.funcs[sel].name);
        let callees = &cg.nodes[sel].callees;
        let callers = &cg.nodes[sel].callers;
        let mut callee_block = div().flex().flex_none().flex_col().p_2().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
        if callees.is_empty() {
            callee_block = callee_block.child(div().child("(calls nothing resolved)".to_string()));
        }
        for &i in callees.iter().take(MAX_ROWS) {
            callee_block = callee_block.child(row(sel, i, "-> ".into()));
        }
        let mut caller_block = div().flex().flex_none().flex_col().p_2().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
        if callers.is_empty() {
            caller_block = caller_block.child(div().child("(no resolved callers)".to_string()));
        }
        for &i in callers.iter().take(MAX_ROWS) {
            caller_block = caller_block.child(row(sel, i, "<- ".into()));
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Call graph summary (GraphFunctionCalls)"))
            .child(mono_block(summary))
            .child(heading("Most-called functions (click to inspect)"))
            .child(hot_block)
            .child(heading(format!("Selected: {sel_name} @ {:#x}", b.funcs[sel].addr)))
            .child(heading(format!("Calls ({})", callees.len())))
            .child(callee_block)
            .child(heading(format!("Called by ({})", callers.len())))
            .child(caller_block)
            .into_any_element()
    }

    fn tab_functions(&self, b: &Bundle, cx: &mut Context<Self>) -> AnyElement {
        if b.funcs.is_empty() {
            return mono_block(vec![
                format!("No functions discovered for {}.", if b.report.arch.is_empty() { b.report.format.clone() } else { b.report.arch.clone() }),
                "Discovery needs symbols or x86 / x64 prologues.".into(),
            ])
            .into_any_element();
        }
        let sel = self.func_sel.min(b.funcs.len() - 1);
        let from_symbols = b.funcs.iter().filter(|f| f.symbol).count();
        let mut rows = div()
            .id("fn-rows")
            .max_h(px(260.))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .p_2()
            .rounded_md()
            .bg(rgb(th().panel))
            .text_xs()
            .font_family(MONO);
        for (i, f) in b.funcs.iter().take(400).enumerate() {
            rows = rows.child(
                div()
                    .id(SharedString::from(format!("fn-{i}")))
                    .px_1()
                    .min_h(px(14.))
                    .cursor_pointer()
                    .when(i == sel, |d| d.bg(rgb(th().surface)).text_color(rgb(th().text_hi)))
                    .hover(|d| d.bg(rgb(th().hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.func_sel = i;
                        cx.notify();
                    }))
                    .child(format!("{:>#12x} {:>7}  {:<8}  {}", f.addr, f.size, if f.symbol { "symbol" } else { "prologue" }, pretty_sym(&f.name))),
            );
        }
        let f = &b.funcs[sel];
        let callers = functions::callers(&b.data, &b.report.arch, f.addr);
        let header = vec![
            format!("Function  {}  at {:#x}  ({} bytes, {})", pretty_sym(&f.name), f.addr, f.size, if f.symbol { "symbol" } else { "prologue sweep" }),
            format!("Callers   {}", if callers.is_empty() { "(none found)".to_string() } else { callers.iter().take(40).map(|c| format!("{c:#x}")).collect::<Vec<_>>().join(", ") }),
            format!("Found {} functions: {from_symbols} from symbols, {} from prologues", b.funcs.len(), b.funcs.len() - from_symbols),
        ];
        let has_code = !b.data.is_empty() && (f.addr as usize) < b.data.len();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Function list (click to inspect)"))
            .child(rows)
            .child(mono_block(header))
            .child(heading("Disassembly"))
            .child(mono_block(if has_code { functions::disasm_arch(&b.data, f, &b.report.arch, 120) } else { vec!["Function body is outside the kept file data.".into()] }))
            .child(heading("Pseudo-C (approximate decompiler)"))
            .child(mono_block(if has_code { functions::pseudo_c_arch(&b.data, f, &b.report.arch, 80) } else { vec!["No code bytes.".into()] }))
            .into_any_element()
    }

    fn tab_emulate(&self, b: &Bundle) -> AnyElement {
        match &b.emu {
            Err(e) => mono_block(vec![e.clone()]).into_any_element(),
            Ok(r) => div()
                .flex()
                .flex_col()
                .gap_2()
                .child(heading("Micro-emulator: entry point on a synthetic stack"))
                .child(mono_block(emu::describe(r, 400)))
                .child(div().text_xs().text_color(rgb(th().dim)).child(
                    "Subset: mov, lea, add/sub, logic, push/pop, branches, call/ret. No syscalls and no execution of the file. Other instructions stop the run.",
                ))
                .into_any_element(),
        }
    }

    fn tab_symbolic(&self, b: &Bundle) -> AnyElement {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Bounded symbolic executor: entry point paths"))
            .child(mono_block(symexec::describe(&b.sym, 20)))
            .child(div().text_xs().text_color(rgb(th().dim)).child(
                "The engine marks stack arguments as symbolic bytes, forks on data-dependent branches, and uses the native SAT solver to produce an input for each feasible path. It never runs the file.",
            ))
            .into_any_element()
    }

    fn tab_registry(&self, b: &Bundle) -> AnyElement {
        match &b.registry {
            None => mono_block(vec!["Not a Windows registry hive (no regf header).".into()]).into_any_element(),
            Some(Err(e)) => mono_block(vec![e.clone()]).into_any_element(),
            Some(Ok(r)) => div()
                .flex()
                .flex_col()
                .gap_2()
                .child(heading("Windows registry hive: keys, values and persistence paths"))
                .child(mono_block(registry::describe(r, 600)))
                .into_any_element(),
        }
    }

    fn tab_pdb(&self, b: &Bundle) -> AnyElement {
        match &b.pdb {
            None => mono_block(vec!["Not a PDB file.".into()]).into_any_element(),
            Some(Err(e)) => mono_block(vec![e.clone()]).into_any_element(),
            Some(Ok(lines)) => div().flex().flex_col().gap_2().child(heading("PDB symbols")).child(mono_block(lines.clone())).into_any_element(),
        }
    }

    fn tab_indicators(&self, b: &Bundle) -> AnyElement {
        let i = &b.ioc;
        let list = |v: &Vec<String>, empty: &str| if v.is_empty() { vec![empty.to_string()] } else { capped(v) };
        let tech: Vec<String> = i.techniques.iter().map(|(id, name)| format!("{id:<10} {name}")).collect();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading(format!("MITRE ATT&CK techniques ({})", i.techniques.len())))
            .child(mono_block(if tech.is_empty() { vec!["(no ATT&CK behaviour matched)".into()] } else { tech }))
            .child(heading(format!("URLs ({})", i.urls.len())))
            .child(mono_block(list(&i.urls, "(none)")))
            .child(heading(format!("Domains ({})", i.domains.len())))
            .child(mono_block(list(&i.domains, "(none)")))
            .child(heading(format!("Emails ({})", i.emails.len())))
            .child(mono_block(list(&i.emails, "(none)")))
            .child(heading(format!("IP addresses ({})", i.ips.len())))
            .child(mono_block(list(&i.ips, "(none)")))
            .child(heading(format!("CVEs ({})", i.cves.len())))
            .child(mono_block(list(&i.cves, "(none)")))
            .child(heading(format!("Handles ({})", i.handles.len())))
            .child(mono_block(list(&i.handles, "(none)")))
            .child(heading(format!("Embedded modules, memory image scan ({})", i.modules.len())))
            .child(mono_block(if i.modules.is_empty() { vec!["(no page-aligned PE or ELF images found)".into()] } else { i.modules.clone() }))
            .into_any_element()
    }

    fn tab_detect(&self, b: &Bundle) -> AnyElement {
        let d = &b.det;
        let packers = if d.packers.is_empty() { vec!["(no packer/compiler signatures matched)".into()] } else { d.packers.clone() };
        let checksec: Vec<String> = d.checksec.iter().map(|(k, v)| format!("{k:<22} {v}")).collect();
        let caps = if d.capabilities.is_empty() { vec!["(no capability tags)".into()] } else { d.capabilities.iter().map(|c| format!("- {c}")).collect() };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Packer / compiler / runtime (DIE-style)"))
            .child(mono_block(packers))
            .child(heading("Binary hardening (checksec)"))
            .child(mono_block(if checksec.is_empty() { vec!["(not an executable)".into()] } else { checksec }))
            .when_some(d.imphash.clone(), |el, h| el.child(heading("PE imphash")).child(mono_block(vec![h])))
            .child(heading("Capabilities (capa-style)"))
            .child(mono_block(caps))
            .into_any_element()
    }

    fn tab_carve(&self, b: &Bundle) -> AnyElement {
        let hits: Vec<String> = if b.carve.is_empty() {
            vec!["(no embedded file signatures found)".into()]
        } else {
            b.carve.iter().map(|h| format!("{:>#10x}  {}", h.offset, h.label)).collect()
        };
        let ramp = ['.', ':', '-', '=', '+', '*', '#', '%', '@'];
        let bars: Vec<String> = b
            .emap
            .iter()
            .take(MAX_ROWS)
            .map(|&(off, e)| {
                let n = ((e / 8.0) * 48.0).round() as usize;
                let ch = ramp[(((e / 8.0) * (ramp.len() - 1) as f64).round() as usize).min(ramp.len() - 1)];
                format!("{off:>#10x}  {} {:.2}", ch.to_string().repeat(n.max(1)), e)
            })
            .collect();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading(format!("Embedded files (binwalk-style) - {}", b.carve.len())))
            .child(mono_block(hits))
            .when_some(b.uefi.as_ref(), |d, fw| {
                d.child(heading(format!("UEFI firmware volumes ({}) - {} files", fw.volumes.len(), fw.files.len())))
                    .child(mono_block(uefi::describe(fw, 400)))
                    .child(div().text_xs().text_color(rgb(th().dim)).child("Volumes, FFS files and section types. Compressed sections are listed but not decompressed, and no code is run."))
            })
            .child(heading("Entropy map (long/dense bar = packed or encrypted)"))
            .child(mono_block(bars))
            .into_any_element()
    }

    fn tab_yara(&self, b: &Bundle) -> AnyElement {
        if b.yara.is_empty() {
            return mono_block(vec!["No built-in YARA rules matched.".into()]).into_any_element();
        }
        let mut col = div().flex().flex_col().gap_2();
        for m in &b.yara {
            let mut lines = vec![format!("rule {}   // {}", m.rule, m.meta)];
            lines.extend(m.strings.iter().map(|(s, off)| format!("    {:>#10x}  {s}", off)));
            col = col.child(mono_block(lines));
        }
        col.into_any_element()
    }

    fn tab_secrets(&self, b: &Bundle) -> AnyElement {
        let lines: Vec<String> = if b.secrets.is_empty() {
            vec!["No hardcoded secrets or keys found.".into()]
        } else {
            std::iter::once(format!("{:<28} {:>10}  value", "kind", "offset"))
                .chain(b.secrets.iter().map(|f| format!("{:<28} {:>#10x}  {}", f.kind, f.offset, f.snippet)))
                .collect()
        };
        div().flex().flex_col().gap_2().child(heading(format!("Hardcoded secrets (Gitleaks-style) - {}", b.secrets.len()))).child(mono_block(lines)).into_any_element()
    }

    fn tab_evtx(&self, b: &Bundle, cx: &mut Context<Self>) -> AnyElement {
        let log = match &b.evtx {
            None => return mono_block(vec!["Not an EVTX file. Open a Windows event log (.evtx) to build a timeline and run the high-signal detections.".into()]).into_any_element(),
            Some(Err(e)) => return mono_block(vec![format!("EVTX parse failed: {e}")]).into_any_element(),
            Some(Ok(l)) => l,
        };
        let sel = self.evtx_sel.min(log.events.len().saturating_sub(1));
        let mut rows = div().id("evtx-rows").max_h(px(260.)).overflow_y_scroll().flex().flex_col().p_2().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
        if log.events.is_empty() {
            rows = rows.child("(no events)");
        }
        for (i, e) in log.events.iter().take(MAX_ROWS).enumerate() {
            rows = rows.child(
                div()
                    .id(SharedString::from(format!("evtx-{i}")))
                    .px_1()
                    .min_h(px(14.))
                    .cursor_pointer()
                    .when(i == sel, |d| d.bg(rgb(th().surface)).text_color(rgb(th().text_hi)))
                    .hover(|d| d.bg(rgb(th().hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.evtx_sel = i;
                        cx.notify();
                    }))
                    .child(format!(
                        "{:<30}  {:<6} L{}  {:<30}  {}",
                        e.time.chars().take(30).collect::<String>(),
                        e.id,
                        e.level,
                        e.provider.chars().take(30).collect::<String>(),
                        e.computer
                    )),
            );
        }
        let detail = log.events.get(sel).map(evtx::event_detail).unwrap_or_else(|| vec!["(no event selected)".into()]);
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Event log summary (Chainsaw / Hayabusa style)"))
            .child(mono_block(evtx::describe(log, 20)))
            .child(heading(format!("High-signal detections ({})", log.suspicious.len())))
            .child(mono_block(if log.suspicious.is_empty() { vec!["(none of the built-in detections fired)".into()] } else { log.suspicious.clone() }))
            .child(heading(format!("Timeline ({} events, click to inspect)", log.events.len())))
            .child(rows)
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(heading("Selected event"))
                    .when_some(log.events.get(sel), |d, e| {
                        let body = evtx::event_detail(e).join("\n");
                        d.child(self.clippy_btn("evtx-clip", &format!("EVTX event {}", e.id), body, cx))
                    }),
            )
            .child(mono_block(detail))
            .child(div().text_xs().text_color(rgb(th().dim)).child(
                "The EVTX container and BinXML are parsed natively; detections cover log clearing, failed logons, service/task creation, account changes, PowerShell script blocks, Defender hits and network-share access. Nothing is executed.",
            ))
            .into_any_element()
    }

    fn tab_dotnet(&self, b: &Bundle, cx: &mut Context<Self>) -> AnyElement {
        let img = match &b.dotnet {
            None => return mono_block(vec!["Not a .NET assembly: this PE has no CLI header. Open a .dll or .exe built for .NET / .NET Framework.".into()]).into_any_element(),
            Some(Err(e)) => return mono_block(vec![format!(".NET metadata could not be read: {e}")]).into_any_element(),
            Some(Ok(i)) => i,
        };
        let selected = self.dotnet_type.min(img.types.len().saturating_sub(1));
        // <Module> and a few metadata-only types have no methods; land on the first real type.
        let ti = if img.types.get(selected).is_some_and(|t| t.method_rows.is_empty()) {
            img.types.iter().position(|t| !t.method_rows.is_empty()).unwrap_or(selected)
        } else {
            selected
        };
        let ty = img.types.get(ti);
        let mut type_rows = div().id("dn-types").max_h(px(230.)).overflow_y_scroll().flex().flex_col().p_2().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
        for (i, t) in img.types.iter().take(MAX_ROWS).enumerate() {
            let name = format!("[{i:>4}] {:<46} {:>4} meth {:>4} fld  {}", t.full_name(), t.method_rows.len(), t.field_rows.len(), dotnet::type_flags(t.flags));
            type_rows = type_rows.child(
                div()
                    .id(SharedString::from(format!("dn-type-{i}")))
                    .px_1()
                    .min_h(px(14.))
                    .cursor_pointer()
                    .when(i == ti, |d| d.bg(rgb(th().surface)).text_color(rgb(th().text_hi)))
                    .hover(|d| d.bg(rgb(th().hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.dotnet_type = i;
                        this.dotnet_method = 0;
                        cx.notify();
                    }))
                    .child(name),
            );
        }
        let method_rows: &[u32] = ty.map(|t| t.method_rows.as_slice()).unwrap_or(&[]);
        let mi = self.dotnet_method.min(method_rows.len().saturating_sub(1));
        let mut method_box = div().id("dn-methods").max_h(px(210.)).overflow_y_scroll().flex().flex_col().p_2().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
        if method_rows.is_empty() {
            method_box = method_box.child("(this type has no methods)");
        }
        for (i, row) in method_rows.iter().take(400).enumerate() {
            let label = img.methods.get(*row as usize - 1).map(|m| format!("[{i:>3}] {}", m.display)).unwrap_or_else(|| format!("[{i:>3}] method row {row}"));
            method_box = method_box.child(
                div()
                    .id(SharedString::from(format!("dn-method-{i}")))
                    .px_1()
                    .min_h(px(14.))
                    .cursor_pointer()
                    .when(i == mi, |d| d.bg(rgb(th().surface)).text_color(rgb(th().text_hi)))
                    .hover(|d| d.bg(rgb(th().hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.dotnet_method = i;
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        let method = method_rows.get(mi).and_then(|r| (*r as usize).checked_sub(1)).and_then(|i| img.methods.get(i));
        let field_lines: Vec<String> = match ty {
            Some(t) => t
                .field_rows
                .iter()
                .filter_map(|r| (*r as usize).checked_sub(1))
                .filter_map(|i| img.fields.get(i))
                .map(|f| format!("0x{:04x}  {:<32} {}", f.flags, f.name, f.signature))
                .collect(),
            None => Vec::new(),
        };
        let il = method.map(|m| dotnet::il_lines(img, m, 500)).unwrap_or_else(|| vec!["Select a type and method to disassemble IL.".into()]);
        let title = ty.map(|t| t.full_name()).unwrap_or_else(|| "(no types)".into());
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("CLI / metadata summary"))
            .child(mono_block(dotnet::describe(img, 0)))
            .child(heading(format!("Types ({}) - click to inspect", img.types.len())))
            .child(type_rows)
            .child(heading(format!("Methods in {title} ({})", method_rows.len())))
            .child(method_box)
            .child(heading(format!("Fields in {title} ({})", field_lines.len())))
            .child(mono_block(if field_lines.is_empty() { vec!["(this type has no fields)".into()] } else { field_lines }))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(heading("CIL / IL disassembly"))
                    .when_some(method, |d, m| {
                        let body = il.join("\n");
                        d.child(self.clippy_btn("dn-clip", &m.display, body, cx))
                    }),
            )
            .child(mono_block(il))
            .when(!img.type_refs.is_empty(), |d| {
                let mut refs: Vec<String> = img.type_refs.iter().take(120).cloned().collect();
                if img.type_refs.len() > 120 {
                    refs.push(format!("... {} more referenced types", img.type_refs.len() - 120));
                }
                d.child(heading(format!("Referenced types ({})", img.type_refs.len()))).child(mono_block(refs))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child(
                "Read-only: ECMA-335 metadata, method signatures with resolved type names, and IL with token-resolved calls, fields and strings. No code is executed, no runtime is installed.",
            ))
            .into_any_element()
    }

    fn tab_packets(&self, b: &Bundle, cx: &mut Context<Self>) -> AnyElement {
        match &b.pcap {
            None => mono_block(vec!["Not a capture. Open a .pcap or .pcapng file to decode packets.".into()]).into_any_element(),
            Some(Err(e)) => mono_block(vec![e.clone()]).into_any_element(),
            Some(Ok(cap)) => {
                let pkts: Vec<String> = cap.packets.iter().take(MAX_ROWS).map(|p| format!("{:>6}  {}", p.no, p.summary)).collect();
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(heading(format!("{} capture - {} packets", cap.link, cap.total)))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .items_center()
                            .child(heading(format!("Hosts and requests: DNS / HTTP / TLS SNI ({})", cap.app.len())))
                            .when(!cap.app.is_empty(), |d| d.child(self.clippy_btn("clippy-pcap", "Network capture (DNS/HTTP/TLS)", cap.app.join("\n"), cx))),
                    )
                    .child(mono_block(if cap.app.is_empty() { vec!["(no DNS, HTTP or TLS ClientHello seen)".into()] } else { capped(&cap.app) }))
                    .child(heading(format!("Suricata-style alerts ({})", cap.alerts.len())))
                    .child(mono_block(if cap.alerts.is_empty() { vec!["(no payload rule matched)".into()] } else { capped(&cap.alerts) }))
                    .child(heading(format!("HTTP detail and streams ({})", cap.http.len())))
                    .child(mono_block(if cap.http.is_empty() { vec!["(no HTTP request, response or stream preview)".into()] } else { capped(&cap.http) }))
                    .child(heading(format!("TLS certificates ({})", cap.tls.len())))
                    .child(mono_block(if cap.tls.is_empty() { vec!["(no TLS Certificate handshake found)".into()] } else { capped(&cap.tls) }))
                    .child(heading(format!("ICMP / DHCP / ARP ({})", cap.icmp.len())))
                    .child(mono_block(if cap.icmp.is_empty() { vec!["(none)".into()] } else { capped(&cap.icmp) }))
                    .when(!cap.arp.is_empty(), |d| d.child(heading(format!("ARP observations ({})", cap.arp.len()))).child(mono_block(capped(&cap.arp))))
                    .child(heading(format!("Flow log: time, duration, packets, bytes A -> B ({})", cap.flows.len())))
                    .child(mono_block(if cap.flows.is_empty() { vec!["(no timed flows in this capture)".into()] } else { capped(&cap.flows) }))
                    .child(heading(format!("Conversations ({})", cap.convs.len())))
                    .child(mono_block(capped(&cap.convs)))
                    .child(heading("Packets"))
                    .child(mono_block(pkts))
                    .into_any_element()
            }
        }
    }

    fn tab_archive(&self, b: &Bundle, cx: &mut Context<Self>) -> AnyElement {
        let deep: Vec<gpui::Div> = {
            b.archive_deep.iter().enumerate().map(|(i, (t, lines))| {
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().flex().gap_2().items_center().child(heading(t.clone())).child(self.clippy_btn(format!("clippy-deep-{i}"), t, lines.join("\n"), cx)))
                    .child(mono_block(lines.clone()))
            }).collect()
        };
        if let Some(dex) = &b.dex {
            return match dex {
                Err(e) => mono_block(vec![e.clone()]).into_any_element(),
                Ok(info) => {
                    let sel = self.dex_smali_sel.min(info.smali.len().saturating_sub(1));
                    let mut methods = div().id("dex-methods").max_h(px(260.)).overflow_y_scroll().flex().flex_col().p_2().rounded_md().bg(rgb(th().panel)).text_xs().font_family(MONO);
                    if info.smali.is_empty() {
                        methods = methods.child("(no method code decoded; the DEX may be stripped or use an unsupported instruction)");
                    }
                    for (i, m) in info.smali.iter().take(500).enumerate() {
                        methods = methods.child(
                            div()
                                .id(SharedString::from(format!("dex-m-{i}")))
                                .px_1()
                                .min_h(px(14.))
                                .cursor_pointer()
                                .when(i == sel, |d| d.bg(rgb(th().surface)).text_color(rgb(th().text_hi)))
                                .hover(|d| d.bg(rgb(th().hover)))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.dex_smali_sel = i;
                                    cx.notify();
                                }))
                                .child(format!("[{i:>4}] {}->{}", m.class.replace('/', "."), m.name)),
                        );
                    }
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(heading(format!("Android DEX - {} classes, {} methods with code", info.classes.len(), info.smali.len())))
                        .child(mono_block(dex::describe(info, MAX_ROWS)))
                        .child(heading("Java body view (if/else and loop blocks, JADX-style)"))
                        .child(mono_block(crate::smali::java_source(&info.smali, 60)))
                        .child(heading("Method cross references (top callees and callers)"))
                        .child(mono_block(crate::smali::xrefs(&info.smali, 40)))
                        .child(heading(format!("Methods ({}) - click to disassemble", info.smali.len())))
                        .child(methods)
                        .when_some(info.smali.get(sel), |d, m| {
                            let body = m.lines.join("\n");
                            d.child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .items_center()
                                    .child(heading(format!("Smali: {}->{}", m.class.replace('/', "."), m.name)))
                                    .child(self.clippy_btn("dex-smali-clip", "Smali method", body, cx)),
                            )
                            .child(mono_block(m.lines.clone()))
                        })
                        .child(div().text_xs().text_color(rgb(th().dim)).child("DEX method code is decoded to Smali by the native Rust parser and Dalvik decoder. No Java runtime, no code executed."))
                        .into_any_element()
                }
            };
        }
        if let Some(office) = &b.office {
            return match office {
                Err(e) => mono_block(vec![e.clone()]).into_any_element(),
                Ok(doc) => div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(heading(format!("{} - OLE compound file", doc.kind)))
                    .when(!doc.macros.is_empty(), |d| {
                        let src: String = doc.macros.iter().map(|(n, s)| format!("' module {n}\n{s}")).collect::<Vec<_>>().join("\n");
                        d.child(self.clippy_btn("clippy-vba", "VBA macros (olevba)", src, cx))
                    })
                    .child(mono_block(office::describe(doc, MAX_ROWS)))
                    .child(div().text_xs().text_color(rgb(th().dim)).child("Streams, VBA source recovered from the compressed project (MS-OVBA), and olevba-style AutoExec / Suspicious / IOC flags. Macros are never run."))
                    .into_any_element(),
            };
        }
        match &b.archive {
            None if !b.archive_deep.is_empty() => div().flex().flex_col().gap_2().children(deep).into_any_element(),
            None => mono_block(vec!["Not a ZIP/APK/JAR/DEX/OLE. Open a .apk, .jar, .zip, .dex, .doc, .xls or OOXML file.".into()]).into_any_element(),
            Some(Err(e)) => mono_block(vec![e.clone()]).into_any_element(),
            Some(Ok(a)) => {
                let entries: Vec<String> = std::iter::once(format!("{:>12} {:>12}  {:<9} name", "comp", "uncomp", "method"))
                    .chain(a.entries.iter().take(MAX_ROWS).map(|e| format!("{:>12} {:>12}  {:<9} {}", e.comp_size, e.uncomp_size, e.method, e.name)))
                    .collect();
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(heading(format!("{} - {} entries", a.kind, a.total)))
                    .when(!a.notes.is_empty(), |d| d.child(div().text_sm().text_color(rgb(th().warn)).children(a.notes.iter().map(|n| div().child(format!("- {n}"))))))
                    .child(mono_block(entries))
                    .children(deep)
                    .into_any_element()
            }
        }
    }

    fn render_crack(&self, cx: &mut Context<Self>) -> AnyElement {
        let algos = [crack::Algo::Md5, crack::Algo::Sha1, crack::Algo::Sha256, crack::Algo::Sha512, crack::Algo::Ntlm];
        let mut picker = div().flex().gap_1();
        for a in algos {
            let active = self.crack_algo == a;
            picker = picker.child(button(format!("algo-{}", a.name()), a.name()).when(active, |d| d.bg(rgb(th().surface_hi)).text_color(rgb(th().text_hi))).on_click(cx.listener(move |this, _, _, cx| {
                this.crack_algo = a;
                cx.notify();
            })));
        }
        let wordlist = self.file.as_ref().and_then(|p| p.file_name()).map_or("(built-in list only)".to_string(), |n| format!("built-in list + {}", n.to_string_lossy()));
        div()
            .id("crack")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("open4", "Load wordlist file...").on_click(cx.listener(|this, _, _, cx| this.open_file(cx)))).child(button("run-crack", "Crack (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_crack(cx)))))
            .child(div().text_lg().child("Hash cracker (native)"))
            .child(heading("Algorithm"))
            .child(picker)
            .child(heading("Target hash - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.crack_input)]))
            .when(!self.crack_input.trim().is_empty(), |d| {
                let ids = detect::identify_hash(self.crack_input.trim());
                d.child(div().text_xs().text_color(rgb(th().accent)).child(if ids.is_empty() { "hash type: unrecognised".to_string() } else { format!("looks like: {}", ids.join(", ")) }))
            })
            .child(heading(format!("Wordlist: {wordlist}")))
            .when_some(self.crack_out.clone(), |d, o| d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("crack-clip", "Hash crack", o.clone(), cx))).child(mono_block(vec![o])))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Dictionary first, then incremental brute (a-z0-9, <=4 chars). For authorized testing only."))
            .into_any_element()
    }

    fn start_scan(&mut self, cx: &mut Context<Self>) {
        if self.scan_busy {
            return;
        }
        let input = self.scan_input.trim().to_string();
        self.scan_busy = true;
        self.scan_out = Some(vec![format!("Scanning {input} ...")]);
        cx.notify();
        self._scan_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { portscan::run(&input) }).await;
            this.update(cx, |this, cx| {
                this.scan_busy = false;
                this.scan_out = Some(res.lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn render_scan(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.scan_busy { "Scanning..." } else { "Scan (Enter)" };
        div()
            .id("scan")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-scan", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_scan(cx)))))
            .child(div().text_lg().child("Port scan (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("TCP connect scan with banner grabbing, the core of nmap -sT / RustScan / naabu. Adds passive OS hints and, when the process has root or CAP_NET_RAW, a native ICMP TTL probe. Default: nmap's common ports; or give ranges like 1-1024,8080."))
            .child(heading("Host [ports] - e.g.  scanme.nmap.org 1-1024  - then Enter"))
            .child(mono_block(vec![format!("{}|", self.scan_input)]))
            .when_some(self.scan_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("scan-clip", "Port scan", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Scanning hosts you do not own or have permission to test may be illegal. Authorized targets only."))
            .into_any_element()
    }

    fn start_web(&mut self, cx: &mut Context<Self>) {
        if self.web_busy {
            return;
        }
        let input = self.web_input.trim().to_string();
        // the open file, if any, is an extra wordlist (one path per line)
        let words: Vec<String> = self.file.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).map(|s| s.lines().map(str::to_string).collect()).unwrap_or_default();
        self.web_busy = true;
        self.web_out = Some(vec![format!("Probing {input} with {} extra words from the open file...", words.len())]);
        cx.notify();
        self._web_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { webdisco::run(&input, &words) }).await;
            this.update(cx, |this, cx| {
                this.web_busy = false;
                this.web_out = Some(res.lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn render_web(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.web_busy { "Probing..." } else { "Discover (Enter)" };
        div()
            .id("web")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-web", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_web(cx)))))
            .child(div().text_lg().child("Web content discovery (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("dirb / gobuster / dirsearch / feroxbuster / ffuf style: tries paths under a base URL and lists what exists, with status, size and redirect target. Soft-404 aware. Built-in list of common paths; open a wordlist file (one path per line) to add more, or type extra paths after the URL."))
            .child(heading("Base URL [extra paths] - e.g.  http://127.0.0.1:8080  - then Enter"))
            .child(mono_block(vec![format!("{}|", self.web_input)]))
            .when_some(self.web_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("web-clip", "Web content discovery", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Sends many requests to the target. Authorized targets only."))
            .into_any_element()
    }

    fn start_fp(&mut self, cx: &mut Context<Self>) {
        if self.fp_busy {
            return;
        }
        let input = self.fp_input.trim().to_string();
        self.fp_busy = true;
        self.fp_out = Some(vec![format!("Fingerprinting {input} ...")]);
        cx.notify();
        self._fp_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { fingerprint::run(&input) }).await;
            this.update(cx, |this, cx| {
                this.fp_busy = false;
                this.fp_out = Some(res.lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn render_fp(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.fp_busy { "Fingerprinting..." } else { "Fingerprint (Enter)" };
        div()
            .id("fp")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-fp", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_fp(cx)))))
            .child(div().text_lg().child("Web fingerprint and WAF detection (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("WhatWeb / Wappalyzer / webtech / wafw00f style: identifies the web server, language, framework, CMS, CDN and WAF from headers, cookies and page markers, with versions where exposed. Then sends one attack-looking query to see whether a WAF blocks it, and lists missing security headers."))
            .child(heading("URL or host - e.g.  example.com  - then Enter"))
            .child(mono_block(vec![format!("{}|", self.fp_input)]))
            .when_some(self.fp_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("fp-clip", "Web fingerprint", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Contacts the target directly, including one harmless attack-looking request. Authorized targets only."))
            .into_any_element()
    }

    fn term_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        let m = &ks.modifiers;
        // Ctrl+Shift+V (Cmd+V on macOS) pastes; plain Ctrl+V goes to the program like any terminal
        if (m.control && m.shift || m.platform) && ks.key == "v" {
            if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                self.term.send(t.replace("\r\n", "\r").replace('\n', "\r").as_bytes());
            }
            return;
        }
        if (m.control && m.shift || m.platform) && ks.key == "c" {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(self.term.text()));
            return;
        }
        let typed = typed(ks);
        if let Some(b) = terminal::key_bytes(&ks.key, m.control, m.alt, m.shift, typed.as_deref(), self.term.app_cursor()) {
            self.term.send(&b);
            cx.notify();
        }
    }

    /// Redraw the terminal when its screen changes, while it is open or setting up.
    fn term_tick(&mut self, cx: &mut Context<Self>) {
        if self.term_ticking {
            return;
        }
        self.term_ticking = true;
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(std::time::Duration::from_millis(25)).await;
            let keep = this
                .update(cx, |this, cx| {
                    if this.term.poll() {
                        cx.notify();
                    }
                    let k = matches!(this.view, View::Terminal) || this.term.state() == terminal::State::Installing;
                    if !k {
                        this.term_ticking = false;
                        this.term_usage = vlinux::usage();
                    }
                    k
                })
                .unwrap_or(false);
            if !keep {
                break;
            }
        })
        .detach();
    }

    fn render_term(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        use terminal::{Distro, State};
        const FONT: f32 = 13.;
        const LH: f32 = 17.;
        if !self.term_ticking {
            self.term.open(); // first visit starts the shell; the tick loop keeps the screen live
            self.term_tick(cx);
        }
        let d = self.term.distro;
        let state = self.term.state();
        let (bg, fg) = if d == Distro::Kali { (0x1b1e27u32, 0xd6dbe5u32) } else { (0x0d0f13, 0xcfd3da) };
        // fit the PTY to the space the body had on the last paint
        let cell_w = window.text_system().advance(window.text_system().resolve_font(&gpui::font(MONO)), px(FONT), 'M').map(|s| f32::from(s.width)).unwrap_or(FONT * 0.6);
        let (aw, ah) = self.term_area.get();
        if aw > 0. {
            self.term.resize(((ah - 16.) / LH).floor() as u16, ((aw - 20.) / cell_w).floor() as u16);
        }
        let mut body = div().flex_none().flex().flex_col();
        if let Ok(p) = self.term.parser.lock() {
            let sc = p.screen();
            let (rows, cols) = sc.size();
            let (cr, cc) = sc.cursor_position();
            let show_cursor = !sc.hide_cursor() && sc.scrollback() == 0 && state == State::Running;
            let color = |c: vt100::Color, bold: bool, dflt: u32| match c {
                vt100::Color::Default => dflt,
                vt100::Color::Idx(i) if bold && i < 8 => terminal::palette(i + 8),
                vt100::Color::Idx(i) => terminal::palette(i),
                vt100::Color::Rgb(r, g, b) => (r as u32) << 16 | (g as u32) << 8 | b as u32,
            };
            for r in 0..rows.get() {
                let mut row = div().flex().flex_none().h(px(LH)).overflow_hidden();
                let mut run = String::new();
                let mut style: Option<(u32, Option<u32>, bool, bool)> = None;
                let flush = |row: gpui::Div, run: &mut String, st: Option<(u32, Option<u32>, bool, bool)>| -> gpui::Div {
                    let Some((f, b, bold, ul)) = st else { return row };
                    if run.is_empty() {
                        return row;
                    }
                    row.child(div().flex_none().text_color(rgb(f)).when_some(b, |e, b| e.bg(rgb(b))).when(bold, |e| e.font_weight(gpui::FontWeight::BOLD)).when(ul, |e| e.underline()).child(std::mem::take(run)))
                };
                for c in 0..cols.get() {
                    let Some(cell) = sc.cell(r, c) else { continue };
                    if cell.is_wide_continuation() {
                        continue;
                    }
                    let mut f = color(cell.fgcolor(), cell.bold(), fg);
                    let mut b = match cell.bgcolor() {
                        vt100::Color::Default => None,
                        x => Some(color(x, false, bg)),
                    };
                    if cell.inverse() ^ (show_cursor && (r, c) == (cr, cc)) {
                        let nb = f;
                        f = b.unwrap_or(bg);
                        b = Some(nb);
                    }
                    let st = Some((f, b, cell.bold(), cell.underline()));
                    if st != style {
                        row = flush(row, &mut run, style);
                        style = st;
                    }
                    run.push_str(if cell.has_contents() { cell.contents() } else { " " });
                }
                body = body.child(flush(row, &mut run, style));
            }
        }
        let area = self.term_area.clone();
        let screen = div()
            .id("term-body")
            .relative()
            .flex_1()
            .min_h(px(0.))
            .overflow_hidden()
            .px(px(10.))
            .py(px(8.))
            .rounded_md()
            .bg(rgb(bg))
            .font_family(MONO)
            .text_size(px(FONT))
            .line_height(px(LH))
            .on_scroll_wheel(cx.listener(move |this, ev: &gpui::ScrollWheelEvent, _, cx| {
                let dy = f32::from(ev.delta.pixel_delta(px(LH)).y);
                this.term.scroll((dy / LH).round() as i32);
                cx.notify();
            }))
            .child(
                gpui::canvas(
                    move |b, window, _| {
                        let s = (f32::from(b.size.width), f32::from(b.size.height));
                        if area.get() != s {
                            area.set(s);
                            window.refresh();
                        }
                    },
                    |_, _, _, _| {},
                )
                .absolute()
                .size_full(),
            )
            .child(body);
        let pick = |id: &'static str, label: &'static str, to: Distro, cx: &mut Context<Self>| {
            button(id, label).when(d == to, |b| b.bg(rgb(th().surface_hi)).text_color(rgb(th().text_hi))).on_click(cx.listener(move |this, _, _, cx| {
                this.term.set_distro(to);
                this.term_erase_armed = None;
                this.term_usage = vlinux::usage();
                this.term_tick(cx);
                cx.notify();
            }))
        };
        let text = self.term.text();
        let name = d.name();
        let size_note = if d == Distro::Kali { "about 130 MB download, 1.5 GB set up with fastfetch, nmap, whatweb, sslscan, gobuster, dirb, wfuzz, sqlmap" } else { "about 130 MB download, 900 MB set up with fastfetch, vim, nano" };
        let toolbar = div()
            .flex()
            .flex_wrap()
            .gap_2()
            .child(self.back(cx))
            .child(pick("term-arch", "Arch", Distro::Arch, cx))
            .child(pick("term-kali", "Kali", Distro::Kali, cx))
            .when(state == State::NotInstalled, |t| {
                t.child(button("term-install", format!("Install real {name} ({size_note})")).bg(rgb(th().accent)).text_color(rgb(th().bg0)).on_click(cx.listener(|this, _, _, cx| {
                    this.term.install();
                    this.term_tick(cx);
                    cx.notify();
                })))
            })
            .when(state == State::Installing, |t| {
                t.child(button("term-cancel", "Cancel setup").bg(rgb(th().warn_bg)).on_click(cx.listener(|this, _, _, cx| {
                    this.term.cancel_install();
                    cx.notify();
                })))
            })
            .when(state == State::Exited, |t| {
                t.child(button("term-restart", format!("Start {name} shell")).on_click(cx.listener(|this, _, _, cx| {
                    this.term.start();
                    this.term_tick(cx);
                    cx.notify();
                })))
            })
            .child(button("term-paste", "Paste (Ctrl+Shift+V)").on_click(cx.listener(|this, _, _, cx| {
                if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    this.term.send(t.replace("\r\n", "\r").replace('\n', "\r").as_bytes());
                }
            })))
            .child(button("term-copy", "Copy screen (Ctrl+Shift+C)").on_click(cx.listener(|this, _, _, cx| cx.write_to_clipboard(gpui::ClipboardItem::new_string(this.term.text())))))
            .child(self.clippy_btn("term-clip", "Terminal screen", text, cx));
        // disk use, the user's size budget, and erase
        let (arch, kali) = self.term_usage;
        let this_one = if d == Distro::Kali { kali } else { arch };
        let gb = self.settings.vlinux_limit_gb;
        let over = this_one > gb as u64 * (1 << 30);
        let armed = self.term_erase_armed == Some(d);
        let step = |up: bool| move |this: &mut Self, _: &gpui::ClickEvent, _: &mut Window, cx: &mut Context<Self>| {
            const STEPS: [u32; 12] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048];
            let g = this.settings.vlinux_limit_gb;
            this.settings.vlinux_limit_gb = if up { STEPS.iter().find(|&&s| s > g).copied().unwrap_or(g) } else { STEPS.iter().rev().find(|&&s| s < g).copied().unwrap_or(g) };
            this.settings.save();
            cx.notify();
        };
        let storage = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .text_xs()
            .text_color(rgb(if over { th().warn } else { th().dim }))
            .child(if cfg!(windows) { format!("Storage: {name} lives in WSL (see: wsl --system df). Budget {gb} GB") } else { format!("Storage: {name} {} of your {gb} GB budget  (Arch {}, Kali {}){}", vlinux::human(this_one), vlinux::human(arch), vlinux::human(kali), if over { "  over budget: clean up (pacman -Scc / apt clean) or erase" } else { "" }) })
            .child(button("term-lim-down", "-").text_xs().on_click(cx.listener(step(false))))
            .child(button("term-lim-up", "+").text_xs().on_click(cx.listener(step(true))))
            .child(button("term-usage", "Refresh").text_xs().on_click(cx.listener(|this, _, _, cx| {
                this.term_usage = vlinux::usage();
                cx.notify();
            })))
            .child(div().flex_1())
            .when(state != State::NotInstalled && state != State::Unsupported, |s| {
                s.child(
                    button("term-erase", if armed { format!("Click again: delete {name} ({}) for good", vlinux::human(this_one)) } else { format!("Erase {name}") })
                        .text_xs()
                        .when(armed, |b| b.bg(rgb(th().warn_bg)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.term_erase_armed == Some(d) {
                                this.term_erase_armed = None;
                                if let Err(e) = this.term.erase(d) {
                                    this.status = Some(e);
                                }
                                this.term_usage = vlinux::usage();
                            } else {
                                this.term_erase_armed = Some(d);
                            }
                            cx.notify();
                        })),
                )
            });
        let hint = match state {
            State::Unsupported => vlinux::unsupported().unwrap_or("").to_string(),
            State::NotInstalled => format!("{name} is not installed yet. Install downloads the official {name} root filesystem and runs it natively in a rootless container: real {}, real packages, root inside, your own files untouched.", if d == Distro::Kali { "apt and Kali tools" } else { "pacman" }),
            _ => format!("Real {name} in a container (you are root inside). Keys go to the shell, Esc included; use the Back button to leave. Wheel scrolls back."),
        };
        div()
            .flex_1()
            .min_h(px(0.))
            .overflow_hidden()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(toolbar)
            .child(storage)
            .child(screen)
            .child(div().text_xs().text_color(rgb(th().dim)).child(hint))
            .into_any_element()
    }

    fn start_tls(&mut self, cx: &mut Context<Self>) {
        if self.tls_busy {
            return;
        }
        let input = self.tls_input.trim().to_string();
        self.tls_busy = true;
        self.tls_out = Some(vec![format!("Handshaking with {input} ...")]);
        cx.notify();
        self._tls_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { tlsinspect::run(&input) }).await;
            this.update(cx, |this, cx| {
                this.tls_busy = false;
                this.tls_out = Some(res.lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn render_tls(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.tls_busy { "Scanning..." } else { "Scan (Enter)" };
        div()
            .id("tls")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-tls", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_tls(cx)))))
            .child(div().text_lg().child("TLS and certificate scan (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("sslscan / testssl.sh / sslyze style: which TLS versions the server accepts (1.0 and 1.1 by a hand-built ClientHello), the negotiated cipher suites, whether the chain is trusted by the Mozilla root store, and every certificate's subject, issuer, SANs, validity, key and signature, with findings."))
            .child(heading("Host, host:port or https:// URL - e.g.  example.com  or  mail.example.com:993  - then Enter"))
            .child(mono_block(vec![format!("{}|", self.tls_input)]))
            .when_some(self.tls_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("tls-clip", "TLS scan", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Makes a handful of ordinary TLS connections to the target."))
            .into_any_element()
    }

    fn render_recon(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.recon_busy { "Looking up..." } else { "Look up (Enter)" };
        let host_mode = !self.recon_username;
        div()
            .id("recon")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(self.back(cx))
                    .child(button("recon-host", "Host / IP").when(host_mode, |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(|this, _, _, cx| {
                        this.recon_username = false;
                        this.recon_out = None;
                        cx.notify();
                    })))
                    .child(button("recon-user", "Username").when(!host_mode, |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(|this, _, _, cx| {
                        this.recon_username = true;
                        this.recon_out = None;
                        cx.notify();
                    })))
                    .child(button("run-recon", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_recon(cx)))),
            )
            .child(div().text_lg().child(if host_mode { "Live recon (native)" } else { "Username enumeration (native)" }))
            .child(div().text_sm().text_color(rgb(th().muted)).child(if host_mode {
                "Real network lookups for the OSINT/recon tools: DNS-over-HTTPS (A/AAAA/MX/NS/TXT or reverse PTR) via Cloudflare, certificate-transparency subdomains from crt.sh, a common-name DoH fallback, and an HTTP(S) banner probe. No API key."
            } else {
                "Sherlock / Maigret style enumeration: checks 30 public sites in parallel and reports FOUND, not found, blocked or error. Blocked sites are not treated as absent."
            }))
            .child(heading(if host_mode { "Domain or IP - type or Ctrl+V, then Enter" } else { "Username - type or Ctrl+V, then Enter" }))
            .child(mono_block(vec![format!("{}|", self.recon_input)]))
            .when_some(self.recon_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("recon-clip", "Recon", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child(if host_mode {
                "Queries leave this machine: the target you enter is sent to Cloudflare DNS, crt.sh and contacted directly. Authorized targets only."
            } else {
                "Queries leave this machine: the username is sent to each public site. Use only names you are authorized to investigate."
            }))
            .into_any_element()
    }

    fn render_ti(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.ti_busy { "Querying..." } else { "Look up (Enter)" };
        div()
            .id("ti")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-ti", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_ti(cx)))))
            .child(div().text_lg().child("Live threat intel (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Keyless public feeds: a CVE id is checked against the CISA Known Exploited Vulnerabilities catalog; an IPv4 is checked against the abuse.ch Feodo Tracker botnet-C2 blocklist."))
            .child(heading("CVE id or IPv4 - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.ti_input)]))
            .when_some(self.ti_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("ti-clip", "Threat intel", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Fetches live feeds from cisa.gov and abuse.ch. The indicator is matched locally against the downloaded feed."))
            .into_any_element()
    }

    fn render_rfid(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("rfid")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-rfid", "Decode (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_rfid(cx)))))
            .child(div().text_lg().child("RFID / proximity card decoder (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Proxmark3 client style offline decode: paste a 64-bit EM4100 frame (or 128 Manchester bits), a 26/34-bit HID Wiegand value, or a Mifare / DESFire UID in hex.",
            ))
            .child(heading("Raw bits (0/1) or hex UID - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.rfid_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: 1111111110000101000... (EM4100)   101000111101000... (Wiegand 26)   DEADBEEF (4-byte UID)"))
            .when_some(self.rfid_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("rfid-clip", "RFID decode", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Offline: decodes the numbers you paste. No reader, no radio, no writes."))
            .into_any_element()
    }

    fn render_sdr(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.sdr_busy { "Analysing..." } else { "Analyse (Enter)" };
        div()
            .id("sdr")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-sdr", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_sdr(cx)))))
            .child(div().text_lg().child("SDR / IQ analyser (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "GNU Radio / HackRF / Universal Radio Hacker style offline capture reader: cu8, cs8, cs16, cf32 and WAV IQ files, an FFT with the strongest carriers, 99% occupied bandwidth, an ASCII spectrum and waterfall, and envelope/phase modulation hints.",
            ))
            .child(heading("Path, optional sample rate and center frequency - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.sdr_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: capture.cu8 2400000 100000000   signal.cs16 1000000 433920000   recording.wav"))
            .when_some(self.sdr_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("sdr-clip", "SDR analysis", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Read-only: parses a file, never opens a radio device and never transmits."))
            .into_any_element()
    }

    fn render_disk(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.disk_busy { "Reading..." } else { "Scan (Enter)" };
        div()
            .id("disk")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-disk", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_disk(cx)))))
            .child(div().text_lg().child("Disk image / filesystem (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Sleuth Kit / Autopsy / Plaso style read-only pass: MBR and GPT partition tables, FAT12/16/32 directory traversal with long names and deleted entries, and a timeline. The image is read in place, never mounted or modified.",
            ))
            .child(heading("Disk image path - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.disk_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: usb.img   disk.dd   image.img | /path/inside/file   ext.img | inode:13   ntfs.img | rec:66   ntfs.img | ads   ntfs.img | /dir/file:stream   /dev/sdb (read-only; use a copy for writes)"))
            .when_some(self.disk_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("disk-clip", "Disk image", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Read-only: no mount, no writes. Add `| /inner/path` to extract a file from FAT, ext, exFAT or NTFS."))
            .into_any_element()
    }

    fn render_mem(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.mem_busy { "Scanning..." } else { "Scan (Enter)" };
        div()
            .id("memory")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-mem", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_mem(cx)))))
            .child(div().text_lg().child("Memory image (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Volatility / MemProcFS style pass: raw physical dumps, Windows crash-dump and hibernation headers, and ELF cores. Finds page-aligned PE and ELF modules with module-level exports/symbols, nearby module paths, process executable names, complete regf registry hives with Run/Winlogon/Services autoruns, and high-signal strings.",
            ))
            .child(heading("Memory image path - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.mem_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: memory.raw   MEMORY.DMP   hiberfil.sys   core.dump"))
            .when_some(self.mem_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("mem-clip", "Memory image", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("First 512 MiB are scanned unless the image is smaller. Read-only; no code is executed."))
            .into_any_element()
    }

    fn render_proc(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.proc_busy { "Working..." } else { "Run (Enter)" };
        div()
            .id("proc")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(self.back(cx))
                    .child(button("proc-list", "List processes").on_click(cx.listener(|this, _, _, cx| {
                        this.proc_input = "list".into();
                        this.start_proc(cx);
                    })))
                    .child(button("run-proc", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_proc(cx)))),
            )
            .child(div().text_lg().child("Process / debugger (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Frida / x64dbg read side on Linux: list /proc, inspect maps, threads, file descriptors, sockets and environment names, ptrace-attach for registers, bytes at RIP, the stack and an RBP-chain call stack with module offsets, on-disk ELF symbols and DWARF file:line, per-thread backtraces, read /proc/pid/mem, set a one-shot software breakpoint, or single-step and disassemble each instruction.",
            ))
            .child(heading("Command - list | PID | attach PID | threads PID | bp PID ADDR | step PID N | PID ADDRESS LENGTH - then Enter"))
            .child(mono_block(vec![format!("{}|", self.proc_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: list   1234   attach 1234   threads 1234   bp 1234 401000   step 1234 8   1234 7ffd12340000 64"))
            .when_some(self.proc_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("proc-clip", "Process inspection", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Read-only. ptrace may be restricted by kernel.yama.ptrace_scope; the error explains the fix."))
            .into_any_element()
    }

    fn render_fuzz(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.fuzz_busy { "Fuzzing..." } else { "Fuzz (Enter)" };
        div()
            .id("fuzz")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-fuzz", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_fuzz(cx)))))
            .child(div().text_lg().child("Mutation fuzzer (native)"))
            .child(div().text_sm().text_color(rgb(th().warn)).child("For authorized testing only. The target process is executed with generated inputs."))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "AFL++ / Honggfuzz / LibAFL / Boofuzz style black-box smoke fuzzing: mutate a seed corpus, spawn the target, detect signals and timeouts, grow the corpus on new stderr/exit fingerprints, deduplicate crashes and delta-minimize reproducers.",
            ))
            .child(heading("Target | args | iterations | timeout_ms - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.fuzz_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: /usr/bin/file | @@ | 200 | 500    ./parser | @@ | 1000 | 250    ./prog | - | 100 | 500 (stdin)"))
            .when_some(self.fuzz_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("fuzz-clip", "Fuzzing", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Crashes and minimized inputs are saved under /tmp/opencode/fuzz-crashes. Output novelty is not edge coverage; use AFL++/LibAFL for instrumentation-guided runs."))
            .into_any_element()
    }

    fn render_plist(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.plist_busy { "Reading..." } else { "Read (Enter)" };
        div()
            .id("plist")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-plist", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_plist(cx)))))
            .child(div().text_lg().child("Plist / iOS backup (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "libimobiledevice / MVT read side: XML and binary property lists, key/value rendering, a Manifest.db inventory of domains and paths, backup encryption/passcode/keybag metadata from Manifest.plist and Status.plist, and MVT-style indicators for profiles, SMS, keychain, jailbreak tooling, tunnels and suspicious app domains.",
            ))
            .child(heading("Plist, Manifest.db or backup directory - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.plist_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: Info.plist   Manifest.plist   Manifest.db   /path/to/MobileSync/Backup/<udid>"))
            .when_some(self.plist_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("plist-clip", "Plist / backup", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Read-only. Encrypted backup files are not decrypted; only the Manifest.db metadata is read."))
            .into_any_element()
    }

    fn render_webcheck(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.wc_busy { "Checking..." } else { "Check (Enter)" };
        div()
            .id("webcheck")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-wc", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_webcheck(cx)))))
            .child(div().text_lg().child("Web security checks (native)"))
            .child(div().text_sm().text_color(rgb(th().warn)).child("For authorized targets only. Low-impact GET/OPTIONS checks, no exploitation."))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "ZAP / Nuclei style safe checks: HSTS and TLS token hygiene, CSP, clickjacking, nosniff, referrer and permissions policy, cookie flags and prefixes, CORS reflection or wildcard, advertised methods, sensitive paths with soft-404 avoidance, and GET-only Nuclei-style YAML templates with status/word/regex/size/DSL/binary matchers.",
            ))
            .child(heading("URL or host, optionally | templates path - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.wc_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: https://example.com   example.com   http://127.0.0.1:8080   https://example.com | ./nuclei-templates"))
            .when_some(self.wc_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("wc-clip", "Web security checks", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Only a handful of requests; no payloads, no brute force, no SQL injection tests."))
            .into_any_element()
    }

    fn render_sigma(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.sigma_busy { "Matching..." } else { "Match (Enter)" };
        div()
            .id("sigma")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-sigma", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_sigma(cx)))))
            .child(div().text_lg().child("Sigma rules (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Load Sigma YAML rules from a directory and evaluate them against an EVTX timeline. Supports and/or/not, 1 of prefix*, all of prefix*, contains, startswith, endswith, re, cidr, logsource service/category filters, count/sum/avg/min/max aggregations, and near correlation over a timeframe.",
            ))
            .child(heading("Rules directory | EVTX file - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.sigma_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: ./sigma/rules | Security.evtx    ./sigma/rules (list rules only)"))
            .when_some(self.sigma_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("sigma-clip", "Sigma matches", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Read-only: rules and logs stay local. Aggregation and timeframe fields are evaluated per rule."))
            .into_any_element()
    }

    fn render_cryptoprim(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("cryptoprim")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-cp", "Run (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_cryptoprim(cx)))))
            .child(div().text_lg().child("Crypto primitives (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "RustCrypto lab for the OpenSSL / libsodium jobs: authenticated encryption, HMAC, PBKDF2, scrypt, Argon2id, RSA key generation, PKCS#1 v1.5 signatures and PKCS#10 CSR generation, X25519 key agreement, Ed25519 signatures and secure random.",
            ))
            .child(heading("Mode | args - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.cp_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: aesgcm | key-hex | nonce-hex | plaintext-hex    pbkdf2 | password | salt | 600000 | 32 | sha256    scrypt | password | salt    argon2 | password | salt | 65536 | 3 | 4 | 32    rsa-keygen | 2048    rsa-sign | b64:key | data | sha256    csr | b64:key | CN=Name, O=Org, C=US    x25519    ed25519 | sign | seed-hex | message-hex"))
            .when_some(self.cp_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("cp-clip", "Crypto primitive", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Local only. Keys are not stored; copy the output before leaving the view."))
            .into_any_element()
    }

    fn render_symbolic(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("symbolic")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("run-sym", "Solve (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_symbolic(cx)))))
            .child(div().text_lg().child("Symbolic solver (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Z3 / KLEE / Triton style bit-vector constraint core: declare u8/u16/u32/u64 variables, write + - * & | ^ ~ << >> comparisons and && || !, and get a model from the pure-Rust SAT backend.",
            ))
            .child(heading("Declarations and constraint - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.sym_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: u8 x; x + 3 == 10   |   u8 x; u8 y; x > y && x + y == 10   |   u16 x; x + 1 == 0"))
            .when_some(self.sym_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("sym-clip", "Symbolic model", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("One model is returned. Arithmetic wraps at the declared width. Multiplication is capped at 32-bit."))
            .into_any_element()
    }

    fn render_cloud(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.cloud_busy { "Auditing..." } else { "Audit (Enter)" };
        div()
            .id("cloud")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-cloud", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_cloud(cx)))).child(button("cloud-live", "Live AWS identity").on_click(cx.listener(|this, _, _, cx| this.start_cloud_live(cx)))).child(button("cloud-azure", "Live Azure subscriptions").on_click(cx.listener(|this, _, _, cx| this.start_cloud_azure(cx)))).child(button("cloud-gcp", "Live GCP projects").on_click(cx.listener(|this, _, _, cx| this.start_cloud_gcp(cx)))))
            .child(div().text_lg().child("Cloud posture (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Prowler / ScoutSuite / Trivy style audit: local credential, kubeconfig and Docker configuration checks plus a project key scan. Live read-only checks cover AWS identity, S3 public-access block and default encryption, IAM password policy, IAM users without MFA, active access-key age, EC2 security groups open to the internet, RDS instances public or unencrypted, GuardDuty and CloudTrail coverage, Azure NSG exposure, Key Vault settings, VM/public IP/disk and SQL inventory, and storage account settings, and GCP project listing. Secrets are never printed.",
            ))
            .child(heading("Optional project path for a key-material scan - then Enter (empty audits the home profiles)"))
            .child(mono_block(vec![format!("{}|", self.cloud_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: (empty)   /path/to/repo   ~/.kube   ~/.aws"))
            .when_some(self.cloud_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("cloud-clip", "Cloud posture", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Read-only. Live AWS uses AWS_* env vars or ~/.aws/credentials; live Azure uses AZURE_TENANT_ID/AZURE_CLIENT_ID/AZURE_CLIENT_SECRET; GCP uses ADC. API tokens and secret keys are never printed."))
            .into_any_element()
    }

    fn render_supply(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.sc_busy { "Scanning..." } else { "Scan (Enter)" };
        let mut top = div()
            .flex()
            .flex_wrap()
            .gap_2()
            .child(self.back(cx))
            .child(button("sc-sbom", "SBOM").when(self.sc_mode == supply::Mode::Sbom, |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(|this, _, _, cx| {
                this.sc_mode = supply::Mode::Sbom;
                this.sc_out = None;
                this.sc_json = None;
                cx.notify();
            })))
            .child(button("sc-iac", "IaC").when(self.sc_mode == supply::Mode::Iac, |d| d.bg(rgb(th().good_bg))).on_click(cx.listener(|this, _, _, cx| {
                this.sc_mode = supply::Mode::Iac;
                this.sc_out = None;
                this.sc_json = None;
                cx.notify();
            })))
            .child(button("sc-run", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_supply(cx))));
        if let Some(j) = self.sc_json.clone() {
            top = top.child(button("sc-copy", "Copy CycloneDX").on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(j.clone()))));
        }
        div()
            .id("supply")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(top)
            .child(div().text_lg().child("Supply chain and cloud configuration (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Syft / Grype / Trivy / Checkov / Kubescape / Kube-bench style: build a CycloneDX SBOM from Cargo, npm, yarn, pnpm, pip, Poetry, Go, Maven, RubyGems, Composer, NuGet, pub, Hex and dpkg manifests, or scan Dockerfiles, Compose, Kubernetes, Terraform and GitHub Actions for high-signal misconfigurations.",
            ))
            .child(heading("Project directory or manifest path - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.sc_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Examples: .   /path/to/repo   package-lock.json   Dockerfile   k8s/"))
            .when_some(self.sc_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("sc-clip", "Supply chain scan", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child(
                "Offline: manifests and IaC files are read locally; the CycloneDX document is built in memory and only copied when you ask. No package data leaves the machine.",
            ))
            .into_any_element()
    }

    fn render_hostaudit(&self, cx: &mut Context<Self>) -> AnyElement {
        let run_label = if self.ha_busy { "Auditing..." } else { "Run audit (Enter)" };
        div()
            .id("hostaudit")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("ha-run", run_label).bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.start_hostaudit(cx)))))
            .child(div().text_lg().child("Host audit (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Osquery / Wazuh / Falco / CrowdSec style local checks: root-equivalent accounts, SSH policy and authorized-key permissions, NOPASSWD sudoers, global LD_PRELOAD, writable-path systemd units, wildcard listeners, suspicious process command lines, cron persistence, SUID/SGID binaries, kernel hardening and Docker exposure. Reads /etc, /proc and process metadata directly.",
            ))
            .when_some(self.ha_out.clone(), |d, o| {
                let body = o.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("ha-clip", "Host audit", body, cx))).child(mono_block(o))
            })
            .child(div().text_xs().text_color(rgb(th().dim)).child("Local machine only. No agent, no shell commands, no network, no files changed."))
            .into_any_element()
    }

    fn check_updates(&mut self, open: bool, cx: &mut Context<Self>) {
        // keep Clippy's knowledge of the app current alongside every update check
        cx.background_executor().spawn(async { drop(knowledge::refresh()) }).detach();
        self.upd_msg = None;
        self.updates = None;
        if open {
            self.go(View::Updates, cx);
        }
        cx.notify();
        self._upd_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { update::check() }).await;
            this.update(cx, |this, cx| {
                this.updates = Some(res);
                let note = match &this.updates {
                    Some(Ok(s)) if s.update_available => Some("An update is available. Open Check updates for details.".to_string()),
                    Some(Err(e)) => Some(format!("Update check failed: {e}")),
                    _ => None,
                };
                this.status = note;
                cx.notify();
            })
            .ok();
        }));
    }

    fn download_update(&mut self, cx: &mut Context<Self>) {
        let (Some(Ok(s)), Some(name)) = (self.updates.as_ref(), update::asset_name()) else {
            self.upd_msg = Some("No downloadable asset for this system.".into());
            return cx.notify();
        };
        // Never reinstall the same (or older) release - that caused the relaunch loop.
        if !s.release.as_ref().is_some_and(|r| update::newer(&r.tag, update::VERSION)) {
            self.upd_msg = Some(format!("Already on the latest release ({}). Nothing to install.", update::VERSION));
            return cx.notify();
        }
        let Some(url) = s.release.as_ref().and_then(|r| r.assets.iter().find(|a| a.name == name)).map(|a| a.url.clone()) else {
            self.upd_msg = Some(format!(
                "The latest release has no asset named {name}. Builds for main are under Actions: {BUILDS_URL}"
            ));
            return cx.notify();
        };
        let dest = update::download_dir().join(name);
        self.upd_msg = Some(format!("Downloading {} to {}", name, dest.display()));
        cx.notify();
        let dest2 = dest.clone();
        self._upd_job = Some(cx.spawn(async move |this, cx| {
            // Download, then self-replace and relaunch into the new build, all off the UI thread.
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    update::download(&url, &dest2).map(|n| (n, dest2))
                })
                .await;
            let (bytes, dest3) = match outcome {
                Ok(v) => v,
                Err(e) => {
                    this.update(cx, |this, cx| {
                        this.upd_msg = Some(format!("Download failed: {e}"));
                        cx.notify();
                    })
                    .ok();
                    return;
                }
            };
            // Try to apply (replace the running binary) on a background thread.
            let applied = cx.background_executor().spawn(async move { update::apply(&dest3) }).await;
            this.update(cx, |this, cx| {
                match applied {
                    Ok(exe) => {
                        this.upd_msg = Some("Update installed - restarting into the new build...".into());
                        cx.notify();
                        update::relaunch(&exe); // spawns the new build and exits this process
                    }
                    Err(e) => {
                        this.upd_msg = Some(format!(
                            "Saved {bytes} bytes to {}. Auto-install was skipped ({e}); install it with install/install.sh or by replacing the binary, then relaunch.",
                            dest.display()
                        ));
                        cx.notify();
                    }
                }
            })
            .ok();
        }));
    }

    fn apply_settings(&mut self) {
        self.settings.save();
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut theme_row = div().flex().flex_wrap().gap_1();
        for (id, label) in theme::THEMES {
            let (id, active) = (*id, self.settings.theme == *id);
            theme_row = theme_row.child(button(format!("th-{id}"), *label).when(active, |d| d.bg(rgb(th().surface_hi)).text_color(rgb(th().text_hi))).on_click(cx.listener(move |this, _, _, cx| {
                this.settings.theme = id;
                this.apply_settings();
                cx.notify();
            })));
        }
        let accent_enabled = self.settings.theme == theme::DEFAULT_ID;
        let mut accent_row = div().flex().flex_wrap().gap_2().items_center();
        for (color, name) in theme::ACCENTS {
            let (color, active) = (*color, self.settings.accent == *color && accent_enabled);
            accent_row = accent_row.child(
                div()
                    .id(SharedString::from(format!("acc-{color:06x}")))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_1()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.settings.accent = color;
                        this.settings.theme = theme::DEFAULT_ID; // accent implies the Default theme
                        this.apply_settings();
                        cx.notify();
                    }))
                    .child(div().w(px(30.)).h(px(22.)).rounded_md().bg(rgb(color)).border_2().border_color(rgb(if active { th().text_hi } else { th().border })))
                    .child(div().text_xs().text_color(rgb(if active { th().text } else { th().dim })).child(SharedString::from(*name))),
            );
        }
        div()
            .id("settings")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().flex().child(self.back(cx)))
            .child(div().text_lg().child("Settings"))
            .child(heading("THEME"))
            .child(theme_row)
            .child(heading("ACCENT (Default theme) - the other colors"))
            .child(accent_row)
            .when(!accent_enabled, |d| d.child(div().text_xs().text_color(rgb(th().dim)).child("Black & White and Grayscale stay monochrome; pick an accent to switch back to the Default theme.")))
            .child(heading("UPDATES"))
            .child(button("set-upd", "Open Check updates").on_click(cx.listener(|this, _, _, cx| this.check_updates(true, cx))))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Check updates downloads the build for your system and restarts into it (single-file builds; archive builds install manually)."))
            .child(div().pt_2().text_xs().text_color(rgb(th().dim)).child(settings::config_path().map_or("Settings are not persisted (no config dir).".to_string(), |p| format!("Saved to {}", p.display()))))
            .into_any_element()
    }

    fn render_updates(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut pane = div()
            .id("updates")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(self.back(cx))
                    .child(button("upd-again", "Check again").on_click(cx.listener(|this, _, _, cx| this.check_updates(false, cx))))
                    .child(button("upd-dl", "Update & restart").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.download_update(cx))))
                    .when_some(self.updates.as_ref().and_then(|u| u.as_ref().ok()).and_then(|s| s.release.as_ref()), |d, r| {
                        let url = r.url.clone();
                        d.child(button("upd-page", "Open release page").on_click(move |_, _, cx| cx.open_url(&url)))
                    })
                    .child(button("upd-builds", "Latest builds").on_click(|_, _, cx| cx.open_url(BUILDS_URL))),
            )
            .child(div().text_lg().child("Updates"));
        pane = match &self.updates {
            None => pane.child(div().text_sm().text_color(rgb(th().dim)).child("Checking GitHub for the latest release and the newest commit on main...")),
            Some(Err(e)) => pane
                .child(div().text_sm().text_color(rgb(th().error)).child(e.clone()))
                .child(div().text_xs().text_color(rgb(th().dim)).child("If the rate limit is hit, set GITHUB_TOKEN and check again.")),
            Some(Ok(s)) => pane.child(mono_block(update::summary(s))).child(
                div()
                    .text_sm()
                    .text_color(if s.update_available { rgb(th().good) } else { rgb(th().muted) })
                    .child(if s.update_available { "Update available." } else { "This build matches the latest release on main." }),
            ),
        };
        if let Some(msg) = &self.upd_msg {
            pane = pane.child(heading("Download")).child(mono_block(vec![msg.clone()]));
        }
        pane.child(
            div()
                .text_xs()
                .text_color(rgb(th().dim))
                .child("The updater never replaces a running binary. It saves the release asset for this system so you can close the app and install it."),
        )
        .into_any_element()
    }

    fn render_coverage(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut pane = div()
            .id("coverage")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)))
            .child(div().text_lg().child("Catalog coverage: every tool row maps to a native engine"))
            .child(div().text_sm().text_color(rgb(th().muted)).child(
                "Click a catalog entry to open its native engine. Practice environments, link collections and research organisations are references, not tools, so they keep their links.",
            ));
        for cat in &self.cats {
            let mut lines = vec![format!("{:<30} {}", "tool", "native engine")];
            let mut native = 0;
            for t in &cat.tools {
                match t.engine {
                    Some(e) => {
                        native += 1;
                        lines.push(format!("{:<30} {}  - {}", t.name, e.label(), e.capability()));
                    }
                    None => lines.push(format!("{:<30} reference (link only)", t.name)),
                }
            }
            pane = pane
                .child(heading(format!("{}  {}/{} native", cat.name.to_uppercase(), native, cat.tools.len())))
                .child(mono_block(lines));
        }
        pane = pane.child(heading("EXTENDED CATALOG COVERAGE"));
        for (title, tools) in [("BlackArch", &self.ext_blackarch), ("Kali", &self.ext_kali)] {
            let st = catalog::ext_stats(tools);
            let pct = if st.total == 0 { 0.0 } else { st.mapped as f64 * 100.0 / st.total as f64 };
            let mut lines = vec![format!("{title}: {}/{} mapped ({pct:.1}%)", st.mapped, st.total), String::new(), "Functional groups".into()];
            for (cat, mapped, total) in st.by_category.iter().take(16) {
                lines.push(format!("  {mapped:>5}/{total:<5}  {cat}"));
            }
            lines.push(String::new());
            lines.push("Mapped engine families".into());
            for (engine, n) in st.by_engine.iter().take(20) {
                lines.push(format!("  {n:>5}  {engine}"));
            }
            pane = pane.child(mono_block(lines));
        }
        pane.into_any_element()
    }

    fn solve_crypto(&mut self, cx: &mut Context<Self>) {
        // Tokens: n, e, [c] - decimal or 0xhex, whitespace/newline separated.
        let tokens: Vec<&str> = self.crypto_input.split_whitespace().collect();
        let nums: Vec<Option<u128>> = tokens.iter().map(|t| crypto::parse_int(t)).collect();
        let (Some(Some(n)), Some(Some(e))) = (nums.first(), nums.get(1)) else {
            self.crypto_out = Some(vec!["Enter at least a modulus n and exponent e (decimal or 0x...).".into(), "Example:  n e [c]   e.g.  3233 17 2790".into()]);
            return cx.notify();
        };
        let (n, e) = (*n, *e);
        let c = nums.get(2).copied().flatten();
        self.crypto_out = Some(match crypto::attack(n, e, c) {
            Ok(s) => {
                let mut out = vec![
                    format!("Factored via {}", s.method),
                    format!("p   = {}", s.p),
                    format!("q   = {}", s.q),
                    format!("phi = {}", s.phi),
                    format!("d   = {}", s.d),
                ];
                if let Some((m, ascii)) = s.plaintext {
                    out.push(format!("m   = {m}"));
                    out.push(format!("m (ascii) = {ascii}"));
                }
                out
            }
            Err(e) => vec![format!("No luck: {e}")],
        });
        cx.notify();
    }

    /// Load (or reuse) the on-device model: an explicit .gguf path wins, else the default download.
    fn ensure_engine(&mut self) -> Result<Arc<llm::Engine>, String> {
        if let Some(e) = &self.clippy_engine {
            return Ok(e.clone());
        }
        let paths = llm::resolve(self.clippy_model.as_deref())?;
        let eng = Arc::new(llm::Engine::load(&paths)?);
        self.clippy_engine = Some(eng.clone());
        Ok(eng)
    }

    fn send_clippy(&mut self, cx: &mut Context<Self>) {
        let text = self.clippy_input.trim().to_string();
        if text.is_empty() || self.clippy_busy {
            return;
        }
        self.clippy_input.clear();
        // commands handled here: never sent to a model or saved in the history
        if text == "/login" {
            self.start_login(cx);
            return;
        }
        if let Some(code) = text.strip_prefix("/login ") {
            match self.oauth_pending.take() {
                Some(p) => {
                    self.clippy_status = match oauth::finish(code, &p) {
                        Ok(()) => {
                            self.settings.clippy_claude = true;
                            self.settings.save();
                            "Signed in with your Claude account. Clippy now answers through Claude.".into()
                        }
                        Err(e) => {
                            self.oauth_pending = Some(p); // let them try the code again
                            format!("Sign-in failed: {e}")
                        }
                    };
                }
                None => self.clippy_status = "Start with /login (or the Sign in button) first, then paste the code.".into(),
            }
            return cx.notify();
        }
        if text == "/logout" {
            oauth::sign_out();
            self.clippy_status = "Signed out of your Claude account on this device.".into();
            return cx.notify();
        }
        if let Some(key) = text.strip_prefix("/key ") {
            self.clippy_status = match claude::save_key(key) {
                Ok(()) => {
                    self.settings.clippy_claude = true;
                    self.settings.save();
                    "Claude API key saved on this device (owner-only file). Clippy now answers through Claude.".into()
                }
                Err(e) => format!("Key not saved: {e}"),
            };
            return cx.notify();
        }
        if text == "/forget-key" {
            claude::forget_key();
            self.clippy_status = "Saved Claude API key removed from this device.".into();
            return cx.notify();
        }
        if let Some(key) = text.strip_prefix("/aikey ") {
            let prov = self.settings.clippy_provider;
            let name = providers::PROVIDERS[prov.min(providers::PROVIDERS.len() - 1)].name;
            self.clippy_status = match providers::save_key(prov, key) {
                Ok(()) => {
                    self.settings.clippy_openrouter = true;
                    self.settings.clippy_claude = false;
                    self.settings.save();
                    format!("{name} key saved on this device (owner-only file). Clippy now answers through {name}.")
                }
                Err(e) => format!("Key not saved: {e}"),
            };
            return cx.notify();
        }
        if text == "/aiforget" {
            let prov = self.settings.clippy_provider;
            providers::forget_key(prov);
            self.clippy_status = format!("Saved {} key removed from this device.", providers::PROVIDERS[prov.min(providers::PROVIDERS.len() - 1)].name);
            return cx.notify();
        }
        // an attached file analysis travels with this one message
        let text = match self.clippy_attach.take() {
            Some((title, body)) => format!("Attached: analysis of {title}\n```\n{}\n```\n\n{text}", body.chars().take(6000).collect::<String>()),
            None => text,
        };
        self.run_clippy(text, cx);
    }

    /// "+" in the chat box: attach the last analysed file to the next message.
    fn attach_clippy(&mut self, cx: &mut Context<Self>) {
        match self.last_summary.clone() {
            Some(s) => self.clippy_attach = Some(s),
            None => self.clippy_status = "Analyze a file first (Open file, then Analyze file); its summary can then be attached here.".into(),
        }
        cx.notify();
    }

    fn stop_clippy(&mut self, cx: &mut Context<Self>) {
        if let Some(live) = &self.clippy_live {
            live.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            self.clippy_status = "Stopping...".into();
            cx.notify();
        }
    }

    /// Drop the last answer and ask the same question again.
    fn retry_clippy(&mut self, cx: &mut Context<Self>) {
        if self.clippy_busy {
            return;
        }
        if matches!(self.clippy_log.last(), Some((false, _))) {
            self.clippy_log.pop();
        }
        if let Some((true, q)) = self.clippy_log.pop() {
            self.run_clippy(q, cx);
        }
    }

    /// Pipe a tool's result into Clippy: switch to the assistant and ask it to
    /// analyse / decode / deobfuscate / translate the given output.
    fn clippy_analyze(&mut self, title: String, body: String, cx: &mut Context<Self>) {
        if body.trim().is_empty() {
            return;
        }
        // keep the context bounded so a huge result does not blow the prompt
        let body: String = body.chars().take(6000).collect();
        let prompt = format!(
            "This is the \"{title}\" output from a reverse-engineering tool. Explain what it \
             means. If it contains encoded, obfuscated, hashed, or non-English text, decode / \
             deobfuscate / translate it and explain. Be concise.\n\n{body}"
        );
        self.go(View::Clippy, cx);
        self.run_clippy(prompt, cx);
    }

    /// Begin the Claude-account sign-in: open the browser to Anthropic's approval page and
    /// wait for the user to paste the code back with /login <code>.
    fn start_login(&mut self, cx: &mut Context<Self>) {
        let (url, pending) = oauth::begin();
        oauth::open_browser(&url);
        self.oauth_pending = Some(pending);
        self.settings.clippy_claude = true;
        self.settings.save();
        self.clippy_status = "Approve access in your browser (on Anthropic's site), then copy the code it shows and type /login followed by it here. If the browser did not open, the Sign in button also copies the link.".into();
        cx.notify();
    }

    /// Shared send path: push a user turn, run the local model, append the reply.
    fn run_clippy(&mut self, text: String, cx: &mut Context<Self>) {
        if self.clippy_busy {
            return;
        }
        enum Backend {
            Local(Arc<llm::Engine>),
            Claude(usize, usize),
            Cloud(usize, usize),
        }
        let backend = if self.settings.clippy_openrouter {
            let prov = self.settings.clippy_provider;
            if !providers::have_key(prov) {
                self.clippy_status = format!("No {} key. Type /aikey followed by your key and press Enter (or set its environment variable), or switch backend.", providers::PROVIDERS[prov.min(providers::PROVIDERS.len() - 1)].name);
                if self.clippy_input.is_empty() {
                    self.clippy_input = text;
                }
                return cx.notify();
            }
            Backend::Cloud(prov, self.settings.clippy_or_model)
        } else if self.settings.clippy_claude {
            if !claude::credentials() {
                self.clippy_status = "No Claude API key. Type /key followed by your key and press Enter (or set ANTHROPIC_API_KEY), or switch to Local.".into();
                if self.clippy_input.is_empty() {
                    self.clippy_input = text;
                }
                return cx.notify();
            }
            Backend::Claude(self.settings.clippy_claude_model, self.settings.clippy_effort)
        } else {
            match self.ensure_engine() {
                Ok(e) => Backend::Local(e),
                Err(e) => {
                    self.clippy_status = e;
                    // keep what they typed so nothing is lost
                    if self.clippy_input.is_empty() {
                        self.clippy_input = text;
                    }
                    return cx.notify();
                }
            }
        };
        let is_local = matches!(backend, Backend::Local(_));
        let system = self.clippy_system(&text);
        self.clippy_log.push((true, text));
        clippy::save_chat(&self.clippy_chat_id, &self.clippy_log);
        self.clippy_busy = true;
        self.clippy_status.clear();
        let live = llm::Live::default();
        self.clippy_live = Some(live.clone());
        let history = self.clippy_log.clone();
        if self.settings.clippy_sound {
            self.clippy_voice = Some(clippy::speak(clippy::BUSY_REEL));
        }
        self.clippy_cpu = is_local.then(|| {
            let mut s = sysinfo::System::new();
            s.refresh_cpu_usage(); // usage is measured between two refreshes
            (s, 0.0)
        });
        cx.notify();

        // repaint while tokens stream in; stops when the reply finishes
        let mut tick = 0u32;
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(std::time::Duration::from_millis(150)).await;
            tick += 1;
            let keep = this
                .update(cx, |this, cx| {
                    if tick % 4 == 0 {
                        if let Some((s, pct)) = &mut this.clippy_cpu {
                            s.refresh_cpu_usage();
                            // Exponential moving average: glide toward the reading instead of
                            // snapping, so a stale burst after the window is restored can't spike it.
                            *pct = *pct * 0.6 + s.global_cpu_usage().clamp(0.0, 100.0) * 0.4;
                        }
                    }
                    if !this.clippy_busy {
                        this.clippy_cpu = None;
                    }
                    cx.notify();
                    this.clippy_busy
                })
                .unwrap_or(false);
            if !keep {
                break;
            }
        })
        .detach();

        self._clippy_job = Some(cx.spawn(async move |this, cx| {
            let used = live.used.clone();
            let res = cx
                .background_executor()
                .spawn(async move {
                    match backend {
                        Backend::Local(e) => e.reply_live(&system, &history, &live),
                        Backend::Claude(m, ef) => claude::reply_live(m, ef, &system, &history, &live),
                        Backend::Cloud(prov, m) => providers::reply_live(prov, m, &system, &history, &live),
                    }
                })
                .await;
            this.update(cx, |this, cx| {
                this.clippy_busy = false;
                this.clippy_live = None;
                if let Some(v) = this.clippy_voice.take() {
                    v.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let u = used.load(std::sync::atomic::Ordering::Relaxed);
                if u > 0 {
                    this.clippy_used = u;
                }
                match res {
                    Ok(reply) => {
                        this.clippy_log.push((false, reply));
                        clippy::save_chat(&this.clippy_chat_id, &this.clippy_log);
                        this.clippy_status.clear();
                        if this.settings.clippy_sound {
                            clippy::chime(2); // a guaranteed "Clippy spoke" cue, independent of reply speed
                        }
                    }
                    Err(e) => this.clippy_status = format!("Clippy: {e}"),
                }
                cx.notify();
            })
            .ok();
        }));
    }

    /// Persona plus the environment the user has switched on: host, open file and its
    /// analysis, the terminal session, and the app-knowledge passages for `question`.
    fn clippy_system(&self, question: &str) -> String {
        let mut s = String::from(llm::CLIPPY_SYSTEM);
        let [os, file, term, know] = self.clippy_env;
        let mut env = Vec::new();
        if os {
            env.push(format!("Host: {} {}, reverse-toolkit {}.", std::env::consts::OS, std::env::consts::ARCH, update::VERSION));
        }
        if file {
            match (&self.file, &self.last_summary) {
                (Some(p), Some((title, body))) => env.push(format!("Open file: {} (analysis of {title}):\n{}", p.display(), body.chars().take(4000).collect::<String>())),
                (Some(p), None) => env.push(format!("Open file: {} (not analysed yet).", p.display())),
                _ => {}
            }
        }
        let screen = self.term.text();
        if term && !screen.trim().is_empty() {
            env.push(format!("Terminal (real {} Linux, root shell), visible screen:\n{}", self.term.distro.name(), screen.trim_end()));
        }
        if !env.is_empty() {
            s.push_str("\n\n# What you can see in reverse-toolkit right now\n");
            s.push_str(&env.join("\n\n"));
        }
        if know {
            let idx = knowledge::index();
            let mut budget = 4000usize;
            let mut hits = Vec::new();
            for h in idx.search(question, 6) {
                if h.len() > budget {
                    break;
                }
                budget -= h.len();
                hits.push(format!("- {h}"));
            }
            if !hits.is_empty() {
                s.push_str("\n\n# Reference material from this app (current; prefer it over memory when relevant)\n");
                s.push_str(&hits.join("\n"));
            }
        }
        s
    }

    /// Start a fresh chat. The current one is already saved on disk, so it stays in the list.
    fn new_chat(&mut self, cx: &mut Context<Self>) {
        self.clippy_used = 0;
        self.clippy_log.clear();
        self.clippy_input.clear();
        self.clippy_chat_id = clippy::new_chat_id();
        self.clippy_chats_open = false;
        self.clippy_status = "New chat. Earlier chats are saved under Chats.".into();
        cx.notify();
    }

    /// Pull in conversations OpenCode and Freebuff already store locally, as saved chats.
    fn import_chats(&mut self, cx: &mut Context<Self>) {
        let n = chatimport::import_all();
        self.clippy_status = if n == 0 {
            "No local OpenCode, Freebuff or Claude Code chats found.".into()
        } else {
            format!("Imported {n} chat(s) from OpenCode, Freebuff and Claude Code. Open one under Chats.")
        };
        cx.notify();
    }

    /// Open a saved chat by id.
    fn load_chat(&mut self, id: String, cx: &mut Context<Self>) {
        self.clippy_log = clippy::load_chat(&id);
        self.clippy_chat_id = id;
        self.clippy_used = 0;
        self.clippy_input.clear();
        self.clippy_chats_open = false;
        cx.notify();
    }

    /// Delete a saved chat. If it is the open one, start fresh.
    fn delete_chat(&mut self, id: String, cx: &mut Context<Self>) {
        clippy::delete_chat(&id);
        if id == self.clippy_chat_id {
            self.new_chat(cx);
        }
        cx.notify();
    }

    /// The saved-chats picker: every stored conversation, newest first, with open and delete.
    fn clippy_chats_menu(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let chats = clippy::list_chats();
        let mut panel = div().id("clippy-chats-menu").flex().flex_col().gap_1().p_2().rounded_md().bg(rgb(th().surface)).border_1().border_color(rgb(th().border)).max_h(px(260.)).overflow_y_scroll();
        panel = panel.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(div().flex_1().text_xs().text_color(rgb(th().muted)).child("Saved chats"))
                .child(button("chats-import", "Import local chats").on_click(cx.listener(|t, _, _, cx| t.import_chats(cx)))),
        );
        if chats.is_empty() {
            panel = panel.child(div().text_sm().text_color(rgb(th().muted)).p_1().child("No saved chats yet. Send a message to start one."));
        }
        for c in chats {
            let open_id = c.id.clone();
            let del_id = c.id.clone();
            let current = c.id == self.clippy_chat_id;
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        button(SharedString::from(format!("chat-open-{}", c.id)), c.title.clone())
                            .flex_1()
                            .when(current, |b| b.bg(rgb(th().surface_hi)))
                            .on_click(cx.listener(move |t, _, _, cx| t.load_chat(open_id.clone(), cx))),
                    )
                    .child(button(SharedString::from(format!("chat-del-{}", c.id)), "\u{2715}").on_click(cx.listener(move |t, _, _, cx| t.delete_chat(del_id.clone(), cx)))),
            );
        }
        panel
    }

    /// The model picker: local Llama models (select or download) and Claude models with
    /// their effort level and the API key state. Choosing closes it.
    fn clippy_model_menu(&self, installed: &[usize], selected: Option<usize>, cx: &mut Context<Self>) -> impl IntoElement {
        let use_claude = self.settings.clippy_claude;
        let use_or = self.settings.clippy_openrouter;
        let row = |id: SharedString, title: String, note: String, active: bool| {
            div()
                .id(id)
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .py_1()
                .rounded_md()
                .cursor_pointer()
                .when(active, |d| d.bg(rgb(th().surface_hi)))
                .hover(|d| d.bg(rgb(th().surface_hi)))
                .child(div().w(px(16.)).text_color(rgb(th().accent)).child(if active { "\u{2713}" } else { "" }))
                .child(div().text_sm().text_color(rgb(th().text_hi)).child(title))
                .child(div().text_xs().text_color(rgb(th().dim)).child(note))
        };
        let mut local = div().flex().flex_col().child(heading("On this device (private, free, offline)")).child(div().px_3().text_xs().text_color(rgb(th().good)).child("\u{2713} Fully private: nothing leaves your machine."));
        for i in 0..llm::MODELS.len() {
            let (label, _, _, size) = llm::MODELS[i];
            let id = SharedString::from(format!("cm-llama-{i}"));
            local = local.child(if installed.contains(&i) {
                row(id, format!("Llama {label}"), "installed".into(), !use_claude && !use_or && selected == Some(i) && self.clippy_model.is_none()).on_click(cx.listener(move |t, _, _, cx| {
                    llm::select(i);
                    t.clippy_engine = None;
                    t.clippy_model = None;
                    t.settings.clippy_claude = false;
                    t.settings.clippy_openrouter = false;
                    t.settings.save();
                    t.clippy_menu = false;
                    t.clippy_status = format!("Using Llama {} on this device.", llm::MODELS[i].0);
                    cx.notify();
                }))
            } else {
                row(id, format!("Llama {label}"), format!("download {size}"), false).on_click(cx.listener(move |t, _, _, cx| {
                    t.clippy_menu = false;
                    t.download_clippy_model(i, cx)
                }))
            });
        }
        let custom = self.clippy_model.as_deref().and_then(|p| std::path::Path::new(p).file_name()).map(|n| n.to_string_lossy().into_owned());
        local = local.child(row("cm-gguf".into(), custom.clone().unwrap_or_else(|| "Your own .gguf model...".into()), "Llama-family GGUF file".into(), !use_claude && !use_or && custom.is_some()).on_click(cx.listener(|t, _, _, cx| {
            t.clippy_menu = false;
            t.pick_clippy_model(cx)
        })));
        let key = claude::credentials();
        let mut remote = div().flex().flex_col().child(heading("Claude (messages and allowed context are sent to Anthropic, billed to your account or API key)")).child(div().px_3().text_xs().text_color(rgb(th().good)).child("\u{2713} API messages are not used for training by default."));
        for (i, (_, name, note, _)) in claude::MODELS.iter().enumerate() {
            remote = remote.child(row(SharedString::from(format!("cm-claude-{i}")), format!("Claude {name}"), note.to_string(), use_claude && self.settings.clippy_claude_model == i).on_click(cx.listener(move |t, _, _, cx| {
                t.settings.clippy_claude = true;
                t.settings.clippy_openrouter = false;
                t.settings.clippy_claude_model = i;
                t.settings.save();
                t.clippy_menu = false;
                t.clippy_status = if claude::credentials() { format!("Using Claude {} through the Anthropic API.", claude::MODELS[i].1) } else { "Claude needs an API key: type /key followed by your key and press Enter (or set ANTHROPIC_API_KEY).".into() };
                cx.notify();
            })));
        }
        let mut effort = div().flex().flex_wrap().items_center().gap_1().px_3().pt_1().child(div().text_xs().text_color(rgb(th().dim)).mr_2().child("Effort (how hard Claude thinks; higher is slower and costs more):"));
        for (i, e) in claude::EFFORTS.iter().enumerate() {
            let on = self.settings.clippy_effort == i;
            effort = effort.child(button(SharedString::from(format!("cm-eff-{i}")), *e).text_xs().when(on, |b| b.bg(rgb(th().surface_hi)).text_color(rgb(th().text_hi))).on_click(cx.listener(move |t, _, _, cx| {
                t.settings.clippy_effort = i;
                t.settings.save();
                cx.notify();
            })));
        }
        let account = oauth::signed_in();
        let auth_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .px_3()
            .pt_2()
            .text_xs()
            .text_color(rgb(if key { th().dim } else { th().warn }))
            .child(if account { "Signed in with your Claude account.".to_string() } else if key { "Using an API key.".to_string() } else { "Not connected. Sign in with your Claude account, or use an API key.".to_string() })
            .child(if account {
                button("cm-signout", "Sign out").text_xs().on_click(cx.listener(|t, _, _, cx| {
                    oauth::sign_out();
                    t.clippy_status = "Signed out of your Claude account on this device.".into();
                    cx.notify();
                }))
            } else {
                button("cm-signin", "Sign in with Claude account").text_xs().bg(rgb(th().good_bg)).on_click(cx.listener(|t, _, _, cx| t.start_login(cx)))
            })
            .when(key && !account, |d| {
                d.child(button("cm-forget-key", "Forget saved key").text_xs().on_click(cx.listener(|t, _, _, cx| {
                    claude::forget_key();
                    t.clippy_status = "Saved Claude key deleted (environment variables, if set, still apply).".into();
                    cx.notify();
                })))
            });
        remote = remote.child(effort).child(auth_row).child(div().px_3().text_xs().text_color(rgb(th().dim)).child("Sign-in opens Anthropic's own page; paste the code back with /login <code>. Or type /key <api key>."));
        let mut cloud = div().flex().flex_col().child(heading("Cloud providers (OpenAI-compatible; your messages go to the provider you pick, billed to your own key)"));
        for (pi, p) in providers::PROVIDERS.iter().enumerate() {
            let has = providers::have_key(pi);
            cloud = cloud
                .child(div().px_3().pt_2().flex().items_center().gap_2().child(div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).text_color(rgb(th().text_hi)).child(p.name)).child(div().text_xs().text_color(rgb(if has { th().good } else { th().dim })).child(if has { "key set" } else { "no key" })).child(div().text_xs().text_color(rgb(if p.safe { th().good } else { th().warn })).child(if p.safe { "\u{2713} not used for training" } else { "\u{26A0} may use your data" })))
                .child(div().px_3().text_xs().text_color(rgb(th().dim)).child(p.privacy));
            for (mi, (_, name)) in p.models.iter().enumerate() {
                let on = use_or && self.settings.clippy_provider == pi && self.settings.clippy_or_model == mi;
                cloud = cloud.child(row(SharedString::from(format!("cm-cloud-{pi}-{mi}")), (*name).to_string(), String::new(), on).on_click(cx.listener(move |t, _, _, cx| {
                    t.settings.clippy_openrouter = true;
                    t.settings.clippy_claude = false;
                    t.settings.clippy_provider = pi;
                    t.settings.clippy_or_model = mi;
                    t.settings.save();
                    t.clippy_menu = false;
                    let p = &providers::PROVIDERS[pi];
                    t.clippy_status = if providers::have_key(pi) { format!("Using {} through {}.", p.models[mi].1, p.name) } else { format!("{} needs a key: type /aikey followed by your key and press Enter (or set {}).", p.name, p.env) };
                    cx.notify();
                })));
            }
        }
        cloud = cloud.child(div().px_3().pt_1().text_xs().text_color(rgb(th().dim)).child("Pick a model above, then type /aikey followed by that provider's key (or set its environment variable). /aiforget removes the saved key."));
        div().id("clippy-model-menu").flex().flex_col().gap_2().p_2().rounded_md().border_1().border_color(rgb(th().border)).bg(rgb(th().panel)).max_h(px(440.)).overflow_y_scroll().child(local).child(remote).child(cloud)
    }

    fn download_clippy_model(&mut self, model: usize, cx: &mut Context<Self>) {
        if self.clippy_busy {
            return;
        }
        self.clippy_busy = true;
        let (label, file, _, size) = llm::MODELS[model];
        let path = llm::model_dir().map(|d| d.join(file).display().to_string()).unwrap_or_else(|| "the app config directory".into());
        self.clippy_status = format!("Preparing download of Llama {label} ({size}) to {path} ...");
        let progress = llm::Progress::default();
        cx.notify();

        // Live progress ticker: detached, reads the shared counter every 300ms and
        // stops itself once the download clears clippy_busy.
        {
            let path = path.clone();
            let progress = progress.clone();
            cx.spawn(async move |this, cx| loop {
                cx.background_executor().timer(std::time::Duration::from_millis(300)).await;
                let keep = this
                    .update(cx, |this, cx| {
                        if !this.clippy_busy {
                            return false;
                        }
                        let (done, total) = progress.snapshot();
                        let mb = |b: u64| b / 1_048_576;
                        this.clippy_status = if total > 0 {
                            format!("Downloading to {path}: {} / {} MB ({}%)", mb(done), mb(total), done * 100 / total)
                        } else {
                            format!("Downloading to {path}: {} MB...", mb(done))
                        };
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !keep {
                    break;
                }
            })
            .detach();
        }

        self._clippy_job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { llm::download_tracked(model, &progress).and_then(|p| llm::Engine::load(&p)) }).await;
            this.update(cx, |this, cx| {
                this.clippy_busy = false;
                match res {
                    Ok(eng) => {
                        llm::select(model);
                        this.clippy_engine = Some(Arc::new(eng));
                        this.clippy_model = None;
                        this.clippy_status = format!("Model ready at {path}. Clippy runs locally - ask away.");
                    }
                    Err(e) => this.clippy_status = format!("Download failed: {e}"),
                }
                cx.notify();
            })
            .ok();
        }));
    }

    fn pick_clippy_model(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions { files: true, directories: false, multiple: false, prompt: None });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = rx.await {
                if let Some(p) = paths.pop() {
                    this.update(cx, |this, cx| {
                        this.clippy_model = Some(p.to_string_lossy().into_owned());
                        this.clippy_engine = None;
                        this.settings.clippy_claude = false;
                        this.settings.clippy_openrouter = false;
                        this.settings.save();
                        match this.ensure_engine() {
                            Ok(_) => this.clippy_status = "Model loaded. Ask Clippy anything.".into(),
                            Err(e) => this.clippy_status = e,
                        }
                        cx.notify();
                    })
                    .ok();
                }
            }
        })
        .detach();
    }

    fn render_clippy(&self, cx: &mut Context<Self>) -> AnyElement {
        let generating = self.clippy_live.is_some(); // a reply, not a model download
        let mut convo = div().flex().flex_col().gap_3();
        if self.clippy_log.is_empty() && !generating {
            convo = convo.child(
                div()
                    .pt_8()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_lg().text_color(rgb(th().text_hi)).child("It looks like you're reverse-engineering something."))
                    .child(div().text_sm().text_color(rgb(th().muted)).child("Ask about a binary, a file format, an encoding or some code. Use + to attach the last file you analysed.")),
            );
        }
        let last_answer = self.clippy_log.iter().rposition(|(u, _)| !*u);
        for (i, (is_user, text)) in self.clippy_log.iter().enumerate() {
            let copy = text.clone();
            let actions = div()
                .flex()
                .gap_3()
                .text_xs()
                .text_color(rgb(th().dim))
                .child(
                    div()
                        .id(SharedString::from(format!("cl-copy-{i}")))
                        .cursor_pointer()
                        .hover(|d| d.text_color(rgb(th().text_hi)))
                        .child("Copy")
                        .on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()))),
                )
                .when(!*is_user && Some(i) == last_answer && !self.clippy_busy, |d| {
                    d.child(
                        div()
                            .id(SharedString::from(format!("cl-retry-{i}")))
                            .cursor_pointer()
                            .hover(|d| d.text_color(rgb(th().text_hi)))
                            .child("Retry")
                            .on_click(cx.listener(|t, _, _, cx| t.retry_clippy(cx))),
                    )
                });
            convo = convo.child(if *is_user {
                div().flex().flex_col().items_end().gap_1().child(
                    div().max_w(px(560.)).px_3().py_2().rounded_lg().bg(rgb(th().surface)).text_sm().text_color(rgb(th().text_hi)).child(text.clone()),
                ).child(actions)
            } else {
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_xs().text_color(rgb(th().accent)).child("Clippy"))
                    .child(div().text_sm().text_color(rgb(th().text)).child(text.clone()))
                    .child(actions)
            });
        }
        if generating {
            let so_far = self.clippy_live.as_ref().and_then(|l| l.text.lock().ok().map(|t| t.clone())).unwrap_or_default();
            let phase = self.clippy_live.as_ref().and_then(|l| l.status.lock().ok().map(|t| t.clone())).filter(|s| !s.is_empty());
            convo = convo.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_xs().text_color(rgb(th().accent)).child("Clippy"))
                    .child(if so_far.is_empty() {
                        div().text_sm().text_color(rgb(th().dim)).child(phase.unwrap_or_else(|| if self.settings.clippy_claude { "Thinking (Claude)...".into() } else { "Thinking (running on this device)...".into() }))
                    } else {
                        div().text_sm().text_color(rgb(th().text)).child(format!("{so_far} |"))
                    }),
            );
        }

        // Clippy himself: the real sprite at 2x, animated (img only animates with an id)
        let mascot = match if self.clippy_busy { (&self.clippy_think, "clippy-busy") } else { (&self.clippy_idle, "clippy-idle") } {
            (Some(sprite), id) => img(sprite.clone()).id(id).w(px(248.)).h(px(186.)).into_any_element(),
            (None, _) => clippy_mascot(self.clippy_busy).into_any_element(),
        };

        let use_claude = self.settings.clippy_claude;
        let use_or = self.settings.clippy_openrouter;
        let installed = llm::installed();
        let selected = llm::selected();
        let model = if use_or {
            let prov = self.settings.clippy_provider.min(providers::PROVIDERS.len() - 1);
            let p = &providers::PROVIDERS[prov];
            let (_, name) = p.models[self.settings.clippy_or_model.min(p.models.len() - 1)];
            format!("{name} - {}{}", p.name, if providers::have_key(prov) { "" } else { " (no key)" })
        } else if use_claude {
            let (_, name, _, _) = claude::MODELS[self.settings.clippy_claude_model];
            format!("Claude {name}, {} effort - Anthropic API{}", claude::EFFORTS[self.settings.clippy_effort], if !claude::credentials() { " (no key)" } else { "" })
        } else {
            let name = match self.clippy_model.as_deref() {
                Some(p) => std::path::Path::new(p).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
                None => selected.map(|i| format!("Llama {}", llm::MODELS[i].0)).unwrap_or_else(|| "no model yet".into()),
            };
            format!("{name} - on this device")
        };
        // context bar: what the API / tokenizer reported, else ~4 characters per token
        let window = if use_claude { claude::CONTEXT } else { llm::CONTEXT };
        let estimate = ((llm::CLIPPY_SYSTEM.len() + 4000 + self.clippy_log.iter().map(|m| m.1.len()).sum::<usize>() + self.clippy_input.len()) / 4) as u64;
        let used = self.clippy_used.max(estimate);
        let pct = (used as f64 / window as f64 * 100.0).min(100.0);
        let kfmt = |n: u64| if n >= 1_000_000 { format!("{:.1}M", n as f64 / 1e6) } else if n >= 1000 { format!("{:.1}K", n as f64 / 1e3) } else { n.to_string() };
        let ctx_bar = div()
            .flex()
            .items_center()
            .gap_2()
            .text_xs()
            .text_color(rgb(th().dim))
            .child(format!("Context {} / {} tokens", kfmt(used), kfmt(window)))
            .child(
                div().w(px(140.)).h(px(6.)).rounded_full().bg(rgb(th().surface_hi)).child(
                    div().h_full().rounded_full().w(px((140.0 * pct / 100.0).max(2.0) as f32)).bg(rgb(if pct > 80.0 { th().warn } else { th().accent })),
                ),
            )
            .child(format!("{pct:.1}%"));
        // CPU meter sits on its own row below the context bar, so the context row does not
        // shift as the number changes (the cause of the jitter when the window is restored).
        let cpu_bar = self.clippy_cpu.as_ref().map(|c| c.1.clamp(0.0, 100.0)).map(|cpu| {
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_xs()
                .text_color(rgb(th().dim))
                .child(div().child("CPU"))
                .child(div().w(px(140.)).h(px(6.)).rounded_full().bg(rgb(th().surface_hi)).child(div().h_full().rounded_full().w(px((140.0 * cpu / 100.0).max(2.0))).bg(rgb(if cpu > 90.0 { th().warn } else { th().accent }))))
                .child(div().w(px(36.)).child(format!("{cpu:.0}%")))
        });
        let usage_line = self.settings.clippy_claude.then(claude::usage).flatten().map(|u| div().text_xs().text_color(rgb(th().dim)).child(format!("Claude limits \u{2014} {u}")));
        let header_meters = div().flex().flex_col().items_end().gap_1().child(ctx_bar).children(cpu_bar).children(usage_line);
        let chip = |id: &'static str, label: String, on: bool| {
            button(id, label).text_xs().when(on, |b| b.bg(rgb(th().surface_hi)).text_color(rgb(th().text_hi))).when(!on, |b| b.text_color(rgb(th().dim)))
        };
        let mut env_row = div().flex().flex_wrap().items_center().gap_1().child(div().text_xs().text_color(rgb(th().dim)).child("Clippy sees:"));
        let kn = knowledge::index();
        let names = [
            ("cl-env-os", "OS".to_string()),
            ("cl-env-file", "Open file".to_string()),
            ("cl-env-term", "Terminal".to_string()),
            ("cl-env-know", format!("App knowledge ({} passages{})", kn.len(), kn.fetched.as_deref().map(|d| format!(", updated {}", d.trim())).unwrap_or_default())),
        ];
        for (i, (id, label)) in names.into_iter().enumerate() {
            env_row = env_row.child(chip(id, label, self.clippy_env[i]).on_click(cx.listener(move |t, _, _, cx| {
                t.clippy_env[i] = !t.clippy_env[i];
                cx.notify();
            })));
        }
        env_row = env_row.child(button("cl-know-refresh", "Refresh").text_xs().on_click(cx.listener(|t, _, _, cx| {
            t.clippy_status = "Refreshing app knowledge from the repository...".into();
            cx.notify();
            t._clippy_job = Some(cx.spawn(async move |this, cx| {
                let r = cx.background_executor().spawn(async { knowledge::refresh() }).await;
                this.update(cx, |t, cx| {
                    t.clippy_status = r.unwrap_or_else(|e| e);
                    cx.notify();
                })
                .ok();
            }));
        })));
        let input_view = if self.clippy_input.is_empty() {
            div().text_sm().text_color(rgb(th().dim)).child("| Ask Clippy anything...  (Sign in with Claude, or /key <api key>)")
        } else if self.clippy_input.starts_with("/key ") {
            div().text_sm().text_color(rgb(th().text_hi)).child(format!("/key {}|", "*".repeat(self.clippy_input.len().saturating_sub(5).min(40))))
        } else {
            let mut lines: Vec<String> = self.clippy_input.split('\n').map(str::to_string).collect();
            if let Some(last) = lines.last_mut() {
                last.push('|');
            }
            div().flex().flex_col().text_sm().text_color(rgb(th().text_hi)).children(lines.into_iter().map(|l| div().child(if l.is_empty() { " ".to_string() } else { l })))
        };
        let send = if generating {
            button("clippy-stop", "Stop").bg(rgb(th().warn_bg)).on_click(cx.listener(|t, _, _, cx| t.stop_clippy(cx)))
        } else {
            button("clippy-send", "Send").bg(rgb(th().good_bg)).on_click(cx.listener(|t, _, _, cx| t.send_clippy(cx)))
        };
        let composer = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_xl()
            .bg(rgb(th().panel))
            .border_1()
            .border_color(rgb(th().border))
            .when_some(self.clippy_attach.as_ref(), |d, (title, _)| {
                d.child(
                    div().flex().child(
                        button("clippy-unattach", format!("Attached: {title}  x"))
                            .text_xs()
                            .bg(rgb(th().surface_hi))
                            .on_click(cx.listener(|t, _, _, cx| {
                                t.clippy_attach = None;
                                cx.notify();
                            })),
                    ),
                )
            })
            .child(env_row)
            .child(div().min_h(px(40.)).max_h(px(160.)).overflow_hidden().child(input_view))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(button("clippy-attach", "+").on_click(cx.listener(|t, _, _, cx| t.attach_clippy(cx))))
                    .child(div().flex_1())
                    .child(
                        button("clippy-model-pick", format!("{model}  {}", if self.clippy_menu { "\u{25B4}" } else { "\u{25BE}" }))
                            .text_xs()
                            .when(self.clippy_menu, |b| b.bg(rgb(th().surface_hi)))
                            .on_click(cx.listener(|t, _, _, cx| {
                                t.clippy_menu = !t.clippy_menu;
                                cx.notify();
                            })),
                    )
                    .child(send),
            );
        let log_text: String = self.clippy_log.iter().map(|(u, t)| format!("{}: {t}", if *u { "You" } else { "Clippy" })).collect::<Vec<_>>().join("\n\n");

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex_none()
                    .px_4()
                    .pt_3()
                    .pb_2()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(div().text_lg().text_color(rgb(th().text_hi)).child("Clippy"))
                    .child(div().text_xs().text_color(rgb(th().muted)).child(if use_claude {
                        "Answers come from Claude via the Anthropic API: your messages and the environment you allow are sent there. History is saved locally."
                    } else {
                        "Runs on this device. Nothing leaves your machine; history is saved locally."
                    }))
                    .child(div().flex_1())
                    .child(header_meters),
            )
            .child(
                // conversation on the left, Clippy standing at the bottom right above the chat box
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .child(div().id("clippy").flex_1().min_w(px(0.)).overflow_y_scroll().px_4().pb_2().child(convo))
                    .child(div().flex_none().w(px(260.)).flex().flex_col().justify_end().items_center().child(mascot)),
            )
            .when(!self.clippy_status.is_empty(), |d| {
                d.child(div().flex_none().px_4().pb_1().text_sm().text_color(rgb(th().warn)).child(self.clippy_status.clone()))
            })
            .child(
                div()
                    .flex_none()
                    .px_4()
                    .pb_3()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .when(self.clippy_menu, |d| d.child(self.clippy_model_menu(&installed, selected, cx)))
                    .when(self.clippy_chats_open, |d| d.child(self.clippy_chats_menu(cx)))
                    .child(composer)
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(button("clippy-sound", if self.settings.clippy_sound { "Sound: on" } else { "Sound: off" }).on_click(cx.listener(|t, _, _, cx| {
                                t.settings.clippy_sound = !t.settings.clippy_sound;
                                t.settings.save();
                                if !t.settings.clippy_sound {
                                    if let Some(v) = t.clippy_voice.take() {
                                        v.store(true, std::sync::atomic::Ordering::Relaxed);
                                    }
                                }
                                cx.notify();
                            })))
                            .child(button("clippy-new-chat", "New chat").on_click(cx.listener(|t, _, _, cx| t.new_chat(cx))))
                            .child(button("clippy-chats", format!("Chats ({})", clippy::list_chats().len())).when(self.clippy_chats_open, |b| b.bg(rgb(th().surface_hi))).on_click(cx.listener(|t, _, _, cx| {
                                t.clippy_chats_open = !t.clippy_chats_open;
                                cx.notify();
                            })))
                            .when(!self.clippy_log.is_empty(), |d| {
                                d.child(button("clippy-copy-all", "Copy chat").on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(log_text.clone()))))
                            })
                            .child(div().flex_1())
                            .child(div().text_xs().text_color(rgb(th().dim)).child("Enter to send, Shift+Enter for a new line, Ctrl+V to paste")),
                    ),
            )
            .into_any_element()
    }

    fn run_rfid(&mut self, cx: &mut Context<Self>) {
        self.rfid_out = Some(rfid::decode(&self.rfid_input));
        cx.notify();
    }

    fn run_symbolic(&mut self, cx: &mut Context<Self>) {
        self.sym_out = Some(symbolic::run(&self.sym_input));
        cx.notify();
    }

    fn run_cryptoprim(&mut self, cx: &mut Context<Self>) {
        self.cp_out = Some(cryptoprim::run(&self.cp_input));
        cx.notify();
    }

    fn run_jwt(&mut self, cx: &mut Context<Self>) {
        let mut lines = self.jwt_input.lines();
        let token = lines.next().unwrap_or("").to_string();
        let secret = lines.next().unwrap_or("").to_string();
        if token.trim().is_empty() {
            self.jwt_out = Some(vec!["Paste a JWT on the first line (and an optional secret on the second), then Enter.".into()]);
            return cx.notify();
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        self.jwt_out = Some(jwt::inspect(&token, &secret, now));
        cx.notify();
    }

    fn run_hashid(&mut self, cx: &mut Context<Self>) {
        self.hashid_out = Some(hashid::report(&self.hashid_input));
        cx.notify();
    }

    fn run_numbase(&mut self, cx: &mut Context<Self>) {
        self.numbase_out = Some(numbase::report(&self.numbase_input));
        cx.notify();
    }

    fn run_checksum(&mut self, cx: &mut Context<Self>) {
        self.checksum_out = Some(checksum::all(&self.checksum_input));
        cx.notify();
    }

    fn run_uuid(&mut self, cx: &mut Context<Self>) {
        let r = uuid::decode(&self.uuid_input);
        self.uuid_out = Some(if r.is_empty() { vec!["Not a UUID or ULID. A UUID is 32 hex (with or without dashes); a ULID is 26 Crockford base32 characters.".into()] } else { r });
        cx.notify();
    }

    fn run_pem(&mut self, cx: &mut Context<Self>) {
        let r = pem::decode(&self.pem_input);
        self.pem_out = Some(if r.is_empty() { vec!["Paste a PEM certificate, then Enter.".into()] } else { r });
        cx.notify();
    }

    fn run_cidr(&mut self, cx: &mut Context<Self>) {
        self.cidr_out = Some(cidr::calc(&self.cidr_input));
        cx.notify();
    }

    fn run_epoch(&mut self, cx: &mut Context<Self>) {
        let r = epoch::convert(&self.epoch_input);
        self.epoch_out = Some(if r.is_empty() { vec!["Enter a Unix timestamp or 'now', then Enter.".into()] } else { r });
        cx.notify();
    }

    fn run_flights(&mut self, cx: &mut Context<Self>) {
        if self.flights_busy {
            return;
        }
        let q = self.flights_input.trim().to_string();
        self.flights_busy = true;
        self.flights_out = Some(vec!["Querying live ADS-B (api.adsb.lol)...".into()]);
        cx.notify();
        self._flights_job = Some(cx.spawn(async move |this, cx| {
            let (lines, scope) = cx.background_executor().spawn(async move { flights::lookup(&q) }).await;
            this.update(cx, |this, cx| {
                this.flights_busy = false;
                this.flights_out = Some(lines);
                this.flights_scope = scope;
                cx.notify();
            })
            .ok();
        }));
    }

    /// A north-up radar scope: the query point at centre, range rings, one dot per aircraft
    /// placed by its bearing and distance (airborne bright, on-ground dim).
    fn flights_radar(&self, s: &flights::Scope) -> AnyElement {
        const BOX: f32 = 380.0;
        const C: f32 = BOX / 2.0;
        const R: f32 = 176.0; // plot radius in px
        let (clat, clon) = s.center;
        let scale = R / s.radius_nm as f32; // px per nautical mile
        let mut plot = div().relative().w(px(BOX)).h(px(BOX)).rounded_md().bg(rgb(th().bg0)).border_1().border_color(rgb(th().border)).overflow_hidden();
        // Range rings + their labels (1/3, 2/3, full radius).
        for f in [1.0f32 / 3.0, 2.0 / 3.0, 1.0] {
            let rr = R * f;
            plot = plot
                .child(div().absolute().left(px(C - rr)).top(px(C - rr)).w(px(2.0 * rr)).h(px(2.0 * rr)).rounded_full().border_1().border_color(rgb(th().surface_hi)))
                .child(div().absolute().left(px(C + 2.0)).top(px(C - rr - 6.0)).text_xs().text_color(rgb(th().dim)).child(format!("{:.0} nm", s.radius_nm as f32 * f)));
        }
        // Cross-hair through the centre.
        plot = plot
            .child(div().absolute().left(px(C)).top(px(C - R)).w(px(1.)).h(px(2.0 * R)).bg(rgb(th().surface_hi)))
            .child(div().absolute().left(px(C - R)).top(px(C)).w(px(2.0 * R)).h(px(1.)).bg(rgb(th().surface_hi)))
            .child(div().absolute().left(px(C - 3.0)).top(px(C - 3.0)).w(px(6.)).h(px(6.)).rounded_full().bg(rgb(th().good)));
        // Aircraft.
        for ac in &s.acs {
            let north_nm = (ac.lat - clat) * 60.0;
            let east_nm = (ac.lon - clon) * 60.0 * clat.to_radians().cos();
            if (north_nm * north_nm + east_nm * east_nm).sqrt() > s.radius_nm + 0.5 {
                continue;
            }
            let x = C + east_nm as f32 * scale;
            let y = C - north_nm as f32 * scale;
            let color = if ac.ground { th().dim } else { th().accent };
            plot = plot.child(div().absolute().left(px(x - 3.0)).top(px(y - 3.0)).w(px(7.)).h(px(7.)).rounded_full().bg(rgb(color)));
            if !ac.ground && !ac.id.is_empty() {
                plot = plot.child(div().absolute().left(px(x + 6.0)).top(px(y - 6.0)).text_xs().text_color(rgb(th().muted)).child(ac.id.clone()));
            }
        }
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(plot)
            .child(div().flex().gap_3().text_xs().text_color(rgb(th().dim)).child("North is up.").child(div().text_color(rgb(th().accent)).child("\u{25CF} airborne")).child(div().child("\u{25CF} on ground")))
            .into_any_element()
    }

    /// A flat (equirectangular) world map: a 30-degree graticule with every located aircraft plotted
    /// by absolute lat/lon and the query point ringed, so you see where on Earth the search sits.
    fn flights_worldmap(&self, s: &flights::Scope) -> AnyElement {
        const W: f32 = 700.0;
        const H: f32 = 350.0;
        let proj = |lat: f64, lon: f64| ((lon as f32 + 180.0) / 360.0 * W, (90.0 - lat as f32) / 180.0 * H);
        let mut map = div().relative().w(px(W)).h(px(H)).rounded_md().bg(rgb(th().bg0)).border_1().border_color(rgb(th().border)).overflow_hidden();
        // Graticule: meridians every 30 deg, parallels every 30 deg (equator brighter).
        for lon in (-180..=180).step_by(30) {
            let x = (lon as f32 + 180.0) / 360.0 * W;
            map = map.child(div().absolute().left(px(x)).top(px(0.)).w(px(1.)).h(px(H)).bg(rgb(th().surface_hi)));
        }
        for lat in (-90..=90).step_by(30) {
            let y = (90.0 - lat as f32) / 180.0 * H;
            let c = if lat == 0 { th().muted } else { th().surface_hi };
            map = map.child(div().absolute().left(px(0.)).top(px(y)).w(px(W)).h(px(1.)).bg(rgb(c)));
        }
        // Aircraft.
        for ac in &s.acs {
            let (x, y) = proj(ac.lat, ac.lon);
            let color = if ac.ground { th().dim } else { th().accent };
            map = map.child(div().absolute().left(px(x - 2.0)).top(px(y - 2.0)).w(px(4.)).h(px(4.)).rounded_full().bg(rgb(color)));
        }
        // Query point, ringed so it stands out from the aircraft.
        let (cx_, cy_) = proj(s.center.0, s.center.1);
        map = map.child(div().absolute().left(px(cx_ - 6.0)).top(px(cy_ - 6.0)).w(px(12.)).h(px(12.)).rounded_full().border_2().border_color(rgb(th().good)));
        div().flex().flex_col().gap_1().child(div().text_xs().text_color(rgb(th().dim)).child("World map (equirectangular, 30\u{00B0} grid)")).child(map).into_any_element()
    }

    fn render_flights(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("flights")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-flights", "Look up (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_flights(cx)))))
            .child(div().text_lg().child("Flights nearby (live ADS-B)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Live aircraft from the public api.adsb.lol feed (no key). Nothing about you is sent, only the location or flight you ask about."))
            .child(heading("Location (lat, lon [, radius nm]), a callsign (UAL1628), or a 6-hex ICAO (a12ac9)"))
            .child(mono_block(vec![format!("{}|", self.flights_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Example: 40.71, -74.0, 50"))
            .when_some(self.flights_scope.as_ref(), |d, s| d.child(self.flights_radar(s)).child(self.flights_worldmap(s)))
            .when_some(self.flights_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("flights-clip", "Flights", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn run_osint(&mut self, cx: &mut Context<Self>) {
        if self.osint_busy {
            return;
        }
        let q = self.osint_input.trim().to_string();
        self.osint_busy = true;
        self.osint_out = Some(vec!["Querying OpenStreetMap (place + cameras)...".into()]);
        cx.notify();
        self._osint_job = Some(cx.spawn(async move |this, cx| {
            let lines = cx.background_executor().spawn(async move { osint::lookup(&q) }).await;
            this.update(cx, |this, cx| {
                this.osint_busy = false;
                this.osint_out = Some(lines);
                cx.notify();
            })
            .ok();
        }));
    }

    fn render_osint(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("osint")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-osint", "Look up (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_osint(cx)))))
            .child(div().text_lg().child("OSINT location (place + cameras)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Reverse-geocodes a coordinate and lists nearby fixed surveillance / ALPR cameras from OpenStreetMap (keyless). Only the coordinate you type is sent."))
            .child(heading("Location (lat, lon)"))
            .child(mono_block(vec![format!("{}|", self.osint_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Example: 37.7749, -122.4194"))
            .when_some(self.osint_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("osint-clip", "OSINT", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_epoch(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("epoch")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-epoch", "Convert (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_epoch(cx)))))
            .child(div().text_lg().child("Epoch / timestamp (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Read a Unix timestamp (seconds, millis, micros or nanos, detected by size) as a UTC date and weekday. Type 'now' for the current time."))
            .child(heading("Type a timestamp or 'now', then Enter"))
            .child(mono_block(vec![format!("{}|", self.epoch_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Example: 1700000000  or  1700000000000  or  now"))
            .when_some(self.epoch_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("epoch-clip", "Timestamp", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_cidr(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("cidr")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-cidr", "Calculate (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_cidr(cx)))))
            .child(div().text_lg().child("CIDR / IP calculator (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Network, broadcast, netmask, wildcard, host range and count, and the address type, from an IPv4 CIDR."))
            .child(heading("Type a CIDR - e.g. 192.168.1.130/26 - then Enter"))
            .child(mono_block(vec![format!("{}|", self.cidr_input)]))
            .when_some(self.cidr_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("cidr-clip", "CIDR", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_pem(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("pem")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-pem", "Decode (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_pem(cx)))))
            .child(div().text_lg().child("Certificate decoder (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Paste a PEM certificate and read its subject, issuer, validity, SANs, key and signature. Same decoder the TLS scanner uses. Offline."))
            .child(heading("Paste the -----BEGIN CERTIFICATE----- block - Ctrl+V, Shift+Enter for a new line, Enter to decode"))
            .child(mono_block(self.pem_input.split('\n').map(String::from).collect::<Vec<_>>()))
            .when_some(self.pem_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("pem-clip", "Certificate", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_uuid(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("uuid")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-uuid", "Decode (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_uuid(cx)))))
            .child(div().text_lg().child("UUID / ULID decoder (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Show a UUID's version and variant, and the timestamp inside a v1/v6/v7 UUID or a ULID as a UTC date."))
            .child(heading("Paste a UUID or ULID - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.uuid_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Example: 017f22e2-79b0-7cc3-98c4-dc0c0c07398f  or  01ARZ3NDEKTSV4RRFFQ69G5FAV"))
            .when_some(self.uuid_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("uuid-clip", "UUID decode", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_checksum(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("checksum")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-checksum", "Checksum (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_checksum(cx)))))
            .child(div().text_lg().child("Checksums (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("CRC-32, CRC-32C, CRC-16/CCITT, Adler-32 and FNV-1a over the text you type. Integrity checks, not cryptographic hashes (those are in Crack hash and CyberChef)."))
            .child(heading("Type or Ctrl+V the text, then Enter"))
            .child(mono_block(vec![format!("{}|", self.checksum_input)]))
            .when_some(self.checksum_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("checksum-clip", "Checksums", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_numbase(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("numbase")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-numbase", "Convert (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_numbase(cx)))))
            .child(div().text_lg().child("Base converter (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Read one integer in any base and show it as hex, decimal, octal and binary, as little- and big-endian bytes, and as ASCII. 128-bit."))
            .child(heading("Type a number - 0x hex, 0o octal, 0b binary, NNh hex, or decimal, then Enter"))
            .child(mono_block(vec![format!("{}|", self.numbase_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Example: 0x41424344  or  1094861636  or  -1"))
            .when_some(self.numbase_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("numbase-clip", "Base convert", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_hashid(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("hashid")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-hashid", "Identify (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_hashid(cx)))))
            .child(div().text_lg().child("Hash identifier (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Name the likely algorithm behind a hash from its length, character set and prefix. A guess, not a confirmation; types the built-in cracker handles are flagged."))
            .child(heading("Paste the hash - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.hashid_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Example: 5f4dcc3b5aa765d61d8327deb882cf99  (just the hash, no username or salt label)"))
            .when_some(self.hashid_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("hashid-clip", "Hash identify", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_jwt(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("jwt")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-jwt", "Inspect (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.run_jwt(cx)))))
            .child(div().text_lg().child("JWT inspector (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Decode a JSON Web Token's header and payload, show its times as dates, and verify an HS256/384/512 signature. RS/ES/PS are decoded but not verified. Nothing leaves this machine."))
            .child(heading("Token on line 1, optional secret on line 2 - type or Ctrl+V, Shift+Enter for a new line, Enter to inspect"))
            .child(mono_block(self.jwt_input.split('\n').map(String::from).collect::<Vec<_>>()))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Example: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.<sig>"))
            .when_some(self.jwt_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("jwt-clip", "JWT", body, cx))).child(mono_block(lines))
            })
            .into_any_element()
    }

    fn render_crypto(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("crypto")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().flex_wrap().gap_2().child(self.back(cx)).child(button("run-crypto", "Attack (Enter)").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.solve_crypto(cx)))))
            .child(div().text_lg().child("RSA attacks (native)"))
            .child(div().text_sm().text_color(rgb(th().muted)).child("Covers RsaCtfTool / SageMath for small keys: trial division, Fermat (close primes) and Wiener (small d), then key recovery and decryption."))
            .child(heading("Input: modulus, exponent, optional ciphertext - type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}|", self.crypto_input)]))
            .child(div().text_xs().text_color(rgb(th().dim)).child("Format: n e [c]  (decimal or 0x hex, space or newline separated). Example: 3233 17 2790"))
            .when_some(self.crypto_out.clone(), |d, lines| {
                let body = lines.join("\n");
                d.child(div().flex().gap_2().child(heading("Result")).child(self.clippy_btn("crypto-clip", "RSA attack", body, cx))).child(mono_block(lines))
            })
            .child(div().pt_2().text_xs().text_color(rgb(th().dim)).child("shortcut: 128-bit solver (moduli up to ~2^126), for CTF and teaching keys. For authorized use only."))
            .into_any_element()
    }

    fn render_exploit(&self, cx: &mut Context<Self>) -> AnyElement {
        let arg = self.ex_input.trim().to_string();
        if arg.to_ascii_lowercase().starts_with("stage") {
            let out = exploit::staged_from_spec(&arg);
            let body = match &out {
                Ok(lines) => lines.join("\n"),
                Err(e) => e.clone(),
            };
            return div()
                .id("exploit")
                .flex_1()
                .overflow_y_scroll()
                .p_4()
                .flex()
                .flex_col()
                .gap_2()
                .child(div().flex().gap_2().child(self.back(cx)).child(
                    button("clr-ex", "Clear").on_click(cx.listener(|this, _, _, cx| {
                        this.ex_input.clear();
                        cx.notify();
                    })),
                ).child(self.clippy_btn("ex-stage-clip", "Staged payload", body, cx)))
                .child(div().text_lg().child("Staged payload assembly (native)"))
                .child(div().text_sm().text_color(rgb(th().warn)).child("For authorized testing only. Nothing here is executed."))
                .child(heading("Stage 1 hex | stage 2 hex | layout | XOR key"))
                .child(mono_block(vec![format!("{}|", self.ex_input)]))
                .child(mono_block(match out { Ok(lines) => lines, Err(e) => vec![e] }))
                .into_any_element();
        }
        let size = arg.parse::<usize>().ok().filter(|n| *n >= 4).unwrap_or(128).min(4096);
        let pattern = exploit::cyclic(size);
        let offset = if arg.is_empty() { None } else { exploit::cyclic_find(arg.as_bytes()) };
        let badchars: Vec<u8> = (0..=255u8)
            .filter(|b| {
                arg.split(|c: char| c.is_whitespace() || c == ',').any(|t| {
                    let t = t.trim_start_matches("0x").trim_start_matches("\\x");
                    t.len() == 2 && t.eq_ignore_ascii_case(&format!("{b:02x}"))
                })
            })
            .collect();
        let num = u64::from_str_radix(arg.trim_start_matches("0x"), 16).ok();
        let mut shell = div().flex().flex_col().gap_2();
        for (idx, sc) in exploit::shellcodes().iter().enumerate() {
            let mut lines = vec![format!("{} [{}] {} bytes, {}", sc.name, sc.arch, sc.bytes.len(), sc.note)];
            lines.extend(exploit::to_asm(&sc.bytes));
            lines.extend(exploit::to_c(&sc.name.to_lowercase().replace(' ', "_"), &sc.bytes).lines().map(str::to_string));
            if idx < 2 {
                lines.push(String::new());
                lines.push("Delivery formats".into());
                lines.extend(exploit::payload_formats(&sc.bytes, &format!("{}_fmt", sc.name.to_lowercase().replace(' ', "_"))));
            }
            shell = shell.child(mono_block(lines));
        }
        let muts: Vec<String> = exploit::mutate(arg.as_bytes(), 4, 0x1234_5678)
            .iter()
            .enumerate()
            .flat_map(|(i, m)| std::iter::once(format!("mutation {}  {} bytes", i + 1, m.len())).chain(exploit::hexdump(m, 2)))
            .collect();
        div()
            .id("exploit")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(self.back(cx))
                    .child(button("clr-ex", "Clear").on_click(cx.listener(|this, _, _, cx| {
                        this.ex_input.clear();
                        cx.notify();
                    })))
                    .child({
                        let body = format!(
                            "argument: {arg}\noffset: {}\nde Bruijn pattern: {size} bytes\nshellcodes: {}",
                            offset.map_or("n/a".to_string(), |o| o.to_string()),
                            exploit::shellcodes().iter().map(|s| format!("{} [{}]", s.name, s.arch)).collect::<Vec<_>>().join(", ")
                        );
                        self.clippy_btn("ex-clip", "Exploit kit", body, cx)
                    }),
            )
            .child(div().text_lg().child("Exploit kit (native)"))
            .child(div().text_sm().text_color(rgb(th().warn)).child("For authorized testing only. Nothing here is executed."))
            .child(heading("Argument: a number sets the pattern length, text is the offset needle, hex bytes are bad characters. Stage mode: stage | stage1_hex | stage2_hex | len4le/xorlen4le | key"))
            .child(mono_block(vec![format!("{}|", self.ex_input)]))
            .child(heading(format!("De Bruijn pattern ({size} bytes)")))
            .child(mono_block(exploit::hexdump(&pattern, 8)))
            .child(heading("Offset of the argument"))
            .child(mono_block(vec![match offset {
                Some(o) => format!("{arg} found at offset {o}"),
                None if arg.is_empty() => "Type 4 pattern bytes (a-z) to find their offset.".to_string(),
                None => format!("{arg} is not a 4-byte cyclic subsequence (a-z only)"),
            }]))
            .child(heading("Bad character table"))
            .child(mono_block(exploit::badchar_table(&badchars)))
            .child(heading("Packing"))
            .child(mono_block(match num {
                Some(v) => vec![
                    format!("p64({v:#x}) = {}", hexline(&exploit::p64(v))),
                    format!("p32({:#x}) = {}", v as u32, hexline(&exploit::p32(v as u32))),
                    format!("nop sled (16) = {}", hexline(&exploit::nop_sled(16))),
                ],
                None => vec!["Type a hex value (for example 4011a0) to pack it little-endian.".to_string()],
            }))
            .child(heading("Shellcode (built in)"))
            .child(shell)
            .child(heading("Corpus mutations (AFL-style, 4 from the argument)"))
            .child(mono_block(muts))
            .into_any_element()
    }

    fn render_chef(&self, cx: &mut Context<Self>) -> AnyElement {
        let out = transforms::run(&self.recipe, self.chef_input.as_bytes());
        let (out_text, out_err) = match &out {
            Ok(b) => (String::from_utf8_lossy(b).into_owned(), None),
            Err(e) => (String::new(), Some(e.clone())),
        };
        let out_copy = out_text.clone();

        let ops: &[(Op, &str)] = &[
            (Op::FromBase64, "From Base64"),
            (Op::ToBase64, "To Base64"),
            (Op::FromHex, "From Hex"),
            (Op::ToHex, "To Hex"),
            (Op::FromBase32, "From Base32"),
            (Op::UrlDecode, "URL Decode"),
            (Op::Rot13, "ROT13"),
            (Op::XorByte(0x5a), "XOR 0x5a"),
            (Op::XorByte(0xff), "XOR 0xff"),
            (Op::Reverse, "Reverse"),
            (Op::GunzipInflate, "Gunzip"),
            (Op::ZlibInflate, "Zlib Inflate"),
            (Op::RawInflate, "Raw Inflate"),
            (Op::Md5, "MD5"),
            (Op::Sha1, "SHA-1"),
            (Op::Sha256, "SHA-256"),
            (Op::Sha512, "SHA-512"),
            (Op::UrlEncode, "URL Encode"),
            (Op::FromDecimal, "From Decimal / Chr()"),
            (Op::FromBinary, "From Binary"),
            (Op::HtmlEntityDecode, "HTML Entity Decode"),
            (Op::Unescape, "Unescape \\x \\u %u"),
            (Op::DecodeUtf16Le, "Decode UTF-16LE (PowerShell)"),
        ];
        let mut palette = div().flex().flex_wrap().gap_1();
        for (op, label) in ops {
            let op = *op;
            palette = palette.child(button(format!("op-{label}"), *label).on_click(cx.listener(move |this, _, _, cx| {
                this.recipe.push(op);
                cx.notify();
            })));
        }

        let mut recipe = div().flex().flex_wrap().gap_1().items_center();
        if self.recipe.is_empty() {
            recipe = recipe.child(div().text_sm().text_color(rgb(th().dim)).child("Recipe empty - click operations above. Output updates live."));
        }
        for (i, op) in self.recipe.iter().enumerate() {
            recipe = recipe.child(button(format!("chip-{i}"), format!("{}  x", op.name())).bg(rgb(th().good_bg)).on_click(cx.listener(move |this, _, _, cx| {
                this.recipe.remove(i);
                cx.notify();
            })));
        }

        let input_label = format!("Input ({} bytes) - type here, Ctrl+V to paste, or Open a file", self.chef_input.len());
        div()
            .id("chef")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(self.back(cx))
                    .child(button("open3", "Open file...").on_click(cx.listener(|this, _, _, cx| this.open_file(cx))))
                    .child(button("clear-in", "Clear input").on_click(cx.listener(|this, _, _, cx| {
                        this.chef_input.clear();
                        cx.notify();
                    })))
                    .child(button("clear-recipe", "Clear recipe").on_click(cx.listener(|this, _, _, cx| {
                        this.recipe.clear();
                        cx.notify();
                    })))
                    .child(button("copy-out", "Copy output").on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(out_copy.clone())))),
            )
            .child(div().text_lg().child("CyberChef (native)"))
            .child(heading("Operations"))
            .child(palette)
            .child(heading("Recipe"))
            .child(recipe)
            .child(
                div().flex().gap_2().items_center().child(heading("Magic (auto-detect encoding layers)")).child(button("magic", "Run Magic").on_click(cx.listener(|this, _, _, cx| {
                    let input = this.chef_input.clone();
                    this.chef_magic = Some(transforms::magic(input.as_bytes(), 8));
                    cx.notify();
                }))),
            )
            .when_some(self.chef_magic.as_ref(), |d, found| {
                if found.is_empty() {
                    return d.child(div().text_sm().text_color(rgb(th().dim)).child("Magic found no decoding chain that yields readable text."));
                }
                d.children(found.iter().enumerate().map(|(i, (ops, preview))| {
                    let names = ops.iter().map(|o| o.name()).collect::<Vec<_>>().join(" > ");
                    let ops = ops.clone();
                    div()
                        .flex()
                        .gap_2()
                        .items_center()
                        .child(button(format!("magic-use-{i}"), "Use").on_click(cx.listener(move |this, _, _, cx| {
                            this.recipe = ops.clone();
                            cx.notify();
                        })))
                        .child(div().text_sm().font_family(MONO).child(format!("{names}  =>  {preview}")))
                }))
            })
            .child(heading(input_label))
            .child(mono_block(self.chef_input.lines().take(40).map(|l| l.to_string()).chain(std::iter::once("|".into()))))
            .child(div().flex().gap_2().items_center().child(heading("Output")).child(self.clippy_btn("chef-clip", "CyberChef output", out_text.clone(), cx)))
            .when_some(out_err, |d, e| d.child(div().text_sm().text_color(rgb(th().error)).child(e)))
            .child(mono_block(out_text.lines().take(MAX_ROWS).map(|l| l.to_string())))
            .child(heading("XOR brute-force (top single-byte keys, by printability)"))
            .child(mono_block(
                transforms::xor_bruteforce(self.chef_input.as_bytes(), 8).into_iter().map(|(k, score, preview)| format!("0x{k:02x}  {:.2}  {preview}", score)),
            ))
            .into_any_element()
    }
}

impl Render for Toolkit {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.focus.is_focused(window) {
            self.focus.focus(window);
        }
        theme::set(theme::palette(self.settings.theme, self.settings.accent));
        let body = match &self.view {
            View::Catalog => self.render_catalog(cx).0,
            View::Reverse(name, res) => self.render_reverse(name, res.as_ref(), cx),
            View::Analysis(res, tab) => self.render_analysis(res.as_ref(), *tab, cx),
            View::Chef => self.render_chef(cx),
            View::Crack => self.render_crack(cx),
            View::Crypto => self.render_crypto(cx),
            View::Jwt => self.render_jwt(cx),
            View::HashId => self.render_hashid(cx),
            View::NumBase => self.render_numbase(cx),
            View::Checksum => self.render_checksum(cx),
            View::Uuid => self.render_uuid(cx),
            View::Pem => self.render_pem(cx),
            View::Cidr => self.render_cidr(cx),
            View::Epoch => self.render_epoch(cx),
            View::Flights => self.render_flights(cx),
            View::Osint => self.render_osint(cx),
            View::Exploit => self.render_exploit(cx),
            View::Recon => self.render_recon(cx),
            View::ThreatIntel => self.render_ti(cx),
            View::SupplyChain => self.render_supply(cx),
            View::HostAudit => self.render_hostaudit(cx),
            View::Rfid => self.render_rfid(cx),
            View::Sdr => self.render_sdr(cx),
            View::Disk => self.render_disk(cx),
            View::Memory => self.render_mem(cx),
            View::Proc => self.render_proc(cx),
            View::Fuzz => self.render_fuzz(cx),
            View::Plist => self.render_plist(cx),
            View::WebCheck => self.render_webcheck(cx),
            View::Sigma => self.render_sigma(cx),
            View::CryptoPrim => self.render_cryptoprim(cx),
            View::Symbolic => self.render_symbolic(cx),
            View::Cloud => self.render_cloud(cx),
            View::Extended(src) => self.render_extended(*src, cx),
            View::ToolCategories => self.render_tool_categories(cx),
            View::PortScan => self.render_scan(cx),
            View::WebDisco => self.render_web(cx),
            View::Fingerprint => self.render_fp(cx),
            View::Tls => self.render_tls(cx),
            View::Terminal => self.render_term(window, cx),
            View::Coverage => self.render_coverage(cx),
            View::Updates => self.render_updates(cx),
            View::Settings => self.render_settings(cx),
            View::Clippy => self.render_clippy(cx),
        };
        let file = self.file.as_ref().and_then(|p| p.file_name()).map_or("no file (drop one here)".into(), |n| n.to_string_lossy().to_string());

        div()
            .id("root")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_move(cx.listener(Self::sidebar_resize_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::sidebar_resize_end))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                if let Some(p) = paths.paths().first() {
                    this.set_file(p.clone(), cx);
                }
            }))
            .size_full()
            .flex()
            .bg(rgb(th().bg0))
            .text_color(rgb(th().text))
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .id("sidebar-splitter")
                    .flex_none()
                    .w(px(5.))
                    .h_full()
                    .bg(rgb(th().border))
                    .cursor(CursorStyle::ResizeLeftRight)
                    .hover(|d| d.bg(rgb(th().accent)))
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::sidebar_resize_start)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .px_4()
                            .py_3()
                            .border_b_1()
                            .border_color(rgb(th().border))
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(div().text_lg().flex_none().child("Reverse Toolkit"))
                            .child(button("open", "Open file... (Ctrl+O)").on_click(cx.listener(|this, _, _, cx| this.open_file(cx))))
                            .child(div().text_sm().text_color(rgb(th().muted)).flex_none().child(file))
                            .when(self.file.is_some(), |d| d.child(button("forget-file", "\u{2715} Forget").on_click(cx.listener(|this, _, _, cx| this.forget_file(cx)))))
                            .when(self.updates.as_ref().is_some_and(|u| u.as_ref().is_ok_and(|s| s.update_available)), |d| {
                                d.child(button("upd-badge", "Update available").bg(rgb(th().good_bg)).on_click(cx.listener(|this, _, _, cx| this.go(View::Updates, cx))))
                            })
                            .child(div().flex_1()),
                    )
                    .when_some(self.status.clone(), |d, s| d.child(div().px_4().py_1().text_sm().bg(rgb(th().warn_bg)).text_color(rgb(th().warn)).child(s)))
                    .child(body),
            )
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        // `reverse-toolkit --rt-linux arch|kali`: the container launcher used by the terminal
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--rt-linux") {
            vlinux::container_main(&args[2..]);
        }
        // `reverse-toolkit --rt-linux-install arch|kali`: set a system up without the window
        if args.get(1).map(String::as_str) == Some("--rt-linux-install") {
            let d = if args.get(2).map(String::as_str) == Some("kali") { vlinux::Distro::Kali } else { vlinux::Distro::Arch };
            let r = vlinux::install(d, &mut |l| println!("{l}"), &std::sync::atomic::AtomicBool::new(false));
            if let Err(e) = &r {
                eprintln!("{e}");
            }
            std::process::exit(i32::from(r.is_err()));
        }
    }
    let cats = parse_catalog(include_str!("../catalog.txt"));
    let arg = std::env::args_os().nth(1).map(PathBuf::from); // `reverse-toolkit <file>` opens straight into analysis
    Application::new().run(move |cx: &mut App| {
        cx.text_system()
            .add_fonts(vec![std::borrow::Cow::Borrowed(include_bytes!("../assets/fonts/NotoSansMono-Regular.ttf"))])
            .expect("bundled font");
        let bounds = Bounds::centered(None, size(px(1200.), px(800.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(900.), px(680.))),
                titlebar: Some(TitlebarOptions { title: Some("Reverse Toolkit".into()), ..Default::default() }),
                app_id: Some("reverse-toolkit".into()),
                ..Default::default()
            },
            |_, cx| {
                cx.new(|cx| {
                    let mut t = Toolkit::new(cats, cx);
                    if let Some(p) = arg {
                        t.set_file(p, cx);
                    }
                    t.check_updates(false, cx);
                    t
                })
            },
        )
        .expect("failed to open window");
        cx.activate(true);
    });
}


#[cfg(test)]
mod bundle_tests {
    /// The window's load path on real files: RT_SAMPLES="a.jar b.pcapng" cargo test -- --ignored bundle_on_samples --nocapture
    #[test]
    #[ignore]
    fn bundle_on_samples() {
        let Ok(list) = std::env::var("RT_SAMPLES") else { return };
        for p in list.split_whitespace() {
            let b = super::build_bundle(p.into()).unwrap_or_else(|e| panic!("{p}: {e}"));
            println!(
                "{p}: format={} archive={} deep_sections={} pcap_app={} office_macros={}",
                b.report.format,
                b.archive.as_ref().map(|a| a.is_ok()).unwrap_or(false),
                b.archive_deep.len(),
                b.pcap.as_ref().and_then(|c| c.as_ref().ok()).map(|c| c.app.len()).unwrap_or(0),
                b.office.as_ref().and_then(|o| o.as_ref().ok()).map(|o| o.macros.len()).unwrap_or(0),
            );
        }
    }
}

#[cfg(test)]
mod key_tests {
    use gpui::{Keystroke, Modifiers};

    #[test]
    fn space_types_on_every_platform() {
        let ks = |key: &str, ch: Option<&str>| Keystroke { modifiers: Modifiers::default(), key: key.into(), key_char: ch.map(Into::into) };
        assert_eq!(super::typed(&ks("space", None)).as_deref(), Some(" "), "Windows: named key, no key_char");
        assert_eq!(super::typed(&ks("space", Some(" "))).as_deref(), Some(" "), "Linux / macOS");
        assert_eq!(super::typed(&ks("a", Some("a"))).as_deref(), Some("a"));
        assert_eq!(super::typed(&ks("tab", Some("\t"))), None);
        assert_eq!(super::typed(&ks("left", None)), None);
    }
}

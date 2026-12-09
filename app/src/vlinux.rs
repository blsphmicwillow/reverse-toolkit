//! An emulated Arch or Kali Linux system, written in Rust so it behaves the same on every
//! host OS. It has its own filesystem (saved on disk between sessions), users and
//! permissions (sudo / su), a shell with quoting, variables, globs, pipes, redirects and
//! `;` `&&` `||`, about sixty coreutils, and a package manager (pacman on Arch, apt on
//! Kali) over the BlackArch catalogue. Security tools that reverse-toolkit has a native
//! engine for (nmap, whatweb, sslscan, gobuster...) really run once installed; Kali ships
//! with them. curl and wget make real HTTP requests. Nothing here touches the host files.
//!
//! Storage: an index (paths, modes, owners) as JSON plus one blob file per regular file,
//! under `<config>/vlinux/<distro>/`. Only changed blobs are written. A size limit chosen by
//! the user bounds the disk use; `usage()` reports it and `erase()` deletes it.

use crate::terminal::{Line, Tone};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Distro {
    Arch,
    Kali,
}

impl Distro {
    pub fn key(self) -> &'static str {
        match self {
            Distro::Arch => "arch",
            Distro::Kali => "kali",
        }
    }
    pub fn host(self) -> &'static str {
        match self {
            Distro::Arch => "archlinux",
            Distro::Kali => "kali",
        }
    }
}

#[derive(Clone, Debug)]
enum Node {
    Dir { mode: u16, owner: String },
    File { blob: u64, size: u64, mode: u16, owner: String },
}

/// Where a system's disk lives.
pub fn root_dir() -> Option<PathBuf> {
    crate::settings::config_path().and_then(|p| p.parent().map(|d| d.join("vlinux")))
}

fn dir_size(p: &std::path::Path) -> u64 {
    std::fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| match e.metadata() {
                    Ok(m) if m.is_dir() => dir_size(&e.path()),
                    Ok(m) => m.len(),
                    Err(_) => 0,
                })
                .sum()
        })
        .unwrap_or(0)
}

/// Bytes on the host disk used by each saved system: (arch, kali).
pub fn usage() -> (u64, u64) {
    match root_dir() {
        Some(r) => (dir_size(&r.join("arch")), dir_size(&r.join("kali"))),
        None => (0, 0),
    }
}

/// Delete a saved system from the host disk.
pub fn erase(d: Distro) {
    if let Some(r) = root_dir() {
        let _ = std::fs::remove_dir_all(r.join(d.key()));
    }
}

pub fn human(n: u64) -> String {
    let f = n as f64;
    if n >= 1 << 30 {
        format!("{:.1} GB", f / (1u64 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:.1} MB", f / (1u64 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.1} KB", f / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// Tools that run a native reverse-toolkit engine when installed in the emulated system.
pub const ENGINE_TOOLS: &[&str] = &[
    "nmap", "rustscan", "naabu", "whatweb", "wafw00f", "webtech", "wig", "sslscan", "testssl.sh", "sslyze", "tlssled", "gobuster", "dirb", "ffuf", "feroxbuster", "dirsearch", "dirble", "whois", "dnsrecon", "dnsenum",
];
/// Kali's default install includes these (the ones we can run).
const KALI_PREINSTALLED: &[&str] = &["nmap", "whatweb", "wafw00f", "sslscan", "sslyze", "gobuster", "dirb", "ffuf", "feroxbuster", "dirsearch", "whois", "dnsrecon", "dnsenum", "wordlists"];
/// Extra packages both package managers know besides the BlackArch catalogue.
const BASE_PACKAGES: &[(&str, &str)] = &[
    ("nmap", "Network exploration tool and security / port scanner"),
    ("rustscan", "The modern port scanner"),
    ("naabu", "Fast port scanner"),
    ("whois", "Intelligent WHOIS client"),
    ("gobuster", "Directory/file, DNS and VHost busting tool written in Go"),
    ("feroxbuster", "A fast, simple, recursive content discovery tool"),
    ("testssl.sh", "Testing TLS/SSL encryption anywhere on any port"),
    ("wordlists", "Wordlists for password cracking and content discovery"),
    ("vim", "Vi Improved, a highly configurable text editor"),
    ("git", "The fast distributed version control system"),
    ("python", "The Python programming language"),
];

/// Commands every system has; listed in /usr/bin so `which` and `ls /usr/bin` work.
const COREUTILS: &[&str] = &[
    "ls", "cat", "echo", "printf", "pwd", "cd", "mkdir", "rmdir", "rm", "touch", "cp", "mv", "head", "tail", "wc", "grep", "sort", "uniq", "cut", "tr", "sed", "find", "which", "whoami", "id", "hostname", "uname", "date", "uptime", "env", "export", "unset", "history", "clear", "true", "false", "sleep", "ps", "free", "df", "du", "chmod", "chown", "stat", "file", "tree", "base64", "md5sum", "sha1sum", "sha256sum", "xxd", "hexdump", "man", "help", "neofetch", "sudo", "su", "exit", "curl", "wget", "ip", "ifconfig", "ping", "tee", "seq", "yes", "basename", "dirname", "realpath", "ln", "nano", "vim", "vi", "less", "more", "alias", "type", "groups", "w", "who", "last", "lsb_release", "test", "[",
];

pub struct Machine {
    pub distro: Distro,
    nodes: BTreeMap<String, Node>,
    pub env: BTreeMap<String, String>,
    pub cwd: String,
    users: Vec<String>, // su stack; last is the current user
    pub installed: BTreeSet<String>,
    next_blob: u64,
    status: i32,
    pub limit: u64, // bytes
    used: u64,      // sum of file sizes
    dir: Option<PathBuf>,
    dirty: bool,
    login: String,
}

pub type Out = Vec<Line>;

fn txt(s: &str) -> Out {
    s.lines().map(|l| vec![(l.to_string(), Tone::Text)]).collect()
}

fn text_of(o: &Out) -> String {
    let mut s = String::new();
    for l in o {
        for (t, _) in l {
            s.push_str(t);
        }
        s.push('\n');
    }
    s
}

struct Res {
    out: Out,
    err: Vec<String>,
    code: i32,
}

fn ok(out: Out) -> Res {
    Res { out, err: Vec::new(), code: 0 }
}
fn fail(msg: impl Into<String>) -> Res {
    Res { out: Vec::new(), err: vec![msg.into()], code: 1 }
}

fn norm(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => drop(parts.pop()),
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

fn parent(p: &str) -> String {
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].to_string(),
    }
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn glob_match(pat: &str, s: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < t.len() {
        if i < p.len() && (p[i] == '?' || p[i] == t[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(s) = star {
            i = s + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == '*' {
        i += 1;
    }
    i == p.len()
}

fn mode_str(dir: bool, m: u16) -> String {
    let mut s = String::from(if dir { "d" } else { "-" });
    for shift in [6, 3, 0] {
        let b = (m >> shift) & 7;
        s.push(if b & 4 != 0 { 'r' } else { '-' });
        s.push(if b & 2 != 0 { 'w' } else { '-' });
        s.push(if b & 1 != 0 { 'x' } else { '-' });
    }
    s
}

/// Split a command line at top-level `;`, `&&`, `||` (outside quotes). Returns
/// (connector before this item, item text).
fn split_list(line: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut conn = ";";
    let mut q: Option<char> = None;
    let cs: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        match (q, c) {
            (Some(x), c) if c == x => {
                q = None;
                cur.push(c);
            }
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                q = Some(c);
                cur.push(c);
            }
            (None, '\\') if i + 1 < cs.len() => {
                cur.push(c);
                cur.push(cs[i + 1]);
                i += 1;
            }
            (None, ';') => {
                out.push((conn, std::mem::take(&mut cur)));
                conn = ";";
            }
            (None, '&') if cs.get(i + 1) == Some(&'&') => {
                out.push((conn, std::mem::take(&mut cur)));
                conn = "&&";
                i += 1;
            }
            (None, '|') if cs.get(i + 1) == Some(&'|') => {
                out.push((conn, std::mem::take(&mut cur)));
                conn = "||";
                i += 1;
            }
            (None, '#') if cur.trim().is_empty() || cur.ends_with(' ') => break,
            _ => cur.push(c),
        }
        i += 1;
    }
    out.push((conn, cur));
    out.into_iter().filter(|(_, s)| !s.trim().is_empty()).collect()
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String, bool), // text, may glob
    Pipe,
    Redir(&'static str), // > >> < 2> 2>> 2>&1 &>
}

impl Machine {
    // ---------- construction and persistence ----------

    pub fn new(distro: Distro, host_user: &str, limit: u64) -> Machine {
        let dir = root_dir().map(|r| r.join(distro.key()));
        let login = if distro == Distro::Kali { "kali".to_string() } else { sanitize_user(host_user) };
        let mut m = Machine {
            distro,
            nodes: BTreeMap::new(),
            env: BTreeMap::new(),
            cwd: format!("/home/{login}"),
            users: vec![login.clone()],
            installed: BTreeSet::new(),
            next_blob: 1,
            status: 0,
            limit,
            used: 0,
            dir,
            dirty: false,
            login,
        };
        if !m.load() {
            m.seed();
            m.save();
        }
        m.set_env_for_user();
        m
    }

    /// In-memory only (tests).
    #[cfg(test)]
    pub fn ephemeral(distro: Distro, limit: u64) -> Machine {
        let tmp = std::env::temp_dir().join(format!("rt-vlinux-{}-{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')'], ""));
        let _ = std::fs::remove_dir_all(&tmp);
        let mut m = Machine::blank(distro, limit, tmp);
        m.seed();
        m.set_env_for_user();
        m
    }

    /// An empty machine stored in `dir` (nothing seeded or loaded).
    #[cfg(test)]
    fn blank(distro: Distro, limit: u64, dir: PathBuf) -> Machine {
        let login = if distro == Distro::Kali { "kali".to_string() } else { "user".to_string() };
        Machine { distro, nodes: BTreeMap::new(), env: BTreeMap::new(), cwd: format!("/home/{login}"), users: vec![login.clone()], installed: BTreeSet::new(), next_blob: 1, status: 0, limit, used: 0, dir: Some(dir), dirty: false, login }
    }

    fn blob_path(&self, id: u64) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("blobs").join(format!("{id:x}")))
    }

    fn load(&mut self) -> bool {
        let Some(d) = &self.dir else { return false };
        let Ok(t) = std::fs::read_to_string(d.join("index.json")) else { return false };
        let Ok(v) = serde_json::from_str::<Value>(&t) else { return false };
        let Some(nodes) = v["nodes"].as_object() else { return false };
        for (p, n) in nodes {
            let owner = n["o"].as_str().unwrap_or("root").to_string();
            let mode = n["m"].as_u64().unwrap_or(0o644) as u16;
            let node = if n["d"].as_bool() == Some(true) { Node::Dir { mode, owner } } else { Node::File { blob: n["b"].as_u64().unwrap_or(0), size: n["s"].as_u64().unwrap_or(0), mode, owner } };
            self.nodes.insert(p.clone(), node);
        }
        self.installed = v["installed"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
        self.next_blob = v["next_blob"].as_u64().unwrap_or(1);
        if let Some(c) = v["cwd"].as_str().filter(|c| self.is_dir(c)) {
            self.cwd = c.to_string();
        }
        if let Some(e) = v["env"].as_object() {
            for (k, x) in e {
                if let Some(s) = x.as_str() {
                    self.env.insert(k.clone(), s.to_string());
                }
            }
        }
        self.used = self.nodes.values().map(|n| if let Node::File { size, .. } = n { *size } else { 0 }).sum();
        true
    }

    /// Write the index if anything changed. Blobs are written as files change.
    pub fn save(&mut self) {
        let Some(d) = self.dir.clone() else { return };
        let _ = std::fs::create_dir_all(d.join("blobs"));
        let nodes: serde_json::Map<String, Value> = self
            .nodes
            .iter()
            .map(|(p, n)| {
                let v = match n {
                    Node::Dir { mode, owner } => json!({"d": true, "m": mode, "o": owner}),
                    Node::File { blob, size, mode, owner } => json!({"b": blob, "s": size, "m": mode, "o": owner}),
                };
                (p.clone(), v)
            })
            .collect();
        let env: BTreeMap<&String, &String> = self.env.iter().filter(|(k, _)| !["USER", "HOME", "LOGNAME", "PWD"].contains(&k.as_str())).collect();
        let v = json!({"nodes": nodes, "installed": self.installed, "next_blob": self.next_blob, "cwd": self.cwd, "env": env});
        let tmp = d.join("index.json.tmp");
        if std::fs::write(&tmp, v.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, d.join("index.json"));
        }
        self.dirty = false;
    }

    fn seed(&mut self) {
        let login = self.login.clone();
        for (p, o) in [("/", "root"), ("/bin", "root"), ("/boot", "root"), ("/dev", "root"), ("/etc", "root"), ("/home", "root"), ("/opt", "root"), ("/proc", "root"), ("/root", "root"), ("/srv", "root"), ("/tmp", "root"), ("/usr", "root"), ("/usr/bin", "root"), ("/usr/lib", "root"), ("/usr/share", "root"), ("/usr/share/doc", "root"), ("/var", "root"), ("/var/log", "root"), ("/var/tmp", "root")] {
            self.nodes.insert(p.into(), Node::Dir { mode: if p == "/tmp" || p == "/var/tmp" { 0o777 } else if p == "/root" { 0o700 } else { 0o755 }, owner: o.into() });
        }
        let home = format!("/home/{login}");
        for d in [home.clone(), format!("{home}/Desktop"), format!("{home}/Documents"), format!("{home}/Downloads")] {
            self.nodes.insert(d, Node::Dir { mode: 0o755, owner: login.clone() });
        }
        let (pretty, id, like, ver) = match self.distro {
            Distro::Arch => ("Arch Linux", "arch", "", "rolling"),
            Distro::Kali => ("Kali GNU/Linux Rolling", "kali", "debian", "2026.4"),
        };
        let files: Vec<(String, String, u16, &str)> = vec![
            ("/etc/os-release".into(), format!("NAME=\"{}\"\nPRETTY_NAME=\"{pretty}\"\nID={id}\n{}VERSION_ID=\"{ver}\"\nHOME_URL=\"{}\"\n", pretty.split(' ').next().unwrap_or(pretty), if like.is_empty() { String::new() } else { format!("ID_LIKE={like}\n") }, if id == "arch" { "https://archlinux.org/" } else { "https://www.kali.org/" }), 0o644, "root"),
            ("/etc/hostname".into(), format!("{}\n", self.distro.host()), 0o644, "root"),
            ("/etc/passwd".into(), format!("root:x:0:0:root:/root:/bin/{sh}\n{login}:x:1000:1000:{login}:/home/{login}:/bin/{sh}\n", sh = self.shell_name()), 0o644, "root"),
            ("/etc/group".into(), format!("root:x:0:\nwheel:x:10:{login}\nsudo:x:27:{login}\n{login}:x:1000:\n"), 0o644, "root"),
            ("/etc/shadow".into(), format!("root:!:20000::::::\n{login}:$y$j9T$emulated$hash:20000:0:99999:7:::\n"), 0o600, "root"),
            ("/etc/shells".into(), "/bin/sh\n/bin/bash\n/bin/zsh\n".into(), 0o644, "root"),
            ("/etc/issue".into(), format!("{pretty} \\r (\\l)\n"), 0o644, "root"),
            ("/etc/motd".into(), if self.distro == Distro::Kali { "The programs included with the Kali GNU/Linux system are free software.\nThis Kali system is emulated inside reverse-toolkit.\n".into() } else { "Welcome to Arch Linux (emulated inside reverse-toolkit).\n".into() }, 0o644, "root"),
            ("/etc/hosts".into(), format!("127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t{}\n", self.distro.host()), 0o644, "root"),
            ("/proc/version".into(), format!("Linux version {} (emulated) #1 SMP PREEMPT_DYNAMIC\n", self.kernel()), 0o444, "root"),
            ("/proc/cpuinfo".into(), format!("processor\t: 0\nmodel name\t: Emulated CPU ({})\n", std::env::consts::ARCH), 0o444, "root"),
            (format!("{home}/.{}rc", self.shell_name()), "# aliases\nalias ll='ls -l'\nalias la='ls -A'\nalias l='ls -CF'\n".into(), 0o644, "self"),
            (format!("{home}/README.txt"), "This is an emulated system: its own files, users and packages, saved on this\ncomputer and separate from it. Try: ls -la, cat /etc/os-release, sudo su,\nsearch packages with pacman -Ss / apt search, install with pacman -S / apt install.\nType help for all commands.\n".into(), 0o644, "self"),
        ];
        match self.distro {
            Distro::Arch => {
                self.write_seed("/etc/pacman.conf", "[options]\nArchitecture = auto\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n\n[extra]\nInclude = /etc/pacman.d/mirrorlist\n\n[blackarch]\nServer = https://www.blackarch.org/blackarch/$repo/os/$arch\n");
            }
            Distro::Kali => {
                self.write_seed("/etc/apt/sources.list", "deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware\n");
            }
        }
        for (p, data, mode, owner) in files {
            let owner = if owner == "self" { login.clone() } else { owner.to_string() };
            self.mkdirs(&parent(&p), "root");
            let _ = self.put(&p, data.as_bytes(), mode, &owner);
        }
        for c in COREUTILS {
            let _ = self.put(&format!("/usr/bin/{c}"), b"#!emulated coreutil\n", 0o755, "root");
        }
        if self.distro == Distro::Kali {
            for p in KALI_PREINSTALLED {
                self.install_pkg(p);
            }
        }
    }

    fn write_seed(&mut self, p: &str, data: &str) {
        self.mkdirs(&parent(p), "root");
        let _ = self.put(p, data.as_bytes(), 0o644, "root");
    }

    fn shell_name(&self) -> &'static str {
        if self.distro == Distro::Kali { "zsh" } else { "bash" }
    }

    fn kernel(&self) -> &'static str {
        if self.distro == Distro::Kali { "6.18.0-kali1-amd64" } else { "6.18.7-arch1-1" }
    }

    pub fn user(&self) -> &str {
        self.users.last().map(String::as_str).unwrap_or("root")
    }

    fn home_of(&self, u: &str) -> String {
        if u == "root" { "/root".into() } else { format!("/home/{u}") }
    }

    fn set_env_for_user(&mut self) {
        let u = self.user().to_string();
        let home = self.home_of(&u);
        self.env.insert("USER".into(), u.clone());
        self.env.insert("LOGNAME".into(), u);
        self.env.insert("HOME".into(), home);
        self.env.insert("SHELL".into(), format!("/bin/{}", self.shell_name()));
        self.env.insert("HOSTNAME".into(), self.distro.host().into());
        self.env.entry("PATH".into()).or_insert_with(|| "/usr/local/sbin:/usr/local/bin:/usr/bin:/bin".into());
        self.env.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        self.env.insert("PWD".into(), self.cwd.clone());
    }

    pub fn cwd_display(&self) -> String {
        let home = self.home_of(self.user());
        if self.cwd == home {
            "~".into()
        } else if let Some(r) = self.cwd.strip_prefix(&format!("{home}/")) {
            format!("~/{r}")
        } else {
            self.cwd.clone()
        }
    }

    #[cfg(test)]
    pub fn used(&self) -> u64 {
        self.used
    }

    // ---------- filesystem ----------

    fn abs(&self, p: &str) -> String {
        if p.starts_with('/') { norm(p) } else { norm(&format!("{}/{p}", self.cwd)) }
    }

    fn is_dir(&self, p: &str) -> bool {
        matches!(self.nodes.get(p), Some(Node::Dir { .. }))
    }

    fn owner(&self, p: &str) -> Option<&str> {
        match self.nodes.get(p)? {
            Node::Dir { owner, .. } | Node::File { owner, .. } => Some(owner),
        }
    }

    fn mode(&self, p: &str) -> u16 {
        match self.nodes.get(p) {
            Some(Node::Dir { mode, .. } | Node::File { mode, .. }) => *mode,
            None => 0,
        }
    }

    /// Unix-ish permission check for the current user.
    fn can(&self, p: &str, bit: u16) -> bool {
        let u = self.user();
        if u == "root" {
            return true;
        }
        let m = self.mode(p);
        if self.owner(p) == Some(u) { m & (bit << 6) != 0 } else { m & bit != 0 }
    }

    fn can_write_in(&self, dir: &str) -> bool {
        self.is_dir(dir) && self.can(dir, 2)
    }

    fn mkdirs(&mut self, p: &str, owner: &str) {
        let mut cur = String::new();
        for part in p.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(part);
            if !self.nodes.contains_key(&cur) {
                self.nodes.insert(cur.clone(), Node::Dir { mode: 0o755, owner: owner.into() });
                self.dirty = true;
            }
        }
    }

    pub fn read(&self, p: &str) -> Result<Vec<u8>, String> {
        match self.nodes.get(p) {
            Some(Node::File { blob, .. }) => {
                if !self.can(p, 4) {
                    return Err(format!("{p}: Permission denied"));
                }
                Ok(self.blob_path(*blob).and_then(|b| std::fs::read(b).ok()).unwrap_or_default())
            }
            Some(Node::Dir { .. }) => Err(format!("{p}: Is a directory")),
            None => Err(format!("{p}: No such file or directory")),
        }
    }

    fn read_str(&self, p: &str) -> Result<String, String> {
        self.read(p).map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// Create or replace a file's content (permission checks are the caller's job).
    fn put(&mut self, p: &str, data: &[u8], mode: u16, owner: &str) -> Result<(), String> {
        let old = match self.nodes.get(p) {
            Some(Node::File { blob, size, mode, owner }) => Some((*blob, *size, *mode, owner.clone())),
            Some(Node::Dir { .. }) => return Err(format!("{p}: Is a directory")),
            None => None,
        };
        let old_size = old.as_ref().map_or(0, |o| o.1);
        let new_used = self.used - old_size + data.len() as u64;
        if new_used > self.limit {
            return Err(format!("{p}: No space left on device (disk limit {} reached; raise it in the toolbar or with disk-limit)", human(self.limit)));
        }
        let (blob, mode, owner) = match old {
            Some((b, _, m, o)) => (b, m, o),
            None => {
                self.next_blob += 1;
                (self.next_blob, mode, owner.to_string())
            }
        };
        if let Some(bp) = self.blob_path(blob) {
            if let Some(d) = bp.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            std::fs::write(&bp, data).map_err(|e| format!("{p}: {e}"))?;
        }
        self.used = new_used;
        self.nodes.insert(p.to_string(), Node::File { blob, size: data.len() as u64, mode, owner });
        self.dirty = true;
        Ok(())
    }

    /// Write `data` to path `p` as the current user (create, truncate or append).
    pub fn write_file(&mut self, p: &str, data: &[u8], append: bool) -> Result<(), String> {
        let p = self.abs(p);
        let par = parent(&p);
        if !self.is_dir(&par) {
            return Err(format!("{p}: No such file or directory"));
        }
        match self.nodes.get(&p) {
            Some(Node::File { .. }) if !self.can(&p, 2) => return Err(format!("{p}: Permission denied")),
            None if !self.can_write_in(&par) => return Err(format!("{p}: Permission denied")),
            _ => {}
        }
        let mut buf = if append { self.read(&p).unwrap_or_default() } else { Vec::new() };
        buf.extend_from_slice(data);
        let u = self.user().to_string();
        self.put(&p, &buf, 0o644, &u)
    }

    fn remove(&mut self, p: &str) {
        let doomed: Vec<String> = self.nodes.range(p.to_string()..).take_while(|(k, _)| *k == p || k.starts_with(&format!("{p}/"))).map(|(k, _)| k.clone()).collect();
        for k in doomed {
            if let Some(Node::File { blob, size, .. }) = self.nodes.remove(&k) {
                self.used -= size;
                if let Some(b) = self.blob_path(blob) {
                    let _ = std::fs::remove_file(b);
                }
            }
        }
        self.dirty = true;
    }

    fn children(&self, dir: &str) -> Vec<String> {
        let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
        self.nodes.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)).filter(|(k, _)| !k[prefix.len()..].contains('/') && k.len() > prefix.len()).map(|(k, _)| k[prefix.len()..].to_string()).collect()
    }

    fn glob(&self, pat: &str) -> Vec<String> {
        let absolute = pat.starts_with('/');
        let mut cands = vec![if absolute { "/".to_string() } else { self.cwd.clone() }];
        for seg in pat.split('/').filter(|s| !s.is_empty()) {
            let mut next = Vec::new();
            for c in &cands {
                if seg.contains(['*', '?']) {
                    for ch in self.children(c) {
                        if glob_match(seg, &ch) && (!ch.starts_with('.') || seg.starts_with('.')) {
                            next.push(if c == "/" { format!("/{ch}") } else { format!("{c}/{ch}") });
                        }
                    }
                } else {
                    let p = norm(&format!("{c}/{seg}"));
                    if self.nodes.contains_key(&p) {
                        next.push(p);
                    }
                }
            }
            cands = next;
        }
        cands.sort();
        if absolute {
            cands
        } else {
            let pre = if self.cwd == "/" { "/".to_string() } else { format!("{}/", self.cwd) };
            cands.into_iter().map(|c| c.strip_prefix(&pre).map(String::from).unwrap_or(c)).collect()
        }
    }

    // ---------- packages ----------

    fn catalogue(&self) -> Vec<(String, String, String)> {
        // (name, description, status) from the BlackArch tracker plus base packages
        let mut v: Vec<(String, String, String)> = BASE_PACKAGES.iter().map(|(n, d)| (n.to_string(), d.to_string(), String::new())).collect();
        for row in crate::knowledge::blackarch_rows() {
            if !v.iter().any(|x| x.0 == row.0) {
                v.push(row);
            }
        }
        v
    }

    fn install_pkg(&mut self, name: &str) {
        self.installed.insert(name.to_string());
        if name == "wordlists" {
            let dir = "/usr/share/wordlists";
            self.mkdirs(&format!("{dir}/dirb"), "root");
            let common: String = crate::webdisco::COMMON.iter().map(|w| format!("{w}\n")).collect();
            let _ = self.put(&format!("{dir}/dirb/common.txt"), common.as_bytes(), 0o644, "root");
            let pw: String = crate::crack::COMMON.iter().map(|w| format!("{w}\n")).collect();
            let _ = self.put(&format!("{dir}/passwords.txt"), pw.as_bytes(), 0o644, "root");
        } else {
            let _ = self.put(&format!("/usr/bin/{name}"), b"#!emulated package\n", 0o755, "root");
        }
        self.dirty = true;
    }

    // ---------- shell ----------

    fn expand_var(&self, name: &str) -> String {
        match name {
            "?" => self.status.to_string(),
            "$" => "1337".into(),
            "PWD" => self.cwd.clone(),
            _ => self.env.get(name).cloned().unwrap_or_default(),
        }
    }

    fn tokenize(&self, s: &str) -> Result<Vec<Tok>, String> {
        let cs: Vec<char> = s.chars().collect();
        let mut toks = Vec::new();
        let mut cur = String::new();
        let mut started = false;
        let mut globbable = false;
        let mut i = 0;
        let flush = |toks: &mut Vec<Tok>, cur: &mut String, started: &mut bool, globbable: &mut bool| {
            if *started {
                toks.push(Tok::Word(std::mem::take(cur), *globbable));
            }
            *started = false;
            *globbable = false;
        };
        while i < cs.len() {
            let c = cs[i];
            match c {
                ' ' | '\t' => flush(&mut toks, &mut cur, &mut started, &mut globbable),
                '\'' => {
                    started = true;
                    i += 1;
                    while i < cs.len() && cs[i] != '\'' {
                        cur.push(cs[i]);
                        i += 1;
                    }
                    if i >= cs.len() {
                        return Err("unexpected EOF while looking for matching `''".into());
                    }
                }
                '"' => {
                    started = true;
                    i += 1;
                    while i < cs.len() && cs[i] != '"' {
                        if cs[i] == '\\' && i + 1 < cs.len() && ['"', '\\', '$'].contains(&cs[i + 1]) {
                            cur.push(cs[i + 1]);
                            i += 2;
                            continue;
                        }
                        if cs[i] == '$' {
                            let (v, n) = self.read_var(&cs[i + 1..]);
                            if n > 0 {
                                cur.push_str(&v);
                                i += 1 + n;
                                continue;
                            }
                        }
                        cur.push(cs[i]);
                        i += 1;
                    }
                    if i >= cs.len() {
                        return Err("unexpected EOF while looking for matching `\"'".into());
                    }
                }
                '\\' if i + 1 < cs.len() => {
                    started = true;
                    cur.push(cs[i + 1]);
                    i += 1;
                }
                '$' => {
                    let (v, n) = self.read_var(&cs[i + 1..]);
                    started = true;
                    if n > 0 {
                        cur.push_str(&v);
                        i += n;
                    } else {
                        cur.push('$');
                    }
                }
                '~' if !started && (i + 1 == cs.len() || cs[i + 1] == '/' || cs[i + 1] == ' ') => {
                    started = true;
                    cur.push_str(&self.expand_var("HOME"));
                }
                '|' => {
                    flush(&mut toks, &mut cur, &mut started, &mut globbable);
                    toks.push(Tok::Pipe);
                }
                '>' | '<' | '&' if c != '&' || cs.get(i + 1) == Some(&'>') => {
                    // a bare "2" right before > is the stderr descriptor
                    let fd2 = started && cur == "2" && !globbable;
                    if fd2 {
                        cur.clear();
                        started = false;
                    }
                    flush(&mut toks, &mut cur, &mut started, &mut globbable);
                    let rest: String = cs[i..].iter().take(4).collect();
                    let (op, n) = if c == '&' {
                        ("&>", 2)
                    } else if c == '<' {
                        ("<", 1)
                    } else if fd2 && rest.starts_with(">&1") {
                        ("2>&1", 3)
                    } else if fd2 && rest.starts_with(">>") {
                        ("2>>", 2)
                    } else if fd2 {
                        ("2>", 1)
                    } else if rest.starts_with(">>") {
                        (">>", 2)
                    } else {
                        (">", 1)
                    };
                    toks.push(Tok::Redir(op));
                    i += n - 1;
                }
                '*' | '?' => {
                    started = true;
                    globbable = true;
                    cur.push(c);
                }
                c => {
                    started = true;
                    cur.push(c);
                }
            }
            i += 1;
        }
        flush(&mut toks, &mut cur, &mut started, &mut globbable);
        Ok(toks)
    }

    /// `$NAME`, `${NAME}`, `$?`: (value, chars consumed after the `$`).
    fn read_var(&self, cs: &[char]) -> (String, usize) {
        match cs.first() {
            Some('{') => {
                let end = cs.iter().position(|&c| c == '}').unwrap_or(0);
                if end == 0 {
                    return (String::new(), 0);
                }
                (self.expand_var(&cs[1..end].iter().collect::<String>()), end + 1)
            }
            Some('?') | Some('$') => (self.expand_var(&cs[0].to_string()), 1),
            Some(c) if c.is_alphabetic() || *c == '_' => {
                let n = cs.iter().take_while(|c| c.is_alphanumeric() || **c == '_').count();
                (self.expand_var(&cs[..n].iter().collect::<String>()), n)
            }
            _ => (String::new(), 0),
        }
    }

    fn aliases(&self) -> BTreeMap<String, String> {
        let rc = format!("{}/.{}rc", self.home_of(self.user()), self.shell_name());
        let mut m = BTreeMap::new();
        for l in self.read_str(&rc).unwrap_or_default().lines() {
            if let Some(rest) = l.trim().strip_prefix("alias ") {
                if let Some((k, v)) = rest.split_once('=') {
                    m.insert(k.trim().to_string(), v.trim().trim_matches(['\'', '"']).to_string());
                }
            }
        }
        m
    }

    /// Run one command line. `emit` receives output as it is produced.
    pub fn run_line(&mut self, line: &str, emit: &mut dyn FnMut(Line), stop: &AtomicBool) {
        for (conn, item) in split_list(line) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match conn {
                "&&" if self.status != 0 => continue,
                "||" if self.status == 0 => continue,
                _ => {}
            }
            self.status = self.run_pipeline(item.trim(), emit, stop);
        }
        if self.dirty {
            self.save();
        }
    }

    fn run_pipeline(&mut self, item: &str, emit: &mut dyn FnMut(Line), stop: &AtomicBool) -> i32 {
        // alias expansion on the first word
        let first = item.split_whitespace().next().unwrap_or("");
        let item = match self.aliases().get(first) {
            Some(a) => format!("{a}{}", &item[first.len()..]),
            None => item.to_string(),
        };
        let toks = match self.tokenize(&item) {
            Ok(t) => t,
            Err(e) => {
                emit(vec![(format!("{}: {e}", self.shell_name()), Tone::Err)]);
                return 2;
            }
        };
        let mut stages: Vec<Vec<Tok>> = vec![Vec::new()];
        for t in toks {
            if t == Tok::Pipe {
                stages.push(Vec::new());
            } else if let Some(s) = stages.last_mut() {
                s.push(t);
            }
        }
        let mut input = String::new();
        let mut code = 0;
        let n = stages.len();
        for (si, stage) in stages.into_iter().enumerate() {
            let mut argv = Vec::new();
            let mut redirs: Vec<(&'static str, String)> = Vec::new();
            let mut it = stage.into_iter();
            while let Some(t) = it.next() {
                match t {
                    Tok::Word(w, g) if g => {
                        let m = self.glob(&w);
                        if m.is_empty() { argv.push(w) } else { argv.extend(m) }
                    }
                    Tok::Word(w, _) => argv.push(w),
                    Tok::Redir("2>&1") => redirs.push(("2>&1", String::new())),
                    Tok::Redir(op) => match it.next() {
                        Some(Tok::Word(f, _)) => redirs.push((op, f)),
                        _ => {
                            emit(vec![(format!("{}: syntax error near unexpected token `newline'", self.shell_name()), Tone::Err)]);
                            return 2;
                        }
                    },
                    Tok::Pipe => {}
                }
            }
            // input redirection
            if let Some((_, f)) = redirs.iter().find(|r| r.0 == "<") {
                match self.read_str(&self.abs(f)) {
                    Ok(s) => input = s,
                    Err(e) => {
                        emit(vec![(format!("{}: {e}", self.shell_name()), Tone::Err)]);
                        return 1;
                    }
                }
            }
            // VAR=value with no command sets a shell variable
            while argv.first().is_some_and(|a| a.contains('=') && !a.starts_with('=') && a.split('=').next().is_some_and(|k| k.chars().all(|c| c.is_alphanumeric() || c == '_'))) {
                let a = argv.remove(0);
                if argv.is_empty() {
                    let (k, v) = a.split_once('=').unwrap_or((&a, ""));
                    self.env.insert(k.into(), v.into());
                    self.dirty = true;
                }
            }
            if argv.is_empty() {
                continue;
            }
            let r = self.exec(&argv, &input, stop);
            code = r.code;
            let merge_err = redirs.iter().any(|r| r.0 == "2>&1" || r.0 == "&>");
            let mut out = r.out;
            let mut errs = r.err;
            if merge_err {
                out.extend(errs.drain(..).map(|e| vec![(e, Tone::Err)]));
            }
            // stderr to file
            if let Some((op, f)) = redirs.iter().find(|r| r.0 == "2>" || r.0 == "2>>") {
                let data: String = errs.drain(..).map(|e| e + "\n").collect();
                if let Err(e) = self.write_file(f, data.as_bytes(), *op == "2>>") {
                    emit(vec![(format!("{}: {e}", self.shell_name()), Tone::Err)]);
                }
            }
            for e in errs {
                emit(vec![(e, Tone::Err)]);
            }
            // stdout to file, next stage, or the terminal
            if let Some((op, f)) = redirs.iter().find(|r| r.0 == ">" || r.0 == ">>" || r.0 == "&>") {
                if let Err(e) = self.write_file(f, text_of(&out).as_bytes(), *op == ">>") {
                    emit(vec![(format!("{}: {e}", self.shell_name()), Tone::Err)]);
                    code = 1;
                }
                input = String::new();
            } else if si + 1 < n {
                input = text_of(&out);
            } else {
                for l in out {
                    emit(l);
                }
            }
        }
        code
    }

    fn exec(&mut self, argv: &[String], stdin: &str, stop: &AtomicBool) -> Res {
        let cmd = argv[0].as_str();
        let args = &argv[1..];
        let flags = |s: &str| args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(s));
        let files: Vec<&String> = args.iter().filter(|a| !a.starts_with('-') || a.as_str() == "-").collect();
        // input text: files if given, else stdin
        let input_of = |m: &Machine, fs: &[&String]| -> Result<String, String> {
            if fs.is_empty() {
                return Ok(stdin.to_string());
            }
            let mut s = String::new();
            for f in fs {
                s.push_str(&m.read_str(&m.abs(f)).map_err(|e| format!("{cmd}: {e}"))?);
            }
            Ok(s)
        };
        match cmd {
            "pwd" => ok(txt(&self.cwd)),
            "cd" => {
                let target = match args.first().map(String::as_str) {
                    None => self.expand_var("HOME"),
                    Some("-") => self.env.get("OLDPWD").cloned().unwrap_or_else(|| self.cwd.clone()),
                    Some(p) => self.abs(p),
                };
                if !self.nodes.contains_key(&target) {
                    return fail(format!("cd: {}: No such file or directory", args[0]));
                }
                if !self.is_dir(&target) {
                    return fail(format!("cd: {}: Not a directory", args[0]));
                }
                if !self.can(&target, 1) {
                    return fail(format!("cd: {}: Permission denied", args[0]));
                }
                let old = std::mem::replace(&mut self.cwd, target);
                self.env.insert("OLDPWD".into(), old);
                self.env.insert("PWD".into(), self.cwd.clone());
                self.dirty = true;
                ok(Vec::new())
            }
            "echo" => {
                let (nl, words) = if args.first().map(String::as_str) == Some("-n") { (false, &args[1..]) } else { (true, args) };
                let mut s = words.join(" ");
                if nl {
                    s.push('\n');
                }
                ok(txt(&s))
            }
            "printf" => {
                let Some(fmt) = args.first() else { return fail("printf: usage: printf format [arguments]") };
                let mut rest = args[1..].iter();
                let mut s = String::new();
                let mut cs = fmt.chars().peekable();
                while let Some(c) = cs.next() {
                    match (c, cs.peek()) {
                        ('\\', Some('n')) => {
                            s.push('\n');
                            cs.next();
                        }
                        ('\\', Some('t')) => {
                            s.push('\t');
                            cs.next();
                        }
                        ('%', Some('s' | 'd')) => {
                            s.push_str(rest.next().map(String::as_str).unwrap_or(""));
                            cs.next();
                        }
                        ('%', Some('%')) => {
                            s.push('%');
                            cs.next();
                        }
                        _ => s.push(c),
                    }
                }
                ok(txt(&s))
            }
            "cat" => match input_of(self, &files) {
                Ok(s) => ok(txt(&s)),
                Err(e) => fail(e),
            },
            "ls" | "dir" => self.ls(args),
            "tree" => {
                let root = files.first().map(|f| self.abs(f)).unwrap_or_else(|| self.cwd.clone());
                let mut out = vec![vec![(files.first().map(|f| f.to_string()).unwrap_or(".".into()), Tone::Path)]];
                let (mut nd, mut nf) = (0, 0);
                self.tree(&root, "", &mut out, &mut nd, &mut nf, 0);
                out.push(Vec::new());
                out.push(vec![(format!("{nd} directories, {nf} files"), Tone::Text)]);
                ok(out)
            }
            "mkdir" => {
                for f in &files {
                    let p = self.abs(f);
                    if self.nodes.contains_key(&p) {
                        if !flags("p") {
                            return fail(format!("mkdir: cannot create directory '{f}': File exists"));
                        }
                        continue;
                    }
                    let par = parent(&p);
                    if !self.is_dir(&par) && !flags("p") {
                        return fail(format!("mkdir: cannot create directory '{f}': No such file or directory"));
                    }
                    let mut anchor = par.clone();
                    while !self.nodes.contains_key(&anchor) {
                        anchor = parent(&anchor);
                    }
                    if !self.can_write_in(&anchor) {
                        return fail(format!("mkdir: cannot create directory '{f}': Permission denied"));
                    }
                    let u = self.user().to_string();
                    self.mkdirs(&p, &u);
                }
                ok(Vec::new())
            }
            "rmdir" => {
                for f in &files {
                    let p = self.abs(f);
                    if !self.is_dir(&p) {
                        return fail(format!("rmdir: failed to remove '{f}': Not a directory"));
                    }
                    if !self.children(&p).is_empty() {
                        return fail(format!("rmdir: failed to remove '{f}': Directory not empty"));
                    }
                    if !self.can_write_in(&parent(&p)) {
                        return fail(format!("rmdir: failed to remove '{f}': Permission denied"));
                    }
                    self.remove(&p);
                }
                ok(Vec::new())
            }
            "rm" => {
                let (rec, force) = (flags("r") || flags("R"), flags("f"));
                for f in &files {
                    let p = self.abs(f);
                    if p == "/" {
                        return fail("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe");
                    }
                    if !self.nodes.contains_key(&p) {
                        if force {
                            continue;
                        }
                        return fail(format!("rm: cannot remove '{f}': No such file or directory"));
                    }
                    if self.is_dir(&p) && !rec {
                        return fail(format!("rm: cannot remove '{f}': Is a directory"));
                    }
                    if !self.can_write_in(&parent(&p)) {
                        return fail(format!("rm: cannot remove '{f}': Permission denied"));
                    }
                    self.remove(&p);
                }
                ok(Vec::new())
            }
            "touch" => {
                for f in &files {
                    let p = self.abs(f);
                    if !self.nodes.contains_key(&p) {
                        if let Err(e) = self.write_file(f, b"", false) {
                            return fail(format!("touch: cannot touch '{f}': {}", e.rsplit(": ").next().unwrap_or(&e)));
                        }
                    }
                }
                ok(Vec::new())
            }
            "cp" | "mv" => {
                if files.len() < 2 {
                    return fail(format!("{cmd}: missing destination file operand"));
                }
                let dest = self.abs(files[files.len() - 1]);
                for f in &files[..files.len() - 1] {
                    let src = self.abs(f);
                    if !self.nodes.contains_key(&src) {
                        return fail(format!("{cmd}: cannot stat '{f}': No such file or directory"));
                    }
                    let target = if self.is_dir(&dest) { norm(&format!("{dest}/{}", base(&src))) } else { dest.clone() };
                    if self.is_dir(&src) && cmd == "cp" && !flags("r") && !flags("R") {
                        return fail(format!("cp: -r not specified; omitting directory '{f}'"));
                    }
                    if target == src || target.starts_with(&format!("{src}/")) {
                        return fail(format!("{cmd}: cannot copy a directory, '{f}', into itself"));
                    }
                    if !self.can_write_in(&parent(&target)) {
                        return fail(format!("{cmd}: cannot create '{}': Permission denied", target));
                    }
                    let entries: Vec<String> = self.nodes.range(src.clone()..).take_while(|(k, _)| **k == src || k.starts_with(&format!("{src}/"))).map(|(k, _)| k.clone()).collect();
                    let u = self.user().to_string();
                    for k in entries {
                        let to = format!("{target}{}", &k[src.len()..]);
                        if self.is_dir(&k) {
                            self.mkdirs(&to, &u);
                        } else {
                            let data = match self.read(&k) {
                                Ok(d) => d,
                                Err(e) => return fail(format!("{cmd}: {e}")),
                            };
                            let mode = self.mode(&k);
                            if let Err(e) = self.put(&to, &data, mode, &u) {
                                return fail(format!("{cmd}: {e}"));
                            }
                        }
                    }
                    if cmd == "mv" {
                        if !self.can_write_in(&parent(&src)) {
                            return fail(format!("mv: cannot move '{f}': Permission denied"));
                        }
                        self.remove(&src);
                    }
                }
                ok(Vec::new())
            }
            "ln" => fail("ln: links are not supported in this emulated filesystem"),
            "head" | "tail" => {
                let n = args.iter().position(|a| a == "-n").and_then(|i| args.get(i + 1)).and_then(|v| v.parse::<usize>().ok()).or_else(|| args.iter().find_map(|a| a.strip_prefix('-').and_then(|v| v.parse().ok()))).unwrap_or(10);
                let fs: Vec<&String> = files.iter().copied().filter(|f| f.parse::<usize>().is_err()).collect();
                match input_of(self, &fs) {
                    Ok(s) => {
                        let lines: Vec<&str> = s.lines().collect();
                        let pick = if cmd == "head" { &lines[..n.min(lines.len())] } else { &lines[lines.len().saturating_sub(n)..] };
                        ok(txt(&pick.join("\n")))
                    }
                    Err(e) => fail(e),
                }
            }
            "wc" => match input_of(self, &files) {
                Ok(s) => {
                    let (l, w, c) = (s.lines().count(), s.split_whitespace().count(), s.len());
                    let v = if flags("l") { format!("{l}") } else if flags("w") { format!("{w}") } else if flags("c") { format!("{c}") } else { format!("{l:>7} {w:>7} {c:>7}") };
                    ok(txt(&v))
                }
                Err(e) => fail(e),
            },
            "grep" => self.grep(args, stdin),
            "sort" => match input_of(self, &files) {
                Ok(s) => {
                    let mut v: Vec<&str> = s.lines().collect();
                    if flags("n") {
                        v.sort_by(|a, b| a.trim().parse::<f64>().unwrap_or(0.0).total_cmp(&b.trim().parse::<f64>().unwrap_or(0.0)));
                    } else {
                        v.sort();
                    }
                    if flags("u") {
                        v.dedup();
                    }
                    if flags("r") {
                        v.reverse();
                    }
                    ok(txt(&v.join("\n")))
                }
                Err(e) => fail(e),
            },
            "uniq" => match input_of(self, &files) {
                Ok(s) => {
                    let mut out: Vec<(usize, &str)> = Vec::new();
                    for l in s.lines() {
                        match out.last_mut() {
                            Some((n, x)) if *x == l => *n += 1,
                            _ => out.push((1, l)),
                        }
                    }
                    ok(txt(&out.iter().map(|(n, l)| if flags("c") { format!("{n:>7} {l}") } else { l.to_string() }).collect::<Vec<_>>().join("\n")))
                }
                Err(e) => fail(e),
            },
            "cut" => {
                let d = args.iter().position(|a| a == "-d").and_then(|i| args.get(i + 1)).cloned().or_else(|| args.iter().find_map(|a| a.strip_prefix("-d").filter(|x| !x.is_empty()).map(String::from))).unwrap_or_else(|| "\t".into());
                let f = args.iter().position(|a| a == "-f").and_then(|i| args.get(i + 1)).cloned().or_else(|| args.iter().find_map(|a| a.strip_prefix("-f").filter(|x| !x.is_empty()).map(String::from)));
                let Some(f) = f else { return fail("cut: you must specify a list of bytes, characters, or fields") };
                let fields: Vec<usize> = f.split(',').filter_map(|x| x.parse().ok()).collect();
                let src: Vec<&String> = args.iter().filter(|a| !a.starts_with('-') && **a != d && **a != f).collect();
                match input_of(self, &src) {
                    Ok(s) => ok(txt(&s.lines().map(|l| { let p: Vec<&str> = l.split(d.as_str()).collect(); fields.iter().filter_map(|i| p.get(i.wrapping_sub(1)).copied()).collect::<Vec<_>>().join(&d) }).collect::<Vec<_>>().join("\n"))),
                    Err(e) => fail(e),
                }
            }
            "tr" => {
                let del = flags("d");
                let sets: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
                let exp = |s: &str| -> Vec<char> {
                    let s = s.replace("[:lower:]", "a-z").replace("[:upper:]", "A-Z").replace("[:digit:]", "0-9");
                    let c: Vec<char> = s.chars().collect();
                    let mut v = Vec::new();
                    let mut i = 0;
                    while i < c.len() {
                        if i + 2 < c.len() && c[i + 1] == '-' {
                            v.extend(c[i]..=c[i + 2]);
                            i += 3;
                        } else {
                            v.push(c[i]);
                            i += 1;
                        }
                    }
                    v
                };
                let a = exp(sets.first().map(|s| s.as_str()).unwrap_or(""));
                let b = exp(sets.get(1).map(|s| s.as_str()).unwrap_or(""));
                let out: String = stdin.chars().filter_map(|c| match a.iter().position(|&x| x == c) {
                    Some(_) if del => None,
                    Some(i) => Some(*b.get(i).or(b.last()).unwrap_or(&c)),
                    None => Some(c),
                }).collect();
                ok(txt(&out))
            }
            "sed" => {
                let Some(expr) = args.iter().find(|a| a.starts_with("s")) else { return fail("sed: only s/old/new/[g] is supported here") };
                let sep = expr.chars().nth(1).unwrap_or('/');
                let parts: Vec<&str> = expr[1 + sep.len_utf8()..].split(sep).collect();
                if parts.len() < 2 {
                    return fail(format!("sed: -e expression #1: unterminated `s' command"));
                }
                let re = match regex::Regex::new(parts[0]) {
                    Ok(r) => r,
                    Err(e) => return fail(format!("sed: {e}")),
                };
                let global = parts.get(2).is_some_and(|f| f.contains('g'));
                let src: Vec<&String> = args.iter().filter(|a| *a != expr && !a.starts_with('-')).collect();
                match input_of(self, &src) {
                    Ok(s) => ok(txt(&s.lines().map(|l| if global { re.replace_all(l, parts[1]).into_owned() } else { re.replace(l, parts[1]).into_owned() }).collect::<Vec<_>>().join("\n"))),
                    Err(e) => fail(e),
                }
            }
            "find" => {
                let start = args.first().filter(|a| !a.starts_with('-')).map(|a| self.abs(a)).unwrap_or_else(|| self.cwd.clone());
                let shown = args.first().filter(|a| !a.starts_with('-')).cloned().unwrap_or_else(|| ".".into());
                let name = args.iter().position(|a| a == "-name" || a == "-iname").and_then(|i| args.get(i + 1));
                let ci = args.iter().any(|a| a == "-iname");
                let ty = args.iter().position(|a| a == "-type").and_then(|i| args.get(i + 1)).map(String::as_str);
                let out: Vec<String> = self
                    .nodes
                    .range(start.clone()..)
                    .take_while(|(k, _)| **k == start || k.starts_with(&format!("{}/", start.trim_end_matches('/'))) || start == "/")
                    .filter(|(k, n)| {
                        let tok = match ty {
                            Some("f") => matches!(n, Node::File { .. }),
                            Some("d") => matches!(n, Node::Dir { .. }),
                            _ => true,
                        };
                        let nm = name.is_none_or(|p| if ci { glob_match(&p.to_lowercase(), &base(k).to_lowercase()) } else { glob_match(p, base(k)) });
                        tok && nm
                    })
                    .map(|(k, _)| format!("{shown}{}", &k[start.len().min(k.len())..]))
                    .collect();
                ok(txt(&out.join("\n")))
            }
            "which" | "type" => {
                let mut out = Vec::new();
                let mut code = 0;
                for a in args {
                    if self.nodes.contains_key(&format!("/usr/bin/{a}")) {
                        out.push(if cmd == "type" { format!("{a} is /usr/bin/{a}") } else { format!("/usr/bin/{a}") });
                    } else {
                        out.push(format!("{a} not found"));
                        code = 1;
                    }
                }
                Res { out: txt(&out.join("\n")), err: Vec::new(), code }
            }
            "whoami" => ok(txt(self.user())),
            "id" => {
                let u = self.user();
                ok(txt(&if u == "root" { "uid=0(root) gid=0(root) groups=0(root)".to_string() } else { format!("uid=1000({u}) gid=1000({u}) groups=1000({u}),10(wheel),27(sudo)") }))
            }
            "groups" => ok(txt(if self.user() == "root" { "root" } else { "users wheel sudo" })),
            "hostname" => ok(txt(self.distro.host())),
            "uname" => {
                let s = if flags("a") {
                    format!("Linux {} {} #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux", self.distro.host(), self.kernel())
                } else if flags("r") {
                    self.kernel().into()
                } else if flags("n") {
                    self.distro.host().into()
                } else if flags("m") {
                    "x86_64".into()
                } else {
                    "Linux".into()
                };
                ok(txt(&s))
            }
            "lsb_release" => {
                let os = self.read_str("/etc/os-release").unwrap_or_default();
                let pretty = os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("").trim_matches('"').to_string();
                ok(txt(&format!("Distributor ID:\t{}\nDescription:\t{pretty}", if self.distro == Distro::Kali { "Kali" } else { "Arch" })))
            }
            "date" => ok(txt(&today_long())),
            "uptime" => ok(txt(" 13:37:00 up 42 min,  1 user,  load average: 0.08, 0.03, 0.01")),
            "w" | "who" => ok(txt(&format!("{}     pts/0        {}", self.user(), today_long()))),
            "last" => ok(txt(&format!("{}     pts/0        reverse-toolkit   still logged in", self.login))),
            "env" | "printenv" => ok(txt(&self.env.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n"))),
            "export" => {
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.env.insert(k.into(), v.into());
                    }
                }
                self.dirty = true;
                if args.is_empty() { ok(txt(&self.env.iter().map(|(k, v)| format!("declare -x {k}=\"{v}\"")).collect::<Vec<_>>().join("\n"))) } else { ok(Vec::new()) }
            }
            "unset" => {
                for a in args {
                    self.env.remove(a);
                }
                self.dirty = true;
                ok(Vec::new())
            }
            "alias" => ok(txt(&self.aliases().iter().map(|(k, v)| format!("alias {k}='{v}'")).collect::<Vec<_>>().join("\n"))),
            "true" | ":" => ok(Vec::new()),
            "false" => Res { out: Vec::new(), err: Vec::new(), code: 1 },
            "test" | "[" => {
                let a: Vec<&str> = args.iter().map(String::as_str).filter(|a| *a != "]").collect();
                let t = match a.as_slice() {
                    ["-f", p] => matches!(self.nodes.get(&self.abs(p)), Some(Node::File { .. })),
                    ["-d", p] => self.is_dir(&self.abs(p)),
                    ["-e", p] => self.nodes.contains_key(&self.abs(p)),
                    ["-z", s] => s.is_empty(),
                    ["-n", s] => !s.is_empty(),
                    [x, "=", y] | [x, "==", y] => x == y,
                    [x, "!=", y] => x != y,
                    [s] => !s.is_empty(),
                    _ => false,
                };
                Res { out: Vec::new(), err: Vec::new(), code: if t { 0 } else { 1 } }
            }
            "sleep" => {
                let secs: f64 = args.first().and_then(|a| a.trim_end_matches('s').parse().ok()).unwrap_or(0.0);
                let until = std::time::Instant::now() + std::time::Duration::from_secs_f64(secs.min(3600.0));
                while std::time::Instant::now() < until && !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                ok(Vec::new())
            }
            "seq" => {
                let n: Vec<i64> = args.iter().filter_map(|a| a.parse().ok()).collect();
                let (a, b) = match n.as_slice() {
                    [b] => (1, *b),
                    [a, b, ..] => (*a, *b),
                    _ => return fail("seq: missing operand"),
                };
                ok(txt(&(a..=b).take(100_000).map(|x| x.to_string()).collect::<Vec<_>>().join("\n")))
            }
            "yes" => ok(txt(&std::iter::repeat_n(args.first().map(String::as_str).unwrap_or("y"), 1000).collect::<Vec<_>>().join("\n"))),
            "basename" => ok(txt(base(args.first().map(String::as_str).unwrap_or("")))),
            "dirname" => ok(txt(&parent(args.first().map(String::as_str).unwrap_or(".")))),
            "realpath" => ok(txt(&self.abs(args.first().map(String::as_str).unwrap_or(".")))),
            "tee" => {
                let append = flags("a");
                for f in &files {
                    if let Err(e) = self.write_file(f, stdin.as_bytes(), append) {
                        return fail(format!("tee: {e}"));
                    }
                }
                ok(txt(stdin))
            }
            "ps" => ok(txt(&format!("    PID TTY          TIME CMD\n      1 ?        00:00:01 systemd\n    412 pts/0    00:00:00 {}\n   1337 pts/0    00:00:00 ps", self.shell_name()))),
            "free" => ok(txt("               total        used        free      shared  buff/cache   available\nMem:         8031964     1532128     5121844       12300     1377992     6232188\nSwap:              0           0           0")),
            "df" => {
                let size = self.limit;
                ok(txt(&format!("Filesystem      Size  Used Avail Use% Mounted on\n/dev/vda1      {:>5} {:>5} {:>5} {:>3}% /", human(size).replace(' ', ""), human(self.used).replace(' ', ""), human(size.saturating_sub(self.used)).replace(' ', ""), self.used * 100 / size.max(1))))
            }
            "du" => {
                let root = files.first().map(|f| self.abs(f)).unwrap_or_else(|| self.cwd.clone());
                let total: u64 = self.nodes.range(root.clone()..).take_while(|(k, _)| **k == root || k.starts_with(&format!("{root}/")) || root == "/").map(|(_, n)| if let Node::File { size, .. } = n { *size } else { 4096 }).sum();
                ok(txt(&format!("{}\t{}", if flags("h") { human(total).replace(' ', "") } else { (total / 1024).to_string() }, files.first().map(|f| f.as_str()).unwrap_or("."))))
            }
            "chmod" => {
                let Some(m) = args.first() else { return fail("chmod: missing operand") };
                for f in &args[1..] {
                    let p = self.abs(f);
                    if !self.nodes.contains_key(&p) {
                        return fail(format!("chmod: cannot access '{f}': No such file or directory"));
                    }
                    if self.user() != "root" && self.owner(&p) != Some(self.user()) {
                        return fail(format!("chmod: changing permissions of '{f}': Operation not permitted"));
                    }
                    let cur = self.mode(&p);
                    let new = if let Ok(o) = u16::from_str_radix(m, 8) {
                        o
                    } else if m.contains("+x") {
                        cur | 0o111
                    } else if m.contains("-x") {
                        cur & !0o111
                    } else if m.contains("+w") {
                        cur | 0o200
                    } else if m.contains("-w") {
                        cur & !0o222
                    } else {
                        return fail(format!("chmod: invalid mode: '{m}'"));
                    };
                    match self.nodes.get_mut(&p) {
                        Some(Node::Dir { mode, .. } | Node::File { mode, .. }) => *mode = new,
                        None => {}
                    }
                    self.dirty = true;
                }
                ok(Vec::new())
            }
            "chown" => {
                if self.user() != "root" {
                    return fail("chown: Operation not permitted (use sudo)");
                }
                let Some(o) = args.first() else { return fail("chown: missing operand") };
                let o = o.split(':').next().unwrap_or(o).to_string();
                for f in &args[1..] {
                    match self.nodes.get_mut(&self.abs(f)) {
                        Some(Node::Dir { owner, .. } | Node::File { owner, .. }) => *owner = o.clone(),
                        None => return fail(format!("chown: cannot access '{f}': No such file or directory")),
                    }
                }
                self.dirty = true;
                ok(Vec::new())
            }
            "stat" => {
                let Some(f) = files.first() else { return fail("stat: missing operand") };
                let p = self.abs(f);
                let Some(n) = self.nodes.get(&p) else { return fail(format!("stat: cannot statx '{f}': No such file or directory")) };
                let (kind, size) = match n {
                    Node::Dir { .. } => ("directory", 4096),
                    Node::File { size, .. } => ("regular file", *size),
                };
                ok(txt(&format!("  File: {f}\n  Size: {size}\tType: {kind}\nAccess: ({:04o}/{})  Uid: ({})", self.mode(&p), mode_str(kind == "directory", self.mode(&p)), self.owner(&p).unwrap_or("root"))))
            }
            "file" => {
                let mut out = Vec::new();
                for f in &files {
                    let p = self.abs(f);
                    let d = match self.nodes.get(&p) {
                        Some(Node::Dir { .. }) => "directory".to_string(),
                        Some(Node::File { size: 0, .. }) => "empty".into(),
                        Some(_) => {
                            let b = self.read(&p).unwrap_or_default();
                            if b.starts_with(b"\x7fELF") {
                                "ELF executable".into()
                            } else if b.starts_with(b"PK\x03\x04") {
                                "Zip archive data".into()
                            } else if b.starts_with(b"%PDF") {
                                "PDF document".into()
                            } else if b.starts_with(b"\x89PNG") {
                                "PNG image data".into()
                            } else if b.starts_with(b"#!") {
                                "script, ASCII text executable".into()
                            } else if std::str::from_utf8(&b).is_ok() {
                                "ASCII text".into()
                            } else {
                                "data".into()
                            }
                        }
                        None => "cannot open (No such file or directory)".into(),
                    };
                    out.push(format!("{f}: {d}"));
                }
                ok(txt(&out.join("\n")))
            }
            "base64" => {
                let data = match files.first() {
                    Some(f) => match self.read(&self.abs(f)) {
                        Ok(d) => d,
                        Err(e) => return fail(format!("base64: {e}")),
                    },
                    None => stdin.as_bytes().to_vec(),
                };
                let op = if flags("d") { crate::transforms::Op::FromBase64 } else { crate::transforms::Op::ToBase64 };
                match crate::transforms::apply(op, if flags("d") { data.trim_ascii() } else { &data }) {
                    Ok(o) => ok(txt(&String::from_utf8_lossy(&o))),
                    Err(e) => fail(format!("base64: {e}")),
                }
            }
            "md5sum" | "sha1sum" | "sha256sum" | "sha512sum" => {
                let algo = match cmd {
                    "md5sum" => crate::crack::Algo::Md5,
                    "sha1sum" => crate::crack::Algo::Sha1,
                    "sha256sum" => crate::crack::Algo::Sha256,
                    _ => crate::crack::Algo::Sha512,
                };
                if files.is_empty() {
                    return ok(txt(&format!("{}  -", crate::crack::hash(algo, stdin))));
                }
                let mut out = Vec::new();
                for f in &files {
                    match self.read_str(&self.abs(f)) {
                        Ok(s) => out.push(format!("{}  {f}", crate::crack::hash(algo, &s))),
                        Err(e) => return fail(format!("{cmd}: {e}")),
                    }
                }
                ok(txt(&out.join("\n")))
            }
            "xxd" | "hexdump" => {
                let data = match files.first() {
                    Some(f) => match self.read(&self.abs(f)) {
                        Ok(d) => d,
                        Err(e) => return fail(format!("{cmd}: {e}")),
                    },
                    None => stdin.as_bytes().to_vec(),
                };
                let out: Vec<String> = data.chunks(16).take(4096).enumerate().map(|(i, c)| {
                    let hex: Vec<String> = c.iter().map(|b| format!("{b:02x}")).collect();
                    let asc: String = c.iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
                    format!("{:08x}: {:<48} {asc}", i * 16, hex.join(" "))
                }).collect();
                ok(txt(&out.join("\n")))
            }
            "clear" => ok(vec![vec![("\u{c}".into(), Tone::Dim)]]), // form feed: the view clears
            "history" => ok(Vec::new()), // filled in by the terminal, which owns the history
            "neofetch" | "fastfetch" => ok(self.fetch()),
            "nano" | "vim" | "vi" | "less" | "more" => fail(format!("{cmd}: full-screen programs need a real TTY, which this line-based terminal does not have. Edit with echo 'text' > file or append with >>, read with cat / head / grep.")),
            "man" => match args.first() {
                Some(c) if COREUTILS.contains(&c.as_str()) || self.installed.contains(c) => ok(txt(&format!("{c}: emulated in reverse-toolkit. Common options are supported; see 'help' for the list."))),
                Some(c) => fail(format!("No manual entry for {c}")),
                None => fail("What manual page do you want?"),
            },
            "help" => ok(txt(HELP)),
            "sudo" => {
                if args.is_empty() {
                    return fail("usage: sudo command");
                }
                if args[0] == "su" || args[0] == "-i" || args[0] == "-s" {
                    return self.su("root");
                }
                self.users.push("root".into());
                let r = self.exec(args, stdin, stop);
                self.users.pop();
                r
            }
            "su" => {
                let who = args.iter().find(|a| !a.starts_with('-')).cloned().unwrap_or_else(|| "root".into());
                if self.user() != "root" && who == "root" {
                    return fail("su: Authentication failure (the root account is locked; use sudo su)");
                }
                self.su(&who)
            }
            "exit" | "logout" => {
                if self.users.len() > 1 {
                    self.users.pop();
                    let home = self.home_of(&self.user().to_string());
                    self.set_env_for_user();
                    if !self.can(&self.cwd.clone(), 1) {
                        self.cwd = home;
                    }
                    ok(txt("exit"))
                } else {
                    ok(txt("logout (this is your login shell; close the view or switch distro instead)"))
                }
            }
            "pacman" if self.distro == Distro::Arch => self.pacman(args),
            "apt" | "apt-get" | "apt-cache" if self.distro == Distro::Kali => self.apt(cmd, args),
            "dpkg" if self.distro == Distro::Kali => ok(txt(&self.installed.iter().map(|p| format!("ii  {p:<24} 1.0-kali1     amd64")).collect::<Vec<_>>().join("\n"))),
            "pacman" | "apt" | "apt-get" | "dpkg" => fail(format!("{}: {cmd}: command not found ({} uses {})", self.shell_name(), if self.distro == Distro::Arch { "Arch" } else { "Kali" }, if self.distro == Distro::Arch { "pacman" } else { "apt" })),
            "curl" | "wget" => self.http(cmd, args),
            "ip" => ok(txt("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0")),
            "ifconfig" => ok(txt("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0")),
            "ping" => fail("ping: ICMP needs raw sockets, which this emulated system does not have. Check reachability with: nmap -p 80,443 HOST (if installed) or curl -I URL"),
            "disk-limit" => match args.first().and_then(|a| a.trim_end_matches(['G', 'g', 'B', 'b']).parse::<f64>().ok()).filter(|g| *g > 0.0) {
                Some(g) => {
                    let g = g.ceil().min(1_000_000.0) as u32;
                    self.limit = g as u64 * (1 << 30);
                    // remembered for both systems; the toolbar reloads it when the command ends
                    if self.dir.as_ref().and_then(|d| d.parent()) == root_dir().as_deref() {
                        let mut s = crate::settings::Settings::load();
                        s.vlinux_limit_gb = g;
                        s.save();
                    }
                    ok(txt(&format!("Disk limit for this system set to {} (in use: {}).", human(self.limit), human(self.used))))
                }
                None => ok(txt(&format!("Disk limit: {}, in use: {}. Set with: disk-limit <GB>, e.g. disk-limit 20", human(self.limit), human(self.used)))),
            },
            _ if self.installed.contains(cmd) => self.run_package(cmd, args),
            _ => {
                let hint = if self.catalogue().iter().any(|p| p.0 == cmd) {
                    if self.distro == Distro::Arch { format!(" (install it with: sudo pacman -S {cmd})") } else { format!(" (install it with: sudo apt install {cmd})") }
                } else {
                    String::new()
                };
                Res { out: Vec::new(), err: vec![if self.distro == Distro::Kali { format!("zsh: command not found: {cmd}{hint}") } else { format!("bash: {cmd}: command not found{hint}") }], code: 127 }
            }
        }
    }

    fn su(&mut self, who: &str) -> Res {
        if who != "root" && who != self.login {
            return fail(format!("su: user {who} does not exist"));
        }
        self.users.push(who.to_string());
        self.set_env_for_user();
        ok(Vec::new())
    }

    fn ls(&self, args: &[String]) -> Res {
        let flag = |c: char| args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(c));
        let (long, all, almost) = (flag('l'), flag('a'), flag('A'));
        let targets: Vec<String> = args.iter().filter(|a| !a.starts_with('-')).cloned().collect();
        let targets = if targets.is_empty() { vec![".".to_string()] } else { targets };
        // like ls: file operands are listed together first, then each directory
        let (mut files, dirs): (Vec<String>, Vec<String>) = targets.into_iter().partition(|t| matches!(self.nodes.get(&self.abs(t)), Some(Node::File { .. })));
        let mut targets = dirs;
        if !files.is_empty() {
            files.sort();
            targets.insert(0, String::from("\u{0}files"));
        }
        let many = targets.len() > 1;
        let mut out: Out = Vec::new();
        let mut err = Vec::new();
        for (ti, t) in targets.iter().enumerate() {
            let p = self.abs(t);
            let group = t == "\u{0}files";
            let node = if group { Some(&Node::Dir { mode: 0, owner: String::new() }) } else { self.nodes.get(&p) };
            let Some(node) = node else {
                err.push(format!("ls: cannot access '{t}': No such file or directory"));
                continue;
            };
            let mut names: Vec<(String, String)> = match node {
                _ if group => files.iter().map(|f| (f.clone(), self.abs(f))).collect(),
                Node::File { .. } => vec![(t.clone(), p.clone())],
                Node::Dir { .. } => {
                    if !self.can(&p, 4) {
                        err.push(format!("ls: cannot open directory '{t}': Permission denied"));
                        continue;
                    }
                    let mut v: Vec<(String, String)> = self.children(&p).into_iter().filter(|n| all || almost || !n.starts_with('.')).map(|n| (n.clone(), norm(&format!("{p}/{n}")))).collect();
                    if all {
                        v.insert(0, ("..".into(), parent(&p)));
                        v.insert(0, (".".into(), p.clone()));
                    }
                    v
                }
            };
            if many && !group {
                if ti > 0 {
                    out.push(Vec::new());
                }
                out.push(vec![(format!("{t}:"), Tone::Text)]);
            }
            names.sort_by(|a, b| a.0.trim_start_matches('.').to_lowercase().cmp(&b.0.trim_start_matches('.').to_lowercase()));
            let style = |full: &str| -> Tone {
                if self.is_dir(full) {
                    Tone::Path
                } else if self.mode(full) & 0o111 != 0 {
                    Tone::User
                } else {
                    Tone::Text
                }
            };
            if long {
                let total: u64 = names.iter().map(|(_, f)| match self.nodes.get(f) { Some(Node::File { size, .. }) => size.div_ceil(1024), _ => 4 }).sum();
                out.push(vec![(format!("total {total}"), Tone::Text)]);
                for (n, full) in &names {
                    let (dir, size) = match self.nodes.get(full) {
                        Some(Node::File { size, .. }) => (false, *size),
                        _ => (true, 4096),
                    };
                    let o = self.owner(full).unwrap_or("root");
                    out.push(vec![(format!("{} 1 {o:<6} {o:<6} {size:>8} {} ", mode_str(dir, self.mode(full)), today_short()), Tone::Text), (n.clone(), style(full))]);
                }
            } else {
                let mut line: Line = Vec::new();
                for (i, (n, full)) in names.iter().enumerate() {
                    if i > 0 {
                        line.push(("  ".into(), Tone::Text));
                    }
                    line.push((n.clone(), style(full)));
                    if line.iter().map(|s| s.0.len()).sum::<usize>() > 90 {
                        out.push(std::mem::take(&mut line));
                    }
                }
                if !line.is_empty() {
                    out.push(line);
                }
            }
        }
        Res { out, code: if err.is_empty() { 0 } else { 2 }, err }
    }

    fn tree(&self, dir: &str, prefix: &str, out: &mut Out, nd: &mut usize, nf: &mut usize, depth: usize) {
        if depth > 12 {
            return;
        }
        let kids: Vec<String> = self.children(dir).into_iter().filter(|k| !k.starts_with('.')).collect();
        for (i, k) in kids.iter().enumerate() {
            let last = i + 1 == kids.len();
            let full = norm(&format!("{dir}/{k}"));
            let d = self.is_dir(&full);
            if d { *nd += 1 } else { *nf += 1 }
            out.push(vec![(format!("{prefix}{}", if last { "└── " } else { "├── " }), Tone::Text), (k.clone(), if d { Tone::Path } else { Tone::Text })]);
            if d {
                self.tree(&full, &format!("{prefix}{}", if last { "    " } else { "│   " }), out, nd, nf, depth + 1);
            }
        }
    }

    fn grep(&self, args: &[String], stdin: &str) -> Res {
        let flag = |c: char| args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(c));
        let (ci, inv, num, count, rec, only_names, extended) = (flag('i'), flag('v'), flag('n'), flag('c'), flag('r') || flag('R'), flag('l'), flag('E'));
        let rest: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
        let Some(pat) = rest.first() else { return fail("Usage: grep [OPTION]... PATTERNS [FILE]...") };
        let src = if extended || pat.contains(['[', '\\', '^', '$', '.', '*']) { pat.to_string() } else { regex::escape(pat) };
        let re = match regex::RegexBuilder::new(&src).case_insensitive(ci).build() {
            Ok(r) => r,
            Err(e) => return fail(format!("grep: {e}")),
        };
        let mut targets: Vec<String> = Vec::new();
        for f in &rest[1..] {
            let p = self.abs(f);
            if self.is_dir(&p) {
                if !rec {
                    return fail(format!("grep: {f}: Is a directory"));
                }
                targets.extend(self.nodes.range(p.clone()..).take_while(|(k, _)| k.starts_with(&p)).filter(|(_, n)| matches!(n, Node::File { .. })).map(|(k, _)| k.clone()));
            } else {
                targets.push(p);
            }
        }
        let multi = targets.len() > 1 || rec;
        let mut out: Out = Vec::new();
        let mut err = Vec::new();
        let mut any = false;
        let mut scan = |name: Option<&str>, text: &str, out: &mut Out| {
            let mut n = 0;
            for (i, l) in text.lines().enumerate() {
                if re.is_match(l) != inv {
                    n += 1;
                    any = true;
                    if count || only_names {
                        continue;
                    }
                    let mut line: Line = Vec::new();
                    if let Some(nm) = name.filter(|_| multi) {
                        line.push((format!("{nm}:"), Tone::Sigil));
                    }
                    if num {
                        line.push((format!("{}:", i + 1), Tone::Frame));
                    }
                    let mut last = 0;
                    if !inv {
                        for m in re.find_iter(l) {
                            line.push((l[last..m.start()].to_string(), Tone::Text));
                            line.push((m.as_str().to_string(), Tone::Err));
                            last = m.end();
                        }
                    }
                    line.push((l[last..].to_string(), Tone::Text));
                    out.push(line);
                }
            }
            if count {
                out.push(vec![(match name.filter(|_| multi) { Some(nm) => format!("{nm}:{n}"), None => n.to_string() }, Tone::Text)]);
            } else if only_names && n > 0 {
                out.push(vec![(name.unwrap_or("(standard input)").to_string(), Tone::Sigil)]);
            }
        };
        if targets.is_empty() {
            scan(None, stdin, &mut out);
        }
        for t in &targets {
            match self.read_str(t) {
                Ok(s) => scan(Some(t), &s, &mut out),
                Err(e) => err.push(format!("grep: {e}")),
            }
        }
        Res { out, err, code: if any { 0 } else { 1 } }
    }

    fn fetch(&self) -> Out {
        let logo: &[&str] = match self.distro {
            Distro::Arch => &["       /\\       ", "      /  \\      ", "     /    \\     ", "    /  /\\  \\    ", "   /  /  \\  \\   ", "  /__/    \\__\\  ", "                ", "                "],
            Distro::Kali => &["  __        __  ", " |  |  ___/ /   ", " |  | / ___/    ", " |  |/ /        ", " |     \\        ", " |  |\\  \\___    ", " |__| \\_____\\   ", "                "],
        };
        let os = self.read_str("/etc/os-release").unwrap_or_default();
        let pretty = os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux").trim_matches('"').to_string();
        let info = [
            (format!("{}@{}", self.user(), self.distro.host()), Tone::User),
            ("-".repeat(self.user().len() + self.distro.host().len() + 1), Tone::Dim),
            (format!("OS: {pretty} x86_64 (emulated)"), Tone::Text),
            (format!("Kernel: {}", self.kernel()), Tone::Text),
            (format!("Packages: {} ({})", self.installed.len() + COREUTILS.len(), if self.distro == Distro::Arch { "pacman" } else { "dpkg" }), Tone::Text),
            (format!("Shell: {}", self.shell_name()), Tone::Text),
            ("Terminal: reverse-toolkit".into(), Tone::Text),
            (format!("Disk (/): {} / {}", human(self.used), human(self.limit)), Tone::Text),
        ];
        logo.iter().zip(info).map(|(l, (t, tone))| vec![((*l).to_string(), Tone::Frame), ("  ".into(), Tone::Text), (t, tone)]).collect()
    }

    fn need_root(&self, msg: &str) -> Option<Res> {
        (self.user() != "root").then(|| Res { out: Vec::new(), err: msg.lines().map(String::from).collect(), code: 1 })
    }

    fn search(&self, q: &str) -> Vec<(String, String)> {
        let q = q.to_lowercase();
        self.catalogue().into_iter().filter(|(n, d, _)| n.to_lowercase().contains(&q) || d.to_lowercase().contains(&q)).map(|(n, d, _)| (n, d)).take(200).collect()
    }

    fn pacman(&mut self, args: &[String]) -> Res {
        let op = args.first().map(String::as_str).unwrap_or("");
        let pkgs: Vec<&String> = args.iter().skip(1).filter(|a| !a.starts_with('-')).collect();
        match op {
            o if o.starts_with("-Ss") => {
                let hits = self.search(pkgs.first().map(|s| s.as_str()).unwrap_or(""));
                let mut out = Vec::new();
                for (n, d) in hits {
                    let inst = if self.installed.contains(&n) { " [installed]" } else { "" };
                    out.push(vec![("blackarch/".into(), Tone::Sigil), (n.clone(), Tone::Text), (format!(" 1.0-1{inst}"), Tone::Frame)]);
                    out.push(vec![(format!("    {d}"), Tone::Text)]);
                }
                Res { code: if out.is_empty() { 1 } else { 0 }, out, err: Vec::new() }
            }
            o if o.starts_with("-Q") => ok(txt(&self.installed.iter().map(|p| format!("{p} 1.0-1")).collect::<Vec<_>>().join("\n"))),
            o if o.starts_with("-Sy") && pkgs.is_empty() => {
                if let Some(r) = self.need_root("error: you cannot perform this operation unless you are root.") {
                    return r;
                }
                ok(txt(":: Synchronizing package databases...\n core is up to date\n extra is up to date\n blackarch is up to date\n:: Starting full system upgrade...\n there is nothing to do"))
            }
            o if o.starts_with("-S") => {
                if let Some(r) = self.need_root("error: you cannot perform this operation unless you are root.") {
                    return r;
                }
                if pkgs.is_empty() {
                    return fail("error: no targets specified (use -h for help)");
                }
                let cat = self.catalogue();
                for p in &pkgs {
                    if !cat.iter().any(|c| &c.0 == *p) {
                        return fail(format!("error: target not found: {p}"));
                    }
                }
                let mut out = vec!["resolving dependencies...".to_string(), "looking for conflicting packages...".into(), String::new(), format!("Packages ({}) {}", pkgs.len(), pkgs.iter().map(|p| format!("{p}-1.0-1")).collect::<Vec<_>>().join("  ")), String::new(), ":: Proceeding with installation...".into()];
                for p in &pkgs {
                    out.push(format!("({}/{}) installing {p}", 1, pkgs.len()));
                    self.install_pkg(p);
                }
                ok(txt(&out.join("\n")))
            }
            o if o.starts_with("-R") => {
                if let Some(r) = self.need_root("error: you cannot perform this operation unless you are root.") {
                    return r;
                }
                for p in &pkgs {
                    if !self.installed.remove(p.as_str()) {
                        return fail(format!("error: target not found: {p}"));
                    }
                    self.remove(&format!("/usr/bin/{p}"));
                }
                ok(txt(&format!("removing {}...", pkgs.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "))))
            }
            _ => ok(txt("usage:  pacman <operation> [...]\noperations:\n    pacman -S <pkg>     install\n    pacman -Ss <query>  search\n    pacman -R <pkg>     remove\n    pacman -Q           list installed\n    pacman -Syu         update")),
        }
    }

    fn apt(&mut self, cmd: &str, args: &[String]) -> Res {
        let sub = args.iter().find(|a| !a.starts_with('-')).map(String::as_str).unwrap_or("");
        let pkgs: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).skip(1).collect();
        let lock = format!("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?");
        match sub {
            "search" => {
                let hits = self.search(pkgs.first().map(|s| s.as_str()).unwrap_or(""));
                let mut out = vec![vec![("Sorting... Done".into(), Tone::Text)], vec![("Full Text Search... Done".into(), Tone::Text)]];
                for (n, d) in hits {
                    out.push(vec![(n.clone(), Tone::Frame), (format!("/kali-rolling 1.0-kali1 amd64{}", if self.installed.contains(&n) { " [installed]" } else { "" }), Tone::Text)]);
                    out.push(vec![(format!("  {d}"), Tone::Text)]);
                    out.push(Vec::new());
                }
                ok(out)
            }
            "list" => ok(txt(&format!("Listing... Done\n{}", self.installed.iter().map(|p| format!("{p}/kali-rolling,now 1.0-kali1 amd64 [installed]")).collect::<Vec<_>>().join("\n")))),
            "show" | "policy" => match pkgs.first().and_then(|p| self.catalogue().into_iter().find(|c| &c.0 == *p)) {
                Some((n, d, _)) => ok(txt(&format!("Package: {n}\nVersion: 1.0-kali1\nInstalled: {}\nDescription: {d}", self.installed.contains(&n)))),
                None => fail(format!("E: No packages found")),
            },
            "update" => {
                if let Some(r) = self.need_root(&lock) {
                    return r;
                }
                ok(txt("Hit:1 http://http.kali.org/kali kali-rolling InRelease\nReading package lists... Done\nBuilding dependency tree... Done\nAll packages are up to date."))
            }
            "upgrade" | "full-upgrade" | "dist-upgrade" => {
                if let Some(r) = self.need_root(&lock) {
                    return r;
                }
                ok(txt("Reading package lists... Done\nBuilding dependency tree... Done\nCalculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."))
            }
            "install" | "reinstall" => {
                if let Some(r) = self.need_root(&lock) {
                    return r;
                }
                if pkgs.is_empty() {
                    return ok(txt("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."));
                }
                let cat = self.catalogue();
                let mut out = vec!["Reading package lists... Done".to_string(), "Building dependency tree... Done".into()];
                let mut new = Vec::new();
                for p in &pkgs {
                    if !cat.iter().any(|c| &c.0 == *p) {
                        return Res { out: txt(&out.join("\n")), err: vec![format!("E: Unable to locate package {p}")], code: 100 };
                    }
                    if self.installed.contains(p.as_str()) && sub == "install" {
                        out.push(format!("{p} is already the newest version (1.0-kali1)."));
                    } else {
                        new.push(p.to_string());
                    }
                }
                if !new.is_empty() {
                    out.push("The following NEW packages will be installed:".into());
                    out.push(format!("  {}", new.join(" ")));
                }
                out.push(format!("0 upgraded, {} newly installed, 0 to remove and 0 not upgraded.", new.len()));
                for p in &new {
                    out.push(format!("Setting up {p} (1.0-kali1) ..."));
                    self.install_pkg(p);
                }
                ok(txt(&out.join("\n")))
            }
            "remove" | "purge" => {
                if let Some(r) = self.need_root(&lock) {
                    return r;
                }
                for p in &pkgs {
                    if !self.installed.remove(p.as_str()) {
                        return fail(format!("E: Unable to locate package {p}"));
                    }
                    self.remove(&format!("/usr/bin/{p}"));
                }
                ok(txt(&format!("Removing {} ...", pkgs.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "))))
            }
            _ => ok(txt(&format!("Usage: {cmd} [options] command\n\nCommands: install, remove, search, show, list, update, upgrade"))),
        }
    }

    fn http(&mut self, cmd: &str, args: &[String]) -> Res {
        let Some(url) = args.iter().find(|a| a.starts_with("http://") || a.starts_with("https://")) else {
            return fail(format!("{cmd}: give an http:// or https:// URL"));
        };
        if crate::webdisco::base_url(url).is_err() {
            return fail(format!("{cmd}: bad URL: {url}"));
        }
        let head = cmd == "curl" && args.iter().any(|a| a == "-I" || a == "--head");
        let client = crate::net::Client::new(Some(std::time::Duration::from_secs(30)));
        let mut resp = match client.run(|a| if head { a.head(url).config().http_status_as_error(false).build().call() } else { a.get(url).config().http_status_as_error(false).build().call() }) {
            Ok(r) => r,
            Err(e) => return fail(format!("{cmd}: ({}) {e}", if cmd == "curl" { "6" } else { "4" })),
        };
        if head {
            let mut s = format!("HTTP/1.1 {}\n", resp.status());
            for (k, v) in resp.headers() {
                s.push_str(&format!("{k}: {}\n", v.to_str().unwrap_or("")));
            }
            return ok(txt(&s));
        }
        let cap = 256u64 << 20;
        let body = match resp.body_mut().with_config().limit(cap).read_to_vec() {
            Ok(b) => b,
            Err(e) => return fail(format!("{cmd}: {e}")),
        };
        let out_file = if cmd == "wget" {
            Some(args.iter().position(|a| a == "-O").and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| {
                let n = url.split(['?', '#']).next().unwrap_or(url).trim_end_matches('/').rsplit('/').next().unwrap_or("index.html").to_string();
                if n.contains('.') { n } else { "index.html".into() }
            }))
        } else {
            args.iter().position(|a| a == "-o").and_then(|i| args.get(i + 1)).cloned().or_else(|| args.iter().any(|a| a == "-O").then(|| url.trim_end_matches('/').rsplit('/').next().unwrap_or("index.html").to_string()))
        };
        match out_file {
            Some(f) if f != "-" => match self.write_file(&f, &body, false) {
                Ok(()) => ok(txt(&if cmd == "wget" { format!("HTTP request sent, awaiting response... {}\nLength: {} \nSaving to: '{f}'\n\n'{f}' saved [{}]", resp.status(), body.len(), body.len()) } else { String::new() })),
                Err(e) => fail(format!("{cmd}: {e}")),
            },
            _ => ok(txt(&String::from_utf8_lossy(&body))),
        }
    }

    fn run_package(&mut self, cmd: &str, args: &[String]) -> Res {
        if !ENGINE_TOOLS.contains(&cmd) {
            return fail(format!("{cmd}: installed in this emulated system, but reverse-toolkit has no native engine for it yet, so it cannot run here."));
        }
        // wordlists given by path are read from the emulated filesystem
        let mut args = args.to_vec();
        let wl = args.iter().position(|a| a == "-w" || a == "--wordlist").map(|i| i + 1).or_else(|| (cmd == "dirb").then_some(2));
        if let Some(i) = wl {
            if let Some(p) = args.get(i).cloned() {
                match self.read(&self.abs(&p)) {
                    Ok(data) => {
                        // hand the engine a host temp copy of the emulated file
                        let tmp = std::env::temp_dir().join(format!("rt-vlinux-wl-{}", std::process::id()));
                        if std::fs::write(&tmp, data).is_ok() {
                            args[i] = tmp.display().to_string();
                        }
                    }
                    Err(e) => return fail(format!("{cmd}: {e}")),
                }
            }
        }
        match crate::terminal::native_tool(cmd, &args, std::path::Path::new("/")) {
            Some(Ok(lines)) => ok(lines.into_iter().map(|l| vec![(l, Tone::Text)]).collect()),
            Some(Err(e)) => fail(e),
            None => fail(format!("{cmd}: no engine")),
        }
    }
}

fn sanitize_user(u: &str) -> String {
    let s: String = u.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(32).collect();
    if s.is_empty() || s == "root" { "user".into() } else { s }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn civil(secs: i64) -> (i64, u32, u32, i64) {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d, secs.rem_euclid(86_400))
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn today_short() -> String {
    let (_, m, d, t) = civil(now_secs());
    format!("{} {d:>2} {:02}:{:02}", MONTHS[(m - 1) as usize], t / 3600, t % 3600 / 60)
}

fn today_long() -> String {
    let (y, m, d, t) = civil(now_secs());
    format!("{} {d:>2} {:02}:{:02}:{:02} UTC {y}", MONTHS[(m - 1) as usize], t / 3600, t % 3600 / 60, t % 60)
}

const HELP: &str = "Emulated Linux shell (reverse-toolkit). Everything runs inside this app, on its own files.
Shell:   pipes |, redirects > >> < 2> 2>&1 &>, chains ; && ||, $VARS, ~, globs * ?, 'quotes', aliases
Files:   ls cat cd pwd mkdir rmdir rm touch cp mv find tree stat file chmod chown du df head tail
Text:    echo printf grep sort uniq cut tr sed wc tee seq base64 xxd md5sum sha1sum sha256sum
System:  whoami id groups hostname uname lsb_release date uptime ps free env export unset alias
         which type sudo su exit neofetch history clear
Network: curl wget (real HTTP), ip ifconfig
Packages: pacman -S/-Ss/-R/-Q (Arch)   apt install/search/remove/list (Kali)
         Installed tools with a native engine really run: nmap, whatweb, wafw00f, sslscan,
         sslyze, gobuster, dirb, ffuf, feroxbuster, dirsearch, whois, dnsrecon...
Disk:    disk-limit [GB] shows or sets this system's size limit. Erase data is in the toolbar.
Not here: full-screen programs (vim, nano, less, htop) and anything that waits for typed input.";

#[cfg(test)]
mod tests {
    use super::*;

    fn run(m: &mut Machine, line: &str) -> (String, String) {
        let mut out = String::new();
        let mut err = String::new();
        let stop = AtomicBool::new(false);
        m.run_line(line, &mut |l: Line| {
            let s: String = l.iter().map(|x| x.0.as_str()).collect();
            if l.iter().any(|x| x.1 == Tone::Err) && l.len() == 1 {
                err.push_str(&s);
                err.push('\n');
            } else {
                out.push_str(&s);
                out.push('\n');
            }
        }, &stop);
        (out, err)
    }

    #[test]
    fn looks_like_the_distro() {
        let mut k = Machine::ephemeral(Distro::Kali, 1 << 30);
        assert_eq!(run(&mut k, "whoami").0, "kali\n");
        assert!(run(&mut k, "cat /etc/os-release").0.contains("Kali GNU/Linux Rolling"));
        assert!(run(&mut k, "uname -a").0.contains("kali1-amd64"));
        assert!(run(&mut k, "which nmap").0.contains("/usr/bin/nmap"), "Kali ships nmap");
        let mut a = Machine::ephemeral(Distro::Arch, 1 << 30);
        assert!(run(&mut a, "cat /etc/os-release").0.contains("Arch Linux"));
        assert!(run(&mut a, "which nmap").0.contains("not found"));
        assert!(run(&mut a, "nmap").1.contains("sudo pacman -S nmap"));
        assert!(run(&mut a, "apt install x").1.contains("command not found"));
    }

    #[test]
    fn shell_features_work() {
        let mut m = Machine::ephemeral(Distro::Arch, 1 << 30);
        run(&mut m, "mkdir -p work/sub && cd work");
        assert_eq!(run(&mut m, "pwd").0, "/home/user/work\n");
        run(&mut m, "echo 'hello world' > a.txt; echo second >> a.txt");
        assert_eq!(run(&mut m, "cat a.txt").0, "hello world\nsecond\n");
        assert_eq!(run(&mut m, "cat a.txt | grep -c o").0, "2\n");
        assert_eq!(run(&mut m, "cat a.txt | tr a-z A-Z | head -n 1").0, "HELLO WORLD\n");
        run(&mut m, "NAME=clippy");
        assert_eq!(run(&mut m, "echo \"hi $NAME\" '$NAME'").0, "hi clippy $NAME\n");
        assert_eq!(run(&mut m, "false || echo fallback").0, "fallback\n");
        assert_eq!(run(&mut m, "false && echo nope").0, "");
        assert_eq!(run(&mut m, "cat missing; echo $?").0, "1\n");
        run(&mut m, "touch x1.log x2.log y.txt");
        assert_eq!(run(&mut m, "ls *.log").0, "x1.log  x2.log\n");
        assert_eq!(run(&mut m, "cat nope 2> err.txt; cat err.txt").0, "cat: /home/user/work/nope: No such file or directory\n");
        assert_eq!(run(&mut m, "seq 3 | sort -r | uniq").0, "3\n2\n1\n");
        assert_eq!(run(&mut m, "echo a:b:c | cut -d: -f2").0, "b\n");
        assert_eq!(run(&mut m, "echo hello | sed s/l/L/g").0, "heLLo\n");
        assert_eq!(run(&mut m, "echo hi | base64").0, "aGkK\n");
        assert_eq!(run(&mut m, "echo aGkK | base64 -d").0, "hi\n");
        assert_eq!(run(&mut m, "cd ~ && pwd").0, "/home/user\n");
        assert!(run(&mut m, "ll").0.contains("drwxr-xr-x"), "alias from .bashrc");
        assert!(run(&mut m, "find . -name '*.log'").0.contains("./work/x1.log"));
        assert!(run(&mut m, "echo 'unterminated").1.contains("unexpected EOF"));
    }

    #[test]
    fn users_and_permissions() {
        let mut m = Machine::ephemeral(Distro::Kali, 1 << 30);
        assert!(run(&mut m, "echo x > /etc/hosts").1.contains("Permission denied"));
        assert!(run(&mut m, "cat /etc/shadow").1.contains("Permission denied"));
        assert!(run(&mut m, "sudo cat /etc/shadow").0.contains("root:"));
        assert!(run(&mut m, "apt install sqlmap").1.contains("are you root"));
        assert!(run(&mut m, "su").1.contains("Authentication failure"));
        run(&mut m, "sudo su");
        assert_eq!(run(&mut m, "whoami").0, "root\n");
        run(&mut m, "echo ok > /etc/test.conf");
        assert_eq!(run(&mut m, "cat /etc/test.conf").0, "ok\n");
        run(&mut m, "exit");
        assert_eq!(run(&mut m, "whoami").0, "kali\n");
        assert!(run(&mut m, "rm -rf /").1.contains("dangerous"));
    }

    #[test]
    fn packages_install_and_run() {
        let mut a = Machine::ephemeral(Distro::Arch, 1 << 30);
        assert!(run(&mut a, "pacman -S nmap").1.contains("unless you are root"));
        assert!(run(&mut a, "pacman -Ss dirble").0.contains("blackarch/dirble"));
        let (o, _) = run(&mut a, "sudo pacman -S nmap dirble");
        assert!(o.contains("installing nmap") && o.contains("installing dirble"), "{o}");
        assert!(run(&mut a, "pacman -Q").0.contains("nmap 1.0-1"));
        assert!(run(&mut a, "sudo pacman -S not-a-package-xyz").1.contains("target not found"));
        // an installed engine tool really runs: scan a local port
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (o, e) = run(&mut a, &format!("nmap -p {port} 127.0.0.1"));
        assert!(o.contains(&port.to_string()) && o.contains("open"), "{o}{e}");
        // a catalogue tool without an engine installs but says it cannot run
        run(&mut a, "sudo pacman -S 0trace");
        assert!(run(&mut a, "0trace").1.contains("no native engine"));
        let mut k = Machine::ephemeral(Distro::Kali, 1 << 30);
        let (o, _) = run(&mut k, "sudo apt install dirble");
        assert!(o.contains("Setting up dirble"), "{o}");
        assert!(run(&mut k, "sudo apt install zzz-nope").1.contains("Unable to locate package"));
        assert!(run(&mut k, "ls /usr/share/wordlists/dirb").0.contains("common.txt"));
    }

    #[test]
    fn disk_limit_and_persistence() {
        let mut m = Machine::ephemeral(Distro::Arch, 1 << 30);
        let used = m.used();
        m.limit = used + 10;
        assert!(run(&mut m, "seq 1 100 > big.txt").1.contains("No space left on device"));
        assert!(run(&mut m, "echo hi > ok.txt").1.is_empty());
        assert!(run(&mut m, "disk-limit 2").0.contains("2.0 GB"));
        assert_eq!(m.limit, 2 << 30); // test machines live outside root_dir, so settings stay untouched
        // index + blobs round-trip
        run(&mut m, "echo persisted > keep.txt");
        m.save();
        let dir = m.dir.clone().unwrap();
        drop(m);
        let mut back = Machine::blank(Distro::Arch, 1 << 30, dir.clone());
        assert!(back.load());
        back.set_env_for_user();
        assert_eq!(run(&mut back, "cat ~/keep.txt").0, "persisted\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn globbing_and_names() {
        assert!(glob_match("*.txt", "a.txt") && !glob_match("*.txt", "a.txt.bak") && glob_match("a?c", "abc"));
        assert_eq!(norm("/a/./b/../c/"), "/a/c");
        assert_eq!(sanitize_user("Willow Smith!"), "willowsmith");
        assert_eq!(sanitize_user("root"), "user");
        assert_eq!(split_list("a; b && c || d").iter().map(|x| x.0).collect::<Vec<_>>(), vec![";", ";", "&&", "||"]);
        assert_eq!(split_list("echo 'a;b' # comment").len(), 1);
    }
}

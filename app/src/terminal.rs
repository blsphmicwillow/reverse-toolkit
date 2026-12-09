//! Built-in terminal that looks and behaves like an Arch or a Kali shell. Commands run
//! through the real system shell in the terminal's working directory; Kali tool names
//! (nmap, whatweb, sslscan, gobuster...) fall back to this app's native engines when the
//! real tool is not installed, so they work on every OS.
//! shortcut: line-based, not a VT100 emulator; full-screen programs (vim, htop) and
//! programs that wait for keyboard input do not work. Upgrade to a PTY + VT parser if needed.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Distro {
    Arch,
    Kali,
}

/// What a span of text is, so the view can colour it per distro.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Text,
    Err,
    Frame, // Kali's box lines, Arch's brackets
    User,
    Path,
    Sigil, // $ or #
    Dim,
}

pub type Line = Vec<(String, Tone)>;

const MAX_LINES: usize = 5000;

struct Job {
    out: Arc<Mutex<Vec<Line>>>,
    done: Arc<AtomicBool>,
    child: Option<Arc<Mutex<Child>>>,
}

pub struct Term {
    pub distro: Distro,
    pub cwd: PathBuf,
    pub lines: Vec<Line>,
    pub input: String,
    user: String,
    history: Vec<String>,
    hist_pos: Option<usize>,
    job: Option<Job>,
}

fn plain(s: impl Into<String>, t: Tone) -> Line {
    vec![(s.into(), t)]
}

/// Drop ANSI escape sequences: there is no VT emulator behind this view.
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\x1b' {
            if c != '\r' {
                out.push(c);
            }
            continue;
        }
        match it.next() {
            Some('[') => {
                // CSI: parameters, then one final byte in @..~
                for c in it.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                // OSC: until BEL or ESC \
                while let Some(c) = it.next() {
                    if c == '\x07' || (c == '\x1b' && it.next_if_eq(&'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Split a command line into words: whitespace separated, with '...' and "..." quoting.
pub fn split_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            (None, c) => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn on_path(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else { return false };
    std::env::split_paths(&paths).any(|d| {
        let p = d.join(bin);
        p.is_file() || (cfg!(windows) && d.join(format!("{bin}.exe")).is_file())
    })
}

/// First argument that is not a flag and not the value of a flag listed in `valued`.
fn positional<'a>(args: &'a [String], valued: &[&str]) -> Option<&'a str> {
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if a.starts_with('-') {
            skip = valued.contains(&a.as_str());
            continue;
        }
        return Some(a);
    }
    None
}

fn flag<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    args.iter().position(|a| names.contains(&a.as_str())).and_then(|i| args.get(i + 1)).map(String::as_str)
}

/// Kali tool name -> native engine call, with the tool's usual arguments translated.
/// None when the name is not one of ours.
pub fn native_tool(cmd: &str, args: &[String], cwd: &Path) -> Option<Result<Vec<String>, String>> {
    let need = |what: &str| Err(format!("usage: {cmd} {what}"));
    Some(match cmd {
        "nmap" | "rustscan" | "naabu" => {
            let ports = flag(args, &["-p", "--ports", "-r"]).unwrap_or("");
            match positional(args, &["-p", "--ports", "-r", "-a", "--addresses", "-oN", "-oX", "-oG", "-iL", "--top-ports"]).or(flag(args, &["-a", "--addresses"])) {
                Some(host) => Ok(crate::portscan::run(&format!("{host} {ports}")).lines),
                None => need("[-p PORTS] HOST"),
            }
        }
        "whatweb" | "wafw00f" | "webtech" | "wig" => match positional(args, &["-a", "--aggression", "-o", "--output"]) {
            Some(u) => Ok(crate::fingerprint::run(u).lines),
            None => need("URL"),
        },
        "sslscan" | "testssl" | "testssl.sh" | "sslyze" | "tlssled" => match positional(args, &["--connect", "-p"]) {
            Some(t) => Ok(crate::tlsinspect::run(t).lines),
            None => need("HOST[:PORT]"),
        },
        "gobuster" | "dirb" | "ffuf" | "feroxbuster" | "dirsearch" => {
            let url = flag(args, &["-u", "--url"]).or_else(|| positional(args, &["-w", "--wordlist", "-x", "-e", "-t", "-o", "dir", "-mc", "-fc"]).filter(|a| *a != "dir"));
            let Some(url) = url else { return Some(need("-u URL [-w WORDLIST]")) };
            let base = url.replace("FUZZ", "");
            let mut words = Vec::new();
            if let Some(w) = flag(args, &["-w", "--wordlist"]).or_else(|| if cmd == "dirb" { positional(&args[1..], &[]) } else { None }) {
                match std::fs::read_to_string(cwd.join(w)) {
                    Ok(s) => words = s.lines().map(str::to_string).collect(),
                    Err(e) => return Some(Err(format!("{cmd}: cannot read wordlist {w}: {e}"))),
                }
            }
            Ok(crate::webdisco::run(&base, &words).lines)
        }
        "whois" | "dnsrecon" | "dnsenum" | "recon" => match positional(args, &["-d", "-t"]).or(flag(args, &["-d"])) {
            Some(t) => Ok(crate::recon::lookup(t).lines),
            None => need("DOMAIN"),
        },
        _ => return None,
    })
}

impl Term {
    pub fn new(distro: Distro) -> Self {
        let cwd = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
        let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "user".into());
        let mut t = Term { distro, cwd, lines: Vec::new(), input: String::new(), user, history: Vec::new(), hist_pos: None, job: None };
        t.banner();
        t
    }

    fn host(&self) -> &'static str {
        match self.distro {
            Distro::Arch => "archlinux",
            Distro::Kali => "kali",
        }
    }

    pub fn cwd_display(&self) -> String {
        self.short_cwd()
    }

    fn short_cwd(&self) -> String {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
        match home.as_ref().and_then(|h| self.cwd.strip_prefix(h).ok()) {
            Some(rest) if rest.as_os_str().is_empty() => "~".into(),
            Some(rest) => format!("~/{}", rest.display()),
            None => self.cwd.display().to_string(),
        }
    }

    /// The prompt as lines; the last one is where the input goes.
    pub fn prompt(&self) -> Vec<Line> {
        let root = self.user == "root";
        let sigil = if root { "#" } else { "$" };
        match self.distro {
            // Arch's default bash PS1: [\u@\h \W]\$
            Distro::Arch => {
                let base = self.cwd.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into());
                let base = if self.short_cwd() == "~" { "~".to_string() } else { base };
                vec![vec![
                    ("[".into(), Tone::Frame),
                    (format!("{}@{}", self.user, self.host()), Tone::User),
                    (" ".into(), Tone::Text),
                    (base, Tone::Path),
                    ("]".into(), Tone::Frame),
                    (format!("{sigil} "), Tone::Sigil),
                ]]
            }
            // Kali's default zsh two-line prompt
            Distro::Kali => vec![
                vec![
                    ("┌──(".into(), Tone::Frame),
                    (format!("{}㉿{}", self.user, self.host()), Tone::User),
                    (")-[".into(), Tone::Frame),
                    (self.short_cwd(), Tone::Path),
                    ("]".into(), Tone::Frame),
                ],
                vec![("└─".into(), Tone::Frame), (format!("{sigil} "), Tone::Sigil)],
            ],
        }
    }

    fn push(&mut self, l: Line) {
        self.lines.push(l);
        if self.lines.len() > MAX_LINES {
            self.lines.drain(..self.lines.len() - MAX_LINES);
        }
    }

    fn say(&mut self, s: &str, t: Tone) {
        for l in s.lines() {
            self.push(plain(l, t));
        }
    }

    fn banner(&mut self) {
        let os = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
        let text = match self.distro {
            Distro::Arch => format!("reverse-toolkit terminal, Arch style ({os}). Type 'help' for built-ins."),
            Distro::Kali => format!("reverse-toolkit terminal, Kali style ({os}). Type 'help' for built-ins; nmap, whatweb, sslscan, gobuster and friends work even when not installed."),
        };
        self.say(&text, Tone::Dim);
        self.push(Vec::new());
    }

    pub fn set_distro(&mut self, d: Distro) {
        if self.distro != d {
            self.distro = d;
            self.banner();
        }
    }

    pub fn running(&self) -> bool {
        self.job.is_some()
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let i = self.hist_pos.map_or(self.history.len() - 1, |i| i.saturating_sub(1));
        self.hist_pos = Some(i);
        self.input = self.history[i].clone();
    }

    pub fn history_next(&mut self) {
        match self.hist_pos {
            Some(i) if i + 1 < self.history.len() => {
                self.hist_pos = Some(i + 1);
                self.input = self.history[i + 1].clone();
            }
            _ => {
                self.hist_pos = None;
                self.input.clear();
            }
        }
    }

    /// Ctrl+C: kill the running job, or drop the line being typed.
    pub fn interrupt(&mut self) {
        if let Some(job) = &self.job {
            if let Some(c) = &job.child {
                let _ = c.lock().map(|mut c| c.kill());
            }
            job.done.store(true, Ordering::SeqCst);
            self.poll();
            self.job = None;
            self.push(plain("^C", Tone::Dim));
        } else {
            let mut echo = self.prompt().pop().unwrap_or_default();
            echo.push((format!("{}^C", self.input), Tone::Text));
            self.push_prompt_echo(echo);
            self.input.clear();
        }
    }

    fn push_prompt_echo(&mut self, last: Line) {
        let mut p = self.prompt();
        p.pop();
        for l in p {
            self.push(l);
        }
        self.push(last);
    }

    /// Move finished output from the running job into the scrollback. Returns true while
    /// the job is still running.
    pub fn poll(&mut self) -> bool {
        let Some(job) = &self.job else { return false };
        let done = job.done.load(Ordering::SeqCst);
        let out: Vec<Line> = job.out.lock().map(|mut o| std::mem::take(&mut *o)).unwrap_or_default();
        for l in out {
            self.push(l);
        }
        if done {
            self.job = None;
        }
        !done
    }

    /// Enter: echo the prompt and line, then run it. Returns true when a background job
    /// started (the view should poll until it ends).
    pub fn submit(&mut self) -> bool {
        if self.job.is_some() {
            return false;
        }
        let line = std::mem::take(&mut self.input);
        let mut echo = self.prompt().pop().unwrap_or_default();
        echo.push((line.clone(), Tone::Text));
        self.push_prompt_echo(echo);
        self.hist_pos = None;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        if self.history.last().map(String::as_str) != Some(trimmed) {
            self.history.push(trimmed.to_string());
        }
        self.run(trimmed)
    }

    fn run(&mut self, line: &str) -> bool {
        let words = split_words(line);
        let Some(cmd) = words.first().map(String::as_str) else { return false };
        let args = &words[1..];
        match cmd {
            "clear" | "cls" => self.lines.clear(),
            "pwd" => self.say(&self.cwd.display().to_string(), Tone::Text),
            "cd" => self.cd(args.first().map(String::as_str)),
            "history" => {
                let h: Vec<String> = self.history.iter().enumerate().map(|(i, c)| format!("{:>5}  {c}", i + 1)).collect();
                h.iter().for_each(|l| self.push(plain(l.clone(), Tone::Text)));
            }
            "arch" => self.set_distro(Distro::Arch),
            "kali" => self.set_distro(Distro::Kali),
            "whoami" => self.say(&self.user.clone(), Tone::Text),
            "hostname" => self.say(self.host(), Tone::Text),
            "neofetch" | "fastfetch" => self.fetch(),
            "help" => self.say(
                "Built-ins: cd, pwd, clear (Ctrl+L), history, whoami, hostname, neofetch, arch, kali, help.\n\
                 Native when the real tool is missing: nmap/rustscan/naabu, whatweb/wafw00f/webtech/wig,\n\
                 sslscan/testssl/sslyze, gobuster/dirb/ffuf/feroxbuster/dirsearch, whois/dnsrecon/dnsenum.\n\
                 Anything else runs in the system shell. Up/Down: history. Ctrl+C: stop the running command.\n\
                 Line based: full-screen programs (vim, htop, less) and interactive prompts do not work here.",
                Tone::Dim,
            ),
            _ if !on_path(cmd) && native_tool(cmd, &[], &self.cwd).is_some() => return self.spawn_native(cmd.to_string(), args.to_vec()),
            _ => return self.spawn_shell(line),
        }
        false
    }

    fn cd(&mut self, to: Option<&str>) {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
        let target = match to {
            None | Some("~") => home.unwrap_or_else(|| self.cwd.clone()),
            Some(p) if p.starts_with("~/") => home.unwrap_or_default().join(&p[2..]),
            Some(p) => self.cwd.join(p),
        };
        match target.canonicalize() {
            Ok(p) if p.is_dir() => self.cwd = p,
            Ok(_) => self.say(&format!("cd: not a directory: {}", to.unwrap_or("")), Tone::Err),
            Err(e) => self.say(&format!("cd: {}: {e}", to.unwrap_or("")), Tone::Err),
        }
    }

    fn fetch(&mut self) {
        // simple original marks, not the distros' logo artwork
        let logo: &[&str] = match self.distro {
            Distro::Arch => &["       /\\       ", "      /  \\      ", "     /    \\     ", "    /  /\\  \\    ", "   /  /  \\  \\   ", "  /__/    \\__\\  ", "                 "],
            Distro::Kali => &["  __        __   ", " |  |  ___/ /   ", " |  | / ___/    ", " |  |/ /        ", " |     \\        ", " |  |\\  \\___    ", " |__| \\_____\\   "],
        };
        let info = [
            (format!("{}@{}", self.user, self.host()), Tone::User),
            ("-".repeat(self.user.len() + self.host().len() + 1), Tone::Dim),
            (format!("OS: {}", if self.distro == Distro::Arch { "Arch Linux (style)" } else { "Kali GNU/Linux Rolling (style)" }), Tone::Text),
            (format!("Host OS: {} {}", std::env::consts::OS, std::env::consts::ARCH), Tone::Text),
            (format!("Shell: {}", if cfg!(windows) { "cmd" } else if self.distro == Distro::Kali { "zsh-style over sh" } else { "bash-style over sh" }), Tone::Text),
            ("Terminal: reverse-toolkit".to_string(), Tone::Text),
            (format!("CWD: {}", self.short_cwd()), Tone::Text),
        ];
        for (i, l) in logo.iter().enumerate() {
            let (t, tone) = info.get(i).cloned().unwrap_or((String::new(), Tone::Text));
            self.push(vec![(format!("{l:<18}"), Tone::Frame), ("  ".into(), Tone::Text), (t, tone)]);
        }
    }

    fn spawn_native(&mut self, cmd: String, args: Vec<String>) -> bool {
        let out = Arc::new(Mutex::new(vec![plain(format!("[{cmd}: not installed here, using the native reverse-toolkit engine]"), Tone::Dim)]));
        let done = Arc::new(AtomicBool::new(false));
        let (o, d, cwd) = (out.clone(), done.clone(), self.cwd.clone());
        std::thread::spawn(move || {
            let lines = match native_tool(&cmd, &args, &cwd).unwrap_or_else(|| Err("unknown tool".into())) {
                Ok(v) => v.into_iter().map(|l| plain(l, Tone::Text)).collect(),
                Err(e) => vec![plain(e, Tone::Err)],
            };
            if let Ok(mut o) = o.lock() {
                o.extend(lines);
            }
            d.store(true, Ordering::SeqCst);
        });
        self.job = Some(Job { out, done, child: None });
        true
    }

    fn spawn_shell(&mut self, line: &str) -> bool {
        let mut c = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", line]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", line]);
            c
        };
        c.current_dir(&self.cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).env("TERM", "dumb").env("NO_COLOR", "1");
        let mut child = match c.spawn() {
            Ok(ch) => ch,
            Err(e) => {
                self.say(&format!("{line}: {e}"), Tone::Err);
                return false;
            }
        };
        let out = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = [child.stdout.take().map(|s| (Box::new(s) as Box<dyn std::io::Read + Send>, Tone::Text)), child.stderr.take().map(|s| (Box::new(s) as Box<dyn std::io::Read + Send>, Tone::Err))]
            .into_iter()
            .flatten()
            .map(|(r, tone)| {
                let o = out.clone();
                std::thread::spawn(move || {
                    for l in BufReader::new(r).split(b'\n').map_while(Result::ok) {
                        let l = strip_ansi(&String::from_utf8_lossy(&l));
                        if let Ok(mut o) = o.lock() {
                            o.push(plain(l, tone));
                        }
                    }
                })
            })
            .collect();
        let child = Arc::new(Mutex::new(child));
        let (c2, o2, d2) = (child.clone(), out.clone(), done.clone());
        std::thread::spawn(move || {
            readers.into_iter().for_each(|r| drop(r.join()));
            let status = c2.lock().ok().and_then(|mut c| c.wait().ok());
            if let Some(s) = status.filter(|s| !s.success()) {
                if let (Some(code), Ok(mut o)) = (s.code(), o2.lock()) {
                    o.push(plain(format!("[exit {code}]"), Tone::Dim));
                }
            }
            d2.store(true, Ordering::SeqCst);
        });
        self.job = Some(Job { out, done, child: Some(child) });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn text(l: &Line) -> String {
        l.iter().map(|s| s.0.as_str()).collect()
    }

    fn wait(t: &mut Term) {
        let start = Instant::now();
        while t.poll() {
            assert!(start.elapsed() < Duration::from_secs(10), "job did not finish");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn prompts_look_like_arch_and_kali() {
        let mut t = Term::new(Distro::Arch);
        t.user = "willow".into();
        t.cwd = std::env::temp_dir();
        let p = t.prompt();
        assert_eq!(p.len(), 1);
        assert!(text(&p[0]).starts_with("[willow@archlinux ") && text(&p[0]).ends_with("]$ "), "{}", text(&p[0]));
        t.set_distro(Distro::Kali);
        let p = t.prompt();
        assert_eq!(p.len(), 2);
        assert!(text(&p[0]).starts_with("┌──(willow㉿kali)-["), "{}", text(&p[0]));
        assert_eq!(text(&p[1]), "└─$ ");
        t.user = "root".into();
        assert_eq!(text(&t.prompt()[1]), "└─# ");
    }

    #[test]
    fn splits_quotes_and_strips_ansi() {
        assert_eq!(split_words(r#"echo "a b" 'c'  d ''"#), vec!["echo", "a b", "c", "d", ""]);
        assert_eq!(strip_ansi("\x1b[1;31mred\x1b[0m plain\r"), "red plain");
        assert_eq!(strip_ansi("\x1b]0;title\x07ok"), "ok");
        assert_eq!(strip_ansi("trailing \x1b["), "trailing ");
    }

    #[cfg(unix)]
    #[test]
    fn runs_shell_commands_with_cd_history_and_exit_codes() {
        let dir = std::env::temp_dir().join(format!("rt-term-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let mut t = Term::new(Distro::Kali);
        t.input = format!("cd '{}'", dir.display());
        assert!(!t.submit());
        t.input = "cd sub".into();
        t.submit();
        assert_eq!(t.cwd, dir.join("sub").canonicalize().unwrap());
        t.input = "echo hello; echo oops >&2; exit 3".into();
        assert!(t.submit());
        wait(&mut t);
        let all: Vec<(String, Tone)> = t.lines.iter().map(|l| (text(l), l.last().map_or(Tone::Text, |s| s.1))).collect();
        assert!(all.contains(&("hello".into(), Tone::Text)), "{all:?}");
        assert!(all.contains(&("oops".into(), Tone::Err)), "{all:?}");
        assert!(all.contains(&("[exit 3]".into(), Tone::Dim)), "{all:?}");
        assert!(all.iter().any(|l| l.0 == "└─$ echo hello; echo oops >&2; exit 3"), "prompt echoed: {all:?}");
        t.history_prev();
        assert_eq!(t.input, "echo hello; echo oops >&2; exit 3");
        t.history_prev();
        assert_eq!(t.input, "cd sub");
        t.history_next();
        t.history_next();
        assert_eq!(t.input, "");
        t.input = "cd /definitely/not/here".into();
        t.submit();
        assert!(text(t.lines.last().unwrap()).starts_with("cd: /definitely/not/here"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ctrl_c_kills_a_running_command() {
        let mut t = Term::new(Distro::Arch);
        t.input = "sleep 30".into();
        assert!(t.submit() && t.running());
        let start = Instant::now();
        t.interrupt();
        assert!(!t.running());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(text(t.lines.last().unwrap()), "^C");
    }

    #[test]
    fn translates_kali_tool_arguments() {
        let a = |s: &str| split_words(s);
        assert_eq!(positional(&a("-sV -p 22,80 10.0.0.1"), &["-p"]), Some("10.0.0.1"));
        assert_eq!(flag(&a("-sV -p 22,80 10.0.0.1"), &["-p"]), Some("22,80"));
        assert!(native_tool("ls", &[], Path::new("/")).is_none());
        assert_eq!(native_tool("nmap", &[], Path::new("/")).unwrap().unwrap_err(), "usage: nmap [-p PORTS] HOST");
        // gobuster with a missing wordlist file reports it instead of scanning
        let r = native_tool("gobuster", &a("dir -u http://127.0.0.1:9 -w nope.txt"), Path::new("/nonexistent")).unwrap();
        assert!(r.unwrap_err().contains("cannot read wordlist nope.txt"));
    }

    #[test]
    fn native_nmap_scans_a_local_port() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let out = native_tool("nmap", &split_words(&format!("-p {port} 127.0.0.1")), Path::new("/")).unwrap().unwrap().join("\n");
        assert!(out.contains(&port.to_string()) && out.contains("open"), "{out}");
    }
}

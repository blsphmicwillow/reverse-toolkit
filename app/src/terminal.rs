//! The built-in terminal: a view onto an emulated Arch or Kali Linux system (`vlinux`).
//! It keeps the scrollback and history, draws the distro's prompt, and runs each command
//! line on a background thread against the selected system, so long commands (a port scan,
//! `sleep`, a download) never freeze the window and Ctrl+C can stop them.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub use crate::vlinux::Distro;
use crate::vlinux::Machine;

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

/// Split a command line into words: whitespace separated, with '...' and "..." quoting.
#[cfg(test)]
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
/// None when the name is not one of ours. Wordlist paths are host paths (the emulator
/// copies emulated files out first).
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
        "gobuster" | "dirb" | "ffuf" | "feroxbuster" | "dirsearch" | "dirble" => {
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

struct Job {
    out: Arc<Mutex<Vec<Line>>>,
    done: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

pub struct Term {
    pub distro: Distro,
    pub lines: Vec<Line>,
    pub input: String,
    history: Vec<String>,
    hist_pos: Option<usize>,
    job: Option<Job>,
    host_user: String,
    limit: u64,
    machines: [Option<Arc<Mutex<Machine>>>; 2],
    // prompt state from the last finished command (the machine is busy while one runs)
    user: String,
    cwd: String,
}

fn idx(d: Distro) -> usize {
    match d {
        Distro::Arch => 0,
        Distro::Kali => 1,
    }
}

impl Term {
    pub fn new(distro: Distro, limit: u64) -> Self {
        let host_user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "user".into());
        let mut t = Term { distro, lines: Vec::new(), input: String::new(), history: Vec::new(), hist_pos: None, job: None, host_user, limit, machines: [None, None], user: String::new(), cwd: String::new() };
        t.banner();
        t
    }

    /// The selected system, booted (loaded or created) on first use.
    fn machine(&mut self) -> Arc<Mutex<Machine>> {
        let i = idx(self.distro);
        if self.machines[i].is_none() {
            let m = Machine::new(self.distro, &self.host_user, self.limit);
            self.user = m.user().to_string();
            self.cwd = m.cwd_display();
            self.machines[i] = Some(Arc::new(Mutex::new(m)));
        }
        self.machines[i].clone().expect("booted above")
    }

    fn refresh_prompt(&mut self) {
        let m = self.machine();
        let state = m.try_lock().ok().map(|g| (g.user().to_string(), g.cwd_display()));
        if let Some((user, cwd)) = state {
            self.user = user;
            self.cwd = cwd;
        }
    }

    /// The prompt as lines; the last one is where the input goes.
    pub fn prompt(&self) -> Vec<Line> {
        let sigil = if self.user == "root" { "#" } else { "$" };
        match self.distro {
            // Arch's default bash PS1: [\u@\h \W]\$
            Distro::Arch => {
                let base = if self.cwd == "~" || self.cwd == "/" { self.cwd.clone() } else { self.cwd.rsplit('/').next().unwrap_or("").to_string() };
                vec![vec![
                    ("[".into(), Tone::Frame),
                    (format!("{}@{}", self.user, self.distro.host()), Tone::User),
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
                    (format!("{}㉿{}", self.user, self.distro.host()), Tone::User),
                    (")-[".into(), Tone::Frame),
                    (self.cwd.clone(), Tone::Path),
                    ("]".into(), Tone::Frame),
                ],
                vec![("└─".into(), Tone::Frame), (format!("{sigil} "), Tone::Sigil)],
            ],
        }
    }

    pub fn cwd_display(&self) -> String {
        self.cwd.clone()
    }

    fn push(&mut self, l: Line) {
        // a form feed from `clear` wipes the screen
        if l.first().is_some_and(|s| s.0 == "\u{c}") {
            self.lines.clear();
            return;
        }
        self.lines.push(l);
        if self.lines.len() > MAX_LINES {
            self.lines.drain(..self.lines.len() - MAX_LINES);
        }
    }

    fn say(&mut self, s: &str, t: Tone) {
        for l in s.lines() {
            self.push(vec![(l.to_string(), t)]);
        }
    }

    fn banner(&mut self) {
        let m = self.machine();
        let motd = m.lock().ok().and_then(|m| m.read("/etc/motd").ok()).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        self.refresh_prompt();
        self.say(&motd, Tone::Dim);
        self.say("Emulated system with its own files, users and packages. Type 'help' for commands.", Tone::Dim);
        self.push(Vec::new());
    }

    pub fn set_distro(&mut self, d: Distro) {
        if self.distro != d && self.job.is_none() {
            self.distro = d;
            self.lines.clear();
            self.banner();
        }
    }

    pub fn set_limit(&mut self, bytes: u64) {
        self.limit = bytes;
        for m in self.machines.iter().flatten() {
            if let Ok(mut m) = m.try_lock() {
                m.limit = bytes;
            }
        }
    }

    /// Delete a system's saved disk and boot a fresh one. Refused while a command runs.
    pub fn erase(&mut self, d: Distro) -> Result<(), String> {
        if self.job.is_some() {
            return Err("Stop the running command first.".into());
        }
        self.machines[idx(d)] = None;
        crate::vlinux::erase(d);
        if d == self.distro {
            self.lines.clear();
            self.banner();
        }
        Ok(())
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

    /// Ctrl+C: stop the running command (later output is dropped), or drop the typed line.
    pub fn interrupt(&mut self) {
        if let Some(job) = self.job.take() {
            job.stop.store(true, Ordering::SeqCst);
            let pending: Vec<Line> = job.out.lock().map(|mut o| std::mem::take(&mut *o)).unwrap_or_default();
            for l in pending {
                self.push(l);
            }
            self.push(vec![("^C".into(), Tone::Dim)]);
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

    /// Move output from the running command into the scrollback. True while it runs.
    pub fn poll(&mut self) -> bool {
        let Some(job) = &self.job else { return false };
        let done = job.done.load(Ordering::SeqCst);
        let out: Vec<Line> = job.out.lock().map(|mut o| std::mem::take(&mut *o)).unwrap_or_default();
        for l in out {
            self.push(l);
        }
        if done {
            self.job = None;
            self.refresh_prompt();
        }
        !done
    }

    /// Enter: echo the prompt and line, then run it. True when a background job started.
    pub fn submit(&mut self) -> bool {
        if self.job.is_some() {
            return false;
        }
        let line = std::mem::take(&mut self.input);
        let mut echo = self.prompt().pop().unwrap_or_default();
        echo.push((line.clone(), Tone::Text));
        self.push_prompt_echo(echo);
        self.hist_pos = None;
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            return false;
        }
        if self.history.last() != Some(&trimmed) {
            self.history.push(trimmed.clone());
        }
        // handled by the terminal itself
        match trimmed.as_str() {
            "history" => {
                let h: Vec<String> = self.history.iter().enumerate().map(|(i, c)| format!("{:>5}  {c}", i + 1)).collect();
                h.into_iter().for_each(|l| self.push(vec![(l, Tone::Text)]));
                return false;
            }
            "arch" => {
                self.set_distro(Distro::Arch);
                return false;
            }
            "kali" => {
                self.set_distro(Distro::Kali);
                return false;
            }
            _ => {}
        }
        let machine = self.machine();
        let out = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (o, d, s) = (out.clone(), done.clone(), stop.clone());
        std::thread::spawn(move || {
            if let Ok(mut m) = machine.lock() {
                m.run_line(
                    &trimmed,
                    &mut |l| {
                        if !s.load(Ordering::Relaxed) {
                            if let Ok(mut o) = o.lock() {
                                o.push(l);
                            }
                        }
                    },
                    &s,
                );
            }
            d.store(true, Ordering::SeqCst);
        });
        self.job = Some(Job { out, done, stop });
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

    #[test]
    fn prompts_look_like_arch_and_kali() {
        let mut t = Term { distro: Distro::Arch, lines: Vec::new(), input: String::new(), history: Vec::new(), hist_pos: None, job: None, host_user: "x".into(), limit: 0, machines: [None, None], user: "willow".into(), cwd: "~".into() };
        assert_eq!(t.prompt().len(), 1);
        assert_eq!(text(&t.prompt()[0]), "[willow@archlinux ~]$ ");
        t.distro = Distro::Kali;
        t.cwd = "/etc".into();
        let p = t.prompt();
        assert_eq!(p.len(), 2);
        assert_eq!(text(&p[0]), "┌──(willow㉿kali)-[/etc]");
        assert_eq!(text(&p[1]), "└─$ ");
        t.user = "root".into();
        assert_eq!(text(&t.prompt()[1]), "└─# ");
    }

    #[test]
    fn splits_quotes() {
        assert_eq!(split_words(r#"echo "a b" 'c'  d ''"#), vec!["echo", "a b", "c", "d", ""]);
    }

    #[test]
    fn translates_kali_tool_arguments() {
        let a = |s: &str| split_words(s);
        assert_eq!(positional(&a("-sV -p 22,80 10.0.0.1"), &["-p"]), Some("10.0.0.1"));
        assert_eq!(flag(&a("-sV -p 22,80 10.0.0.1"), &["-p"]), Some("22,80"));
        assert!(native_tool("ls", &[], Path::new("/")).is_none());
        assert_eq!(native_tool("nmap", &[], Path::new("/")).unwrap().unwrap_err(), "usage: nmap [-p PORTS] HOST");
        let r = native_tool("gobuster", &a("dir -u http://127.0.0.1:9 -w nope.txt"), Path::new("/nonexistent")).unwrap();
        assert!(r.unwrap_err().contains("cannot read wordlist nope.txt"));
    }

    /// The real UI path: background job, streaming, Ctrl+C, clear, erase. Uses a throwaway
    /// config directory so it never touches the user's saved systems.
    #[cfg(unix)]
    #[test]
    fn runs_jobs_interrupts_and_erases() {
        let cfg = std::env::temp_dir().join(format!("rt-term-cfg-{}", std::process::id()));
        // SAFETY: only this test reads XDG_CONFIG_HOME for the vlinux paths it creates
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &cfg) };
        let mut t = Term::new(Distro::Arch, 1 << 30);
        let wait = |t: &mut Term| {
            let start = Instant::now();
            while t.poll() {
                assert!(start.elapsed() < Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        t.input = "mkdir demo && cd demo && echo hi | tr a-z A-Z".into();
        assert!(t.submit());
        wait(&mut t);
        assert_eq!(text(t.lines.last().unwrap()), "HI");
        assert!(t.cwd.ends_with("demo"), "{}", t.cwd);
        t.input = "sleep 30".into();
        assert!(t.submit() && t.running());
        let start = Instant::now();
        t.interrupt();
        assert!(!t.running() && start.elapsed() < Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(100)); // the stopped sleep unwinds
        t.input = "pwd".into();
        t.submit();
        wait(&mut t);
        assert!(text(t.lines.last().unwrap()).ends_with("/demo"));
        t.input = "clear".into();
        t.submit();
        wait(&mut t);
        assert!(t.lines.is_empty());
        assert!(crate::vlinux::usage().0 > 0, "saved on disk");
        t.erase(Distro::Arch).unwrap();
        t.input = "ls ~/demo".into();
        t.submit();
        wait(&mut t);
        assert!(text(t.lines.last().unwrap()).contains("No such file"), "{:?}", t.lines.last());
        let _ = std::fs::remove_dir_all(cfg);
    }
}

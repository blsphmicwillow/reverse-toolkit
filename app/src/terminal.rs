//! The built-in terminal: a real pseudo-terminal running the real Arch or Kali system
//! (`vlinux`), with a VT100/xterm screen (`vt100`), so full-screen programs (vim, htop,
//! less, fastfetch's colours) work. Setup output is written to the same screen.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub use crate::vlinux::Distro;

const SCROLLBACK: usize = 5000;

fn nz(n: u16) -> std::num::NonZeroU16 {
    std::num::NonZeroU16::new(n.max(1)).expect("at least 1")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Unsupported,
    NotInstalled,
    Installing,
    Running,
    Exited,
}

struct Session {
    writer: Box<dyn Write + Send>,
    master: Box<dyn portable_pty::MasterPty + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    alive: Arc<AtomicBool>,
}

struct Setup {
    stop: Arc<AtomicBool>,
    result: Arc<Mutex<Option<Result<(), String>>>>,
}

pub struct Term {
    pub distro: Distro,
    pub parser: Arc<Mutex<vt100::Parser>>,
    dirty: Arc<AtomicBool>,
    session: Option<Session>,
    setup: Option<Setup>,
    size: (u16, u16), // rows, cols
    installed: bool,
    opened: bool,
}

impl Term {
    pub fn new(distro: Distro) -> Self {
        Term { distro, parser: Arc::new(Mutex::new(vt100::Parser::new(nz(30), nz(100), SCROLLBACK))), dirty: Arc::new(AtomicBool::new(true)), session: None, setup: None, size: (30, 100), installed: false, opened: false }
    }

    /// The first time the view opens: start the shell (nothing runs before that).
    pub fn open(&mut self) {
        if !self.opened {
            self.opened = true;
            self.boot();
        }
    }

    pub fn state(&self) -> State {
        if crate::vlinux::unsupported().is_some() {
            State::Unsupported
        } else if self.setup.is_some() {
            State::Installing
        } else if self.session.as_ref().is_some_and(|s| s.alive.load(Ordering::Relaxed)) {
            State::Running
        } else if self.session.is_some() {
            State::Exited
        } else if self.installed {
            State::Exited
        } else {
            State::NotInstalled
        }
    }

    fn say(&self, s: &str) {
        if let Ok(mut p) = self.parser.lock() {
            p.process(s.replace('\n', "\r\n").as_bytes());
            p.process(b"\r\n");
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Fresh screen; start the shell if the system is installed.
    fn boot(&mut self) {
        self.kill();
        self.parser = Arc::new(Mutex::new(vt100::Parser::new(nz(self.size.0), nz(self.size.1), SCROLLBACK)));
        self.installed = crate::vlinux::unsupported().is_none() && crate::vlinux::installed(self.distro);
        if self.installed {
            self.start();
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Open a login shell in the system on a new PTY.
    pub fn start(&mut self) {
        self.kill();
        let pty = portable_pty::native_pty_system();
        let pair = match pty.openpty(portable_pty::PtySize { rows: self.size.0, cols: self.size.1, pixel_width: 0, pixel_height: 0 }) {
            Ok(p) => p,
            Err(e) => return self.say(&format!("Could not open a terminal: {e}")),
        };
        let child = match pair.slave.spawn_command(crate::vlinux::shell(self.distro)) {
            Ok(c) => c,
            Err(e) => return self.say(&format!("Could not start {}: {e}", self.distro.name())),
        };
        drop(pair.slave);
        let (Ok(mut reader), Ok(writer)) = (pair.master.try_clone_reader(), pair.master.take_writer()) else {
            return self.say("Could not attach to the terminal.");
        };
        let alive = Arc::new(AtomicBool::new(true));
        let (parser, dirty, a) = (self.parser.clone(), self.dirty.clone(), alive.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 16384];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Ok(mut p) = parser.lock() {
                    p.process(&buf[..n]);
                }
                dirty.store(true, Ordering::Relaxed);
            }
            a.store(false, Ordering::Relaxed);
            dirty.store(true, Ordering::Relaxed);
        });
        self.session = Some(Session { writer, master: pair.master, child, alive });
    }

    fn kill(&mut self) {
        if let Some(mut s) = self.session.take() {
            let _ = s.child.kill();
        }
    }

    /// Download and set up the selected system, showing progress on the screen.
    pub fn install(&mut self) {
        if self.setup.is_some() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let result = Arc::new(Mutex::new(None));
        let (parser, dirty, d, s, r) = (self.parser.clone(), self.dirty.clone(), self.distro, stop.clone(), result.clone());
        std::thread::spawn(move || {
            let mut log = |l: String| {
                if let Ok(mut p) = parser.lock() {
                    p.process(l.replace('\n', "\r\n").as_bytes());
                    p.process(b"\r\n");
                }
                dirty.store(true, Ordering::Relaxed);
            };
            let out = crate::vlinux::install(d, &mut log, &s);
            if let Err(e) = &out {
                log(format!("\x1b[31mSetup failed: {e}\x1b[0m"));
            }
            if let Ok(mut r) = r.lock() {
                *r = Some(out);
            }
            dirty.store(true, Ordering::Relaxed);
        });
        self.setup = Some(Setup { stop, result });
    }

    pub fn cancel_install(&mut self) {
        if let Some(s) = &self.setup {
            s.stop.store(true, Ordering::Relaxed);
        }
    }

    /// True when the screen changed since the last call. Finishes setup when it is done.
    pub fn poll(&mut self) -> bool {
        let done = self.setup.as_ref().and_then(|s| s.result.lock().ok().and_then(|mut r| r.take()));
        if let Some(r) = done {
            self.setup = None;
            if r.is_ok() {
                self.installed = true;
                self.start();
            }
        }
        self.dirty.swap(false, Ordering::Relaxed)
    }

    pub fn set_distro(&mut self, d: Distro) {
        if self.distro != d && self.setup.is_none() {
            self.distro = d;
            self.opened = true;
            self.boot();
        }
    }

    /// Delete the system's files. Refused during setup.
    pub fn erase(&mut self, d: Distro) -> Result<(), String> {
        if self.setup.is_some() {
            return Err("Cancel the setup first.".into());
        }
        if d == self.distro {
            self.kill();
        }
        crate::vlinux::erase(d)?;
        if d == self.distro {
            self.boot();
        }
        Ok(())
    }

    pub fn send(&mut self, bytes: &[u8]) {
        if let Some(s) = &mut self.session {
            let _ = s.writer.write_all(bytes);
            let _ = s.writer.flush();
        }
        if let Ok(mut p) = self.parser.lock() {
            p.screen_mut().set_scrollback(0); // typing jumps back to the live screen
        }
    }

    pub fn scroll(&mut self, lines: i32) {
        if let Ok(mut p) = self.parser.lock() {
            let cur = p.screen().scrollback() as i32;
            p.screen_mut().set_scrollback((cur + lines).max(0) as usize);
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        let (rows, cols) = (rows.max(4), cols.max(20));
        if (rows, cols) == self.size {
            return;
        }
        self.size = (rows, cols);
        if let Ok(mut p) = self.parser.lock() {
            p.screen_mut().set_size(nz(rows), nz(cols));
        }
        if let Some(s) = &self.session {
            let _ = s.master.resize(portable_pty::PtySize { rows, cols, pixel_width: 0, pixel_height: 0 });
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// The visible screen as text (for Clippy).
    pub fn text(&self) -> String {
        self.parser.lock().map(|p| p.screen().contents()).unwrap_or_default()
    }

    pub fn app_cursor(&self) -> bool {
        self.parser.lock().map(|p| p.screen().application_cursor()).unwrap_or(false)
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Bytes a key press sends to the program, xterm style. `typed` is the text the key
/// produces, if any.
pub fn key_bytes(key: &str, ctrl: bool, alt: bool, shift: bool, typed: Option<&str>, app_cursor: bool) -> Option<Vec<u8>> {
    let csi = |s: &str| format!("\x1b[{s}").into_bytes();
    let arrow = |c: char| if app_cursor { format!("\x1bO{c}").into_bytes() } else { format!("\x1b[{c}").into_bytes() };
    let mut out = match key {
        "enter" => b"\r".to_vec(),
        "backspace" => if ctrl { b"\x08".to_vec() } else { b"\x7f".to_vec() },
        "tab" if shift => csi("Z"),
        "tab" => b"\t".to_vec(),
        "escape" => b"\x1b".to_vec(),
        "up" => arrow('A'),
        "down" => arrow('B'),
        "right" => arrow('C'),
        "left" => arrow('D'),
        "home" => arrow('H'),
        "end" => arrow('F'),
        "pageup" => csi("5~"),
        "pagedown" => csi("6~"),
        "delete" => csi("3~"),
        "insert" => csi("2~"),
        "f1" => b"\x1bOP".to_vec(),
        "f2" => b"\x1bOQ".to_vec(),
        "f3" => b"\x1bOR".to_vec(),
        "f4" => b"\x1bOS".to_vec(),
        "f5" => csi("15~"),
        "f6" => csi("17~"),
        "f7" => csi("18~"),
        "f8" => csi("19~"),
        "f9" => csi("20~"),
        "f10" => csi("21~"),
        "f11" => csi("23~"),
        "f12" => csi("24~"),
        "space" if ctrl => vec![0],
        k if ctrl && k.len() == 1 => {
            let c = k.as_bytes()[0].to_ascii_lowercase();
            match c {
                b'a'..=b'z' => vec![c - b'a' + 1],
                b'[' => vec![0x1b],
                b'\\' => vec![0x1c],
                b']' => vec![0x1d],
                b'/' | b'_' | b'-' => vec![0x1f],
                b'@' | b'2' => vec![0],
                _ => return None,
            }
        }
        "space" => b" ".to_vec(),
        _ => typed?.as_bytes().to_vec(),
    };
    if alt {
        out.insert(0, 0x1b);
    }
    Some(out)
}

/// xterm's 256-colour palette as 0xRRGGBB.
pub fn palette(i: u8) -> u32 {
    const BASE: [u32; 16] = [0x1d1f21, 0xcc342b, 0x198844, 0xc5a332, 0x3971ed, 0xa36ac7, 0x3971ed, 0xc5c8c6, 0x666666, 0xf96a38, 0x41d07f, 0xfba922, 0x5c9dff, 0xd28ef6, 0x3bc8e0, 0xffffff];
    match i {
        0..=15 => BASE[i as usize],
        16..=231 => {
            let n = i - 16;
            let v = |x: u8| if x == 0 { 0 } else { 55 + 40 * x as u32 };
            (v(n / 36) << 16) | (v(n / 6 % 6) << 8) | v(n % 6)
        }
        _ => {
            let g = 8 + 10 * (i as u32 - 232);
            (g << 16) | (g << 8) | g
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_like_xterm() {
        assert_eq!(key_bytes("c", true, false, false, Some("c"), false), Some(vec![3]));
        assert_eq!(key_bytes("up", false, false, false, None, false), Some(b"\x1b[A".to_vec()));
        assert_eq!(key_bytes("up", false, false, false, None, true), Some(b"\x1bOA".to_vec()));
        assert_eq!(key_bytes("space", false, false, false, None, false), Some(b" ".to_vec()), "Windows sends no key_char for space");
        assert_eq!(key_bytes("x", false, true, false, Some("x"), false), Some(b"\x1bx".to_vec()));
        assert_eq!(key_bytes("enter", false, false, false, None, false), Some(b"\r".to_vec()));
        assert_eq!(key_bytes("shift", false, false, true, None, false), None);
        assert_eq!(palette(196), 0xff0000);
        assert_eq!(palette(232), 0x080808);
    }

    /// Runs a real shell on a PTY and reads its output off the emulated screen.
    #[cfg(unix)]
    #[test]
    fn pty_and_screen_work() {
        let pty = portable_pty::native_pty_system();
        let pair = pty.openpty(portable_pty::PtySize { rows: 10, cols: 40, pixel_width: 0, pixel_height: 0 }).unwrap();
        let mut cmd = portable_pty::CommandBuilder::new("sh");
        cmd.args(["-c", "printf '\\033[31mred\\033[0m'; stty size"]);
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        drop(pair.slave);
        let mut r = pair.master.try_clone_reader().unwrap();
        let mut p = vt100::Parser::new(nz(10), nz(40), 0);
        let mut buf = [0u8; 4096];
        let start = std::time::Instant::now();
        while !p.screen().contents().contains("10 40") && start.elapsed().as_secs() < 5 {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => p.process(&buf[..n]),
            }
        }
        let _ = child.wait();
        assert!(p.screen().contents().contains("10 40"), "{:?}", p.screen().contents());
        assert_eq!(p.screen().cell(0, 0).unwrap().fgcolor(), vt100::Color::Idx(1));
    }
}

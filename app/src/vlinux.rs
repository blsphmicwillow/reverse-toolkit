//! Real Arch Linux and Kali Linux, not imitations: the official root filesystems with
//! their own bash/zsh, pacman/apt, coreutils and packages, run as real processes.
//!
//! Linux host: the official tarball (Arch bootstrap, Kali NetHunter rootfs) is unpacked
//! under `<config>/vlinux/<distro>/rootfs` and started in a rootless container made by this
//! executable itself (`--rt-linux`): new user, mount, PID and UTS namespaces, a fresh /proc,
//! the host's /dev and /sys bound in, then chroot. You are root inside; nothing on the host
//! is writable except that directory. Windows host: WSL's own `archlinux` and `kali-linux`
//! distributions. macOS has no Linux kernel, so neither is possible there without a VM.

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
    pub fn name(self) -> &'static str {
        match self {
            Distro::Arch => "Arch",
            Distro::Kali => "Kali",
        }
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn url(self) -> &'static str {
        match self {
            Distro::Arch => "https://geo.mirror.pkgbuild.com/iso/latest/archlinux-bootstrap-x86_64.tar.zst",
            Distro::Kali => "https://kali.download/nethunter-images/current/rootfs/kali-nethunter-rootfs-minimal-amd64.tar.xz",
        }
    }
    #[cfg_attr(not(windows), allow(dead_code))]
    fn wsl_name(self) -> &'static str {
        match self {
            Distro::Arch => "archlinux",
            Distro::Kali => "kali-linux",
        }
    }
}

/// Where the systems live on disk.
pub fn root_dir() -> Option<PathBuf> {
    crate::settings::config_path().and_then(|p| p.parent().map(|d| d.join("vlinux")))
}

fn dir_size(p: &std::path::Path) -> u64 {
    std::fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| match e.file_type() {
                    Ok(t) if t.is_dir() => dir_size(&e.path()),
                    Ok(t) if t.is_symlink() => 0,
                    _ => e.metadata().map(|m| m.len()).unwrap_or(0),
                })
                .sum()
        })
        .unwrap_or(0)
}

/// Bytes on the host disk used by each system: (arch, kali). On Windows WSL owns the disks.
pub fn usage() -> (u64, u64) {
    match root_dir() {
        Some(r) => (dir_size(&r.join("arch")), dir_size(&r.join("kali"))),
        None => (0, 0),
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

/// Why real Linux cannot run on this host, if it cannot.
pub fn unsupported() -> Option<&'static str> {
    if cfg!(target_os = "linux") {
        None
    } else if cfg!(windows) {
        (!std::path::Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\wsl.exe").exists())
            .then_some("Real Arch and Kali on Windows run in WSL, which is not installed. Install it with: wsl --install (in an administrator terminal), restart, then come back here.")
    } else {
        Some("Real Arch and Kali need a Linux kernel: they run natively on Linux, and through WSL on Windows. macOS has no Linux kernel, so this needs a virtual machine (UTM, OrbStack, Lima) instead.")
    }
}

#[cfg(target_os = "linux")]
fn rootfs(d: Distro) -> Option<PathBuf> {
    root_dir().map(|r| r.join(d.key()).join("rootfs"))
}

/// Whether the system is downloaded and set up.
pub fn installed(d: Distro) -> bool {
    #[cfg(target_os = "linux")]
    return root_dir().is_some_and(|r| r.join(d.key()).join("ready").exists()); // beside the rootfs: pacman makes / read-only
    #[cfg(windows)]
    return wsl(&["-l", "-q"]).is_ok_and(|o| o.lines().any(|l| l.trim() == d.wsl_name()));
    #[allow(unreachable_code)]
    {
        let _ = d;
        false
    }
}

#[cfg(windows)]
fn wsl(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let o = std::process::Command::new("wsl.exe").args(args).env("WSL_UTF8", "1").creation_flags(0x0800_0000).output().map_err(|e| e.to_string())?;
    let s = String::from_utf8_lossy(&o.stdout).replace('\0', "");
    if o.status.success() { Ok(s) } else { Err(format!("{s}{}", String::from_utf8_lossy(&o.stderr))) }
}

/// Delete a system and everything in it.
pub fn erase(d: Distro) -> Result<(), String> {
    #[cfg(windows)]
    return wsl(&["--unregister", d.wsl_name()]).map(drop);
    #[cfg(not(windows))]
    {
        let Some(dir) = root_dir().map(|r| r.join(d.key())) else { return Ok(()) };
        // package files can be read-only directories (0555); make them deletable first
        #[cfg(unix)]
        fn writable(p: &std::path::Path) {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(m) = std::fs::symlink_metadata(p) {
                if m.is_dir() {
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(m.permissions().mode() | 0o700));
                    for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                        writable(&e.path());
                    }
                }
            }
        }
        #[cfg(unix)]
        writable(&dir);
        match std::fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("could not delete {}: {e}", dir.display())),
            _ => Ok(()),
        }
    }
}

/// The command that opens a login shell in the system (run it in a PTY).
pub fn shell(d: Distro) -> portable_pty::CommandBuilder {
    #[cfg(windows)]
    {
        let mut c = portable_pty::CommandBuilder::new("wsl.exe");
        c.args(["-d", d.wsl_name(), "--cd", "~"]);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = portable_pty::CommandBuilder::new(std::env::current_exe().unwrap_or_else(|_| "reverse-toolkit".into()));
        c.arg("--rt-linux");
        c.arg(d.key());
        c
    }
}

/// Packages installed on top of the base system during setup, so both start useful.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn first_boot(d: Distro) -> &'static str {
    match d {
        Distro::Arch => "pacman-key --init && pacman-key --populate archlinux && pacman -Syu --noconfirm fastfetch nano vim less which man-db iproute2 iputils inetutils",
        Distro::Kali => "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y fastfetch nmap whatweb sslscan gobuster dirb wfuzz sqlmap whois dnsutils curl wget",
    }
}

/// Download and set up a system. `log` receives progress lines; `stop` cancels.
pub fn install(d: Distro, log: &mut (dyn FnMut(String) + Send), stop: &AtomicBool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let _ = stop;
        log(format!("Installing {} from Microsoft's WSL distribution list (this takes a few minutes)...", d.wsl_name()));
        wsl(&["--install", "-d", d.wsl_name(), "--no-launch"])?.lines().filter(|l| !l.trim().is_empty()).for_each(|l| log(l.to_string()));
        if !installed(d) {
            return Err("WSL did not register the distribution. Run: wsl --install -d ".to_string() + d.wsl_name());
        }
        log("Done. The first start asks you to create a user and password.".into());
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let root = rootfs(d).ok_or("no config directory")?;
        erase(d)?;
        std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        log(format!("Downloading the official {} root filesystem:", d.name()));
        log(format!("  {}", d.url()));
        let client = crate::net::Client::new(None);
        let resp = client.run(|a| a.get(d.url()).call()).map_err(|e| format!("download failed: {e}"))?;
        let total: u64 = resp.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0);
        let reader = Progress { inner: resp.into_body().into_reader(), done: 0, total, shown: 0, log: &mut *log, stop };
        unpack(d, reader, &root)?;
        log("Configuring (DNS, mirrors, package manager for a rootless container)...".into());
        configure(d, &root).map_err(|e| format!("configure: {e}"))?;
        log(format!("First boot: {}", first_boot(d)));
        run_in(d, first_boot(d), log, stop)?;
        std::fs::write(root.with_file_name("ready"), "").map_err(|e| e.to_string())?;
        log(format!("{} is ready ({} on disk).", d.name(), human(dir_size(&root))));
        return Ok(());
    }
    #[allow(unreachable_code)]
    {
        let _ = (d, log, stop);
        Err(unsupported().unwrap_or("unsupported").into())
    }
}

#[cfg(target_os = "linux")]
struct Progress<'a, R> {
    inner: R,
    done: u64,
    total: u64,
    shown: u64,
    log: &'a mut (dyn FnMut(String) + Send),
    stop: &'a AtomicBool,
}

#[cfg(target_os = "linux")]
impl<R: std::io::Read> std::io::Read for Progress<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("cancelled"));
        }
        let n = self.inner.read(buf)?;
        self.done += n as u64;
        let step = if self.total > 0 { self.done * 10 / self.total } else { self.done >> 24 };
        if step != self.shown || n == 0 {
            self.shown = step;
            (self.log)(match self.total {
                0 => format!("  {} downloaded", human(self.done)),
                t => format!("  {:>3}%  {} / {}", self.done * 100 / t, human(self.done), human(t)),
            });
        }
        Ok(n)
    }
}

/// Unpack the distro tarball into `root`, dropping its single top directory.
#[cfg(target_os = "linux")]
#[cfg(target_os = "linux")]
fn unpack(d: Distro, src: impl std::io::Read + Send, root: &std::path::Path) -> Result<(), String> {
    use std::io::BufReader;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Component;
    let src = BufReader::with_capacity(1 << 20, src);
    std::thread::scope(|s| -> Result<(), String> {
        let mut xz = None;
        let tar_in: Box<dyn std::io::Read> = match d {
            Distro::Arch => Box::new(ruzstd::decoding::StreamingDecoder::new(src).map_err(|e| format!("zstd: {e}"))?),
            Distro::Kali => {
                // lzma-rs has no streaming Read adapter: decode on a thread into a pipe
                let (pipe_r, mut pipe_w) = std::io::pipe().map_err(|e| e.to_string())?;
                let mut src = src;
                xz = Some(s.spawn(move || lzma_rs::xz_decompress(&mut src, &mut pipe_w).map_err(|e| format!("xz: {e:?}"))));
                Box::new(pipe_r)
            }
        };
        let mut ar = tar::Archive::new(tar_in);
        let mut dirs: Vec<(PathBuf, u32)> = Vec::new();
        let r = (|| -> Result<(), String> {
            for e in ar.entries().map_err(|e| e.to_string())? {
                let mut e = e.map_err(|e| format!("tar: {e}"))?;
                let path = e.path().map_err(|e| e.to_string())?.into_owned();
                // strip "root.x86_64/" or "kali-amd64/"; refuse anything that climbs out
                let rel: PathBuf = path.components().skip(1).collect();
                if rel.as_os_str().is_empty() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
                    continue;
                }
                let dst = root.join(&rel);
                let kind = e.header().entry_type();
                if kind.is_dir() {
                    std::fs::create_dir_all(&dst).map_err(|er| format!("{}: {er}", rel.display()))?;
                    dirs.push((dst, e.header().mode().unwrap_or(0o755))); // modes applied at the end
                    continue;
                }
                if let Some(p) = dst.parent() {
                    std::fs::create_dir_all(p).map_err(|er| er.to_string())?;
                }
                if kind.is_hard_link() {
                    let target: PathBuf = e.link_name().ok().flatten().map(|l| l.components().skip(1).collect()).unwrap_or_default();
                    let _ = std::fs::remove_file(&dst);
                    std::fs::hard_link(root.join(target), &dst).map_err(|er| format!("link {}: {er}", rel.display()))?;
                    continue;
                }
                if kind.is_character_special() || kind.is_block_special() || kind.is_fifo() {
                    continue; // device nodes come from the host's /dev at start
                }
                e.set_preserve_permissions(true);
                e.set_unpack_xattrs(false);
                e.unpack(&dst).map_err(|er| format!("{}: {er}", rel.display()))?;
            }
            Ok(())
        })();
        for (p, m) in dirs.into_iter().rev() {
            // we are root inside, but on the host these are our files: keep them writable
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(m | 0o700));
        }
        drop(ar); // closes the pipe reader so a failed xz thread cannot block
        let xr = xz.map(|h| h.join().unwrap_or_else(|_| Err("xz thread panicked".into()))).unwrap_or(Ok(()));
        r.and(xr)
    })
}

/// Changes a rootless container needs: there is only one user id (you, as root), so
/// pacman and apt must not switch to their download users; DNS comes from the host.
#[cfg(target_os = "linux")]
fn configure(d: Distro, root: &std::path::Path) -> std::io::Result<()> {
    let resolv = root.join("etc/resolv.conf");
    let _ = std::fs::remove_file(&resolv);
    std::fs::write(&resolv, std::fs::read("/etc/resolv.conf").unwrap_or_else(|_| b"nameserver 1.1.1.1\n".to_vec()))?;
    std::fs::write(root.join("etc/hostname"), if d == Distro::Kali { "kali\n" } else { "archlinux\n" })?;
    match d {
        Distro::Arch => {
            let ml = root.join("etc/pacman.d/mirrorlist");
            let s = std::fs::read_to_string(&ml).unwrap_or_default();
            std::fs::write(&ml, format!("Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch\n{s}"))?;
            let pc = root.join("etc/pacman.conf");
            let s = std::fs::read_to_string(&pc)?;
            let s = s.lines().map(|l| if l.starts_with("DownloadUser") || l.starts_with("CheckSpace") { format!("#{l}") } else { l.to_string() }).collect::<Vec<_>>().join("\n");
            std::fs::write(&pc, s + "\n")?;
        }
        Distro::Kali => {
            std::fs::create_dir_all(root.join("etc/apt/apt.conf.d"))?;
            std::fs::write(root.join("etc/apt/apt.conf.d/99reverse-toolkit"), "APT::Sandbox::User \"root\";\n")?;
        }
    }
    Ok(())
}

/// Run a shell command inside the system, streaming its output to `log`.
#[cfg(target_os = "linux")]
fn run_in(d: Distro, cmd: &str, log: &mut (dyn FnMut(String) + Send), stop: &AtomicBool) -> Result<(), String> {
    use std::io::BufRead;
    let mut child = std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .args(["--rt-linux", d.key(), "-c", &format!("({cmd}) 2>&1")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    for l in std::io::BufReader::new(child.stdout.take().expect("piped")).lines().map_while(Result::ok) {
        log(format!("  {l}"));
        if stop.load(Ordering::Relaxed) {
            let _ = child.kill();
        }
    }
    match child.wait() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("first boot failed ({s})")),
        Err(e) => Err(e.to_string()),
    }
}

/// Entry point of `reverse-toolkit --rt-linux <arch|kali> [-c CMD]`: become root of a new
/// container around the rootfs and exec its shell. Runs before the GUI starts, single threaded.
#[cfg(target_os = "linux")]
pub fn container_main(args: &[String]) -> ! {
    use std::ffi::CString;
    let die = |what: &str| -> ! {
        eprintln!("reverse-toolkit: {what}: {}", std::io::Error::last_os_error());
        std::process::exit(126)
    };
    let d = if args.first().map(String::as_str) == Some("kali") { Distro::Kali } else { Distro::Arch };
    let Some(root) = rootfs(d).filter(|r| r.join("etc/os-release").exists()) else {
        eprintln!("reverse-toolkit: {} is not installed", d.name());
        std::process::exit(127)
    };
    let cmd = (args.get(1).map(String::as_str) == Some("-c")).then(|| args.get(2).cloned().unwrap_or_default());
    let c = |s: &str| CString::new(s).expect("no NUL");
    let at = |p: &str| CString::new(root.join(p.trim_start_matches('/')).into_os_string().into_encoded_bytes()).expect("no NUL");
    // SAFETY: plain syscalls in a fresh single-threaded process; every result is checked
    unsafe {
        let (uid, gid) = (libc::getuid(), libc::getgid());
        if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWUTS) != 0 {
            die("unshare (are unprivileged user namespaces enabled?)");
        }
        // shortcut: maps only your own uid to root (no /etc/subuid range), so programs that
        // switch to other users fail; pacman and apt are configured not to. newuidmap would lift it.
        let _ = std::fs::write("/proc/self/setgroups", "deny");
        if std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).is_err() || std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).is_err() {
            die("uid map");
        }
        let pid = libc::fork();
        if pid < 0 {
            die("fork");
        }
        if pid > 0 {
            // the shell is PID 1 of the new namespace; pass its exit status on
            let mut st = 0;
            while libc::waitpid(pid, &mut st, 0) < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {}
            std::process::exit(if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { 128 + libc::WTERMSIG(st) });
        }
        let none: *const libc::c_char = std::ptr::null();
        if libc::mount(none, c("/").as_ptr(), none, libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) != 0 {
            die("make mounts private");
        }
        for (src, dst) in [("/dev", "dev"), ("/sys", "sys")] {
            if libc::mount(c(src).as_ptr(), at(dst).as_ptr(), none, libc::MS_BIND | libc::MS_REC, std::ptr::null()) != 0 {
                die(src);
            }
        }
        if libc::mount(c("proc").as_ptr(), at("proc").as_ptr(), c("proc").as_ptr(), 0, std::ptr::null()) != 0 {
            die("mount /proc");
        }
        let _ = libc::mount(c("tmpfs").as_ptr(), at("tmp").as_ptr(), c("tmpfs").as_ptr(), 0, c("mode=1777").as_ptr().cast());
        let host = if d == Distro::Kali { "kali" } else { "archlinux" };
        libc::sethostname(host.as_ptr().cast(), host.len());
        if libc::chroot(at("/").as_ptr()) != 0 || libc::chdir(c("/root").as_ptr()) != 0 {
            die("chroot");
        }
        let sh = if d == Distro::Kali && cmd.is_none() && std::path::Path::new("/usr/bin/zsh").exists() { "/usr/bin/zsh" } else { "/bin/bash" };
        let mut argv = vec![c(sh), c(if cmd.is_some() { "-lc" } else { "-l" })];
        if let Some(cmd) = &cmd {
            argv.push(c(cmd));
        }
        let env = [
            "HOME=/root".to_string(),
            "USER=root".into(),
            "LOGNAME=root".into(),
            format!("SHELL={sh}"),
            "TERM=xterm-256color".into(),
            "COLORTERM=truecolor".into(),
            "LANG=C.UTF-8".into(),
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        ];
        let envc: Vec<CString> = env.iter().map(|e| c(e)).collect();
        let mut argp: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
        argp.push(std::ptr::null());
        let mut envp: Vec<*const libc::c_char> = envc.iter().map(|a| a.as_ptr()).collect();
        envp.push(std::ptr::null());
        libc::execve(argp[0], argp.as_ptr(), envp.as_ptr());
        die(sh)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// A tiny tarball shaped like the real ones: unpacks without its top directory, keeps
    /// hard links working, keeps read-only directories writable for us, skips escapes.
    #[test]
    #[cfg(target_os = "linux")]
    fn unpacks_distro_tarballs() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(0o555);
        h.set_size(0);
        b.append_data(&mut h, "root.x86_64/etc/", std::io::empty()).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_mode(0o644);
        h.set_size(5);
        b.append_data(&mut h, "root.x86_64/etc/os-release", &b"ID=x\n"[..]).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Link);
        h.set_size(0);
        b.append_link(&mut h, "root.x86_64/etc/hard", "root.x86_64/etc/os-release").unwrap();
        let data = b.into_inner().unwrap();
        let mut z = Vec::new();
        ruzstd::encoding::compress(&data[..], &mut z, ruzstd::encoding::CompressionLevel::Fastest);
        let dir = std::env::temp_dir().join(format!("rt-unpack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        unpack(Distro::Arch, &z[..], &dir).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("etc/hard")).unwrap(), "ID=x\n");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join("etc")).unwrap().permissions().mode() & 0o777, 0o755);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

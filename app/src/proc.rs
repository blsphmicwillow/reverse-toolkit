//! Native Linux process inspector and read-only debugger primitive: /proc listing, maps,
//! threads, file descriptors, sockets, environment names, ptrace attach with register capture,
//! and /proc/pid/mem reads. The Frida / x64dbg read side, without a Python or GDB dependency.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::cell::RefCell;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::rc::Rc;

pub fn list() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut rows = Vec::new();
        let Ok(rd) = fs::read_dir("/proc") else { return vec!["Cannot read /proc".into()] };
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string();
            let cmd = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ").trim().to_string();
            let rss = status_field(pid, "VmRSS").unwrap_or_default();
            rows.push(format!("{pid:>7}  {:<24} {:<40} {}", comm.chars().take(24).collect::<String>(), rss, cmd.chars().take(120).collect::<String>()));
        }
        rows.sort();
        rows.insert(0, format!("{:>7}  {:<24} {:<40} {}", "pid", "comm", "rss", "cmdline"));
        if rows.len() > 2000 {
            rows.truncate(2000);
        }
        rows
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec!["The live process inspector is Linux (/proc) only.".into()]
    }
}

pub fn inspect(pid: u32) -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    {
        let base = format!("/proc/{pid}");
        if !Path::new(&base).exists() {
            return Err(format!("pid {pid} does not exist"));
        }
        let mut out = vec![
            format!("PID          {pid}"),
            format!("Comm         {}", fs::read_to_string(format!("{base}/comm")).unwrap_or_default().trim()),
            format!("Exe          {}", fs::read_link(format!("{base}/exe")).map(|p| p.display().to_string()).unwrap_or_else(|_| "(unavailable)".into())),
            format!("Cwd          {}", fs::read_link(format!("{base}/cwd")).map(|p| p.display().to_string()).unwrap_or_else(|_| "(unavailable)".into())),
            format!("Root         {}", fs::read_link(format!("{base}/root")).map(|p| p.display().to_string()).unwrap_or_else(|_| "(unavailable)".into())),
            format!("Threads      {}", fs::read_dir(format!("{base}/task")).map(|d| d.count()).unwrap_or(0)),
        ];
        let cmd = fs::read(format!("{base}/cmdline")).unwrap_or_default();
        out.push(format!("Cmdline      {}", String::from_utf8_lossy(&cmd).replace('\0', " ").trim()));
        for key in ["Uid", "Gid", "State", "VmRSS", "VmSize", "Seccomp"] {
            if let Some(v) = status_field(pid, key) {
                out.push(format!("{key:<12} {v}"));
            }
        }
        out.push(String::new());
        out.push("Environment names (values hidden)".into());
        if let Ok(env) = fs::read(format!("{base}/environ")) {
            let mut names: Vec<String> = env
                .split(|b| *b == 0)
                .filter_map(|e| std::str::from_utf8(e).ok())
                .map(|e| e.split('=').next().unwrap_or(e).to_string())
                .filter(|e| !e.is_empty())
                .collect();
            names.sort();
            names.dedup();
            for n in names.iter().take(80) {
                let flag = if ["KEY", "TOKEN", "SECRET", "PASS", "CRED"].iter().any(|k| n.to_ascii_uppercase().contains(k)) { "  <- secret-like name" } else { "" };
                out.push(format!("  {n}{flag}"));
            }
            if names.len() > 80 {
                out.push(format!("  ... {} more", names.len() - 80));
            }
        }
        out.push(String::new());
        out.push("File descriptors".into());
        if let Ok(rd) = fs::read_dir(format!("{base}/fd")) {
            let mut fds: Vec<String> = rd
                .flatten()
                .map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    let target = fs::read_link(e.path()).map(|p| p.display().to_string()).unwrap_or_default();
                    let flag = if target.contains("(deleted)") { "  <- deleted" } else { "" };
                    format!("  {n:>4} -> {target}{flag}")
                })
                .collect();
            fds.sort();
            for f in fds.iter().take(100) {
                out.push(f.clone());
            }
        }
        out.push(String::new());
        out.push("Threads".into());
        if let Ok(rd) = fs::read_dir(format!("{base}/task")) {
            let mut tids: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            tids.sort();
            out.push(format!("  {}", tids.join(", ")));
        }
        out.push(String::new());
        out.push("Executable and writable mappings".into());
        if let Ok(maps) = fs::read_to_string(format!("{base}/maps")) {
            let mut count = 0;
            let mut exec = 0;
            for line in maps.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 2 {
                    continue;
                }
                let perms = f[1];
                if perms.starts_with("r-x") || perms.starts_with("rwx") {
                    exec += 1;
                }
                if perms.contains('w') && perms.contains('x') || line.contains("(deleted)") || line.contains("memfd:") {
                    out.push(format!("  {}  {}", perms, f.get(5).copied().unwrap_or("")));
                    count += 1;
                }
            }
            out.push(format!("  ({exec} executable, {count} writable+exec or deleted mappings shown)"));
        }
        out.push(String::new());
        out.push("TCP connections in this network namespace".into());
        for proto in ["tcp", "tcp6"] {
            if let Ok(t) = fs::read_to_string(format!("{base}/net/{proto}")) {
                for line in t.lines().skip(1).take(20) {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    if f.len() >= 4 {
                        out.push(format!("  {proto:<4} {:>28} -> {:>28}  {}", f[1], f[2], f[3]));
                    }
                }
            }
        }
        Ok(out)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Err("The live process inspector is Linux (/proc) only.".into())
    }
}

pub fn attach(pid: u32) -> Result<Vec<String>, String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    unsafe {
        if pid == std::process::id() {
            return Err("Refusing to ptrace-attach to the toolkit itself.".into());
        }
        let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
        let ret = libc::ptrace(libc::PTRACE_ATTACH, pid as libc::pid_t, 0, 0);
        if ret == -1 {
            let hint = if scope.trim() == "1" {
                " (ptrace_scope=1: a process may only attach to its own children; try sysctl kernel.yama.ptrace_scope=0)"
            } else {
                ""
            };
            return Err(format!("PTRACE_ATTACH {pid} failed: {}{hint}", std::io::Error::last_os_error()));
        }
        let mut status = 0;
        libc::waitpid(pid as libc::pid_t, &mut status, 0);
        let mut regs: libc::user_regs_struct = std::mem::zeroed();
        let got = libc::ptrace(libc::PTRACE_GETREGS, pid as libc::pid_t, 0, &mut regs as *mut _ as *mut libc::c_void) == 0;
        let mut out = vec![
            format!("Attached     pid {pid} (stopped)"),
            format!("ptrace_scope {}", scope.trim()),
        ];
        if got {
            out.extend([
                format!("RIP          {:#018x}", regs.rip),
                format!("RSP          {:#018x}", regs.rsp),
                format!("RBP          {:#018x}", regs.rbp),
                format!("RAX          {:#018x}   RBX {:#018x}", regs.rax, regs.rbx),
                format!("RCX          {:#018x}   RDX {:#018x}", regs.rcx, regs.rdx),
                format!("RSI          {:#018x}   RDI {:#018x}", regs.rsi, regs.rdi),
                format!("R8..R15      {:#x} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x}", regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15),
                format!("RFLAGS       {:#018x}", regs.eflags),
            ]);
            out.push(String::new());
            out.push("Bytes at RIP".into());
            if let Ok(bytes) = read_bytes(pid, regs.rip, 64) {
                out.extend(hexdump(&bytes, regs.rip));
            } else {
                out.push("  (could not read the instruction bytes)".into());
            }
            out.push(String::new());
            out.push("Stack at RSP".into());
            if let Ok(bytes) = read_bytes(pid, regs.rsp, 128) {
                out.extend(hexdump(&bytes, regs.rsp));
            } else {
                out.push("  (could not read the stack)".into());
            }
            out.push(String::new());
            out.push("Call stack (RBP chain)".into());
            let frames = stack_frames(pid, regs.rbp);
            if frames.is_empty() {
                out.push("  (no readable frame pointers; the binary may be compiled without them)".into());
            } else {
                out.extend(frames);
            }
        }
        libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, 0, 0);
        out.push(String::new());
        out.push("Detached; the process was resumed.".into());
        Ok(out)
    }
    #[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
    {
        let _ = pid;
        Err("The register viewer currently handles x86_64 Linux only.".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Err("ptrace attach is Linux only.".into())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe fn wait_stop(pid: libc::pid_t, timeout_ms: u64) -> Option<(i32, bool)> {
    let start = std::time::Instant::now();
    loop {
        let mut status = 0;
        let r = libc::waitpid(pid, &mut status, libc::WNOHANG);
        if r == pid {
            return Some((status, false));
        }
        if r < 0 {
            return None;
        }
        if start.elapsed() > std::time::Duration::from_millis(timeout_ms) {
            return Some((0, true));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// One-shot software breakpoint: attach, plant 0xCC, continue until the hit or timeout,
/// restore the original byte, rewind RIP and detach. Read-only apart from the temporary byte.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn breakpoint(pid: u32, addr: u64) -> Result<Vec<String>, String> {
    unsafe {
        if pid == std::process::id() {
            return Err("Refusing to ptrace-attach to the toolkit itself.".into());
        }
        let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
        if libc::ptrace(libc::PTRACE_ATTACH, pid as libc::pid_t, 0, 0) == -1 {
            let hint = if scope.trim() == "1" { " (ptrace_scope=1: attach to your own child or lower the scope)" } else { "" };
            return Err(format!("PTRACE_ATTACH {pid} failed: {}{hint}", std::io::Error::last_os_error()));
        }
        let mut status = 0;
        libc::waitpid(pid as libc::pid_t, &mut status, 0);
        let word = libc::ptrace(libc::PTRACE_PEEKTEXT, pid as libc::pid_t, addr as *mut libc::c_void, 0);
        if word == -1 {
            libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, 0, 0);
            return Err(format!("cannot read {addr:#x}: {}", std::io::Error::last_os_error()));
        }
        let patched = (word & !0xff) | 0xcc;
        if libc::ptrace(libc::PTRACE_POKETEXT, pid as libc::pid_t, addr as *mut libc::c_void, patched as *mut libc::c_void) == -1 {
            libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, 0, 0);
            return Err(format!("cannot write 0xCC at {addr:#x}: {}", std::io::Error::last_os_error()));
        }
        libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, 0, 0);
        let (stopped, timed_out) = wait_stop(pid as libc::pid_t, 3000).unwrap_or((0, true));
        let hit = !timed_out && libc::WIFSTOPPED(stopped) && libc::WSTOPSIG(stopped) == libc::SIGTRAP;
        if timed_out {
            libc::kill(pid as libc::pid_t, libc::SIGSTOP);
            libc::waitpid(pid as libc::pid_t, &mut status, 0);
        }
        let mut out = vec![
            format!("Breakpoint   {addr:#x}  pid {pid}"),
            format!("ptrace_scope {}", scope.trim()),
        ];
        let mut regs: libc::user_regs_struct = std::mem::zeroed();
        let got = libc::ptrace(libc::PTRACE_GETREGS, pid as libc::pid_t, 0, &mut regs as *mut _ as *mut libc::c_void) == 0;
        if hit {
            out.push(format!("Hit          SIGTRAP at RIP {:#x}", regs.rip));
            if got && regs.rip == addr + 1 {
                regs.rip = addr;
                libc::ptrace(libc::PTRACE_SETREGS, pid as libc::pid_t, 0, &mut regs as *mut _ as *mut libc::c_void);
            }
            if let Ok(bytes) = read_bytes(pid, addr, 48) {
                out.push(String::new());
                out.push("Bytes at breakpoint".into());
                out.extend(hexdump(&bytes, addr));
            }
        } else if timed_out {
            out.push("Result       timed out after 3s; process stopped and resumed".into());
        } else if libc::WIFEXITED(stopped) {
            out.push(format!("Result       process exited with code {}", libc::WEXITSTATUS(stopped)));
        } else {
            out.push(format!("Result       stopped by signal {}", libc::WSTOPSIG(stopped)));
        }
        libc::ptrace(libc::PTRACE_POKETEXT, pid as libc::pid_t, addr as *mut libc::c_void, word as *mut libc::c_void);
        libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, 0, 0);
        out.push(String::new());
        out.push("Detached; the original byte was restored.".into());
        Ok(out)
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn breakpoint(_pid: u32, _addr: u64) -> Result<Vec<String>, String> {
    Err("Software breakpoints currently handle x86_64 Linux only.".into())
}

/// Single-step up to 64 instructions and show each RIP with its decoded instruction.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn single_step(pid: u32, steps: usize) -> Result<Vec<String>, String> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};
    unsafe {
        if pid == std::process::id() {
            return Err("Refusing to ptrace-attach to the toolkit itself.".into());
        }
        let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
        if libc::ptrace(libc::PTRACE_ATTACH, pid as libc::pid_t, 0, 0) == -1 {
            let hint = if scope.trim() == "1" { " (ptrace_scope=1: attach to your own child or lower the scope)" } else { "" };
            return Err(format!("PTRACE_ATTACH {pid} failed: {}{hint}", std::io::Error::last_os_error()));
        }
        let mut status = 0;
        libc::waitpid(pid as libc::pid_t, &mut status, 0);
        let steps = steps.clamp(1, 64);
        let mut out = vec![format!("Single-step  pid {pid}, up to {steps} instructions"), format!("ptrace_scope {}", scope.trim())];
        let mut fmt = NasmFormatter::new();
        for i in 0..steps {
            let mut regs: libc::user_regs_struct = std::mem::zeroed();
            if libc::ptrace(libc::PTRACE_GETREGS, pid as libc::pid_t, 0, &mut regs as *mut _ as *mut libc::c_void) != 0 {
                out.push("GETREGS failed".into());
                break;
            }
            let mut decoded = String::new();
            if let Ok(bytes) = read_bytes(pid, regs.rip, 15) {
                if !bytes.is_empty() {
                    let mut dec = Decoder::with_ip(64, &bytes, regs.rip, DecoderOptions::NONE);
                    let instr = dec.decode();
                    if !instr.is_invalid() {
                        let mut text = String::new();
                        fmt.format(&instr, &mut text);
                        decoded = text;
                    }
                }
            }
            out.push(format!("  {i:>2}. rip {:#018x}  {:<42} rax {:#x} rdi {:#x} rsi {:#x}", regs.rip, decoded, regs.rax, regs.rdi, regs.rsi));
            if libc::ptrace(libc::PTRACE_SINGLESTEP, pid as libc::pid_t, 0, 0) == -1 {
                out.push("PTRACE_SINGLESTEP failed".into());
                break;
            }
            if libc::waitpid(pid as libc::pid_t, &mut status, 0) < 0 {
                out.push("waitpid failed".into());
                break;
            }
            if libc::WIFEXITED(status) {
                out.push(format!("  process exited with code {}", libc::WEXITSTATUS(status)));
                break;
            }
            if libc::WIFSIGNALED(status) {
                out.push(format!("  process terminated by signal {}", libc::WTERMSIG(status)));
                break;
            }
        }
        libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, 0, 0);
        out.push("Detached; the process was resumed.".into());
        Ok(out)
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn single_step(_pid: u32, _steps: usize) -> Result<Vec<String>, String> {
    Err("Single-step currently handles x86_64 Linux only.".into())
}

/// Per-thread register and RBP-chain backtrace. Attaches to each tid separately and detaches.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn threads(pid: u32) -> Result<Vec<String>, String> {
    unsafe {
        if pid == std::process::id() {
            return Err("Refusing to ptrace-attach to the toolkit itself.".into());
        }
        let task = format!("/proc/{pid}/task");
        if !Path::new(&task).exists() {
            return Err(format!("pid {pid} does not exist"));
        }
        let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
        let mut tids: Vec<u32> = fs::read_dir(&task).map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str().and_then(|x| x.parse().ok())).collect()).unwrap_or_default();
        tids.sort();
        let mut out = vec![format!("Threads      pid {pid} ({} threads)", tids.len()), format!("ptrace_scope {}", scope.trim())];
        for tid in tids.iter().take(64) {
            let comm = fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm")).unwrap_or_default().trim().to_string();
            if libc::ptrace(libc::PTRACE_ATTACH, *tid as libc::pid_t, 0, 0) == -1 {
                out.push(format!("  tid {tid:<7} {comm:<16} attach failed"));
                continue;
            }
            let (status, timed) = wait_stop(*tid as libc::pid_t, 1000).unwrap_or((0, true));
            if timed {
                libc::ptrace(libc::PTRACE_DETACH, *tid as libc::pid_t, 0, 0);
                out.push(format!("  tid {tid:<7} {comm:<16} attach timed out"));
                continue;
            }
            let mut regs: libc::user_regs_struct = std::mem::zeroed();
            let got = libc::WIFSTOPPED(status) && libc::ptrace(libc::PTRACE_GETREGS, *tid as libc::pid_t, 0, &mut regs as *mut _ as *mut libc::c_void) == 0;
            if got {
                out.push(format!("  tid {tid:<7} {comm:<16} RIP {:#018x}  RSP {:#018x}", regs.rip, regs.rsp));
                for (i, frame) in stack_frames(pid, regs.rbp).iter().take(8).enumerate() {
                    out.push(format!("    bt {i:<2}{frame}"));
                }
            } else {
                out.push(format!("  tid {tid:<7} {comm:<16} registers unavailable"));
            }
            libc::ptrace(libc::PTRACE_DETACH, *tid as libc::pid_t, 0, 0);
        }
        out.push(String::new());
        out.push("Detached from every thread; the process was resumed.".into());
        Ok(out)
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn threads(_pid: u32) -> Result<Vec<String>, String> {
    Err("Thread backtraces currently handle x86_64 Linux only.".into())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn stack_frames(pid: u32, mut rbp: u64) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..16 {
        if rbp < 0x1000 || rbp % 8 != 0 {
            break;
        }
        let Ok(b) = read_bytes(pid, rbp, 16) else { break };
        if b.len() < 16 {
            break;
        }
        let next = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let ret = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        if ret != 0 {
            out.push(format!("  #{i:<2} {ret:#018x}  {}", module_for(pid, ret)));
        }
        if next <= rbp || next - rbp > 0x100000 {
            break;
        }
        rbp = next;
    }
    out
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn module_for(pid: u32, addr: u64) -> String {
    let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else { return String::new() };
    for line in maps.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(range) = f.first() else { continue };
        let Some((a, b)) = range.split_once('-') else { continue };
        let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) else { continue };
        if addr >= a && addr < b {
            let path = f.get(5).copied().unwrap_or("");
            if path.is_empty() {
                return format!("[anon {:#x}]", addr - a);
            }
            let file_off = f.get(2).and_then(|x| u64::from_str_radix(x, 16).ok()).unwrap_or(0);
            let base = format!("{path}+{:#x}", addr - a);
            return match symbolize(path, addr, a, file_off) {
                Some(sym) => format!("{base}  {sym}"),
                None => base,
            };
        }
    }
    String::new()
}

/// Resolve an address inside a mapped ELF to the nearest symbol using the on-disk file.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn symbolize(path: &str, addr: u64, map_start: u64, map_off: u64) -> Option<String> {
    let data = fs::read(path).ok()?;
    if data.len() > (128 << 20) {
        return None;
    }
    let elf = goblin::elf::Elf::parse(&data).ok()?;
    let bias = if elf.header.e_type == goblin::elf::header::ET_DYN { map_start.saturating_sub(map_off) } else { 0 };
    let rel = addr.checked_sub(bias)?;
    let mut best: Option<(u64, String)> = None;
    for sym in elf.syms.iter() {
        if sym.st_value == 0 || sym.st_value > rel {
            continue;
        }
        if sym.st_size > 0 && rel >= sym.st_value + sym.st_size {
            continue;
        }
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() && best.as_ref().map_or(true, |(v, _)| sym.st_value > *v) {
                best = Some((sym.st_value, name.to_string()));
            }
        }
    }
    for sym in elf.dynsyms.iter() {
        if sym.st_value == 0 || sym.st_value > rel {
            continue;
        }
        if sym.st_size > 0 && rel >= sym.st_value + sym.st_size {
            continue;
        }
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() && best.as_ref().map_or(true, |(v, _)| sym.st_value > *v) {
                best = Some((sym.st_value, name.to_string()));
            }
        }
    }
    let sym = best.filter(|(v, _)| rel - *v <= 0x2000).map(|(v, name)| format!("{name}+{:#x}", rel - v));
    let has_debug = elf.section_headers.iter().any(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".debug_line"));
    let line = if has_debug { dwarf_line(path, rel) } else { None };
    match (sym, line) {
        (Some(sym), Some(line)) => Some(format!("{sym}  {line}")),
        (Some(sym), None) => Some(sym),
        (None, Some(line)) => Some(line),
        (None, None) => None,
    }
}

/// File:line from DWARF when the on-disk ELF carries debug line information.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
thread_local! {
    static DWARF_CACHE: RefCell<HashMap<String, Option<Rc<addr2line::Loader>>>> = RefCell::new(HashMap::new());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn dwarf_line(path: &str, rel: u64) -> Option<String> {
    let loader = DWARF_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if !cache.contains_key(path) {
            cache.insert(path.to_string(), addr2line::Loader::new(path).ok().map(Rc::new));
        }
        cache.get(path).and_then(|x| x.clone())
    })?;
    let mut frames = loader.find_frames(rel).ok()?;
    while let Some(frame) = frames.next().ok()? {
        if let Some(loc) = frame.location {
            let file = loc.file.unwrap_or("");
            if !file.is_empty() {
                let short = file.rsplit('/').next().unwrap_or(file);
                return Some(format!("{short}:{}", loc.line.unwrap_or(0)));
            }
        }
    }
    None
}

pub fn read_mem(pid: u32, addr: u64, len: usize) -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    {
        let len = len.min(4096);
        let bytes = read_bytes(pid, addr, len)?;
        Ok(hexdump(&bytes, addr))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, addr, len);
        Err("/proc/pid/mem is Linux only.".into())
    }
}

#[cfg(target_os = "linux")]
fn read_bytes(pid: u32, addr: u64, len: usize) -> Result<Vec<u8>, String> {
    let mut f = fs::File::open(format!("/proc/{pid}/mem")).map_err(|e| format!("/proc/{pid}/mem: {e}"))?;
    f.seek(SeekFrom::Start(addr)).map_err(|e| e.to_string())?;
    let mut b = vec![0u8; len];
    let n = f.read(&mut b).map_err(|e| e.to_string())?;
    b.truncate(n);
    Ok(b)
}

fn hexdump(bytes: &[u8], base: u64) -> Vec<String> {
    let mut out = Vec::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let hex: String = chunk.iter().map(|b| format!("{b:02x} ")).collect();
        let ascii: String = chunk.iter().map(|b| if b.is_ascii_graphic() { *b as char } else { '.' }).collect();
        out.push(format!("  {:016x}  {:<48} |{}|", base + (i * 16) as u64, hex, ascii));
    }
    out
}

#[cfg(target_os = "linux")]
fn status_field(pid: u32, key: &str) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    text.lines().find_map(|l| l.strip_prefix(&format!("{key}:"))).map(|v| v.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn pid_list_is_readable() {
        let rows = list();
        assert!(rows.len() > 1);
        assert!(rows[0].contains("pid"));
        assert!(rows.iter().any(|r| r.contains(&std::process::id().to_string())));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn self_inspection_works() {
        let lines = inspect(std::process::id()).expect("inspect self");
        assert!(lines.iter().any(|l| l.contains("PID")));
        assert!(lines.iter().any(|l| l.contains("Executable and writable mappings")));
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[ignore]
    fn attach_to_child() {
        use std::process::Command;
        let mut child = Command::new("sleep").arg("5").spawn().expect("spawn sleep");
        std::thread::sleep(std::time::Duration::from_millis(200));
        let out = attach(child.id()).expect("attach child");
        for line in &out {
            println!("{line}");
        }
        assert!(out.iter().any(|l| l.contains("RIP")));
        assert!(out.iter().any(|l| l.contains("Detached")));
        assert!(out.iter().any(|l| l.contains("Call stack")));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[ignore]
    fn thread_backtrace_child() {
        use std::process::Command;
        let mut child = Command::new("sleep").arg("5").spawn().expect("spawn sleep");
        std::thread::sleep(std::time::Duration::from_millis(200));
        let out = threads(child.id()).expect("threads");
        for line in &out {
            println!("{line}");
        }
        assert!(out.iter().any(|l| l.contains("Threads")));
        assert!(out.iter().any(|l| l.contains("tid")));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[ignore]
    fn breakpoint_and_step_child() {
        use std::process::Command;
        let mut child = Command::new("sleep").arg("5").spawn().expect("spawn sleep");
        std::thread::sleep(std::time::Duration::from_millis(200));
        let syscall = fs::read_to_string(format!("/proc/{}/syscall", child.id())).unwrap_or_default();
        let rip = syscall.split_whitespace().last().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok());
        if let Some(rip) = rip {
            let out = breakpoint(child.id(), rip).expect("breakpoint");
            assert!(out.iter().any(|l| l.contains("Hit") || l.contains("timed out") || l.contains("exited")), "{out:?}");
        }
        let out = single_step(child.id(), 3).expect("step");
        assert!(out.iter().any(|l| l.contains("rip")), "{out:?}");
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64", debug_assertions))]
    fn dwarf_line_for_self() {
        let exe = std::env::current_exe().expect("exe");
        let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let maps = fs::read_to_string("/proc/self/maps").expect("maps");
        let mut bias = None;
        for line in maps.lines() {
            if !line.ends_with(name) {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            let Some((a, _)) = f.first().and_then(|r| r.split_once('-')) else { continue };
            let Ok(a) = u64::from_str_radix(a, 16) else { continue };
            let off = f.get(2).and_then(|x| u64::from_str_radix(x, 16).ok()).unwrap_or(0);
            bias = Some(a.saturating_sub(off));
            break;
        }
        let bias = bias.expect("exe mapping");
        let addr = dwarf_line as usize as u64;
        let line = dwarf_line(exe.to_str().unwrap(), addr.saturating_sub(bias));
        assert!(line.as_deref().is_some_and(|l| l.contains("proc.rs")), "{line:?}");
    }

    #[test]
    fn hexdump_is_bounded() {
        let lines = hexdump(&[0x41; 32], 0x1000);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("1000"));
    }
}

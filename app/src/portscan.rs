//! Native TCP port scanner with banner grabbing: the connect-scan core of nmap (-sT -sV
//! light), rustscan, naabu and the many BlackArch scanners built on the same idea. A full
//! TCP connect per port (no raw sockets, so no root), run on a thread pool, then a short
//! read for the service banner, or an HTTP HEAD for web ports that wait for the client.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// nmap's most common TCP ports, used when no port list is given.
pub const TOP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 514, 587, 631, 636, 873, 993, 995,
    1025, 1080, 1433, 1521, 1723, 2049, 2082, 2083, 2181, 2375, 2376, 3000, 3128, 3268, 3306, 3389, 4443, 4444, 5000,
    5060, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9092,
    9200, 9300, 10000, 11211, 27017,
];
const MAX_PORTS: usize = 65_535;

struct Open {
    port: u16,
    service: &'static str,
    version: String,
    banner: String,
}

pub struct Scan {
    pub lines: Vec<String>,
}

fn service(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 465 | 587 => "smtp",
        53 => "dns",
        80 | 81 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888 | 9000 | 9090 => "http",
        88 => "kerberos",
        110 | 995 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 | 445 => "smb",
        143 | 993 => "imap",
        389 | 636 | 3268 => "ldap",
        443 | 4443 | 6443 | 8443 => "https",
        1433 => "mssql",
        1521 => "oracle",
        2049 => "nfs",
        2375 | 2376 => "docker",
        3128 => "squid-proxy",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5601 => "kibana",
        5672 => "amqp",
        5900 => "vnc",
        5985 | 5986 => "winrm",
        6379 => "redis",
        9092 => "kafka",
        9200 | 9300 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        _ => "",
    }
}

/// "1-1024,8080,8443" -> sorted, de-duplicated ports. Empty spec -> TOP_PORTS.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Ok(TOP_PORTS.to_vec());
    }
    let mut ports = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let num = |s: &str| s.trim().parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| format!("bad port {s:?}"));
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (num(a)?, num(b)?);
                if a > b {
                    return Err(format!("range {part} is backwards"));
                }
                ports.extend(a..=b);
            }
            None => ports.push(num(part)?),
        }
        if ports.len() > MAX_PORTS {
            return Err("too many ports".into());
        }
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Resolve a host, preferring IPv4 (see net.rs: IPv6 often resolves but does not route).
fn resolve(host: &str) -> Result<IpAddr, String> {
    let addrs: Vec<SocketAddr> = (host, 0).to_socket_addrs().map_err(|e| format!("cannot resolve {host}: {e}"))?.collect();
    addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).map(|a| a.ip()).ok_or_else(|| format!("{host} has no address"))
}

fn grab(stream: &mut TcpStream, port: u16) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let mut buf = [0u8; 512];
    let mut n = stream.read(&mut buf).unwrap_or(0);
    // web and other client-speaks-first services: nudge with an HTTP HEAD
    if n == 0 && !matches!(service(port), "https" | "smb" | "msrpc" | "rdp") {
        let _ = stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n");
        n = stream.read(&mut buf).unwrap_or(0);
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let first = text.lines().next().unwrap_or("").trim();
    // keep HTTP's Server header too, it names the software
    let server = text.lines().find_map(|l| l.strip_prefix("Server:").or_else(|| l.strip_prefix("server:"))).map(|s| format!("  [{}]", s.trim())).unwrap_or_default();
    format!("{}{server}", first.chars().filter(|c| !c.is_control()).take(100).collect::<String>())
}

/// Active probes for services that do not volunteer a version in their greeting.
fn active_probe(stream: &mut TcpStream, port: u16) -> String {
    let probe: Option<&[u8]> = match port {
        25 | 465 | 587 => Some(b"EHLO reverse-toolkit\r\n"),
        6379 => Some(b"PING\r\n"),
        11211 => Some(b"version\r\n"),
        143 | 993 => Some(b"a1 CAPABILITY\r\n"),
        _ => None,
    };
    let Some(p) = probe else { return String::new() };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(700)));
    let _ = stream.write_all(p);
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").trim().chars().take(140).collect()
}

fn version_of(port: u16, banner: &str, extra: &str) -> String {
    let all = format!("{banner} {extra}");
    let low = all.to_ascii_lowercase();
    if let Some(rest) = all.split("SSH-2.0-").nth(1) {
        let v: String = rest.chars().take(60).collect();
        return v.trim().replace('_', " ");
    }
    if let Some(server) = all.split(" [").nth(1).and_then(|s| s.split(']').next()) {
        if !server.is_empty() {
            return server.to_string();
        }
    }
    if let Some(pos) = all.find("Server:") {
        return all[pos + 7..].lines().next().unwrap_or("").trim().chars().take(80).collect();
    }
    if port == 6379 && low.contains("+pong") {
        return "Redis (PING ok)".into();
    }
    if port == 11211 {
        if let Some(pos) = low.find("version ") {
            return all[pos..].chars().take(80).collect();
        }
    }
    if all.contains("RFB ") {
        if let Some(pos) = all.find("RFB ") {
            return all[pos..].chars().take(20).collect();
        }
    }
    if all.contains("ESMTP") || all.contains("Postfix") || all.contains("Exim") || all.contains("Sendmail") {
        let words: Vec<&str> = all.split_whitespace().filter(|w| ["Postfix", "Exim", "Sendmail", "Exchange"].iter().any(|p| w.contains(p))).collect();
        if !words.is_empty() {
            return words.join(" ");
        }
    }
    if all.contains("vsFTPd") || all.contains("ProFTPD") || all.contains("Pure-FTPd") {
        let words: Vec<&str> = all.split_whitespace().filter(|w| ["vsFTPd", "ProFTPD", "Pure-FTPd"].iter().any(|p| w.contains(p))).collect();
        if !words.is_empty() {
            return words.join(" ").trim_matches(['(', ')']).to_string();
        }
    }
    if all.contains("MySQL") || all.contains("MariaDB") {
        if let Some(pos) = all.find(|c: char| c.is_ascii_digit()) {
            return all[pos..].chars().take(60).collect();
        }
    }
    String::new()
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Best-effort ICMP echo TTL. Raw ICMP needs root or CAP_NET_RAW; without it this returns None.
#[cfg(target_os = "linux")]
fn icmp_ttl(ip: IpAddr) -> Option<u8> {
    use std::mem::size_of;
    let IpAddr::V4(addr) = ip else { return None };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP);
        if fd < 0 {
            return None;
        }
        let tv = libc::timeval { tv_sec: 0, tv_usec: 600_000 };
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, size_of::<libc::timeval>() as libc::socklen_t);
        let mut pkt = [0u8; 16];
        pkt[0] = 8; // echo request
        pkt[4] = (std::process::id() & 0xff) as u8;
        pkt[7] = 1;
        pkt[8..12].copy_from_slice(b"rtbt");
        let sum = checksum(&pkt);
        pkt[2..4].copy_from_slice(&sum.to_be_bytes());
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(addr.octets()) },
            sin_zero: [0; 8],
        };
        let sent = libc::sendto(fd, pkt.as_ptr() as *const libc::c_void, pkt.len(), 0, &sa as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_in>() as libc::socklen_t);
        if sent < 0 {
            libc::close(fd);
            return None;
        }
        let mut buf = [0u8; 256];
        let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
        libc::close(fd);
        if n < 28 {
            return None;
        }
        let n = n as usize;
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if ihl + 8 > n || buf[ihl] != 0 {
            return None;
        }
        if buf[12..16] != addr.octets() {
            return None;
        }
        Some(buf[8])
    }
}

#[cfg(not(target_os = "linux"))]
fn icmp_ttl(_ip: IpAddr) -> Option<u8> {
    None
}

fn os_hints(ttl: Option<u8>, banners: &[String]) -> String {
    let mut hints: Vec<&str> = Vec::new();
    if let Some(ttl) = ttl {
        let initial = if ttl <= 64 { 64 } else if ttl <= 128 { 128 } else { 255 };
        hints.push(match initial {
            64 => "initial TTL 64 (Linux, macOS, BSD, Android)",
            128 => "initial TTL 128 (Windows)",
            _ => "initial TTL 255 (network device, Solaris, AIX)",
        });
    }
    let all = banners.join(" ").to_ascii_lowercase();
    for (needle, label) in [
        ("ubuntu", "Ubuntu Linux"),
        ("debian", "Debian Linux"),
        ("centos", "CentOS Linux"),
        ("red hat", "Red Hat Linux"),
        ("freebsd", "FreeBSD"),
        ("openbsd", "OpenBSD"),
        ("microsoft-iis", "Windows / IIS"),
        ("microsoft", "Windows"),
        ("win32", "Windows"),
        ("cisco", "network device"),
        ("routeros", "RouterOS"),
        ("synology", "Synology DSM"),
    ] {
        if all.contains(needle) && !hints.contains(&label) {
            hints.push(label);
        }
    }
    hints.join(" | ")
}

/// Connect-scan `ports` on `host`. Blocking; run it off the UI thread.
pub fn scan(host: &str, ports: &[u16], timeout: Duration, workers: usize) -> Result<Scan, String> {
    let ip = resolve(host)?;
    let started = Instant::now();
    let next = AtomicUsize::new(0);
    let found: Mutex<Vec<Open>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers.clamp(1, 512).min(ports.len().max(1)) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(&port) = ports.get(i) else { break };
                if let Ok(mut stream) = TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout) {
                    let banner = grab(&mut stream, port);
                    let extra = active_probe(&mut stream, port);
                    let version = version_of(port, &banner, &extra);
                    found.lock().unwrap().push(Open { port, service: service(port), version, banner });
                }
            });
        }
    });
    let mut open = found.into_inner().unwrap_or_default();
    open.sort_by_key(|o| o.port);
    let ttl = icmp_ttl(ip);
    let hints = os_hints(ttl, &open.iter().map(|o| o.banner.clone()).collect::<Vec<_>>());
    let mut lines = vec![format!("Scanned {host} ({ip}): {} ports in {:.1}s, {} open", ports.len(), started.elapsed().as_secs_f64(), open.len())];
    lines.push(match ttl {
        Some(t) => format!("OS hints     TTL {t}; {hints}"),
        None if hints.is_empty() => "OS hints     none (no raw ICMP reply and no identifying banner)".into(),
        None => format!("OS hints     {hints} (no raw ICMP reply; TTL needs root or CAP_NET_RAW)"),
    });
    lines.push(String::new());
    if open.is_empty() {
        lines.push("No open ports (closed or filtered).".into());
    } else {
        lines.push(format!("{:<8} {:<14} {:<26} banner", "PORT", "SERVICE", "VERSION"));
        for o in &open {
            lines.push(format!("{:<8} {:<14} {:<26} {}", format!("{}/tcp", o.port), o.service, o.version, o.banner));
        }
    }
    Ok(Scan { lines })
}

/// UI entry: "host [ports]". Validates the host the same way Recon does.
pub fn run(input: &str) -> Scan {
    let mut parts = input.split_whitespace();
    let host = parts.next().unwrap_or("");
    let spec: String = parts.collect::<Vec<_>>().join(",");
    let fail = |m: String| Scan { lines: vec![m] };
    if !crate::recon::is_valid_target(host) {
        return fail("Enter a host or IP, then optional ports, e.g.  example.com 1-1024,8080".into());
    }
    match parse_ports(&spec) {
        Ok(ports) => scan(host, &ports, Duration::from_millis(800), 256).unwrap_or_else(fail),
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_port_specs() {
        assert_eq!(parse_ports("22, 80-82,80").unwrap(), vec![22, 80, 81, 82]);
        assert_eq!(parse_ports("").unwrap(), TOP_PORTS.to_vec());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("90-80").is_err());
        assert!(parse_ports("http").is_err());
        assert_eq!(parse_ports("1-65535").unwrap().len(), 65_535);
    }

    #[test]
    fn checksum_and_os_hints() {
        assert_eq!(checksum(&[0x08, 0x00]), 0xf7ff);
        let ssh = vec!["SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13".to_string()];
        let h = os_hints(Some(57), &ssh);
        assert!(h.contains("Linux") && h.contains("Ubuntu"), "{h}");
        let iis = vec!["Microsoft-IIS/10.0".to_string()];
        let h = os_hints(Some(120), &iis);
        assert!(h.contains("Windows"), "{h}");
        assert!(os_hints(None, &[]).is_empty());
    }

    #[test]
    fn finds_open_ports_and_banners_on_localhost() {
        // a "service" that greets like SSH, and one that only answers HTTP
        let ssh = TcpListener::bind("127.0.0.1:0").unwrap();
        let web = TcpListener::bind("127.0.0.1:0").unwrap();
        let (p_ssh, p_web) = (ssh.local_addr().unwrap().port(), web.local_addr().unwrap().port());
        std::thread::spawn(move || {
            if let Ok((mut c, _)) = ssh.accept() {
                let _ = c.write_all(b"SSH-2.0-OpenSSH_9.6\r\n");
            }
        });
        std::thread::spawn(move || {
            if let Ok((mut c, _)) = web.accept() {
                let mut b = [0u8; 64];
                let _ = c.read(&mut b);
                let _ = c.write_all(b"HTTP/1.0 200 OK\r\nServer: nginx/1.25\r\n\r\n");
            }
        });
        // a port that was just freed is closed
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let r = scan("127.0.0.1", &[p_ssh, p_web, closed], Duration::from_millis(500), 8).unwrap();
        let text = r.lines.join("\n");
        let open = |p: u16| text.contains(&format!("{p}/tcp"));
        assert!(open(p_ssh) && open(p_web) && !open(closed), "{text}");
        assert!(text.contains("3 ports") && text.contains("2 open"), "{text}");
        assert!(text.contains("SSH-2.0-OpenSSH_9.6"), "{text}");
        assert!(text.contains("OpenSSH 9.6"), "{text}");
        assert!(text.contains("HTTP/1.0 200 OK  [nginx/1.25]"), "{text}");
        assert!(text.contains("nginx/1.25"), "{text}");
    }

    #[test]
    fn version_banners() {
        assert_eq!(version_of(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu", ""), "OpenSSH 9.6p1 Ubuntu");
        assert_eq!(version_of(80, "HTTP/1.0 200 OK  [nginx/1.25]", ""), "nginx/1.25");
        assert_eq!(version_of(6379, "", "+PONG"), "Redis (PING ok)");
        assert_eq!(version_of(25, "220 mail ESMTP Postfix", ""), "Postfix");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(run("").lines[0].starts_with("Enter a host"));
        assert!(run("bad;host 22").lines[0].starts_with("Enter a host"));
        assert_eq!(run("127.0.0.1 99999").lines[0], "bad port \"99999\"");
    }
}

#[cfg(test)]
mod manual {
    /// RT_SCAN="127.0.0.1 1-65535" cargo test -- --ignored scan_target --nocapture
    #[test]
    #[ignore]
    fn scan_target() {
        let Ok(t) = std::env::var("RT_SCAN") else { return };
        super::run(&t).lines.iter().for_each(|l| println!("{l}"));
    }
}

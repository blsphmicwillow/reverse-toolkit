//! Native pcap / pcapng reader: decode Ethernet/IPv4/IPv6/TCP/UDP, then the application layer
//! (DNS queries and answers, HTTP requests, TLS ClientHello SNI), and summarise packets,
//! conversations and the hosts/requests seen - the read side of Wireshark / tshark / Zeek,
//! no libpcap needed. Untrusted input: every read is bounds-checked.

pub struct Packet {
    pub no: usize,
    pub summary: String,
}

pub struct Capture {
    pub link: &'static str,
    pub packets: Vec<Packet>,
    pub convs: Vec<String>, // "a:pa -> b:pb  proto  N pkts  M bytes", most traffic first
    pub app: Vec<String>,   // deduplicated DNS / HTTP / TLS-SNI events, first-seen order
    pub alerts: Vec<String>, // Suricata-style payload matches
    pub http: Vec<String>,   // HTTP request/response detail and stream previews
    pub icmp: Vec<String>,   // ICMP / ICMPv6 and ARP events
    pub arp: Vec<String>,    // ARP observations and spoof alerts
    pub tls: Vec<String>,    // certificates extracted from ServerHello/Certificate records
    pub flows: Vec<String>,  // Zeek-style connection log: time, duration, packets, bytes each way
    pub total: usize,
}

pub fn is_pcap(data: &[u8]) -> bool {
    matches!(data.get(..4), Some([0xa1, 0xb2, 0xc3, 0xd4] | [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1]))
        || is_pcapng(data)
}

fn is_pcapng(data: &[u8]) -> bool {
    data.get(..4) == Some(&[0x0a, 0x0d, 0x0d, 0x0a])
}

fn be16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|x| u16::from_be_bytes([x[0], x[1]]))
}

/// DNS name at `o` (labels + compression pointers), loop- and bounds-safe.
fn dns_name(m: &[u8], mut o: usize) -> Option<(String, usize)> {
    let mut parts: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *m.get(o)? as usize;
        if len == 0 {
            return Some((parts.join("."), end.unwrap_or(o + 1)));
        }
        if len & 0xc0 == 0xc0 {
            end.get_or_insert(o + 2);
            o = ((len & 0x3f) << 8) | *m.get(o + 1)? as usize;
            continue;
        }
        parts.push(String::from_utf8_lossy(m.get(o + 1..o + 1 + len)?).into_owned());
        o += 1 + len;
    }
    None
}

fn qtype(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        n => format!("type{n}"),
    }
}

fn dns(m: &[u8]) -> Option<String> {
    let flags = be16(m, 2)?;
    let (qd, an) = (be16(m, 4)?, be16(m, 6)?);
    if qd == 0 {
        return None;
    }
    let (name, mut o) = dns_name(m, 12)?;
    let t = be16(m, o)?;
    o += 4;
    if flags & 0x8000 == 0 {
        return Some(format!("DNS   query  {name} {}", qtype(t)));
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(32) {
        let (_, after) = dns_name(m, o)?;
        let (rt, rdlen) = (be16(m, after)?, be16(m, after + 8)? as usize);
        let rd = m.get(after + 10..after + 10 + rdlen)?;
        match rt {
            1 if rdlen == 4 => answers.push(ipv4(rd)),
            28 if rdlen == 16 => answers.push(ipv6(rd)),
            5 => answers.push(dns_name(m, after + 10).map(|(n, _)| n).unwrap_or_default()),
            _ => {}
        }
        o = after + 10 + rdlen;
    }
    let rcode = flags & 0x000f;
    Some(match (rcode, answers.is_empty()) {
        (3, _) => format!("DNS   answer {name} -> NXDOMAIN"),
        (_, true) => format!("DNS   answer {name} {} (no address)", qtype(t)),
        _ => format!("DNS   answer {name} -> {}", answers.join(", ")),
    })
}

fn http(p: &[u8]) -> Option<String> {
    const METHODS: &[&str] = &["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "];
    let head = String::from_utf8_lossy(&p[..p.len().min(2048)]);
    if let Some(status) = head.strip_prefix("HTTP/1.") {
        return Some(format!("HTTP  response {}", status.lines().next()?.get(2..)?.trim()));
    }
    METHODS.iter().find(|m| head.starts_with(*m))?;
    let mut lines = head.lines();
    let req = lines.next()?;
    let mut parts = req.split(' ');
    let (method, path) = (parts.next()?, parts.next()?);
    let host = lines.find_map(|l| l.strip_prefix("Host:").or_else(|| l.strip_prefix("host:"))).map(str::trim).unwrap_or("");
    let ua = head.lines().find_map(|l| l.strip_prefix("User-Agent:")).map(|u| format!("  UA: {}", u.trim())).unwrap_or_default();
    Some(format!("HTTP  {method} http://{host}{path}{ua}"))
}

/// Server Name Indication from a TLS ClientHello.
fn tls_sni(p: &[u8]) -> Option<String> {
    if p.first() != Some(&0x16) || p.get(5) != Some(&0x01) {
        return None;
    }
    let mut o = 5 + 4 + 2 + 32; // record hdr, handshake hdr, version, random
    o += 1 + *p.get(o)? as usize; // session id
    o += 2 + be16(p, o)? as usize; // cipher suites
    o += 1 + *p.get(o)? as usize; // compression
    let ext_end = o + 2 + be16(p, o)? as usize;
    o += 2;
    while o + 4 <= ext_end.min(p.len()) {
        let (ty, len) = (be16(p, o)?, be16(p, o + 2)? as usize);
        if ty == 0 {
            // server_name list: u16 list len, u8 type, u16 name len, name
            let n = be16(p, o + 7)? as usize;
            return Some(format!("TLS   SNI {}", String::from_utf8_lossy(p.get(o + 9..o + 9 + n)?)));
        }
        o += 4 + len;
    }
    None
}

fn app_layer(proto: u8, sp: u16, dp: u16, payload: &[u8]) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    match proto {
        17 if sp == 53 || dp == 53 || sp == 5353 || dp == 5353 => dns(payload),
        6 if sp == 53 || dp == 53 => dns(payload.get(2..)?), // DNS over TCP has a length prefix
        6 => tls_sni(payload).or_else(|| http(payload)),
        _ => None,
    }
}

struct Inspect {
    alert: Option<String>,
    http: Option<String>,
    icmp: Option<String>,
    arp: Option<(String, String, String)>, // sender IP, sender MAC, target IP
    tcp: Option<(String, Vec<u8>)>,
    tls: Option<(String, Vec<u8>)>,
}

fn l3(link: u32, f: &[u8]) -> Option<(u16, &[u8])> {
    match link {
        LINK_ETHERNET if f.len() >= 14 => Some((u16::from_be_bytes([f[12], f[13]]), &f[14..])),
        LINK_LINUX_SLL if f.len() >= 16 => Some((u16::from_be_bytes([f[14], f[15]]), &f[16..])),
        LINK_RAW if !f.is_empty() => Some((if f[0] >> 4 == 6 { 0x86dd } else { 0x0800 }, f)),
        _ => None,
    }
}

fn inspect(link: u32, f: &[u8]) -> Inspect {
    let mut out = Inspect { alert: None, http: None, icmp: None, arp: None, tcp: None, tls: None };
    let Some((ethertype, ip)) = l3(link, f) else { return out };
    if ethertype == 0x0806 && ip.len() >= 28 {
        let op = u16::from_be_bytes([ip[6], ip[7]]);
        let sha = ip[8..14].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
        let spa = ipv4(&ip[14..18]);
        let tpa = ipv4(&ip[24..28]);
        out.icmp = Some(format!("ARP  {}  {spa} -> {tpa}  {}", if op == 1 { "request" } else { "reply" }, sha));
        out.arp = Some((spa, sha, tpa));
        return out;
    }
    let (proto, src, dst, l4) = match ethertype {
        0x0800 if ip.len() >= 20 => {
            let ihl = (ip[0] & 0x0f) as usize * 4;
            let total = (be16(ip, 2).unwrap_or(0) as usize).clamp(ihl.min(ip.len()), ip.len());
            (ip[9], ipv4(&ip[12..16]), ipv4(&ip[16..20]), ip.get(ihl..total).unwrap_or(&[]))
        }
        0x86dd if ip.len() >= 40 => (ip[6], ipv6(&ip[8..24]), ipv6(&ip[24..40]), ip.get(40..).unwrap_or(&[])),
        _ => return out,
    };
    match proto {
        1 | 58 if !l4.is_empty() => {
            let ty = l4[0];
            let code = l4.get(1).copied().unwrap_or(0);
            let name = match (proto, ty) {
                (1, 0) => "ICMP echo reply",
                (1, 8) => "ICMP echo request",
                (1, 3) => "ICMP unreachable",
                (58, 128) => "ICMPv6 echo request",
                (58, 129) => "ICMPv6 echo reply",
                _ => "ICMP",
            };
            out.icmp = Some(format!("{name}  {src} -> {dst}  type {ty} code {code}"));
        }
        6 if l4.len() >= 20 => {
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            let off = ((l4[12] >> 4) as usize * 4).max(20);
            let payload = l4.get(off..).unwrap_or(&[]);
            let key = if format!("{src}:{sp}") <= format!("{dst}:{dp}") {
                format!("{src}:{sp} <-> {dst}:{dp}")
            } else {
                format!("{dst}:{dp} <-> {src}:{sp}")
            };
            if !payload.is_empty() {
                out.tcp = Some((key, payload.to_vec()));
                if payload.first() == Some(&0x16) && payload.get(1) == Some(&0x03) {
                    out.tls = Some((format!("{src}:{sp}->{dst}:{dp}"), payload.to_vec()));
                }
                out.http = http_detail(payload);
                out.alert = ids(payload, &src, &dst, dp);
            }
        }
        17 if l4.len() >= 8 => {
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            if (sp == 67 || sp == 68 || dp == 67 || dp == 68) && l4.len() >= 240 {
                let op = l4[0];
                let hops = l4[3];
                let xid = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let mac = &l4[28..34];
                let mut host = String::new();
                let mut opt = 240usize;
                while opt < l4.len() {
                    let code = l4[opt];
                    if code == 255 {
                        break;
                    }
                    let len = *l4.get(opt + 1).unwrap_or(&0) as usize;
                    let data = l4.get(opt + 2..opt + 2 + len).unwrap_or(&[]);
                    if code == 12 {
                        host = String::from_utf8_lossy(data).into_owned();
                    }
                    opt += 2 + len;
                }
                out.icmp = Some(format!(
                    "DHCP  {}  xid {xid:#x}  hops {hops}  {}  host {host}",
                    if op == 1 { "request" } else { "reply" },
                    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
                ));
            }
        }
        _ => {}
    }
    out
}

fn http_detail(p: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&p[..p.len().min(4096)]);
    let first = text.lines().next()?;
    let is_req = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "].iter().any(|m| first.starts_with(m));
    let is_res = first.starts_with("HTTP/");
    if !is_req && !is_res {
        return None;
    }
    let head = text.split("\r\n\r\n").next().unwrap_or(&text);
    let host = head.lines().find_map(|l| l.strip_prefix("Host:")).unwrap_or("").trim();
    let ua = head.lines().find_map(|l| l.strip_prefix("User-Agent:")).unwrap_or("").trim();
    let ctype = head.lines().find_map(|l| l.strip_prefix("Content-Type:")).unwrap_or("").trim();
    let auth = head.lines().find_map(|l| l.strip_prefix("Authorization:")).map(|_| "<redacted>").unwrap_or("");
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    Some(format!(
        "HTTP  {}  host {host}  ua {}  type {ctype}  body {} B{}",
        first.chars().take(80).collect::<String>(),
        ua.chars().take(60).collect::<String>(),
        body.len(),
        if auth.is_empty() { String::new() } else { format!("  auth {auth}") }
    ))
}

fn ids(payload: &[u8], src: &str, dst: &str, dport: u16) -> Option<String> {
    let l = String::from_utf8_lossy(&payload[..payload.len().min(4096)]).to_ascii_lowercase();
    let rules: &[(&str, &str)] = &[
        ("sqlmap", "scanner user-agent"),
        ("nikto", "scanner user-agent"),
        ("nmap", "scanner user-agent"),
        ("masscan", "scanner user-agent"),
        ("union select", "SQL injection keyword"),
        ("../", "path traversal"),
        ("/etc/passwd", "local file read"),
        ("cmd.exe", "Windows shell"),
        ("powershell -enc", "encoded PowerShell"),
        ("wget http", "remote download"),
        ("curl http", "remote download"),
        ("base64 -d", "base64 payload"),
        ("eval(", "dynamic code"),
        ("<script>", "script injection"),
        ("%00", "null byte"),
        ("shell.php", "webshell path"),
        (".git/config", "Git config probe"),
    ];
    rules.iter().find(|(pat, _)| l.contains(pat)).map(|(pat, why)| format!("Suricata  {why} ({pat})  {src} -> {dst}:{dport}"))
}

fn tls_certificates(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 5 <= data.len() && out.len() < 20 {
        if data[p] != 0x16 || data[p + 1] != 0x03 {
            p += 1;
            continue;
        }
        let len = be16(data, p + 3).unwrap_or(0) as usize;
        let body = data.get(p + 5..p + 5 + len).unwrap_or(&[]);
        let mut q = 0usize;
        while q + 4 <= body.len() && out.len() < 20 {
            let ty = body[q];
            let hlen = ((body[q + 1] as usize) << 16) | ((body[q + 2] as usize) << 8) | body[q + 3] as usize;
            let msg = body.get(q + 4..q + 4 + hlen).unwrap_or(&[]);
            if ty == 0x0b && msg.len() >= 6 {
                let mut r = 3usize;
                while r + 3 <= msg.len() && out.len() < 20 {
                    let clen = ((msg[r] as usize) << 16) | ((msg[r + 1] as usize) << 8) | msg[r + 2] as usize;
                    if let Some(cert) = msg.get(r + 3..r + 3 + clen) {
                        if !cert.is_empty() {
                            out.push(cert.to_vec());
                        }
                    }
                    r += 3 + clen;
                }
            }
            q += 4 + hlen;
        }
        p += 5 + len;
    }
    out
}

fn tls_summary(der: &[u8]) -> String {
    match crate::tlsinspect::parse_cert(der) {
        Some(c) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x| x.as_secs() as i64).unwrap_or(0);
            let status = if now < c.not_before.0 { "not yet valid" } else if now > c.not_after.0 { "EXPIRED" } else { "valid" };
            let mut s = format!("TLS cert  {}", c.subject.trim());
            if c.subject != c.issuer {
                s.push_str(&format!("  issuer {}", c.issuer.trim()));
            } else {
                s.push_str("  self-signed");
            }
            s.push_str(&format!("  {}  {} bits  {}", c.not_after.1, c.key_bits, status));
            if !c.sans.is_empty() {
                s.push_str(&format!("  SAN {}", c.sans.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
            }
            s
        }
        None => format!("TLS cert  {} bytes (DER did not parse as X.509)", der.len()),
    }
}

struct Rdr<'a> {
    d: &'a [u8],
    be: bool,
}

impl Rdr<'_> {
    fn u32(&self, o: usize) -> u32 {
        let b = [self.d[o], self.d[o + 1], self.d[o + 2], self.d[o + 3]];
        if self.be { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
    }
}

fn ipv4(b: &[u8]) -> String {
    b.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(".")
}

fn ipv6(b: &[u8]) -> String {
    b.chunks(2).map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]]))).collect::<Vec<_>>().join(":")
}

const LINK_ETHERNET: u32 = 1;
const LINK_RAW: u32 = 101;
const LINK_LINUX_SLL: u32 = 113;

struct FlowMeta {
    src: String,
    dst: String,
    proto: String,
    forward: bool,
    bytes: usize,
    tcp_flags: u8,
}

struct Decoded {
    summary: String,
    key: Option<String>,
    app: Option<String>,
    flow: Option<FlowMeta>,
}

/// Decode one link-layer frame into a one-line summary, a conversation key and an app event.
fn decode(link: u32, f: &[u8]) -> Decoded {
    // unwrap link layer to the IP payload
    let (ethertype, ip) = match link {
        LINK_ETHERNET if f.len() >= 14 => (u16::from_be_bytes([f[12], f[13]]), &f[14..]),
        LINK_LINUX_SLL if f.len() >= 16 => (u16::from_be_bytes([f[14], f[15]]), &f[16..]),
        LINK_RAW if !f.is_empty() => (if f[0] >> 4 == 6 { 0x86dd } else { 0x0800 }, f),
        _ => return Decoded { summary: format!("{} bytes (unsupported link)", f.len()), key: None, app: None, flow: None },
    };
    match ethertype {
        0x0800 if ip.len() >= 20 => {
            let ihl = (ip[0] & 0x0f) as usize * 4;
            let proto = ip[9];
            let (src, dst) = (ipv4(&ip[12..16]), ipv4(&ip[16..20]));
            // trim Ethernet padding using the IP total length
            let total = (be16(ip, 2).unwrap_or(0) as usize).clamp(ihl.min(ip.len()), ip.len());
            l4(proto, src, dst, ip.get(ihl..total).unwrap_or(&[]), ip.len())
        }
        0x86dd if ip.len() >= 40 => {
            let proto = ip[6];
            let (src, dst) = (ipv6(&ip[8..24]), ipv6(&ip[24..40]));
            l4(proto, src, dst, ip.get(40..).unwrap_or(&[]), ip.len())
        }
        0x0806 => Decoded { summary: "ARP".to_string(), key: None, app: None, flow: None },
        t => Decoded { summary: format!("ethertype {t:#06x}, {} bytes", ip.len()), key: None, app: None, flow: None },
    }
}

fn l4(proto: u8, src: String, dst: String, l4: &[u8], iplen: usize) -> Decoded {
    let (name, sp, dp) = match proto {
        6 if l4.len() >= 4 => ("TCP", Some(u16::from_be_bytes([l4[0], l4[1]])), Some(u16::from_be_bytes([l4[2], l4[3]]))),
        17 if l4.len() >= 4 => ("UDP", Some(u16::from_be_bytes([l4[0], l4[1]])), Some(u16::from_be_bytes([l4[2], l4[3]]))),
        1 => ("ICMP", None, None),
        58 => ("ICMPv6", None, None),
        p => {
            let forward = src <= dst;
            let (lo, hi) = if forward { (src.clone(), dst.clone()) } else { (dst.clone(), src.clone()) };
            return Decoded {
                summary: format!("{src} -> {dst}  IP proto {p}  {iplen} B"),
                key: Some(format!("{lo} <-> {hi}  proto {p}")),
                app: None,
                flow: Some(FlowMeta { src, dst, proto: format!("IP {p}"), forward, bytes: iplen, tcp_flags: 0 }),
            };
        }
    };
    match (sp, dp) {
        (Some(sp), Some(dp)) => {
            let flags = if proto == 6 && l4.len() >= 14 { tcp_flags(l4[13]) } else { String::new() };
            // canonical conversation key (order endpoints so both directions merge)
            let a = format!("{src}:{sp}");
            let b = format!("{dst}:{dp}");
            let key = if a <= b { format!("{a} <-> {b}  {name}") } else { format!("{b} <-> {a}  {name}") };
            let payload = match proto {
                6 => l4.get(((l4.get(12).copied().unwrap_or(0) >> 4) as usize * 4).max(20)..).unwrap_or(&[]),
                _ => l4.get(8..).unwrap_or(&[]),
            };
            let app = app_layer(proto, sp, dp, payload);
            let tail = app.as_deref().map(|a| format!("  | {a}")).unwrap_or_default();
            Decoded {
                summary: format!("{src}:{sp} -> {dst}:{dp}  {name}{flags}  {iplen} B{tail}"),
                key: Some(key),
                app,
                flow: Some(FlowMeta {
                    src: format!("{src}:{sp}"),
                    dst: format!("{dst}:{dp}"),
                    proto: name.to_string(),
                    forward: a <= b,
                    bytes: iplen,
                    tcp_flags: if proto == 6 && l4.len() >= 14 { l4[13] } else { 0 },
                }),
            }
        }
        _ => {
            let forward = src <= dst;
            let (lo, hi) = if forward { (src.clone(), dst.clone()) } else { (dst.clone(), src.clone()) };
            Decoded {
                summary: format!("{src} -> {dst}  {name}  {iplen} B"),
                key: Some(format!("{lo} <-> {hi}  {name}")),
                app: None,
                flow: Some(FlowMeta { src, dst, proto: name.to_string(), forward, bytes: iplen, tcp_flags: 0 }),
            }
        }
    }
}

fn tcp_flags(b: u8) -> String {
    let mut s = String::from(" [");
    for (bit, name) in [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")] {
        if b & bit != 0 {
            s.push_str(name);
            s.push(' ');
        }
    }
    s.trim_end().to_string() + "]"
}

fn link_name(link: u32) -> &'static str {
    match link {
        LINK_ETHERNET => "Ethernet",
        LINK_RAW => "Raw IP",
        LINK_LINUX_SLL => "Linux cooked",
        _ => "other",
    }
}

/// (link type, frame, timestamp seconds) for every packet in a classic pcap.
fn classic_frames(data: &[u8]) -> (u32, Vec<(u32, &[u8], Option<f64>)>) {
    let be = matches!(data[..4], [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d]);
    let r = Rdr { d: data, be };
    let link = r.u32(20);
    let mut frames = Vec::new();
    let mut off = 24;
    while off + 16 <= data.len() {
        let start = off + 16;
        let Some(end) = start.checked_add(r.u32(off + 8) as usize).filter(|&e| e <= data.len()) else { break };
        let ts = Some(r.u32(off) as f64 + r.u32(off + 4) as f64 / 1_000_000.0);
        frames.push((link, &data[start..end], ts));
        off = end;
    }
    (link, frames)
}

/// (first link type, frame) for every packet in a pcapng: SHB sets byte order, IDBs set the
/// link type per interface, EPB/SPB carry packets.
fn pcapng_frames(data: &[u8]) -> (u32, Vec<(u32, &[u8], Option<f64>)>) {
    let mut frames = Vec::new();
    let mut links: Vec<u32> = Vec::new();
    let mut be = false;
    let mut off = 0;
    let rd = |be: bool, o: usize| data.get(o..o + 4).map(|b| if be { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) });
    while off + 12 <= data.len() {
        let ty = rd(be, off).unwrap_or(0);
        if ty == 0x0a0d_0d0a {
            be = data.get(off + 8..off + 12) == Some(&[0x1a, 0x2b, 0x3c, 0x4d]);
            links.clear(); // a new section restarts interface numbering
        }
        let Some(len) = rd(be, off + 4).map(|l| l as usize).filter(|&l| l >= 12 && off + l <= data.len()) else { break };
        let body = &data[off + 8..off + len - 4];
        match ty {
            1 if body.len() >= 2 => links.push(if be { u16::from_be_bytes([body[0], body[1]]) } else { u16::from_le_bytes([body[0], body[1]]) } as u32),
            6 if body.len() >= 20 => {
                let iface = rd(be, off + 8).unwrap_or(0) as usize;
                let cap = rd(be, off + 20).unwrap_or(0) as usize;
                if let Some(f) = body.get(20..20 + cap) {
                    let ts = match (rd(be, off + 12), rd(be, off + 16)) {
                        (Some(hi), Some(lo)) => Some((((hi as u64) << 32) | lo as u64) as f64 / 1_000_000.0),
                        _ => None,
                    };
                    frames.push((links.get(iface).copied().unwrap_or(LINK_ETHERNET), f, ts));
                }
            }
            3 if body.len() >= 4 => frames.push((links.first().copied().unwrap_or(LINK_ETHERNET), &body[4..], None)),
            _ => {}
        }
        off += len;
    }
    (links.first().copied().unwrap_or(LINK_ETHERNET), frames)
}

struct FlowAgg {
    first: Option<f64>,
    last: Option<f64>,
    pkts: usize,
    ab: usize,
    ba: usize,
    flags: u8,
    proto: String,
}

pub fn parse(data: &[u8], max_packets: usize) -> Result<Capture, String> {
    if data.len() < 24 || !is_pcap(data) {
        return Err("not a pcap or pcapng capture".into());
    }
    let (link, frames) = if is_pcapng(data) { pcapng_frames(data) } else { classic_frames(data) };
    let mut packets = Vec::new();
    use std::collections::{HashMap, HashSet};
    let mut convs: HashMap<String, (usize, usize)> = HashMap::new();
    let mut app = Vec::new();
    let mut seen_app: HashSet<String> = HashSet::new();
    let mut alerts = Vec::new();
    let mut seen_alert: HashSet<String> = HashSet::new();
    let mut http = Vec::new();
    let mut seen_http: HashSet<String> = HashSet::new();
    let mut icmp = Vec::new();
    let mut arp = Vec::new();
    let mut arp_map: HashMap<String, String> = HashMap::new();
    let mut streams: HashMap<String, Vec<u8>> = HashMap::new();
    let mut tls_streams: HashMap<String, Vec<u8>> = HashMap::new();
    let mut tls: Vec<String> = Vec::new();
    let mut seen_tls: HashSet<String> = HashSet::new();
    let mut flow_map: HashMap<String, FlowAgg> = HashMap::new();
    for (i, (lt, f, ts)) in frames.iter().enumerate() {
        let Decoded { summary, key, app: event, flow } = decode(*lt, f);
        if let (Some(k), Some(m)) = (&key, &flow) {
            let e = flow_map.entry(k.clone()).or_insert_with(|| FlowAgg { first: *ts, last: *ts, pkts: 0, ab: 0, ba: 0, flags: 0, proto: m.proto.clone() });
            if let Some(t) = ts {
                e.first = Some(e.first.map_or(*t, |v| v.min(*t)));
                e.last = Some(e.last.map_or(*t, |v| v.max(*t)));
            }
            e.pkts += 1;
            if m.forward {
                e.ab += m.bytes;
            } else {
                e.ba += m.bytes;
            }
            e.flags |= m.tcp_flags;
            e.proto = m.proto.clone();
        }
        if let Some(k) = key {
            let e = convs.entry(k).or_insert((0, 0));
            e.0 += 1;
            e.1 += f.len();
        }
        if let Some(ev) = event {
            if app.len() < 2000 && seen_app.insert(ev.clone()) {
                app.push(ev);
            }
        }
        let ins = inspect(*lt, f);
        if let Some(a) = ins.alert {
            if alerts.len() < 500 && seen_alert.insert(a.clone()) {
                alerts.push(a);
            }
        }
        if let Some(h) = ins.http {
            if http.len() < 400 && seen_http.insert(h.clone()) {
                http.push(h);
            }
        }
        if let Some(i) = ins.icmp {
            if icmp.len() < 300 {
                icmp.push(i);
            }
        }
        if let Some((ip, mac, target)) = ins.arp {
            if let Some(prev) = arp_map.get(&ip) {
                if prev != &mac && alerts.len() < 500 {
                    let a = format!("ARP spoof  {ip} was {prev}, now {mac}  -> {target}");
                    if seen_alert.insert(a.clone()) {
                        alerts.push(a);
                    }
                }
            }
            arp_map.insert(ip.clone(), mac.clone());
            if arp.len() < 300 {
                arp.push(format!("{ip}  {mac}  -> {target}"));
            }
        }
        if let Some((stream, payload)) = ins.tcp {
            let e = streams.entry(stream).or_default();
            e.extend_from_slice(&payload);
            if e.len() > (1 << 20) {
                e.truncate(1 << 20);
            }
        }
        if let Some((key, payload)) = ins.tls {
            let e = tls_streams.entry(key).or_default();
            e.extend_from_slice(&payload);
            if e.len() > (1 << 20) {
                e.truncate(1 << 20);
            }
        }
        if packets.len() < max_packets {
            packets.push(Packet { no: i + 1, summary });
        }
    }
    let mut http_streams = Vec::new();
    for (key, data) in streams.iter() {
        if data.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(&data[..data.len().min(2048)]);
        if text.starts_with("GET ") || text.starts_with("POST ") || text.starts_with("HTTP/") {
            http_streams.push(format!("STREAM  {key}  {} B  {}", data.len(), text.lines().next().unwrap_or("").chars().take(100).collect::<String>()));
        }
        if http_streams.len() >= 200 {
            break;
        }
    }
    http.extend(http_streams);
    for data in tls_streams.values() {
        for der in tls_certificates(data) {
            let line = tls_summary(&der);
            if tls.len() < 80 && seen_tls.insert(line.clone()) {
                tls.push(line);
            }
        }
    }
    let mut flow_vec: Vec<(String, FlowAgg)> = flow_map.into_iter().collect();
    flow_vec.sort_by(|a, b| (b.1.ab + b.1.ba).cmp(&(a.1.ab + a.1.ba)));
    let flows = flow_vec.into_iter().take(200).map(|(k, f)| {
        let dur = match (f.first, f.last) {
            (Some(a), Some(b)) => (b - a).max(0.0),
            _ => 0.0,
        };
        let start = f.first.unwrap_or(0.0);
        let mut state = String::new();
        for (bit, name) in [(0x02u8, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")] {
            if f.flags & bit != 0 {
                state.push_str(name);
                state.push(',');
            }
        }
        if state.ends_with(',') {
            state.pop();
        }
        format!("{start:>14.3}  {dur:>7.3}s  {k:<52} {:>5} pkts  {:>8} B -> {:>8} B  {}{}{}", f.pkts, f.ab, f.ba, f.proto, if state.is_empty() { "" } else { "  " }, state)
    }).collect();
    let mut convs: Vec<(String, (usize, usize))> = convs.into_iter().collect();
    convs.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
    let convs = convs.into_iter().take(200).map(|(k, (n, bytes))| format!("{k}   {n} pkts  {bytes} B")).collect();
    Ok(Capture { link: link_name(link), packets, convs, app, alerts, http, icmp, arp, tls, flows, total: frames.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    // minimal LE pcap: global header (Ethernet) + 1 TCP/IPv4 SYN packet
    fn sample() -> Vec<u8> {
        let mut d = vec![0xd4, 0xc3, 0xb2, 0xa1]; // magic LE
        d.extend([2, 0, 4, 0]); // version
        d.extend([0; 8]); // tz, sigfigs
        d.extend((65535u32).to_le_bytes()); // snaplen
        d.extend(1u32.to_le_bytes()); // link = Ethernet
        // packet record header
        let mut pkt = Vec::new();
        pkt.extend([0u8; 6]); // dst mac
        pkt.extend([0u8; 6]); // src mac
        pkt.extend([0x08, 0x00]); // ipv4
        let mut ip = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]; // ihl=5, proto=6(TCP)
        ip.extend([10, 0, 0, 1]); // src
        ip.extend([10, 0, 0, 2]); // dst
        let mut tcp = vec![0x1f, 0x90, 0x00, 0x50]; // sport 8080 dport 80
        tcp.extend([0u8; 8]); // seq, ack
        tcp.extend([0x50, 0x02]); // offset, flags=SYN
        tcp.extend([0u8; 6]);
        ip.extend(tcp);
        pkt.extend(&ip);
        d.extend(0u32.to_le_bytes()); // ts sec
        d.extend(0u32.to_le_bytes()); // ts usec
        d.extend((pkt.len() as u32).to_le_bytes()); // caplen
        d.extend((pkt.len() as u32).to_le_bytes()); // origlen
        d.extend(pkt);
        d
    }

    #[test]
    fn parses_tcp_syn() {
        let cap = parse(&sample(), 100).unwrap();
        assert_eq!(cap.total, 1);
        assert!(cap.packets[0].summary.contains("10.0.0.1:8080 -> 10.0.0.2:80"));
        assert!(cap.packets[0].summary.contains("TCP") && cap.packets[0].summary.contains("SYN"));
        assert_eq!(cap.flows.len(), 1);
        assert!(cap.flows[0].contains("SYN"), "{}", cap.flows[0]);
        assert!(cap.flows[0].contains("1 pkts"), "{}", cap.flows[0]);
        assert_eq!(cap.convs.len(), 1);
    }

    fn dns_query(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        q
    }

    #[test]
    fn decodes_dns_http_and_sni() {
        assert_eq!(dns(&dns_query("evil.example")).unwrap(), "DNS   query  evil.example A");
        // response: same question + one compressed A answer (pointer to offset 12)
        let mut r = dns_query("evil.example");
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
        assert_eq!(dns(&r).unwrap(), "DNS   answer evil.example -> 203.0.113.7");
        assert_eq!(
            http(b"GET /x.exe HTTP/1.1\r\nHost: dl.bad.test\r\nUser-Agent: Bot\r\n\r\n").unwrap(),
            "HTTP  GET http://dl.bad.test/x.exe  UA: Bot"
        );
        // minimal ClientHello with only an SNI extension
        let name = b"c2.bad.test";
        let mut ext = vec![0, 0];
        ext.extend(((name.len() + 5) as u16).to_be_bytes());
        ext.extend(((name.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend((name.len() as u16).to_be_bytes());
        ext.extend(name);
        let mut hello = vec![3, 3];
        hello.extend([0u8; 32]);
        hello.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        hello.extend((ext.len() as u16).to_be_bytes());
        hello.extend(ext);
        let mut rec = vec![0x16, 3, 1, 0, 0, 1, 0, 0, hello.len() as u8];
        rec.extend(hello);
        assert_eq!(tls_sni(&rec).unwrap(), "TLS   SNI c2.bad.test");
        // garbage never panics
        for junk in [&b""[..], b"\x16\x03\x01", b"\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0"] {
            let _ = (dns(junk), http(junk), tls_sni(junk));
        }
    }

    #[test]
    fn reads_pcapng() {
        let classic = sample();
        let frame = &classic[40..];
        let blk = |t: u32, mut body: Vec<u8>| {
            while body.len() % 4 != 0 {
                body.push(0);
            }
            let l = (12 + body.len()) as u32;
            let mut b = t.to_le_bytes().to_vec();
            b.extend(l.to_le_bytes());
            b.extend(body);
            b.extend(l.to_le_bytes());
            b
        };
        let mut shb = 0x1a2b3c4du32.to_le_bytes().to_vec();
        shb.extend([1, 0, 0, 0]);
        shb.extend((-1i64).to_le_bytes());
        let mut d = blk(0x0a0d0d0a, shb);
        d.extend(blk(1, vec![1, 0, 0, 0, 0xff, 0xff, 0, 0]));
        let mut epb = vec![0u8; 12];
        epb.extend((frame.len() as u32).to_le_bytes());
        epb.extend((frame.len() as u32).to_le_bytes());
        epb.extend(frame);
        d.extend(blk(6, epb));
        let cap = parse(&d, 10).unwrap();
        assert_eq!(cap.total, 1);
        assert!(cap.packets[0].summary.contains("10.0.0.1:8080 -> 10.0.0.2:80"), "{}", cap.packets[0].summary);
    }

    /// Manual check: RT_SAMPLE=/path/x.pcapng cargo test -- --ignored capture_on_sample --nocapture
    #[test]
    #[ignore]
    fn capture_on_sample() {
        let Ok(p) = std::env::var("RT_SAMPLE") else { return };
        let cap = parse(&std::fs::read(p).unwrap(), 50).unwrap();
        println!("{} - {} packets", cap.link, cap.total);
        cap.app.iter().for_each(|l| println!("APP {l}"));
        cap.packets.iter().for_each(|p| println!("{:>4} {}", p.no, p.summary));
    }

    #[test]
    fn http_detail_and_ids() {
        let h = http_detail(b"POST /login HTTP/1.1\r\nHost: example.test\r\nUser-Agent: probe\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\n\r\nuser=a").unwrap();
        assert!(h.contains("POST /login"));
        assert!(h.contains("host example.test"));
        assert!(ids(b"GET /../../etc/passwd HTTP/1.1", "10.0.0.1", "10.0.0.2", 80).is_some());
        assert!(ids(b"GET /index.html HTTP/1.1", "10.0.0.1", "10.0.0.2", 80).is_none());
    }

    #[test]
    fn arp_inspection() {
        let mut f = vec![0u8; 14];
        f[12..14].copy_from_slice(&[0x08, 0x06]);
        let mut arp = vec![0u8; 28];
        arp[6..8].copy_from_slice(&1u16.to_be_bytes()); // request
        arp[8..14].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        arp[14..18].copy_from_slice(&[10, 0, 0, 1]);
        arp[18..24].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
        arp[24..28].copy_from_slice(&[10, 0, 0, 2]);
        f.extend(arp);
        let i = inspect(LINK_ETHERNET, &f);
        assert!(i.arp.is_some());
        assert!(i.icmp.unwrap().contains("ARP"));
    }

    #[test]
    fn tcp_payload_inspection() {
        let payload = b"GET /index.html HTTP/1.1\r\nHost: example.test\r\nUser-Agent: sqlmap\r\n\r\n";
        let mut f = vec![0u8; 14];
        f[12..14].copy_from_slice(&[0x08, 0x00]);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0];
        ip.extend([10, 0, 0, 1]);
        ip.extend([10, 0, 0, 2]);
        let total = (20 + 20 + payload.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let mut tcp = vec![0x1f, 0x90, 0x00, 0x50];
        tcp.extend([0u8; 8]);
        tcp.extend([0x50, 0x18]);
        tcp.extend([0u8; 6]);
        ip.extend(tcp);
        ip.extend(payload);
        f.extend(ip);
        let i = inspect(LINK_ETHERNET, &f);
        assert!(i.tcp.is_some());
        assert!(i.http.unwrap().contains("example.test"));
        assert!(i.alert.unwrap().contains("scanner"));
    }

    #[test]
    fn tls_certificate_record() {
        let cert = [1u8, 2, 3, 4, 5];
        let mut msg = vec![0, 0, 0];
        msg.extend([0, 0, cert.len() as u8]);
        msg.extend(cert);
        let list_len = msg.len() - 3;
        msg[0] = (list_len >> 16) as u8;
        msg[1] = (list_len >> 8) as u8;
        msg[2] = list_len as u8;
        let mut hs = vec![0x0b];
        let hlen = msg.len();
        hs.extend([(hlen >> 16) as u8, (hlen >> 8) as u8, hlen as u8]);
        hs.extend(msg);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        let certs = tls_certificates(&rec);
        assert_eq!(certs, vec![cert.to_vec()]);
    }

    #[test]
    fn rejects_non_pcap() {
        assert!(parse(b"not a pcap at all......", 10).is_err());
        assert!(!is_pcap(b"\x7fELF"));
    }
}

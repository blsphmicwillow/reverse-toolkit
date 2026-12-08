//! Native pcap reader (classic libpcap format): decode Ethernet/IPv4/IPv6/TCP/UDP and summarise
//! packets and conversations - the read side of Wireshark / tshark / Zeek, no libpcap needed.

pub struct Packet {
    pub no: usize,
    pub summary: String,
}

pub struct Capture {
    pub link: &'static str,
    pub packets: Vec<Packet>,
    pub convs: Vec<String>, // "a:pa -> b:pb  proto  N pkts  M bytes", most traffic first
    pub total: usize,
}

pub fn is_pcap(data: &[u8]) -> bool {
    matches!(data.get(..4), Some([0xa1, 0xb2, 0xc3, 0xd4] | [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1]))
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

/// Decode one link-layer frame into a one-line summary and a conversation key.
fn decode(link: u32, f: &[u8]) -> (String, Option<String>) {
    // unwrap link layer to the IP payload
    let (ethertype, ip) = match link {
        LINK_ETHERNET if f.len() >= 14 => (u16::from_be_bytes([f[12], f[13]]), &f[14..]),
        LINK_LINUX_SLL if f.len() >= 16 => (u16::from_be_bytes([f[14], f[15]]), &f[16..]),
        LINK_RAW if !f.is_empty() => (if f[0] >> 4 == 6 { 0x86dd } else { 0x0800 }, f),
        _ => return (format!("{} bytes (unsupported link)", f.len()), None),
    };
    match ethertype {
        0x0800 if ip.len() >= 20 => {
            let ihl = (ip[0] & 0x0f) as usize * 4;
            let proto = ip[9];
            let (src, dst) = (ipv4(&ip[12..16]), ipv4(&ip[16..20]));
            l4(proto, src, dst, ip.get(ihl..).unwrap_or(&[]), ip.len())
        }
        0x86dd if ip.len() >= 40 => {
            let proto = ip[6];
            let (src, dst) = (ipv6(&ip[8..24]), ipv6(&ip[24..40]));
            l4(proto, src, dst, ip.get(40..).unwrap_or(&[]), ip.len())
        }
        0x0806 => ("ARP".to_string(), None),
        t => (format!("ethertype {t:#06x}, {} bytes", ip.len()), None),
    }
}

fn l4(proto: u8, src: String, dst: String, l4: &[u8], iplen: usize) -> (String, Option<String>) {
    let (name, sp, dp) = match proto {
        6 if l4.len() >= 4 => ("TCP", Some(u16::from_be_bytes([l4[0], l4[1]])), Some(u16::from_be_bytes([l4[2], l4[3]]))),
        17 if l4.len() >= 4 => ("UDP", Some(u16::from_be_bytes([l4[0], l4[1]])), Some(u16::from_be_bytes([l4[2], l4[3]]))),
        1 => ("ICMP", None, None),
        58 => ("ICMPv6", None, None),
        p => return (format!("{src} -> {dst}  IP proto {p}  {iplen} B"), Some(format!("{src} <-> {dst}  proto {p}"))),
    };
    match (sp, dp) {
        (Some(sp), Some(dp)) => {
            let flags = if proto == 6 && l4.len() >= 14 { tcp_flags(l4[13]) } else { String::new() };
            // canonical conversation key (order endpoints so both directions merge)
            let a = format!("{src}:{sp}");
            let b = format!("{dst}:{dp}");
            let key = if a <= b { format!("{a} <-> {b}  {name}") } else { format!("{b} <-> {a}  {name}") };
            (format!("{src}:{sp} -> {dst}:{dp}  {name}{flags}  {iplen} B"), Some(key))
        }
        _ => (format!("{src} -> {dst}  {name}  {iplen} B"), Some(format!("{src} <-> {dst}  {name}"))),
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

pub fn parse(data: &[u8], max_packets: usize) -> Result<Capture, String> {
    if data.len() < 24 || !is_pcap(data) {
        return Err("not a classic pcap file (pcapng is not supported)".into());
    }
    let be = matches!(data[..4], [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d]);
    let r = Rdr { d: data, be };
    let link = r.u32(20);
    let link_name = match link {
        LINK_ETHERNET => "Ethernet",
        LINK_RAW => "Raw IP",
        LINK_LINUX_SLL => "Linux cooked",
        _ => "other",
    };
    let mut off = 24;
    let mut packets = Vec::new();
    let mut total = 0;
    use std::collections::HashMap;
    let mut convs: HashMap<String, (usize, usize)> = HashMap::new();
    while off + 16 <= data.len() {
        let caplen = r.u32(off + 8) as usize;
        let start = off + 16;
        let end = start + caplen;
        if end > data.len() {
            break;
        }
        total += 1;
        let (summary, key) = decode(link, &data[start..end]);
        if let Some(k) = key {
            let e = convs.entry(k).or_insert((0, 0));
            e.0 += 1;
            e.1 += caplen;
        }
        if packets.len() < max_packets {
            packets.push(Packet { no: total, summary });
        }
        off = end;
    }
    let mut convs: Vec<(String, (usize, usize))> = convs.into_iter().collect();
    convs.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
    let convs = convs.into_iter().take(200).map(|(k, (n, bytes))| format!("{k}   {n} pkts  {bytes} B")).collect();
    Ok(Capture { link: link_name, packets, convs, total })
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
        assert_eq!(cap.convs.len(), 1);
    }

    #[test]
    fn rejects_non_pcap() {
        assert!(parse(b"not a pcap at all......", 10).is_err());
        assert!(!is_pcap(b"\x7fELF"));
    }
}

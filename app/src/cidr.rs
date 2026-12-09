//! Native CIDR / IP calculator (ipcalc / sipcalc style): from an IPv4 address and prefix
//! show the network, broadcast, netmask, wildcard, usable host range and count, and what
//! kind of address it is (private, loopback, link-local, ...). Pure Rust, offline.

fn parse_v4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v = 0u32;
    for p in parts {
        let o: u32 = p.parse().ok()?;
        if o > 255 {
            return None;
        }
        v = (v << 8) | o;
    }
    Some(v)
}

fn fmt_v4(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff)
}

fn kind(ip: u32) -> &'static str {
    let o = [ip >> 24, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff];
    match o {
        [10, ..] => "private (RFC 1918)",
        [172, b, ..] if (16..=31).contains(&b) => "private (RFC 1918)",
        [192, 168, ..] => "private (RFC 1918)",
        [127, ..] => "loopback",
        [169, 254, ..] => "link-local (APIPA)",
        [100, b, ..] if (64..=127).contains(&b) => "carrier-grade NAT (RFC 6598)",
        [b, ..] if b >= 224 && b <= 239 => "multicast",
        [b, ..] if b >= 240 => "reserved",
        [0, ..] => "this network",
        _ => "public",
    }
}

/// Parse "a.b.c.d/n" (or a bare address, treated as /32) into a report. Empty on bad input.
pub fn calc(input: &str) -> Vec<String> {
    let input = input.trim();
    if input.is_empty() {
        return Vec::new();
    }
    let (addr, pfx) = match input.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().ok().filter(|p| *p <= 32)),
        None => (input, Some(32)),
    };
    let (Some(ip), Some(n)) = (parse_v4(addr.trim()), pfx) else {
        return vec!["Not an IPv4 CIDR. Use a.b.c.d/n, e.g. 192.168.1.130/26 (n is 0-32).".into()];
    };
    let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    let network = ip & mask;
    let broadcast = network | !mask;
    let total = 1u64 << (32 - n);
    let (hostmin, hostmax, usable) = match n {
        32 => (network, network, 1u64),            // single host
        31 => (network, broadcast, 2u64),          // RFC 3021 point-to-point
        _ => (network + 1, broadcast - 1, total - 2),
    };
    vec![
        format!("Address  : {}", fmt_v4(ip)),
        format!("Netmask  : {} = /{n}", fmt_v4(mask)),
        format!("Wildcard : {}", fmt_v4(!mask)),
        format!("Network  : {}/{n}", fmt_v4(network)),
        format!("Broadcast: {}", fmt_v4(broadcast)),
        format!("HostMin  : {}", fmt_v4(hostmin)),
        format!("HostMax  : {}", fmt_v4(hostmax)),
        format!("Hosts    : {usable} usable ({total} total)"),
        format!("Type     : {}", kind(ip)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_ipcalc_example() {
        let r = calc("192.168.1.130/26");
        let get = |k: &str| r.iter().find(|l| l.starts_with(k)).cloned().unwrap_or_default();
        assert!(get("Netmask").contains("255.255.255.192"));
        assert!(get("Network").contains("192.168.1.128/26"));
        assert!(get("Broadcast").contains("192.168.1.191"));
        assert!(get("HostMin").contains("192.168.1.129"));
        assert!(get("HostMax").contains("192.168.1.190"));
        assert!(get("Hosts").contains("62 usable"));
        assert!(get("Type").contains("private"));
    }

    #[test]
    fn edge_prefixes_and_bad_input() {
        assert!(calc("8.8.8.8/32").iter().any(|l| l.contains("1 usable") && l.contains("Hosts")));
        assert!(calc("10.0.0.1/31").iter().any(|l| l.contains("2 usable")));
        assert!(calc("0.0.0.0/0").iter().any(|l| l.contains("Wildcard : 255.255.255.255")));
        assert!(calc("127.0.0.1").iter().any(|l| l.contains("loopback")));
        assert!(calc("999.1.1.1/24")[0].contains("Not an IPv4"));
        assert!(calc("").is_empty());
    }
}

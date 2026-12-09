//! Native UUID / ULID decoder: read a UUID (any version) or a ULID and show its version,
//! variant and - for the time-based kinds (UUID v1/v6/v7 and ULID) - the timestamp it
//! carries, as a readable UTC date. Pure Rust, offline. It decodes; it does not validate a
//! name-based or random UUID beyond its shape.

/// 100ns intervals between 1582-10-15 (UUID epoch) and 1970-01-01 (Unix epoch).
const GREGORIAN_OFFSET: u64 = 0x01B2_1DD2_1381_4000;

fn hex16(s: &str) -> Option<[u8; 16]> {
    let clean: String = s.trim().trim_start_matches("urn:uuid:").chars().filter(|c| *c != '-' && !c.is_whitespace()).collect();
    if clean.len() != 32 || !clean.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut b = [0u8; 16];
    for i in 0..16 {
        b[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(b)
}

fn u64_be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

/// Decode a Crockford base32 ULID (26 chars) into 16 bytes.
fn ulid_bytes(s: &str) -> Option<[u8; 16]> {
    let s = s.trim();
    if s.len() != 26 {
        return None;
    }
    const A: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut val = 0u128;
    for c in s.bytes() {
        let up = c.to_ascii_uppercase();
        // Crockford aliases: I/L -> 1, O -> 0.
        let up = match up {
            b'I' | b'L' => b'1',
            b'O' => b'0',
            _ => up,
        };
        let v = A.iter().position(|&a| a == up)? as u128;
        val = (val << 5) | v;
    }
    Some(val.to_be_bytes())
}

/// Describe a UUID or ULID string. Empty if it is neither.
pub fn decode(input: &str) -> Vec<String> {
    let input = input.trim();

    if let Some(b) = ulid_bytes(input) {
        let ms = u64_be(&b[..6]);
        return vec![
            "Type   : ULID".into(),
            format!("Bytes  : {}", hexstr(&b)),
            format!("Time   : {ms} ms  ({})", crate::jwt::date((ms / 1000) as i64)),
            format!("Random : {}", hexstr(&b[6..])),
        ];
    }

    let b = match hex16(input) {
        Some(b) => b,
        None => return Vec::new(),
    };

    let version = b[6] >> 4;
    let variant = match b[8] >> 4 {
        0..=7 => "NCS (legacy / Apollo)",
        0x8 | 0x9 | 0xA | 0xB => "RFC 4122/9562",
        0xC | 0xD => "Microsoft GUID",
        _ => "reserved",
    };
    let mut out = vec![
        format!("Type    : UUID"),
        format!("Canonical: {}", canonical(&b)),
        format!("Version : {version}  ({})", version_name(version)),
        format!("Variant : {variant}"),
    ];

    match version {
        1 => {
            let ticks = ((b[6] as u64 & 0x0F) << 56) | (b[7] as u64) << 48 | (b[4] as u64) << 40 | (b[5] as u64) << 32 | (b[0] as u64) << 24 | (b[1] as u64) << 16 | (b[2] as u64) << 8 | b[3] as u64;
            out.push(time_line(ticks));
            out.push(format!("Node    : {}  (MAC or random)", hexstr(&b[10..])));
        }
        6 => {
            let ticks = (u64_be(&b[0..4]) << 28) | (u64_be(&b[4..6]) << 12) | (b[6] as u64 & 0x0F) << 8 | b[7] as u64;
            out.push(time_line(ticks));
            out.push(format!("Node    : {}", hexstr(&b[10..])));
        }
        7 => {
            let ms = u64_be(&b[..6]);
            out.push(format!("Time    : {ms} ms  ({})", crate::jwt::date((ms / 1000) as i64)));
        }
        3 | 5 => out.push("Name-based (hash of a namespace + name); no timestamp.".into()),
        4 => out.push("Random; no timestamp.".into()),
        _ => {}
    }
    out
}

fn time_line(gregorian_ticks: u64) -> String {
    let unix_100ns = gregorian_ticks.wrapping_sub(GREGORIAN_OFFSET);
    let secs = (unix_100ns / 10_000_000) as i64;
    format!("Time    : {}  ({} 100ns ticks since 1582)", crate::jwt::date(secs), gregorian_ticks)
}

fn version_name(v: u8) -> &'static str {
    match v {
        1 => "time + node",
        2 => "DCE security",
        3 => "name-based, MD5",
        4 => "random",
        5 => "name-based, SHA-1",
        6 => "reordered time",
        7 => "Unix time + random",
        8 => "custom",
        _ => "unknown",
    }
}

fn hexstr(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn canonical(b: &[u8; 16]) -> String {
    let h = hexstr(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_v4_and_v1() {
        let v4 = decode("f47ac10b-58cc-4372-a567-0e02b2c3d479");
        assert!(v4.iter().any(|l| l.contains("Version : 4")));
        assert!(v4.iter().any(|l| l.contains("RFC 4122")));

        // A known v1 UUID (time 2011-11-01-ish). Just assert it parses and dates it.
        let v1 = decode("c232ab00-9414-11ec-b3c8-9e6bdeced846");
        assert!(v1.iter().any(|l| l.contains("Version : 1")));
        assert!(v1.iter().any(|l| l.starts_with("Time") && l.contains("2022-")), "{v1:?}");
    }

    #[test]
    fn decodes_v7_and_ulid() {
        // v7 with ms = 0x017F22E279B0 -> 1645557742000 ms = 2022-02-22.
        let v7 = decode("017f22e2-79b0-7cc3-98c4-dc0c0c07398f");
        assert!(v7.iter().any(|l| l.contains("Version : 7")));
        assert!(v7.iter().any(|l| l.contains("2022-02-22")), "{v7:?}");

        let u = decode("01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert!(u.iter().any(|l| l.starts_with("Type   : ULID")));
        assert!(u.iter().any(|l| l.contains("ms")));

        assert!(decode("hello").is_empty());
    }
}

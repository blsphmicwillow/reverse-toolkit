//! Native number/base converter (a RE calculator): read one integer in any base and show
//! it as hex, decimal, octal and binary, as little- and big-endian bytes, and as ASCII.
//! Pure Rust, 128-bit. Handy for turning a disassembly immediate into bytes and back.

/// Parse an integer: 0x/0X hex, 0o/0O octal, 0b/0B binary, a trailing h (DEADh) as hex,
/// otherwise decimal. Underscores and spaces inside the digits are ignored.
pub fn parse(s: &str) -> Option<u128> {
    let s = s.trim();
    let neg = s.starts_with('-');
    let body: String = s.trim_start_matches('-').chars().filter(|c| *c != '_' && *c != ' ').collect();
    let (radix, digits) = if let Some(r) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        (16, r.to_string())
    } else if let Some(r) = body.strip_prefix("0o").or_else(|| body.strip_prefix("0O")) {
        (8, r.to_string())
    } else if let Some(r) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        (2, r.to_string())
    } else if let Some(r) = body.strip_suffix('h').or_else(|| body.strip_suffix('H')) {
        (16, r.to_string())
    } else {
        (10, body.clone())
    };
    if digits.is_empty() {
        return None;
    }
    let v = u128::from_str_radix(&digits, radix).ok()?;
    if neg {
        // Two's complement in the smallest natural width.
        let w = width(v.max(1)).max(1);
        Some(v.wrapping_neg() & mask(w))
    } else {
        Some(v)
    }
}

/// Byte width (1/2/4/8/16) that holds `v`.
fn width(v: u128) -> usize {
    for w in [1usize, 2, 4, 8] {
        if v < 1u128 << (w * 8) {
            return w;
        }
    }
    16
}

fn mask(w: usize) -> u128 {
    if w >= 16 {
        u128::MAX
    } else {
        (1u128 << (w * 8)) - 1
    }
}

/// The full report for `v`.
pub fn convert(v: u128) -> Vec<String> {
    let w = width(v);
    let bytes = &v.to_le_bytes()[..w];
    let le: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let be: Vec<String> = bytes.iter().rev().map(|b| format!("{b:02x}")).collect();
    let ascii: String = bytes.iter().rev().map(|b| if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' }).collect();

    let mut out = vec![
        format!("hex  : 0x{v:x}"),
        format!("dec  : {v}"),
        format!("oct  : 0o{v:o}"),
        format!("bin  : 0b{v:b}"),
        String::new(),
        format!("width: {w} byte{}", if w == 1 { "" } else { "s" }),
        format!("LE   : {}", le.join(" ")),
        format!("BE   : {}", be.join(" ")),
        format!("ASCII: {ascii}  (big-endian bytes)"),
    ];
    // Signed interpretation when the top bit of the natural width is set.
    if v & (1u128 << (w * 8 - 1)) != 0 {
        let signed = (v | !mask(w)) as i128;
        out.push(format!("signed (i{}): {signed}", w * 8));
    }
    out
}

/// Parse then convert; a friendly message if it won't parse.
pub fn report(input: &str) -> Vec<String> {
    match parse(input) {
        Some(v) => convert(v),
        None => vec!["Could not parse a number. Use 0x.. hex, 0o.. octal, 0b.. binary, NN..h hex, or plain decimal.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_base() {
        assert_eq!(parse("255"), Some(255));
        assert_eq!(parse("0xff"), Some(255));
        assert_eq!(parse("0XFF"), Some(255));
        assert_eq!(parse("0b1111_1111"), Some(255));
        assert_eq!(parse("0o377"), Some(255));
        assert_eq!(parse("DEADh"), Some(0xdead));
        assert_eq!(parse("notanumber"), None);
    }

    #[test]
    fn converts_bytes_and_ascii() {
        let r = convert(0x41424344); // "ABCD" big-endian
        assert!(r.iter().any(|l| l == "LE   : 44 43 42 41"));
        assert!(r.iter().any(|l| l == "BE   : 41 42 43 44"));
        assert!(r.iter().any(|l| l.contains("ASCII: ABCD")));
        assert!(r.iter().any(|l| l == "width: 4 bytes"));
    }

    #[test]
    fn negative_is_twos_complement() {
        // -1 in one byte is 0xff.
        assert_eq!(parse("-1"), Some(0xff));
        assert!(convert(0xff).iter().any(|l| l.contains("signed (i8): -1")));
    }
}

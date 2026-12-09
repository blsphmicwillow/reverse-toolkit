//! Native CyberChef: text/byte transforms chained in the app. Each op takes bytes, returns bytes or an error.

use flate2::read::{GzDecoder, ZlibDecoder};
use std::io::Read;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Op {
    FromBase64,
    ToBase64,
    FromHex,
    ToHex,
    FromBase32,
    UrlDecode,
    Rot13,
    XorByte(u8),
    Reverse,
    GunzipInflate,
    ZlibInflate,
    RawInflate,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    UrlEncode,
    FromDecimal,
    FromBinary,
    HtmlEntityDecode,
    Unescape,
    DecodeUtf16Le,
}

impl Op {
    pub fn name(&self) -> String {
        match self {
            Op::FromBase64 => "From Base64".into(),
            Op::ToBase64 => "To Base64".into(),
            Op::FromHex => "From Hex".into(),
            Op::ToHex => "To Hex".into(),
            Op::FromBase32 => "From Base32".into(),
            Op::UrlDecode => "URL Decode".into(),
            Op::Rot13 => "ROT13".into(),
            Op::XorByte(k) => format!("XOR 0x{k:02x}"),
            Op::Reverse => "Reverse".into(),
            Op::GunzipInflate => "Gunzip".into(),
            Op::ZlibInflate => "Zlib Inflate".into(),
            Op::RawInflate => "Raw Inflate".into(),
            Op::Md5 => "MD5".into(),
            Op::Sha1 => "SHA-1".into(),
            Op::Sha256 => "SHA-256".into(),
            Op::Sha512 => "SHA-512".into(),
            Op::UrlEncode => "URL Encode".into(),
            Op::FromDecimal => "From Decimal".into(),
            Op::FromBinary => "From Binary".into(),
            Op::HtmlEntityDecode => "HTML Entity Decode".into(),
            Op::Unescape => "Unescape String".into(),
            Op::DecodeUtf16Le => "Decode UTF-16LE".into(),
        }
    }
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn b64_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut rev = [255u8; 256];
    for (i, &c) in B64.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    rev[b'-' as usize] = 62; // URL-safe alphabet
    rev[b'_' as usize] = 63;
    let mut bits = 0u32;
    let mut nbits = 0;
    let mut out = Vec::new();
    for &c in s.iter().filter(|&&c| !c.is_ascii_whitespace() && c != b'=') {
        let v = rev[c as usize];
        if v == 255 {
            return Err(format!("invalid base64 character {:?}", c as char));
        }
        bits = (bits << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    Ok(out)
}

fn b64_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i) & 0x3f) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

fn b32_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut rev = [255u8; 256];
    for (i, &c) in B32.iter().enumerate() {
        rev[c.to_ascii_uppercase() as usize] = i as u8;
    }
    let mut bits = 0u64;
    let mut nbits = 0;
    let mut out = Vec::new();
    for &c in s.iter().filter(|&&c| !c.is_ascii_whitespace() && c != b'=') {
        let v = rev[c.to_ascii_uppercase() as usize];
        if v == 255 {
            return Err(format!("invalid base32 character {:?}", c as char));
        }
        bits = (bits << 5) | v as u64;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    Ok(out)
}

fn from_hex(s: &[u8]) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s.iter().filter(|c| !c.is_ascii_whitespace() && **c != b':').copied().collect();
    if digits.len() % 2 != 0 {
        return Err("hex input has an odd number of digits".into());
    }
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).map_err(|e| e.to_string())?, 16).map_err(|_| "invalid hex digit".to_string()))
        .collect()
}

fn url_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' if i + 2 < s.len() => {
                out.push(u8::from_str_radix(std::str::from_utf8(&s[i + 1..i + 3]).unwrap_or(""), 16).map_err(|_| "bad percent-encoding")?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn url_encode(s: &[u8]) -> Vec<u8> {
    s.iter()
        .flat_map(|&c| if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) { vec![c] } else { format!("%{c:02X}").into_bytes() })
        .collect()
}

/// Numbers separated by anything that is not a digit ("104,105", "Chr(104) & Chr(105)", "104 105").
fn from_numbers(s: &[u8], radix: u32, allowed: &str) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(s).map_err(|_| "input is not text")?;
    let mut out = Vec::new();
    for tok in text.split(|c: char| !c.is_digit(radix)).filter(|t| !t.is_empty()) {
        out.push(u8::from_str_radix(tok, radix).map_err(|_| format!("{tok} is not a byte value"))?);
    }
    let junk = text.chars().any(|c| !(c.is_digit(radix) || allowed.contains(c) || c.is_whitespace()));
    if out.is_empty() || (radix == 2 && junk) {
        return Err("no numbers found".into());
    }
    Ok(out)
}

fn html_entity_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(s);
    let mut out = String::new();
    let mut rest = text.as_ref();
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest[..rest.len().min(12)].find(';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let ch = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Ok(out.into_bytes())
}

/// JavaScript / C / PowerShell style escapes: \xNN \uNNNN \u{N} %uNNNN \n \t \r \0 \\ \" \'
fn unescape(s: &[u8]) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(s);
    let c: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let hex = |from: usize, n: usize| -> Option<char> {
        let h: String = c.get(from..from + n)?.iter().collect();
        u32::from_str_radix(&h, 16).ok().and_then(char::from_u32)
    };
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        match (c[i], next) {
            ('\\', Some('x')) if hex(i + 2, 2).is_some() => {
                out.push(hex(i + 2, 2).unwrap());
                i += 4;
            }
            ('\\', Some('u')) if c.get(i + 2) == Some(&'{') => {
                let end = c[i..].iter().position(|&x| x == '}').map(|p| p + i);
                match end.and_then(|e| hex(i + 3, e - i - 3).map(|ch| (e, ch))) {
                    Some((e, ch)) => {
                        out.push(ch);
                        i = e + 1;
                    }
                    None => {
                        out.push('\\');
                        i += 1;
                    }
                }
            }
            ('\\', Some('u')) | ('%', Some('u')) if hex(i + 2, 4).is_some() => {
                out.push(hex(i + 2, 4).unwrap());
                i += 6;
            }
            ('\\', Some(e @ ('n' | 't' | 'r' | '0' | '\\' | '"' | '\''))) => {
                out.push(match e {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    '0' => '\0',
                    x => x,
                });
                i += 2;
            }
            (ch, _) => {
                out.push(ch);
                i += 1;
            }
        }
    }
    Ok(out.into_bytes())
}

/// PowerShell -EncodedCommand is Base64 of UTF-16LE text.
fn utf16le(s: &[u8]) -> Result<Vec<u8>, String> {
    if s.len() < 2 || s.len() % 2 != 0 {
        return Err("UTF-16LE needs an even number of bytes".into());
    }
    let units: Vec<u16> = s.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
    String::from_utf16(&units).map(String::into_bytes).map_err(|_| "not valid UTF-16LE".into())
}

fn inflate<R: Read>(mut r: R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).map(|_| out).map_err(|e| format!("inflate failed: {e}"))
}

fn digest<D: md5::Digest>(data: &[u8]) -> Vec<u8> {
    D::digest(data).iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect()
}

pub fn apply(op: Op, input: &[u8]) -> Result<Vec<u8>, String> {
    match op {
        Op::FromBase64 => b64_decode(input),
        Op::ToBase64 => Ok(b64_encode(input)),
        Op::FromHex => from_hex(input),
        Op::ToHex => Ok(input.iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect()),
        Op::FromBase32 => b32_decode(input),
        Op::UrlDecode => url_decode(input),
        Op::Rot13 => Ok(input
            .iter()
            .map(|&c| match c {
                b'A'..=b'Z' => (c - b'A' + 13) % 26 + b'A',
                b'a'..=b'z' => (c - b'a' + 13) % 26 + b'a',
                c => c,
            })
            .collect()),
        Op::XorByte(k) => Ok(input.iter().map(|b| b ^ k).collect()),
        Op::Reverse => Ok(input.iter().rev().copied().collect()),
        Op::GunzipInflate => inflate(GzDecoder::new(input)),
        Op::ZlibInflate => inflate(ZlibDecoder::new(input)),
        Op::RawInflate => inflate(flate2::read::DeflateDecoder::new(input)),
        Op::Md5 => Ok(digest::<md5::Md5>(input)),
        Op::Sha1 => Ok(digest::<sha1::Sha1>(input)),
        Op::Sha256 => Ok(digest::<sha2::Sha256>(input)),
        Op::Sha512 => Ok(digest::<sha2::Sha512>(input)),
        Op::UrlEncode => Ok(url_encode(input)),
        Op::FromDecimal => from_numbers(input, 10, ",;&()+ChrchrW$[]"),
        Op::FromBinary => from_numbers(input, 2, ","),
        Op::HtmlEntityDecode => html_entity_decode(input),
        Op::Unescape => unescape(input),
        Op::DecodeUtf16Le => utf16le(input),
    }
}

fn printable(b: &[u8]) -> f64 {
    let ok = b.iter().filter(|&&c| c == b'\n' || c == b'\r' || c == b'\t' || (0x20..0x7f).contains(&c)).count();
    ok as f64 / b.len().max(1) as f64
}

/// CyberChef "Magic": search chains of decoding ops (depth <= 3) and return the recipes whose
/// output reads as text, best first. Recipes that decode further rank above shorter ones.
pub fn magic(input: &[u8], top: usize) -> Vec<(Vec<Op>, String)> {
    const DECODERS: &[Op] = &[
        Op::FromBase64,
        Op::FromHex,
        Op::FromBase32,
        Op::UrlDecode,
        Op::FromDecimal,
        Op::FromBinary,
        Op::HtmlEntityDecode,
        Op::Unescape,
        Op::DecodeUtf16Le,
        Op::GunzipInflate,
        Op::ZlibInflate,
        Op::RawInflate,
    ];
    let input = &input[..input.len().min(64 * 1024)]; // shortcut: Magic only looks at the first 64 KiB
    let mut found: Vec<(Vec<Op>, Vec<u8>)> = Vec::new();
    let mut frontier: Vec<(Vec<Op>, Vec<u8>)> = vec![(Vec::new(), input.to_vec())];
    for _depth in 0..3 {
        let mut next = Vec::new();
        for (recipe, data) in &frontier {
            for &op in DECODERS {
                let Ok(out) = apply(op, data) else { continue };
                // useful decodes change the data and do not just blow it up (decimal of digits etc)
                if out.is_empty() || out == *data || out.len() > data.len() * 8 + 64 {
                    continue;
                }
                let mut r = recipe.clone();
                r.push(op);
                if printable(&out) >= 0.9 {
                    found.push((r.clone(), out.clone()));
                }
                next.push((r, out));
            }
        }
        next.truncate(400);
        frontier = next;
    }
    found.sort_by(|a, b| {
        let key = |x: &(Vec<Op>, Vec<u8>)| ((printable(&x.1) * 20.0).round() as i64, x.0.len());
        key(b).cmp(&key(a))
    });
    found.dedup_by(|a, b| a.1 == b.1);
    found.into_iter().take(top).map(|(r, out)| (r, String::from_utf8_lossy(&out[..out.len().min(120)]).replace(['\n', '\r'], " "))).collect()
}

/// Run a recipe of ops left to right, stopping at the first error.
pub fn run(ops: &[Op], input: &[u8]) -> Result<Vec<u8>, String> {
    ops.iter().try_fold(input.to_vec(), |acc, op| apply(*op, &acc).map_err(|e| format!("{}: {e}", op.name())))
}

/// XOR brute force: single-byte keys ranked by how many printable-ASCII bytes they yield.
pub fn xor_bruteforce(data: &[u8], top: usize) -> Vec<(u8, f64, String)> {
    let mut scored: Vec<(u8, f64, String)> = (0u16..=255)
        .map(|k| {
            let k = k as u8;
            let dec: Vec<u8> = data.iter().map(|b| b ^ k).collect();
            let printable = dec.iter().filter(|&&b| b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b)).count();
            let score = printable as f64 / dec.len().max(1) as f64;
            let preview: String = dec.iter().take(60).map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
            (k, score, preview)
        })
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1));
    scored.truncate(top);
    scored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_and_recipe() {
        let enc = apply(Op::ToBase64, b"hello world").unwrap();
        assert_eq!(enc, b"aGVsbG8gd29ybGQ=");
        assert_eq!(run(&[Op::FromBase64], &enc).unwrap(), b"hello world");
        // chained: hex -> xor
        let out = run(&[Op::FromHex, Op::XorByte(0x10)], b"7879").unwrap();
        assert_eq!(out, vec![0x68, 0x69]); // "hi"
    }

    #[test]
    fn hashes_and_rot13() {
        assert_eq!(apply(Op::Md5, b"").unwrap(), b"d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(apply(Op::Rot13, b"Uryyb").unwrap(), b"Hello");
        assert_eq!(apply(Op::FromBase32, b"NBSWY3DP").unwrap(), b"hello");
        assert_eq!(apply(Op::UrlDecode, b"a%20b+c").unwrap(), b"a b c");
    }

    #[test]
    fn gzip_roundtrip() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write;
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(b"compressed payload").unwrap();
        let gz = e.finish().unwrap();
        assert_eq!(apply(Op::GunzipInflate, &gz).unwrap(), b"compressed payload");
    }

    #[test]
    fn deobfuscation_ops() {
        assert_eq!(apply(Op::FromDecimal, b"Chr(104) & Chr(105)").unwrap(), b"hi");
        assert_eq!(apply(Op::FromDecimal, b"104,105").unwrap(), b"hi");
        assert!(apply(Op::FromDecimal, b"999").is_err());
        assert_eq!(apply(Op::FromBinary, b"01101000 01101001").unwrap(), b"hi");
        assert_eq!(apply(Op::HtmlEntityDecode, b"&lt;a&gt; &#104;&#x69; &bogus; & x").unwrap(), b"<a> hi &bogus; & x");
        assert_eq!(apply(Op::Unescape, br"\x68\u0069\n%u0021\u{1F600}\q").unwrap(), "hi\n!\u{1F600}\\q".as_bytes());
        assert_eq!(apply(Op::UrlEncode, b"a b/c").unwrap(), b"a%20b%2Fc");
        assert_eq!(apply(Op::FromBase64, b"-_8").unwrap(), apply(Op::FromBase64, b"+/8").unwrap());
        // PowerShell -EncodedCommand for "calc"
        assert_eq!(run(&[Op::FromBase64, Op::DecodeUtf16Le], b"YwBhAGwAYwA=").unwrap(), b"calc");
        assert_eq!(
            apply(Op::Sha512, b"").unwrap()[..16].to_vec(),
            b"cf83e1357eefb8bd".to_vec()
        );
    }

    #[test]
    fn magic_unwraps_layers() {
        // hex( base64( "powershell -nop" ) )
        let layer1 = apply(Op::ToBase64, b"powershell -nop").unwrap();
        let layer2 = apply(Op::ToHex, &layer1).unwrap();
        let best = &magic(&layer2, 5)[0];
        assert_eq!(best.0, vec![Op::FromHex, Op::FromBase64], "{:?}", magic(&layer2, 5));
        assert_eq!(best.1, "powershell -nop");
        // PowerShell encoded command
        let m = magic(b"YwBhAGwAYwA=", 5);
        assert!(m.iter().any(|(r, out)| r == &vec![Op::FromBase64, Op::DecodeUtf16Le] && out == "calc"), "{m:?}");
        assert!(magic(b"", 5).is_empty());
    }

    #[test]
    fn xor_brute_finds_key() {
        let plain = b"the quick brown fox jumps over the lazy dog";
        let enc: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let all = xor_bruteforce(&enc, 256);
        // the correct key must be a top (tied-best) scorer and reproduce the plaintext
        let (_, best, _) = all[0];
        let (_, score, prev) = all.iter().find(|(k, ..)| *k == 0x5a).unwrap();
        assert_eq!(*score, best);
        assert!(prev.starts_with("the quick brown"));
    }
}

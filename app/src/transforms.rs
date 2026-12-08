//! Native CyberChef: text/byte transforms chained in the app. Each op takes bytes, returns bytes or an error.

use flate2::read::{GzDecoder, ZlibDecoder};
use std::io::Read;

#[derive(Clone, Copy, PartialEq)]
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
    }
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

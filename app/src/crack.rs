//! Native hash cracker (Hashcat / John the Ripper style): dictionary + short incremental brute
//! for MD5, SHA-1, SHA-256, SHA-512 and NTLM. Pure Rust, runs off the UI thread.

use md4::Md4;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

#[derive(Clone, Copy, PartialEq)]
pub enum Algo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Ntlm,
}

impl Algo {
    pub fn name(&self) -> &'static str {
        match self {
            Algo::Md5 => "MD5",
            Algo::Sha1 => "SHA-1",
            Algo::Sha256 => "SHA-256",
            Algo::Sha512 => "SHA-512",
            Algo::Ntlm => "NTLM",
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hash(algo: Algo, word: &str) -> String {
    match algo {
        Algo::Md5 => hex(&Md5::digest(word.as_bytes())),
        Algo::Sha1 => hex(&Sha1::digest(word.as_bytes())),
        Algo::Sha256 => hex(&Sha256::digest(word.as_bytes())),
        Algo::Sha512 => hex(&Sha512::digest(word.as_bytes())),
        Algo::Ntlm => {
            let utf16: Vec<u8> = word.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
            hex(&Md4::digest(&utf16))
        }
    }
}

/// Built-in starter wordlist so the cracker works with no external files.
pub const COMMON: &[&str] = &[
    "password", "123456", "123456789", "12345678", "12345", "qwerty", "abc123", "password1",
    "admin", "letmein", "welcome", "monkey", "dragon", "111111", "iloveyou", "root", "toor",
    "pass", "test", "guest", "master", "hello", "login", "princess", "solo", "sunshine",
    "football", "charlie", "superman", "michael", "shadow", "ninja", "mustang", "access",
    "flag", "secret", "changeme", "default", "P@ssw0rd", "Password1", "qwerty123", "000000",
];

const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

pub struct Report {
    pub result: Option<String>,
    pub tried: usize,
    pub method: String,
}

/// Try the dictionary (built-in + optional extra lines), then incremental brute up to `brute_len`.
pub fn crack(target: &str, algo: Algo, extra_words: &[String], brute_len: usize) -> Report {
    let target = target.trim().to_lowercase();
    let mut tried = 0;

    for w in COMMON.iter().map(|s| s.to_string()).chain(extra_words.iter().cloned()) {
        tried += 1;
        if hash(algo, &w) == target {
            return Report { result: Some(w), tried, method: "dictionary".into() };
        }
    }

    // incremental brute force over CHARSET, lengths 1..=brute_len (keep brute_len small: 36^n grows fast)
    let mut buf = Vec::new();
    for len in 1..=brute_len {
        buf.clear();
        buf.resize(len, 0usize);
        loop {
            tried += 1;
            let word: String = buf.iter().map(|&i| CHARSET[i] as char).collect();
            if hash(algo, &word) == target {
                return Report { result: Some(word), tried, method: format!("brute (len {len})") };
            }
            // odometer increment
            let mut pos = len;
            loop {
                if pos == 0 {
                    break;
                }
                pos -= 1;
                buf[pos] += 1;
                if buf[pos] < CHARSET.len() {
                    break;
                }
                buf[pos] = 0;
                if pos == 0 {
                    // overflowed this length
                    pos = usize::MAX;
                    break;
                }
            }
            if pos == usize::MAX {
                break;
            }
        }
    }
    Report { result: None, tried, method: format!("exhausted dictionary + brute(<={brute_len})") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_digests() {
        assert_eq!(hash(Algo::Md5, "password"), "5f4dcc3b5aa765d61d8327deb882cf99");
        assert_eq!(hash(Algo::Sha1, "abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hash(Algo::Ntlm, "password"), "8846f7eaee8fb117ad06bdd830b7586c");
        assert!(hash(Algo::Sha512, "abc").starts_with("ddaf35a193617aba"));
    }

    #[test]
    fn cracks_dictionary_word() {
        let r = crack("5f4dcc3b5aa765d61d8327deb882cf99", Algo::Md5, &[], 0);
        assert_eq!(r.result.as_deref(), Some("password"));
        assert_eq!(r.method, "dictionary");
    }

    #[test]
    fn cracks_short_brute() {
        let target = hash(Algo::Md5, "z9");
        let r = crack(&target, Algo::Md5, &[], 2);
        assert_eq!(r.result.as_deref(), Some("z9"));
        assert!(r.method.starts_with("brute"));
    }

    #[test]
    fn reports_failure() {
        let r = crack(&"f".repeat(32), Algo::Md5, &[], 1);
        assert!(r.result.is_none());
    }
}

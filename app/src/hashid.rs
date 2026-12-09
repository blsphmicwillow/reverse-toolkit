//! Native hash identifier (hashid / hash-identifier / Name-That-Hash style): name the
//! likely algorithms behind a hash string from its length, character set and any `$id$`
//! prefix. Pure Rust, offline. It guesses a format; it does not confirm one. Types the
//! app's own cracker handles are flagged so you can send them straight there.

/// Algorithms the built-in cracker (crack.rs) can attack.
const CRACKABLE: &[&str] = &["MD5", "SHA-1", "SHA-256", "SHA-512", "NTLM"];

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Candidate algorithms for `hash`, best guess first. Empty if nothing matches.
pub fn identify(hash: &str) -> Vec<String> {
    let h = hash.trim();
    if h.is_empty() {
        return Vec::new();
    }

    // Prefixed (crypt / PHC) formats are unambiguous - match them first.
    let prefixed: &[(&str, &str)] = &[
        ("$2a$", "bcrypt"),
        ("$2b$", "bcrypt"),
        ("$2y$", "bcrypt"),
        ("$2x$", "bcrypt"),
        ("$argon2id$", "Argon2id"),
        ("$argon2i$", "Argon2i"),
        ("$argon2d$", "Argon2d"),
        ("$pbkdf2-sha256$", "PBKDF2-HMAC-SHA256"),
        ("$pbkdf2-sha512$", "PBKDF2-HMAC-SHA512"),
        ("$pbkdf2$", "PBKDF2"),
        ("$scrypt$", "scrypt"),
        ("$7$", "scrypt"),
        ("$1$", "md5crypt (Unix $1$)"),
        ("$5$", "sha256crypt (Unix $5$)"),
        ("$6$", "sha512crypt (Unix $6$)"),
        ("$y$", "yescrypt"),
        ("$apr1$", "Apache apr1 (md5)"),
        ("$sha1$", "Django SHA-1"),
        ("{SSHA}", "LDAP SSHA (salted SHA-1)"),
        ("{SHA}", "LDAP SHA-1"),
        ("{SMD5}", "LDAP salted MD5"),
        ("{MD5}", "LDAP MD5"),
        ("sha256$", "Django PBKDF2-SHA256"),
        ("sha1$", "Django SHA-1"),
        ("$P$", "phpass (WordPress/phpBB)"),
        ("$H$", "phpass (phpBB3)"),
        ("$krb5", "Kerberos"),
        ("$NT$", "NTLM"),
    ];
    for (pre, name) in prefixed {
        if h.starts_with(pre) {
            return vec![name.to_string()];
        }
    }

    // Hex digests: length narrows it down, but several share a length.
    let mut out: Vec<&str> = Vec::new();
    if is_hex(h) {
        match h.len() {
            8 => out.push("CRC-32 / Adler-32"),
            16 => out.extend(["MySQL 3.x (pre-4.1)", "half-MD5"]),
            32 => out.extend(["MD5", "NTLM", "MD4", "LM (half)", "MD5(Unix) raw"]),
            40 => out.extend(["SHA-1", "MySQL 4.1+ (sha1)", "RIPEMD-160", "Tiger-160"]),
            56 => out.push("SHA-224"),
            64 => out.extend(["SHA-256", "SHA3-256", "BLAKE2s", "Keccak-256"]),
            96 => out.push("SHA-384"),
            128 => out.extend(["SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool"]),
            _ => {}
        }
    }

    // MySQL 4.1+ prints `*` then 40 hex.
    if h.len() == 41 && h.starts_with('*') && is_hex(&h[1..]) {
        out.insert(0, "MySQL 4.1+ ('*' + SHA-1)");
    }

    out.iter().map(|s| s.to_string()).collect()
}

/// Human-readable report: the candidates plus which the app can crack.
pub fn report(hash: &str) -> Vec<String> {
    let cands = identify(hash);
    if cands.is_empty() {
        return vec!["No match. A hash is usually hex (8-128 chars) or starts with a $id$ prefix.".into(), "Paste just the hash, no username or salt label around it.".into()];
    }
    let mut out = vec![format!("{} candidate type(s), most likely first:", cands.len())];
    for (i, c) in cands.iter().enumerate() {
        out.push(format!("  {}. {c}", i + 1));
    }
    let crackable: Vec<&String> = cands.iter().filter(|c| CRACKABLE.iter().any(|k| c.split_whitespace().next() == Some(k) || c.as_str() == *k)).collect();
    out.push(String::new());
    if crackable.is_empty() {
        out.push("The built-in cracker handles MD5, SHA-1, SHA-256, SHA-512 and NTLM; none of these match, so use Kali's hashcat/john in the terminal.".into());
    } else {
        out.push(format!("The built-in cracker can attack: {}. Open Crack hash and paste it there.", crackable.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_lengths_and_prefixes() {
        assert_eq!(identify("5f4dcc3b5aa765d61d8327deb882cf99"), ["MD5", "NTLM", "MD4", "LM (half)", "MD5(Unix) raw"]);
        assert!(identify("da39a3ee5e6b4b0d3255bfef95601890afd80709")[0] == "SHA-1");
        assert!(identify("$2b$12$abcdefghijklmnopqrstuv")[0] == "bcrypt");
        assert!(identify("$6$salt$hashhashhash")[0].starts_with("sha512crypt"));
        assert!(identify("*23AE809DDACAF96AF0FD78ED04B6A265E05AA257")[0].starts_with("MySQL 4.1"));
        assert!(identify("hello world").is_empty());
    }

    #[test]
    fn report_flags_crackable() {
        assert!(report("5f4dcc3b5aa765d61d8327deb882cf99").iter().any(|l| l.contains("can attack") && l.contains("MD5")));
        assert!(report("$2b$12$abcdefghijklmnopqrstuv").iter().any(|l| l.contains("hashcat/john")));
        assert!(report("").is_empty() || report("zzz").iter().any(|l| l.contains("No match")));
    }
}

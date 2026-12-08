//! Native Gitleaks/TruffleHog-style secret scanner: find hardcoded keys and tokens in a file.
//! Hand-rolled matchers (no regex dep): a prefix plus a length/charset check on the following run.

pub struct Finding {
    pub kind: &'static str,
    pub offset: usize,
    pub snippet: String,
}

fn charset(b: u8, kind: Charset) -> bool {
    match kind {
        Charset::Base64Url => b.is_ascii_alphanumeric() || b == b'-' || b == b'_',
        Charset::Hex => b.is_ascii_hexdigit(),
        Charset::AlnumUpper => b.is_ascii_uppercase() || b.is_ascii_digit(),
        Charset::Alnum => b.is_ascii_alphanumeric(),
    }
}

#[derive(Clone, Copy)]
enum Charset {
    Base64Url,
    Hex,
    AlnumUpper,
    Alnum,
}

/// (label, prefix, exact run length after the prefix, charset of that run)
struct Rule {
    kind: &'static str,
    prefix: &'static [u8],
    len: usize,
    cs: Charset,
}

const RULES: &[Rule] = &[
    Rule { kind: "AWS access key id", prefix: b"AKIA", len: 16, cs: Charset::AlnumUpper },
    Rule { kind: "AWS access key id (temp)", prefix: b"ASIA", len: 16, cs: Charset::AlnumUpper },
    Rule { kind: "GitHub personal token", prefix: b"ghp_", len: 36, cs: Charset::Alnum },
    Rule { kind: "GitHub OAuth token", prefix: b"gho_", len: 36, cs: Charset::Alnum },
    Rule { kind: "GitHub app token", prefix: b"ghs_", len: 36, cs: Charset::Alnum },
    Rule { kind: "GitHub fine-grained token", prefix: b"github_pat_", len: 72, cs: Charset::Base64Url },
    Rule { kind: "Slack bot token", prefix: b"xoxb-", len: 24, cs: Charset::Base64Url },
    Rule { kind: "Slack user token", prefix: b"xoxp-", len: 24, cs: Charset::Base64Url },
    Rule { kind: "Stripe secret key", prefix: b"sk_live_", len: 24, cs: Charset::Alnum },
    Rule { kind: "Stripe test key", prefix: b"sk_test_", len: 24, cs: Charset::Alnum },
    Rule { kind: "Google API key", prefix: b"AIza", len: 35, cs: Charset::Base64Url },
    Rule { kind: "OpenAI API key", prefix: b"sk-", len: 40, cs: Charset::Alnum },
    Rule { kind: "Anthropic API key", prefix: b"sk-ant-", len: 40, cs: Charset::Base64Url },
    Rule { kind: "Twilio account SID", prefix: b"AC", len: 32, cs: Charset::Hex },
    Rule { kind: "SendGrid API key", prefix: b"SG.", len: 66, cs: Charset::Base64Url },
    Rule { kind: "npm token", prefix: b"npm_", len: 36, cs: Charset::Alnum },
    Rule { kind: "JWT", prefix: b"eyJ", len: 20, cs: Charset::Base64Url },
];

const KEY_BLOCKS: &[(&str, &[u8])] = &[
    ("RSA private key", b"-----BEGIN RSA PRIVATE KEY-----"),
    ("EC private key", b"-----BEGIN EC PRIVATE KEY-----"),
    ("OpenSSH private key", b"-----BEGIN OPENSSH PRIVATE KEY-----"),
    ("PGP private key", b"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
    ("Generic private key", b"-----BEGIN PRIVATE KEY-----"),
    ("Putty private key", b"PuTTY-User-Key-File"),
];

fn run_len(data: &[u8], start: usize, cs: Charset) -> usize {
    data[start..].iter().take_while(|&&b| charset(b, cs)).count()
}

fn snippet(data: &[u8], off: usize, len: usize) -> String {
    let end = (off + len).min(data.len());
    let s: String = data[off..end].iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
    // redact the middle so the UI doesn't fully leak the secret
    if s.len() > 14 {
        format!("{}...{}", &s[..10], &s[s.len() - 4..])
    } else {
        s
    }
}

pub fn scan(data: &[u8], max: usize) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut i = 0;
    'outer: while i < data.len() {
        for (kind, block) in KEY_BLOCKS {
            if data[i..].starts_with(block) {
                out.push(Finding { kind, offset: i, snippet: format!("{} ...", String::from_utf8_lossy(block)) });
                i += block.len();
                if out.len() >= max {
                    break 'outer;
                }
                continue 'outer;
            }
        }
        for r in RULES {
            if data[i..].starts_with(r.prefix) {
                let body = i + r.prefix.len();
                // require the token to be at least the declared length and bounded by a non-token byte
                if run_len(data, body, r.cs) >= r.len {
                    let total = r.prefix.len() + run_len(data, body, r.cs);
                    out.push(Finding { kind: r.kind, offset: i, snippet: snippet(data, i, total) });
                    i += total;
                    if out.len() >= max {
                        break 'outer;
                    }
                    continue 'outer;
                }
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_common_secrets() {
        let data = b"cfg: AKIAIOSFODNN7EXAMPLE token=ghp_0123456789abcdefghijklmnopqrstuvwxyz end -----BEGIN OPENSSH PRIVATE KEY-----xx";
        let f = scan(data, 50);
        assert!(f.iter().any(|x| x.kind == "AWS access key id"));
        assert!(f.iter().any(|x| x.kind == "GitHub personal token"));
        assert!(f.iter().any(|x| x.kind == "OpenSSH private key"));
    }

    #[test]
    fn no_false_positive_on_short_run() {
        // "AKIA" followed by too few chars must not match
        assert!(scan(b"AKIA123 hello", 10).is_empty());
    }

    #[test]
    fn snippet_is_redacted() {
        let data = b"AKIAIOSFODNN7EXAMPLE ";
        let f = scan(data, 1);
        assert!(f[0].snippet.contains("..."));
    }
}

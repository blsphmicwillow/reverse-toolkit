//! Native PEM / X.509 certificate decoder: paste a `-----BEGIN CERTIFICATE-----` block (or
//! raw base64 DER) and read its subject, issuer, validity, SANs, key and signature. Reuses
//! the same DER parser the live TLS scanner uses, so no new code or dependency; offline.

/// Standard base64 decode (ignores whitespace); PEM bodies are wrapped at 64 columns.
fn b64(s: &str) -> Option<Vec<u8>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rev = [255u8; 256];
    for (i, c) in T.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        let v = rev[c as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Pull the DER bytes out of a PEM block, or treat the whole input as base64 DER.
fn der(input: &str) -> Option<Vec<u8>> {
    let body = if let Some(start) = input.find("-----BEGIN") {
        let after = input[start..].find('\n')? + start + 1;
        let end = input[after..].find("-----END")? + after;
        &input[after..end]
    } else {
        input
    };
    b64(body)
}

/// Decode a certificate to readable lines. Empty if it is not a certificate.
pub fn decode(input: &str) -> Vec<String> {
    let input = input.trim();
    if input.is_empty() {
        return Vec::new();
    }
    let Some(d) = der(input) else {
        return vec!["Could not read base64. Paste a PEM certificate (-----BEGIN CERTIFICATE-----) or its base64 DER.".into()];
    };
    let Some(c) = crate::tlsinspect::parse_cert(&d) else {
        return vec!["Decoded the base64, but it is not an X.509 certificate (or is truncated).".into()];
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x| x.as_secs() as i64).unwrap_or(0);
    let status = if now < c.not_before.0 {
        "not valid yet"
    } else if now > c.not_after.0 {
        "EXPIRED"
    } else {
        "currently valid"
    };
    let mut out = vec![
        format!("Subject   : {}", c.subject),
        format!("Issuer    : {}", c.issuer),
        format!("Not before: {}", c.not_before.1),
        format!("Not after : {}  ({status})", c.not_after.1),
        format!("Key       : {} ({} bits)", c.key, c.key_bits),
        format!("Signature : {}", c.sig),
    ];
    if !c.sans.is_empty() {
        out.push(format!("SANs      : {}", c.sans.join(", ")));
    }
    if c.subject == c.issuer {
        out.push("Note      : subject == issuer (self-signed or a root CA).".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_pem_and_decodes() {
        // A real self-signed EC cert, CN=rt.test, SANs rt.test + example.test (openssl).
        let cert = "-----BEGIN CERTIFICATE-----\nMIIBeTCCASCgAwIBAgIUeCUds/R4fP0bTWEGTBAIDGS6IxgwCgYIKoZIzj0EAwIw\nEjEQMA4GA1UEAwwHcnQudGVzdDAeFw0yNjEyMDkyMDI1MDRaFw0zNjEyMDYyMDI1\nMDRaMBIxEDAOBgNVBAMMB3J0LnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC\nAASFnMpRNpiSz1+VtRdCbStZU5BcgH03FxRqUJlHKdMtfNNPzvggxDWTA/JCP3BT\nSOizVuhOUhglKR7pEvqKgLEno1QwUjAdBgNVHQ4EFgQUSbDCX+iwKFEyop7KbfGt\ni4PiIUswDwYDVR0TAQH/BAUwAwEB/zAgBgNVHREEGTAXggdydC50ZXN0ggxleGFt\ncGxlLnRlc3QwCgYIKoZIzj0EAwIDRwAwRAIgBN7qOu/N455M01FYF0HOrMxO17rg\nsBViJoQbnynHgVUCIGT7pCjPbu47EwG0Lc9xtVs7eeidPnyNj5+STY7uLmLU\n-----END CERTIFICATE-----";
        let out = decode(cert);
        assert!(out.iter().any(|l| l.contains("Subject") && l.contains("rt.test")), "{out:?}");
        assert!(out.iter().any(|l| l.contains("SANs") && l.contains("example.test")), "{out:?}");
        assert!(out.iter().any(|l| l.contains("self-signed")), "{out:?}");
        // Non-PEM, non-cert input is reported, not panicked on.
        assert!(decode("hello world").iter().any(|l| l.contains("base64") || l.contains("certificate")));
        assert!(decode("").is_empty());
    }

    #[test]
    fn base64_roundtrip() {
        assert_eq!(b64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(b64("aGVs\nbG8=").unwrap(), b"hello"); // wrapped
    }
}

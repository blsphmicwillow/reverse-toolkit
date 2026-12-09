//! Native JWT inspector (jwt.io / PyJWT style): split a JSON Web Token, decode its
//! header and payload, render the registered time claims as readable dates, and - when a
//! secret is given - verify an HS256/384/512 signature. Pure Rust: base64url and HMAC are
//! implemented here over the sha2 already in the tree, so no new dependency and nothing
//! leaves the machine. RS/ES/PS (public-key) algorithms are reported but not verified.

use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// base64url decode, with or without `=` padding (JWT omits it).
fn b64url(s: &str) -> Result<Vec<u8>, String> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut rev = [255u8; 256];
    for (i, c) in T.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = rev[c as usize];
        if v == 255 {
            return Err(format!("not valid base64url (bad character {:?})", c as char));
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// base64url encode without padding (for showing the signature we computed).
fn b64url_enc(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..chunk.len() + 1 {
            out.push(T[(n >> (18 - i * 6) & 0x3f) as usize] as char);
        }
    }
    out
}

/// HMAC (RFC 2104) over digest `D` with block size `B` bytes.
fn hmac<D: Digest, const B: usize>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = [0u8; B];
    if key.len() > B {
        let h = D::digest(key);
        k[..h.len()].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = D::new();
    inner.update(k.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(msg);
    let ih = inner.finalize();
    let mut outer = D::new();
    outer.update(k.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(ih);
    outer.finalize().to_vec()
}

fn pretty(bytes: &[u8]) -> String {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned()),
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// A Unix timestamp (seconds) as "YYYY-MM-DD HH:MM:SS UTC". Shared with other tools.
pub fn date(ts: i64) -> String {
    // Civil-from-days (Howard Hinnant's algorithm); no chrono dependency.
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// A Unix timestamp as "<n> (YYYY-MM-DD HH:MM:SS UTC)".
fn when(ts: i64) -> String {
    format!("{ts} ({})", date(ts))
}

/// Inspect a token. `secret`, if non-empty, verifies an HMAC signature.
/// `now` is the current Unix time (passed in so the result is testable).
pub fn inspect(token: &str, secret: &str, now: i64) -> Vec<String> {
    let token = token.trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return vec![format!("Not a JWT: expected 3 dot-separated parts, found {}.", parts.len()), "A JWT looks like header.payload.signature (each base64url).".into()];
    }
    let mut out = Vec::new();
    let header = match b64url(parts[0]) {
        Ok(b) => b,
        Err(e) => return vec![format!("Header is not base64url: {e}")],
    };
    let payload = match b64url(parts[1]) {
        Ok(b) => b,
        Err(e) => return vec![format!("Payload is not base64url: {e}")],
    };
    let alg = serde_json::from_slice::<Value>(&header).ok().and_then(|v| v["alg"].as_str().map(String::from)).unwrap_or_default();

    out.push("== Header ==".into());
    out.extend(pretty(&header).lines().map(String::from));
    out.push(String::new());
    out.push("== Payload ==".into());
    out.extend(pretty(&payload).lines().map(String::from));

    // Time claims in human form.
    if let Ok(claims) = serde_json::from_slice::<Value>(&payload) {
        let mut times = Vec::new();
        for (k, label) in [("iat", "issued"), ("nbf", "not before"), ("exp", "expires")] {
            if let Some(ts) = claims[k].as_i64() {
                times.push(format!("{k} ({label}): {}", when(ts)));
            }
        }
        if !times.is_empty() {
            out.push(String::new());
            out.push("== Times ==".into());
            out.extend(times);
            if let Some(exp) = claims["exp"].as_i64() {
                out.push(if now >= exp { format!("STATUS: EXPIRED ({} seconds ago)", now - exp) } else { format!("STATUS: valid for another {} seconds", exp - now) });
            }
        }
    }

    // Signature.
    out.push(String::new());
    out.push("== Signature ==".into());
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let computed = match alg.as_str() {
        "HS256" => Some(hmac::<Sha256, 64>(secret.as_bytes(), signing_input.as_bytes())),
        "HS384" => Some(hmac::<Sha384, 128>(secret.as_bytes(), signing_input.as_bytes())),
        "HS512" => Some(hmac::<Sha512, 128>(secret.as_bytes(), signing_input.as_bytes())),
        _ => None,
    };
    match computed {
        _ if alg == "none" || alg.is_empty() => out.push(format!("alg is {:?}: unsigned token, nothing to verify.", alg)),
        None => out.push(format!("alg is {alg}: a public-key signature. Decoded above; verifying it needs the public key (not done here).")),
        Some(_) if secret.is_empty() => out.push(format!("alg is {alg}. Enter the secret on the second line to verify the signature.")),
        Some(mac) => {
            if b64url_enc(&mac) == parts[2] {
                out.push(format!("alg is {alg}: signature VALID for this secret."));
            } else {
                out.push(format!("alg is {alg}: signature INVALID for this secret (wrong key or tampered token)."));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_and_verifies_hs256() {
        // From jwt.io: {"alg":"HS256","typ":"JWT"} / {"sub":"1234567890","name":"John Doe","iat":1516239022}, secret "your-256-bit-secret".
        let t = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let ok = inspect(t, "your-256-bit-secret", 1_600_000_000);
        assert!(ok.iter().any(|l| l.contains("VALID for this secret")), "{ok:?}");
        assert!(ok.iter().any(|l| l.contains("John Doe")));
        assert!(ok.iter().any(|l| l.contains("2018-01-18")), "iat rendered as a date: {ok:?}");

        let bad = inspect(t, "wrong", 1_600_000_000);
        assert!(bad.iter().any(|l| l.contains("INVALID")), "{bad:?}");
    }

    #[test]
    fn flags_shape_and_expiry() {
        assert!(inspect("not.a", "", 0)[0].contains("expected 3"));
        // exp in the past.
        let exp = inspect("eyJhbGciOiJub25lIn0.eyJleHAiOjEwMDB9.", "", 2000);
        assert!(exp.iter().any(|l| l.contains("EXPIRED")), "{exp:?}");
    }
}

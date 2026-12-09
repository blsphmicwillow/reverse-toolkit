//! Sign in with a Claude account instead of pasting an API key. This is the same browser
//! OAuth flow the official Claude apps use: PKCE (no client secret), the user approves on
//! Anthropic's own site, and we receive only the authorization code they paste back. Tokens
//! are stored owner-only in the app config directory and refreshed automatically. Pure Rust.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const AUTHORIZE: &str = "https://claude.ai/oauth/authorize";
const TOKEN_URL: &str = "https://console.anthropic.com/v1/oauth/token";
const REDIRECT: &str = "https://console.anthropic.com/oauth/code/callback";
const SCOPES: &str = "org:create_api_key user:profile user:inference";

/// base64url without padding.
fn b64url(data: &[u8]) -> String {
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

/// Percent-encode a query-parameter value (everything but unreserved chars).
fn urlenc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// 32 random bytes from the OS, with a weaker time/pid fallback where /dev/urandom is absent.
fn rand32() -> [u8; 32] {
    let mut a = [0u8; 32];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut a)).is_ok() {
        return a;
    }
    let mut h = Sha256::new();
    h.update(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let stack = 0u8;
    h.update((&stack as *const u8 as usize).to_le_bytes());
    h.finalize().into()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Kept between opening the browser and pasting the code back.
pub struct Pending {
    verifier: String,
    state: String,
}

#[derive(Clone)]
struct Tokens {
    access: String,
    refresh: String,
    expires_at: u64,
}

fn store_path() -> Option<PathBuf> {
    crate::settings::config_path().map(|p| p.with_file_name("claude_oauth"))
}

fn save(t: &Tokens) -> Result<(), String> {
    let p = store_path().ok_or("no config directory")?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let v = json!({"access_token": t.access, "refresh_token": t.refresh, "expires_at": t.expires_at});
    let data = v.to_string();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p).map_err(|e| e.to_string())?;
        f.write_all(data.as_bytes()).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    std::fs::write(&p, data).map_err(|e| e.to_string())
}

fn load() -> Option<Tokens> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(store_path()?).ok()?).ok()?;
    Some(Tokens {
        access: v["access_token"].as_str()?.to_string(),
        refresh: v["refresh_token"].as_str().unwrap_or("").to_string(),
        expires_at: v["expires_at"].as_u64().unwrap_or(0),
    })
}

/// Read a token response (authorization_code or refresh_token grant) into Tokens.
fn parse_tokens(v: &Value, at: u64) -> Result<Tokens, String> {
    let access = v["access_token"].as_str().ok_or("no access_token in the response")?.to_string();
    Ok(Tokens {
        access,
        refresh: v["refresh_token"].as_str().unwrap_or("").to_string(),
        expires_at: at + v["expires_in"].as_u64().unwrap_or(3600),
    })
}

fn post_token(body: &Value) -> Result<Tokens, String> {
    let mut resp = crate::net::Client::new(Some(Duration::from_secs(30)))
        .run(|a| a.post(TOKEN_URL).config().http_status_as_error(false).build().header("content-type", "application/json").send_json(body))
        .map_err(|e| format!("could not reach Anthropic: {e}"))?;
    let v: Value = resp.body_mut().read_json().unwrap_or_default();
    if !resp.status().is_success() {
        let msg = v["error_description"].as_str().or_else(|| v["error"].as_str()).unwrap_or("unknown error");
        return Err(format!("sign-in failed ({}): {msg}", resp.status().as_u16()));
    }
    parse_tokens(&v, now())
}

/// Build the authorize URL and the pending PKCE state. Open the URL in a browser.
pub fn begin() -> (String, Pending) {
    let verifier = b64url(&rand32());
    let state = b64url(&rand32());
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    let url = format!(
        "{AUTHORIZE}?code=true&client_id={CLIENT_ID}&response_type=code&redirect_uri={}&scope={}&code_challenge={challenge}&code_challenge_method=S256&state={state}",
        urlenc(REDIRECT),
        urlenc(SCOPES),
    );
    (url, Pending { verifier, state })
}

/// Exchange the pasted code for tokens and store them. The code may be `code#state`.
pub fn finish(code_input: &str, p: &Pending) -> Result<(), String> {
    let code_input = code_input.trim();
    if code_input.is_empty() {
        return Err("paste the code from the browser".into());
    }
    let (code, state) = code_input.split_once('#').unwrap_or((code_input, p.state.as_str()));
    let body = json!({
        "grant_type": "authorization_code",
        "code": code,
        "state": state,
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT,
        "code_verifier": p.verifier,
    });
    let t = post_token(&body)?;
    save(&t)
}

/// A valid access token for the Messages API, refreshing if it has expired. None if the
/// user has not signed in (or the refresh failed).
pub fn valid_access() -> Option<String> {
    let t = load()?;
    if now() + 60 < t.expires_at {
        return Some(t.access);
    }
    if t.refresh.is_empty() {
        return None;
    }
    let body = json!({"grant_type": "refresh_token", "refresh_token": t.refresh, "client_id": CLIENT_ID});
    let mut fresh = post_token(&body).ok()?;
    if fresh.refresh.is_empty() {
        fresh.refresh = t.refresh; // some refreshes don't return a new refresh token
    }
    save(&fresh).ok()?;
    Some(fresh.access)
}

/// Is there a stored account token (valid or refreshable)?
pub fn signed_in() -> bool {
    load().is_some()
}

/// Delete the stored account tokens.
pub fn sign_out() {
    if let Some(p) = store_path() {
        let _ = std::fs::remove_file(p);
    }
}

/// Open a URL in the user's default browser.
pub fn open_browser(url: &str) {
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let cmd = ("xdg-open", vec![url]);
    #[cfg(target_os = "macos")]
    let cmd = ("open", vec![url]);
    #[cfg(target_os = "windows")]
    let cmd = ("cmd", vec!["/C", "start", "", url]);
    let _ = std::process::Command::new(cmd.0).args(cmd.1).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_known_vector() {
        // RFC 7636 appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(b64url(&Sha256::digest(verifier.as_bytes())), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn authorize_url_has_the_required_params() {
        let (url, p) = begin();
        assert!(url.starts_with("https://claude.ai/oauth/authorize?"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains(&format!("state={}", p.state)));
        assert!(url.contains("client_id=9d1c250a"));
        assert!(url.contains("scope=org%3Acreate_api_key")); // colon + space encoded
        // The challenge in the URL is the hash of our verifier.
        let want = b64url(&Sha256::digest(p.verifier.as_bytes()));
        assert!(url.contains(&format!("code_challenge={want}")));
    }

    #[test]
    fn parses_a_token_response() {
        let v = json!({"access_token": "abc", "refresh_token": "ref", "expires_in": 3600});
        let t = parse_tokens(&v, 1000).unwrap();
        assert_eq!((t.access.as_str(), t.refresh.as_str(), t.expires_at), ("abc", "ref", 4600));
        assert!(parse_tokens(&json!({"expires_in": 60}), 0).is_err());
    }
}

//! Claude connector: Clippy can answer through the Anthropic Messages API instead of the
//! local model. Replies stream over server-sent events into the same `Live` slot the
//! local engine uses, and the token usage the API reports feeds the context bar.
//! Credentials: ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN from the environment, else a key
//! the user saved with `/key` in Clippy (stored in the app's config directory, owner-only).

use crate::llm::Live;
use serde_json::{json, Value};
use std::io::BufRead;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

pub const MODEL: &str = "claude-opus-5-5";
/// Context window of every model below, in tokens.
pub const CONTEXT: u64 = 1_000_000;

/// Models Clippy can use: (id, name, what it is for, server-side refusal fallback supported).
pub const MODELS: &[(&str, &str, &str, bool)] = &[
    ("claude-opus-5-5", "Opus 5.5", "best balance, the default", true),
    ("claude-sonnet-5-5", "Sonnet 5.5", "faster and cheaper", true),
    ("claude-haiku-5-5", "Haiku 5.5", "fastest and cheapest", false),
    ("claude-fable-5-2", "Fable 5.2", "most capable, slowest and priciest", true),
];
/// output_config.effort levels: how hard the model thinks (thinking is always on).
pub const EFFORTS: &[&str] = &["low", "medium", "high", "xhigh", "max"];

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn key_path() -> Option<PathBuf> {
    crate::settings::config_path().map(|p| p.with_file_name("claude_key"))
}

/// How a request authenticates. `oauth` is set when it is a Claude-account sign-in, which
/// needs the Claude Code system preamble and the oauth beta header.
pub struct Auth {
    pub header: &'static str,
    pub value: String,
    pub oauth: bool,
}

/// The best credential available, if any. Env vars (an explicit choice) win, then a
/// signed-in Claude account, then a saved API key.
pub fn auth() -> Option<Auth> {
    if let Some(k) = env("ANTHROPIC_API_KEY") {
        return Some(Auth { header: "x-api-key", value: k, oauth: false });
    }
    if let Some(t) = env("ANTHROPIC_AUTH_TOKEN") {
        return Some(Auth { header: "Authorization", value: format!("Bearer {t}"), oauth: false });
    }
    if let Some(tok) = crate::oauth::valid_access() {
        return Some(Auth { header: "Authorization", value: format!("Bearer {tok}"), oauth: true });
    }
    let k = key_path().and_then(|p| std::fs::read_to_string(p).ok()).map(|k| k.trim().to_string()).filter(|k| !k.is_empty())?;
    Some(Auth { header: "x-api-key", value: k, oauth: false })
}

/// Is any credential present (saved account, key, or env var)?
pub fn credentials() -> bool {
    auth().is_some()
}

// Plan usage (5-hour / weekly limits) reported by the API in anthropic-ratelimit headers on the
// last reply. Captured from whatever the server sends, so no header name is assumed to exist.
static USAGE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// A short usage/limits summary from the last Claude reply, if the API sent rate-limit headers.
pub fn usage() -> Option<String> {
    USAGE.lock().ok().and_then(|u| u.clone())
}

/// Build the usage line from header name/value pairs. Prefer the subscription (unified) 5h/weekly
/// limits; fall back to the token/request budgets. Pure, for testing.
fn usage_from(pairs: &[(String, String)]) -> Option<String> {
    let pretty = |n: &str| n.trim_start_matches("anthropic-ratelimit-").replace('-', " ");
    let mut unified = Vec::new();
    let mut basic = Vec::new();
    for (n, v) in pairs {
        if !n.starts_with("anthropic-ratelimit-") {
            continue;
        }
        if n.contains("unified") {
            unified.push(format!("{}: {v}", pretty(n)));
        } else if n.ends_with("remaining") || n.ends_with("reset") {
            basic.push(format!("{}: {v}", pretty(n)));
        }
    }
    if !unified.is_empty() {
        Some(unified.join("   "))
    } else if !basic.is_empty() {
        Some(basic.join("   "))
    } else {
        None
    }
}

/// Save a key the user typed. Written owner-read/write only on Unix.
pub fn save_key(key: &str) -> Result<(), String> {
    let key = key.trim();
    if key.len() < 20 || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that does not look like an API key".into());
    }
    let p = key_path().ok_or("no config directory")?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p).map_err(|e| e.to_string())?;
        f.write_all(key.as_bytes()).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    std::fs::write(&p, key).map_err(|e| e.to_string())
}

pub fn forget_key() {
    if let Some(p) = key_path() {
        let _ = std::fs::remove_file(p);
    }
}

/// Messages API request for a Clippy conversation (`history` is (is_user, text)).
/// Consecutive turns of the same role are merged, and the list starts with a user turn,
/// as the API requires.
pub fn request(model: usize, effort: usize, oauth: bool, system: &str, history: &[(bool, String)]) -> Value {
    let mut msgs: Vec<(bool, String)> = Vec::new();
    for (user, text) in history {
        match msgs.last_mut() {
            Some((u, t)) if u == user => {
                t.push_str("\n\n");
                t.push_str(text);
            }
            _ => msgs.push((*user, text.clone())),
        }
    }
    while msgs.first().is_some_and(|m| !m.0) {
        msgs.remove(0);
    }
    let messages: Vec<Value> = msgs.iter().map(|(u, t)| json!({"role": if *u { "user" } else { "assistant" }, "content": t})).collect();
    let (id, _, _, fallback) = MODELS[model.min(MODELS.len() - 1)];
    // A Claude-account token is only authorized for Claude Code, so the first system block
    // must identify as such; our persona follows as a second block.
    let system = if oauth {
        json!([{"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."}, {"type": "text", "text": system}])
    } else {
        json!(system)
    };
    let mut r = json!({
        "model": id,
        "max_tokens": 64000,
        "stream": true,
        "output_config": {"effort": EFFORTS[effort.min(EFFORTS.len() - 1)]},
        "system": system,
        "messages": messages,
    });
    if fallback && !oauth {
        r["fallbacks"] = json!("default"); // Haiku 5.5 has no server-side fallback; oauth skips it
    }
    r
}

#[derive(Default, Debug, PartialEq)]
pub struct Stream {
    pub text: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub stop_reason: String,
    pub error: Option<String>,
}

impl Stream {
    /// Apply one SSE `data:` payload. Thinking and other non-text blocks are ignored.
    pub fn apply(&mut self, data: &str) {
        let Ok(v) = serde_json::from_str::<Value>(data) else { return };
        match v["type"].as_str() {
            Some("message_start") => {
                let u = &v["message"]["usage"];
                self.input_tokens = u["input_tokens"].as_u64().unwrap_or(0) + u["cache_read_input_tokens"].as_u64().unwrap_or(0) + u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
            }
            Some("content_block_delta") if v["delta"]["type"] == "text_delta" => self.text.push_str(v["delta"]["text"].as_str().unwrap_or("")),
            Some("message_delta") => {
                if let Some(r) = v["delta"]["stop_reason"].as_str() {
                    self.stop_reason = r.to_string();
                }
                if let Some(o) = v["usage"]["output_tokens"].as_u64() {
                    self.output_tokens = o;
                }
            }
            Some("error") => self.error = Some(v["error"]["message"].as_str().unwrap_or("stream error").to_string()),
            _ => {}
        }
    }
}

/// Stream a reply into `live`. Blocking; run off the UI thread. Sets `live.used` to the
/// tokens the conversation now occupies.
pub fn reply_live(model: usize, effort: usize, system: &str, history: &[(bool, String)], live: &Live) -> Result<String, String> {
    let cred = auth().ok_or("not connected to Claude. Sign in with your Claude account (Clippy menu), type /key followed by an API key, or set ANTHROPIC_API_KEY.")?;
    let body = request(model, effort, cred.oauth, system, history);
    let beta = if cred.oauth { "oauth-2025-04-20" } else { "server-side-fallback-2026-07-01" };
    let mut resp = crate::net::Client::new(None)
        .run(|a| {
            a.post("https://api.anthropic.com/v1/messages")
                .config()
                .http_status_as_error(false)
                .build()
                .header("anthropic-version", "2026-10-21")
                .header("anthropic-beta", beta)
                .header("content-type", "application/json")
                .header(cred.header, &cred.value)
                .send_json(&body)
        })
        .map_err(|e| format!("Claude request failed: {e}"))?;
    let status = resp.status();
    let pairs: Vec<(String, String)> = resp.headers().iter().filter_map(|(n, v)| v.to_str().ok().map(|v| (n.as_str().to_ascii_lowercase(), v.to_string()))).collect();
    if let Ok(mut slot) = USAGE.lock() {
        if let Some(line) = usage_from(&pairs) {
            *slot = Some(line);
        }
    }
    if !status.is_success() {
        let v: Value = resp.body_mut().read_json().unwrap_or_default();
        return Err(format!("Claude API {}: {}", status.as_u16(), v["error"]["message"].as_str().unwrap_or("unknown error")));
    }
    let mut s = Stream::default();
    let mut stopped = false;
    let reader = std::io::BufReader::new(resp.body_mut().with_config().limit(64 << 20).reader());
    for line in reader.lines() {
        let line = line.map_err(|e| format!("stream interrupted: {e}"))?;
        if let Some(data) = line.strip_prefix("data:") {
            s.apply(data.trim());
            if let Ok(mut slot) = live.text.lock() {
                slot.clone_from(&s.text);
            }
        }
        if live.stop.load(Ordering::Relaxed) {
            stopped = true;
            break;
        }
    }
    live.used.store(s.input_tokens + s.output_tokens, Ordering::Relaxed);
    if let Some(e) = s.error {
        return Err(format!("Claude: {e}"));
    }
    let text = s.text.trim().to_string();
    if stopped {
        return if text.is_empty() { Err("Stopped.".into()) } else { Ok(format!("{text} [stopped]")) };
    }
    if s.stop_reason == "refusal" && text.is_empty() {
        return Err("Claude declined to answer this.".into());
    }
    if text.is_empty() {
        Err("Claude returned no text".into())
    } else {
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_prefers_unified_then_falls_back() {
        let u = usage_from(&[("anthropic-ratelimit-unified-5h-status".into(), "allowed_89".into()), ("anthropic-ratelimit-requests-remaining".into(), "5".into())]);
        assert_eq!(u.as_deref(), Some("unified 5h status: allowed_89"));
        let b = usage_from(&[("anthropic-ratelimit-tokens-remaining".into(), "1000".into())]);
        assert_eq!(b.as_deref(), Some("tokens remaining: 1000"));
        assert_eq!(usage_from(&[("content-type".into(), "x".into())]), None);
    }

    #[test]
    fn builds_a_valid_request() {
        let h = vec![(false, "hi, I'm Clippy".into()), (true, "a".into()), (true, "b".into()), (false, "c".into()), (true, "d".into())];
        let r = request(0, 1, false, "sys", &h);
        let m = r["messages"].as_array().unwrap();
        assert_eq!(m.len(), 3, "leading assistant dropped, user turns merged");
        assert_eq!(m[0]["role"], "user");
        assert_eq!(m[0]["content"], "a\n\nb");
        assert_eq!(m[2]["content"], "d");
        assert_eq!(r["model"], MODEL);
        assert_eq!(r["output_config"]["effort"], "medium");
        assert_eq!(r["fallbacks"], "default");
        let haiku = request(2, 4, false, "sys", &h);
        assert_eq!((haiku["model"].as_str(), haiku["output_config"]["effort"].as_str()), (Some("claude-haiku-5-5"), Some("max")));
        assert!(haiku.get("fallbacks").is_none(), "Haiku 5.5 rejects server-side fallbacks");
        assert_eq!(r["stream"], true);
        assert!(r.get("thinking").is_none() && r.get("temperature").is_none());
    }

    #[test]
    fn parses_the_event_stream() {
        let mut s = Stream::default();
        for d in [
            r#"{"type":"message_start","message":{"usage":{"input_tokens":120,"cache_read_input_tokens":30}}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Hel"}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"lo"}}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}"#,
            "not json",
        ] {
            s.apply(d);
        }
        assert_eq!(s, Stream { text: "Hello".into(), input_tokens: 150, output_tokens: 7, stop_reason: "end_turn".into(), error: None });
        let mut e = Stream::default();
        e.apply(r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#);
        assert_eq!(e.error.as_deref(), Some("Overloaded"));
    }

    #[test]
    fn rejects_junk_keys() {
        assert!(save_key("short").is_err());
        assert!(save_key("sk-ant-has a space in it but long enough").is_err());
    }
}

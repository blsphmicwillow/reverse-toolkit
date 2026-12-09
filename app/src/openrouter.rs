//! OpenRouter backend for Clippy: one OpenAI-compatible endpoint that fronts many models
//! (DeepSeek, Llama, Qwen, Gemini, GPT, Claude, ...). Key from `OPENROUTER_API_KEY` or a saved
//! file. Streaming chat/completions, same Live plumbing as the Claude and local backends.

use crate::llm::Live;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

/// A small menu of popular models. (id, display name).
/// shortcut: OpenRouter ids drift over time; refresh this list when a model 404s.
pub const MODELS: &[(&str, &str)] = &[
    ("deepseek/deepseek-chat-v3.1:free", "DeepSeek V3.1 (free)"),
    ("meta-llama/llama-3.3-70b-instruct", "Llama 3.3 70B"),
    ("qwen/qwen-2.5-72b-instruct", "Qwen 2.5 72B"),
    ("google/gemini-2.0-flash-001", "Gemini 2.0 Flash"),
    ("openai/gpt-4o-mini", "GPT-4o mini"),
    ("anthropic/claude-3.5-sonnet", "Claude 3.5 Sonnet"),
];

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn key_path() -> Option<PathBuf> {
    crate::settings::config_path().map(|p| p.with_file_name("openrouter_key"))
}

/// The API key: env first, then the saved file.
pub fn key() -> Option<String> {
    env("OPENROUTER_API_KEY").or_else(|| key_path().and_then(|p| std::fs::read_to_string(p).ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

pub fn have_key() -> bool {
    key().is_some()
}

/// Save a key the user typed (owner-only on Unix).
pub fn save_key(k: &str) -> Result<(), String> {
    let k = k.trim();
    if k.len() < 20 || k.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that does not look like an API key".into());
    }
    let p = key_path().ok_or("no config directory")?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p).map_err(|e| e.to_string())?;
        f.write_all(k.as_bytes()).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    std::fs::write(&p, k).map_err(|e| e.to_string())
}

pub fn forget_key() {
    if let Some(p) = key_path() {
        let _ = std::fs::remove_file(p);
    }
}

/// OpenAI-style request body: a system message, then the merged conversation.
fn body(model_id: &str, system: &str, history: &[(bool, String)]) -> Value {
    let mut messages = vec![json!({"role": "system", "content": system})];
    for (user, text) in history {
        messages.push(json!({"role": if *user { "user" } else { "assistant" }, "content": text}));
    }
    json!({"model": model_id, "stream": true, "messages": messages})
}

/// Pull the text delta out of one OpenAI SSE chunk. Returns None for `[DONE]` or non-text chunks.
fn delta(data: &str) -> Option<String> {
    let v: Value = serde_json::from_str(data).ok()?;
    v["choices"][0]["delta"]["content"].as_str().map(String::from)
}

/// Stream a reply. `model` indexes MODELS.
pub fn reply_live(model: usize, system: &str, history: &[(bool, String)], live: &Live) -> Result<String, String> {
    let key = key().ok_or("no OpenRouter key. Type /orkey followed by your key, or set OPENROUTER_API_KEY.")?;
    let (id, _) = MODELS[model.min(MODELS.len() - 1)];
    let mut resp = crate::net::Client::new(None)
        .run(|a| {
            a.post("https://openrouter.ai/api/v1/chat/completions")
                .config()
                .http_status_as_error(false)
                .build()
                .header("authorization", &format!("Bearer {key}"))
                .header("content-type", "application/json")
                .header("x-title", "Reverse Toolkit")
                .send_json(&body(id, system, history))
        })
        .map_err(|e| format!("OpenRouter request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let v: Value = resp.body_mut().read_json().unwrap_or_default();
        return Err(format!("OpenRouter {}: {}", status.as_u16(), v["error"]["message"].as_str().unwrap_or("request failed")));
    }
    let mut text = String::new();
    let mut stopped = false;
    let reader = std::io::BufReader::new(resp.body_mut().with_config().limit(64 << 20).reader());
    use std::io::BufRead;
    for line in reader.lines() {
        let line = line.map_err(|e| format!("stream interrupted: {e}"))?;
        if let Some(data) = line.strip_prefix("data:") {
            let data = data.trim();
            if data == "[DONE]" {
                break;
            }
            if let Some(d) = delta(data) {
                text.push_str(&d);
                if let Ok(mut slot) = live.text.lock() {
                    slot.clone_from(&text);
                }
            }
        }
        if live.stop.load(Ordering::Relaxed) {
            stopped = true;
            break;
        }
    }
    let text = text.trim().to_string();
    if stopped {
        return if text.is_empty() { Err("Stopped.".into()) } else { Ok(format!("{text} [stopped]")) };
    }
    if text.is_empty() {
        Err("OpenRouter returned no text".into())
    } else {
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openai_delta_and_done() {
        assert_eq!(delta(r#"{"choices":[{"delta":{"content":"hi"}}]}"#), Some("hi".into()));
        assert_eq!(delta(r#"{"choices":[{"delta":{}}]}"#), None);
        assert_eq!(delta("[DONE]"), None);
    }

    #[test]
    fn body_starts_with_system_then_turns() {
        let b = body("x/y", "sys", &[(true, "q".into()), (false, "a".into())]);
        let m = b["messages"].as_array().unwrap();
        assert_eq!(m[0]["role"], "system");
        assert_eq!(m[1]["role"], "user");
        assert_eq!(m[2]["role"], "assistant");
    }
}

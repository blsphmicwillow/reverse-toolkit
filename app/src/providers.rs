//! Cloud LLM backends for Clippy. They are all OpenAI-compatible (same chat/completions request
//! and SSE response), so one streaming client fronts every provider: OpenRouter, OpenAI,
//! DeepSeek, Groq, Mistral, xAI, Together, Gemini. Each provider has its own key (env var or a
//! saved owner-only file). The Clippy system prompt is sent as the system message, so whichever
//! model answers, it answers as Clippy.

use crate::llm::Live;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

pub struct Provider {
    pub name: &'static str,
    pub url: &'static str,  // full chat/completions endpoint
    pub env: &'static str,  // environment variable holding the key
    pub file: &'static str, // saved-key filename in the config dir
    pub models: &'static [(&'static str, &'static str)], // (api id, display)
    pub safe: bool,          // true = per their stated policy, API data is not used for training by default
    pub privacy: &'static str, // short privacy note (policies change; verify with the provider)
}

/// shortcut: model ids drift; refresh a provider's list when one 404s.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        name: "OpenRouter",
        url: "https://openrouter.ai/api/v1/chat/completions",
        env: "OPENROUTER_API_KEY",
        file: "openrouter_key",
        models: &[
            ("deepseek/deepseek-chat-v3.1:free", "DeepSeek V3.1 (free)"),
            ("meta-llama/llama-3.3-70b-instruct", "Llama 3.3 70B"),
            ("qwen/qwen-2.5-72b-instruct", "Qwen 2.5 72B"),
            ("google/gemini-2.0-flash-001", "Gemini 2.0 Flash"),
            ("openai/gpt-4o-mini", "GPT-4o mini"),
            ("anthropic/claude-3.5-sonnet", "Claude 3.5 Sonnet"),
        ],
        safe: false,
        privacy: "Routes to upstream providers; set your data policy in your OpenRouter account.",
    },
    Provider {
        name: "OpenAI",
        url: "https://api.openai.com/v1/chat/completions",
        env: "OPENAI_API_KEY",
        file: "openai_key",
        models: &[("gpt-4o", "GPT-4o"), ("gpt-4o-mini", "GPT-4o mini"), ("o4-mini", "o4-mini")],
        safe: true,
        privacy: "API messages are not used for training by default.",
    },
    Provider {
        name: "DeepSeek",
        url: "https://api.deepseek.com/chat/completions",
        env: "DEEPSEEK_API_KEY",
        file: "deepseek_key",
        models: &[("deepseek-chat", "DeepSeek V3"), ("deepseek-reasoner", "DeepSeek R1")],
        safe: false,
        privacy: "May be used to improve their models; servers in China.",
    },
    Provider {
        name: "Groq",
        url: "https://api.groq.com/openai/v1/chat/completions",
        env: "GROQ_API_KEY",
        file: "groq_key",
        models: &[("llama-3.3-70b-versatile", "Llama 3.3 70B"), ("openai/gpt-oss-120b", "GPT-OSS 120B")],
        safe: true,
        privacy: "Inference only; not used for training per their policy.",
    },
    Provider {
        name: "Mistral",
        url: "https://api.mistral.ai/v1/chat/completions",
        env: "MISTRAL_API_KEY",
        file: "mistral_key",
        models: &[("mistral-large-latest", "Mistral Large"), ("mistral-small-latest", "Mistral Small")],
        safe: false,
        privacy: "Free tier may be used for training; check your account settings.",
    },
    Provider {
        name: "xAI",
        url: "https://api.x.ai/v1/chat/completions",
        env: "XAI_API_KEY",
        file: "xai_key",
        models: &[("grok-2-latest", "Grok 2")],
        safe: false,
        privacy: "May be used for training; check your settings.",
    },
    Provider {
        name: "Together",
        url: "https://api.together.xyz/v1/chat/completions",
        env: "TOGETHER_API_KEY",
        file: "together_key",
        models: &[("meta-llama/Llama-3.3-70B-Instruct-Turbo", "Llama 3.3 70B"), ("deepseek-ai/DeepSeek-V3", "DeepSeek V3")],
        safe: true,
        privacy: "Inference only; not used for training per their policy.",
    },
    Provider {
        name: "Gemini",
        url: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        env: "GEMINI_API_KEY",
        file: "gemini_key",
        models: &[("gemini-2.0-flash", "Gemini 2.0 Flash"), ("gemini-2.0-flash-lite", "Gemini 2.0 Flash Lite")],
        safe: false,
        privacy: "Free tier may be used to improve Google's models; paid tier does not.",
    },
];

fn provider(p: usize) -> &'static Provider {
    &PROVIDERS[p.min(PROVIDERS.len() - 1)]
}

fn key_path(p: &Provider) -> Option<std::path::PathBuf> {
    crate::settings::config_path().map(|c| c.with_file_name(p.file))
}

/// A provider's key: env first, then its saved file.
pub fn key(p: usize) -> Option<String> {
    let p = provider(p);
    std::env::var(p.env).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).or_else(|| key_path(p).and_then(|f| std::fs::read_to_string(f).ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

pub fn have_key(p: usize) -> bool {
    key(p).is_some()
}

/// Save a key the user typed for one provider (owner-only on Unix).
pub fn save_key(p: usize, k: &str) -> Result<(), String> {
    let k = k.trim();
    if k.len() < 16 || k.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that does not look like an API key".into());
    }
    let path = key_path(provider(p)).ok_or("no config directory")?;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&path).map_err(|e| e.to_string())?;
        f.write_all(k.as_bytes()).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    std::fs::write(&path, k).map_err(|e| e.to_string())
}

pub fn forget_key(p: usize) {
    if let Some(path) = key_path(provider(p)) {
        let _ = std::fs::remove_file(path);
    }
}

/// OpenAI-style request body: a system message, then the conversation.
fn body(model_id: &str, system: &str, history: &[(bool, String)]) -> Value {
    let mut messages = vec![json!({"role": "system", "content": system})];
    for (user, text) in history {
        messages.push(json!({"role": if *user { "user" } else { "assistant" }, "content": text}));
    }
    json!({"model": model_id, "stream": true, "messages": messages})
}

/// Pull the text delta out of one OpenAI SSE chunk. None for `[DONE]` or a non-text chunk.
fn delta(data: &str) -> Option<String> {
    let v: Value = serde_json::from_str(data).ok()?;
    v["choices"][0]["delta"]["content"].as_str().map(String::from)
}

/// Stream a reply from `provider`'s `model` (indices into PROVIDERS and its models).
pub fn reply_live(prov: usize, model: usize, system: &str, history: &[(bool, String)], live: &Live) -> Result<String, String> {
    let p = provider(prov);
    let key = key(prov).ok_or_else(|| format!("no {} key. Pick {} in the model menu and type /aikey followed by your key, or set {}.", p.name, p.name, p.env))?;
    let (id, _) = p.models[model.min(p.models.len() - 1)];
    let mut resp = crate::net::Client::new(None)
        .run(|a| {
            a.post(p.url)
                .config()
                .http_status_as_error(false)
                .build()
                .header("authorization", &format!("Bearer {key}"))
                .header("content-type", "application/json")
                .header("x-title", "Reverse Toolkit")
                .send_json(&body(id, system, history))
        })
        .map_err(|e| format!("{} request failed: {e}", p.name))?;
    let status = resp.status();
    if !status.is_success() {
        let v: Value = resp.body_mut().read_json().unwrap_or_default();
        return Err(format!("{} {}: {}", p.name, status.as_u16(), v["error"]["message"].as_str().unwrap_or("request failed")));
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
        Err(format!("{} returned no text", p.name))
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

    #[test]
    fn providers_are_well_formed() {
        for p in PROVIDERS {
            assert!(p.url.starts_with("https://"));
            assert!(!p.models.is_empty());
            assert!(!p.env.is_empty() && !p.file.is_empty());
        }
    }
}

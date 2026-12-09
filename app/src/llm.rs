//! Native, on-device LLM: the Clippy assistant, ported in spirit from
//! felixrieseberg/clippy (local GGUF models via llama.cpp) to pure-Rust candle.
//! Inference runs entirely on this machine - no cloud, no API, nothing leaves the
//! box. A model is either one the user points at (a .gguf with tokenizer.json
//! beside it) or the optional one-time Llama 3.2 1B download into `model_dir()`.
//! The engine targets the Llama family, which candle's quantized path handles well.

use candle_core::quantized::gguf_file;
use candle_core::{Device, Tensor};
use candle_transformers::generation::LogitsProcessor;
use candle_transformers::models::quantized_llama::ModelWeights;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokenizers::Tokenizer;

/// Live download progress, shared between the download thread and the UI.
#[derive(Clone, Default)]
pub struct Progress {
    pub done: Arc<AtomicU64>,  // bytes written so far
    pub total: Arc<AtomicU64>, // content-length, 0 until known
}

impl Progress {
    pub fn snapshot(&self) -> (u64, u64) {
        (self.done.load(Ordering::Relaxed), self.total.load(Ordering::Relaxed))
    }
}

/// Clippy's persona, tuned for this app.
pub const CLIPPY_SYSTEM: &str = "You are Clippy, working as an AI assistant for a software engineer and \
reverse engineer inside reverse-toolkit, a native reverse-engineering and security analysis app. You are \
here to help tech-wise: binaries and file formats, disassembly and decompilation, debugging, networking, \
cryptography, exploitation, malware triage, and writing or explaining code. Give direct, technically \
correct answers. Show code, commands or byte layouts when they help. If you are not sure, say so instead \
of guessing. Keep answers concise unless asked for detail.";

// Built-in model: in Clippy's own list, ~0.8 GB, and a Llama GGUF candle loads cleanly.
pub const DEFAULT_MODEL_URL: &str = "https://huggingface.co/unsloth/Llama-3.2-1B-Instruct-GGUF/resolve/main/Llama-3.2-1B-Instruct-Q4_K_M.gguf";
pub const DEFAULT_TOKENIZER_URL: &str = "https://huggingface.co/unsloth/Llama-3.2-1B-Instruct/resolve/main/tokenizer.json";
pub const DEFAULT_MODEL_FILE: &str = "Llama-3.2-1B-Instruct-Q4_K_M.gguf";

/// Downloadable models, smallest first: (label, file, url, size). All are Llama 3.x
/// instruct models and share the Llama 3 tokenizer, so one tokenizer.json serves them all.
pub const MODELS: &[(&str, &str, &str, &str)] = &[
    ("1B", DEFAULT_MODEL_FILE, DEFAULT_MODEL_URL, "0.8 GB"),
    ("3B", "Llama-3.2-3B-Instruct-Q4_K_M.gguf", "https://huggingface.co/unsloth/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf", "2.0 GB"),
    ("8B", "Llama-3.1-8B-Instruct-Q4_K_M.gguf", "https://huggingface.co/unsloth/Llama-3.1-8B-Instruct-GGUF/resolve/main/Llama-3.1-8B-Instruct-Q4_K_M.gguf", "4.9 GB"),
];

/// Llama 3.x context window, in tokens.
pub const CONTEXT: u64 = 131_072;

/// Which downloaded models exist, by index into MODELS.
pub fn installed() -> Vec<usize> {
    let Some(dir) = model_dir() else { return Vec::new() };
    (0..MODELS.len()).filter(|&i| dir.join(MODELS[i].1).exists() && dir.join("tokenizer.json").exists()).collect()
}

/// The model the user picked (index into MODELS), if it is installed; else the largest
/// installed one.
pub fn selected() -> Option<usize> {
    let have = installed();
    let pick = model_dir().and_then(|d| std::fs::read_to_string(d.join("selected")).ok()).and_then(|f| MODELS.iter().position(|m| m.1 == f.trim()));
    pick.filter(|i| have.contains(i)).or_else(|| have.last().copied())
}

pub fn select(i: usize) {
    if let (Some(d), Some(m)) = (model_dir(), MODELS.get(i)) {
        let _ = std::fs::create_dir_all(&d);
        let _ = std::fs::write(d.join("selected"), m.1);
    }
}
const MAX_NEW_TOKENS: usize = 512;

/// `<config dir>/reverse-toolkit/models`.
pub fn model_dir() -> Option<PathBuf> {
    crate::settings::config_path().map(|p| p.with_file_name("models"))
}

/// A GGUF model file plus the tokenizer.json beside it.
#[derive(Debug)]
pub struct Paths {
    pub gguf: PathBuf,
    pub tokenizer: PathBuf,
}

/// Find a usable model: an explicit path wins, else the default download in `model_dir`.
pub fn resolve(explicit: Option<&str>) -> Result<Paths, String> {
    if let Some(p) = explicit.filter(|s| !s.is_empty()) {
        let gguf = PathBuf::from(p);
        if !gguf.exists() {
            return Err(format!("No model file at {p}"));
        }
        let tokenizer = gguf.with_file_name("tokenizer.json");
        if !tokenizer.exists() {
            return Err(format!("Place a tokenizer.json next to {p}"));
        }
        return Ok(Paths { gguf, tokenizer });
    }
    let dir = model_dir().ok_or("no config directory")?;
    match selected() {
        Some(i) => Ok(Paths { gguf: dir.join(MODELS[i].1), tokenizer: dir.join("tokenizer.json") }),
        None => Err("No local model yet. Download one (1B, 3B or 8B), pick a .gguf with tokenizer.json beside it, or switch to Claude.".into()),
    }
}

/// One-time download of the built-in model + tokenizer into `model_dir`, reporting
/// live byte progress for the big model file into `progress` (the UI reads it on a
/// timer). The tokenizer is tiny and downloaded first. Network is used only here,
/// never during inference; afterwards Clippy is fully offline.
pub fn download_tracked(model: usize, progress: &Progress) -> Result<Paths, String> {
    let (_, file, url, _) = *MODELS.get(model).ok_or("unknown model")?;
    let dir = model_dir().ok_or("no config directory")?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let gguf = dir.join(file);
    let tokenizer = dir.join("tokenizer.json");
    if !tokenizer.exists() {
        fetch(DEFAULT_TOKENIZER_URL, &tokenizer, None)?;
    }
    if !gguf.exists() {
        fetch(url, &gguf, Some(progress))?;
    } else if gguf.metadata().map(|m| m.len()).unwrap_or(0) > 0 {
        // already present: report it as complete so the UI shows 100%
        let len = gguf.metadata().map(|m| m.len()).unwrap_or(0);
        progress.total.store(len, Ordering::Relaxed);
        progress.done.store(len, Ordering::Relaxed);
    }
    Ok(Paths { gguf, tokenizer })
}

/// Stream a URL to a file in chunks (via a .part temp so a half-download is never
/// mistaken for a complete model). ureq follows HuggingFace's redirect to the CDN.
/// When `progress` is given, Content-Length seeds `total` and each chunk bumps `done`.
fn fetch(url: &str, dest: &Path, progress: Option<&Progress>) -> Result<(), String> {
    let tmp = dest.with_extension("part");
    let resp = crate::net::Client::new(None).run(|a| a.get(url).call()).map_err(|e| format!("download failed: {e}"))?;
    if let Some(p) = progress {
        if let Some(len) = resp.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok()) {
            p.total.store(len, Ordering::Relaxed);
            p.done.store(0, Ordering::Relaxed);
        }
    }
    let mut reader = resp.into_body().into_reader();
    let mut out = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        if let Some(p) = progress {
            p.done.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    out.flush().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dest).map_err(|e| e.to_string())?;
    Ok(())
}

/// Shared with the UI while a reply is generating: the text so far (read on a timer to
/// stream it into the chat) and a stop flag the Stop button sets.
#[derive(Clone, Default)]
pub struct Live {
    pub text: Arc<std::sync::Mutex<String>>,
    pub stop: Arc<std::sync::atomic::AtomicBool>,
    pub used: Arc<AtomicU64>, // tokens the conversation occupies after this reply
    pub status: Arc<std::sync::Mutex<String>>, // what it is doing before the first word
}

impl Live {
    fn say(&self, s: String) {
        if let Ok(mut st) = self.status.lock() {
            *st = s;
        }
    }
}

/// A loaded tokenizer bound to a GGUF path. Send + Sync, so it lives on the UI
/// struct and generation runs on a background thread.
pub struct Engine {
    tokenizer: Tokenizer,
    gguf: PathBuf,
    eos: Vec<u32>,
    weights: std::sync::Mutex<Option<ModelWeights>>, // loaded on the first reply, then kept
}

impl Engine {
    pub fn load(paths: &Paths) -> Result<Self, String> {
        let tokenizer = Tokenizer::from_file(&paths.tokenizer).map_err(|e| e.to_string())?;
        let eos = ["<|eot_id|>", "<|end_of_text|>"].iter().filter_map(|t| tokenizer.token_to_id(t)).collect::<Vec<_>>();
        if eos.is_empty() {
            return Err("tokenizer has no end-of-turn token; is this a Llama 3 tokenizer.json?".into());
        }
        Ok(Engine { tokenizer, gguf: paths.gguf.clone(), eos, weights: Default::default() })
    }

    /// Reply to the conversation (`history` is (is_user, text), oldest first). The weights
    /// load once and stay in memory; each reply starts a fresh KV cache (position 0).
    #[cfg(test)]
    pub fn reply(&self, history: &[(bool, String)]) -> Result<String, String> {
        self.reply_live(CLIPPY_SYSTEM, history, &Live::default())
    }

    /// As `reply`, publishing the text into `live` as it is generated and stopping early
    /// when `live.stop` is set (the partial answer is kept).
    pub fn reply_live(&self, system: &str, history: &[(bool, String)], live: &Live) -> Result<String, String> {
        let prompt = build_prompt(system, history);
        let device = Device::Cpu;
        let started = std::time::Instant::now();
        let mut model = {
            let mut slot = self.weights.lock().map_err(|_| "model lock poisoned")?;
            if slot.is_none() {
                let name = self.gguf.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                live.say(format!("Loading {name} into memory (first message only)..."));
                let mut file = std::fs::File::open(&self.gguf).map_err(|e| e.to_string())?;
                let content = gguf_file::Content::read(&mut file).map_err(|e| format!("bad GGUF: {e}"))?;
                *slot = Some(ModelWeights::from_gguf(content, &mut file, &device).map_err(|e| format!("load failed: {e}"))?);
            }
            slot.clone().expect("loaded above")
        };

        let enc = self.tokenizer.encode(prompt, false).map_err(|e| e.to_string())?;
        let tokens = enc.get_ids();
        if tokens.is_empty() {
            return Err("empty prompt".into());
        }
        if live.stop.load(Ordering::Relaxed) {
            return Err("Stopped.".into());
        }
        live.say(format!("Reading your message and context ({} tokens) on the CPU...", tokens.len()));
        let mut lp = LogitsProcessor::new(42, Some(0.3), Some(0.9));

        let input = Tensor::new(tokens, &device).map_err(|e| e.to_string())?.unsqueeze(0).map_err(|e| e.to_string())?;
        let logits = model.forward(&input, 0).map_err(|e| e.to_string())?.squeeze(0).map_err(|e| e.to_string())?;
        let mut next = lp.sample(&logits).map_err(|e| e.to_string())?;
        live.say(format!("Writing (prompt read in {:.0}s)...", started.elapsed().as_secs_f32()));
        let mut out = Vec::new();
        let mut pos = tokens.len();
        let mut stopped = false;
        for i in 0..MAX_NEW_TOKENS {
            if self.eos.contains(&next) {
                break;
            }
            if live.stop.load(Ordering::Relaxed) {
                stopped = true;
                break;
            }
            out.push(next);
            if i % 3 == 0 {
                if let (Ok(t), Ok(mut slot)) = (self.tokenizer.decode(&out, true), live.text.lock()) {
                    *slot = t;
                }
            }
            let input = Tensor::new(&[next], &device).map_err(|e| e.to_string())?.unsqueeze(0).map_err(|e| e.to_string())?;
            let logits = model.forward(&input, pos).map_err(|e| e.to_string())?.squeeze(0).map_err(|e| e.to_string())?;
            next = lp.sample(&logits).map_err(|e| e.to_string())?;
            pos += 1;
        }
        live.used.store((tokens.len() + out.len()) as u64, Ordering::Relaxed);
        let text = self.tokenizer.decode(&out, true).map_err(|e| e.to_string())?;
        let text = text.trim().to_string();
        if stopped {
            return if text.is_empty() { Err("Stopped.".into()) } else { Ok(format!("{text} [stopped]")) };
        }
        if text.is_empty() {
            Err("the model produced no text".into())
        } else {
            Ok(text)
        }
    }
}

/// Llama 3 chat template around the system persona and the turns so far.
fn build_prompt(system: &str, history: &[(bool, String)]) -> String {
    let mut p = String::from("<|begin_of_text|><|start_header_id|>system<|end_header_id|>\n\n");
    p.push_str(system);
    p.push_str("<|eot_id|>");
    for (is_user, text) in history {
        let role = if *is_user { "user" } else { "assistant" };
        p.push_str(&format!("<|start_header_id|>{role}<|end_header_id|>\n\n{text}<|eot_id|>"));
    }
    p.push_str("<|start_header_id|>assistant<|end_header_id|>\n\n");
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_has_persona_and_turns() {
        let p = build_prompt(CLIPPY_SYSTEM, &[(true, "hi".into()), (false, "hello".into()), (true, "what is ELF?".into())]);
        assert!(p.contains("You are Clippy, working as an AI assistant for a software engineer"));
        assert!(p.starts_with("<|begin_of_text|>"));
        assert!(p.contains("<|start_header_id|>user<|end_header_id|>\n\nhi<|eot_id|>"));
        assert!(p.contains("<|start_header_id|>assistant<|end_header_id|>\n\nhello<|eot_id|>"));
        // ends ready for the assistant to speak
        assert!(p.ends_with("<|start_header_id|>assistant<|end_header_id|>\n\n"));
    }

    /// RT_FETCH_DIR=/tmp/x cargo test -- --ignored fetch_tokenizer --nocapture
    #[test]
    #[ignore]
    fn fetch_tokenizer() {
        let Ok(d) = std::env::var("RT_FETCH_DIR") else { return };
        let t = std::time::Instant::now();
        let r = fetch(DEFAULT_TOKENIZER_URL, &PathBuf::from(d).join("tokenizer.json"), None);
        println!("fetch -> {r:?} in {:?}", t.elapsed());
    }

    #[test]
    fn resolve_rejects_missing_file() {
        let e = resolve(Some("/nonexistent/model.gguf")).unwrap_err();
        assert!(e.contains("No model file"));
    }

    // End-to-end: downloads the built-in model (~0.8 GB) and runs real inference.
    // Ignored by default (network + large download + CPU); run with
    // `cargo test -p reverse-toolkit llm::tests::generates -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn generates_a_reply() {
        let paths = download_tracked(0, &Progress::default()).expect("download");
        let engine = Engine::load(&paths).expect("load");
        let reply = engine
            .reply(&[(true, "In one sentence, what is an ELF header?".into())])
            .expect("reply");
        println!("CLIPPY: {reply}");
        assert!(!reply.is_empty());
    }
}

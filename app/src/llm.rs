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
use std::path::{Path, PathBuf};
use tokenizers::Tokenizer;

/// Clippy's persona, tuned for this app.
pub const CLIPPY_SYSTEM: &str = "You are Clippy, the paperclip assistant, reborn inside reverse-toolkit \
- a native reverse-engineering and security analysis app. You help with binaries, disassembly, \
decompilation, cryptography, exploitation and malware triage. Be concise, friendly and a little cheeky, \
but always technically correct. It looks like the user is reverse-engineering something; offer real help.";

// Built-in model: in Clippy's own list, ~0.8 GB, and a Llama GGUF candle loads cleanly.
pub const DEFAULT_MODEL_URL: &str = "https://huggingface.co/unsloth/Llama-3.2-1B-Instruct-GGUF/resolve/main/Llama-3.2-1B-Instruct-Q4_K_M.gguf";
pub const DEFAULT_TOKENIZER_URL: &str = "https://huggingface.co/unsloth/Llama-3.2-1B-Instruct/resolve/main/tokenizer.json";
pub const DEFAULT_MODEL_FILE: &str = "Llama-3.2-1B-Instruct-Q4_K_M.gguf";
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
    let gguf = dir.join(DEFAULT_MODEL_FILE);
    let tokenizer = dir.join("tokenizer.json");
    if gguf.exists() && tokenizer.exists() {
        Ok(Paths { gguf, tokenizer })
    } else {
        Err("No local model yet. Pick a .gguf (with tokenizer.json beside it), or download the built-in Llama 3.2 1B.".into())
    }
}

/// One-time download of the built-in model + tokenizer into `model_dir`. Network is
/// used only here, never during inference; afterwards Clippy is fully offline.
pub fn download_default() -> Result<Paths, String> {
    let dir = model_dir().ok_or("no config directory")?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let gguf = dir.join(DEFAULT_MODEL_FILE);
    let tokenizer = dir.join("tokenizer.json");
    if !tokenizer.exists() {
        fetch(DEFAULT_TOKENIZER_URL, &tokenizer)?;
    }
    if !gguf.exists() {
        fetch(DEFAULT_MODEL_URL, &gguf)?;
    }
    Ok(Paths { gguf, tokenizer })
}

/// Stream a URL to a file (via a .part temp so a half-download is never mistaken
/// for a complete model). Used only for the optional model download.
fn fetch(url: &str, dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("part");
    let resp = ureq::get(url).header("User-Agent", "reverse-toolkit").call().map_err(|e| format!("download failed: {e}"))?;
    let mut reader = resp.into_body().into_reader();
    let mut out = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    std::io::copy(&mut reader, &mut out).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dest).map_err(|e| e.to_string())?;
    Ok(())
}

/// A loaded tokenizer bound to a GGUF path. Send + Sync, so it lives on the UI
/// struct and generation runs on a background thread.
pub struct Engine {
    tokenizer: Tokenizer,
    gguf: PathBuf,
    eos: Vec<u32>,
}

impl Engine {
    pub fn load(paths: &Paths) -> Result<Self, String> {
        let tokenizer = Tokenizer::from_file(&paths.tokenizer).map_err(|e| e.to_string())?;
        let eos = ["<|eot_id|>", "<|end_of_text|>"].iter().filter_map(|t| tokenizer.token_to_id(t)).collect::<Vec<_>>();
        if eos.is_empty() {
            return Err("tokenizer has no end-of-turn token; is this a Llama 3 tokenizer.json?".into());
        }
        Ok(Engine { tokenizer, gguf: paths.gguf.clone(), eos })
    }

    /// Reply to the conversation (`history` is (is_user, text), oldest first).
    /// shortcut: the model is reloaded per call so turns never share a KV cache;
    /// context is carried by the prompt. Fine for a local 1B model; revisit if we
    /// want incremental decoding across turns.
    pub fn reply(&self, history: &[(bool, String)]) -> Result<String, String> {
        let prompt = build_prompt(history);
        let device = Device::Cpu;
        let mut file = std::fs::File::open(&self.gguf).map_err(|e| e.to_string())?;
        let content = gguf_file::Content::read(&mut file).map_err(|e| format!("bad GGUF: {e}"))?;
        let mut model = ModelWeights::from_gguf(content, &mut file, &device).map_err(|e| format!("load failed: {e}"))?;

        let enc = self.tokenizer.encode(prompt, false).map_err(|e| e.to_string())?;
        let tokens = enc.get_ids();
        if tokens.is_empty() {
            return Err("empty prompt".into());
        }
        let mut lp = LogitsProcessor::new(42, Some(0.3), Some(0.9));

        let input = Tensor::new(tokens, &device).map_err(|e| e.to_string())?.unsqueeze(0).map_err(|e| e.to_string())?;
        let logits = model.forward(&input, 0).map_err(|e| e.to_string())?.squeeze(0).map_err(|e| e.to_string())?;
        let mut next = lp.sample(&logits).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let mut pos = tokens.len();
        for _ in 0..MAX_NEW_TOKENS {
            if self.eos.contains(&next) {
                break;
            }
            out.push(next);
            let input = Tensor::new(&[next], &device).map_err(|e| e.to_string())?.unsqueeze(0).map_err(|e| e.to_string())?;
            let logits = model.forward(&input, pos).map_err(|e| e.to_string())?.squeeze(0).map_err(|e| e.to_string())?;
            next = lp.sample(&logits).map_err(|e| e.to_string())?;
            pos += 1;
        }
        let text = self.tokenizer.decode(&out, true).map_err(|e| e.to_string())?;
        let text = text.trim().to_string();
        if text.is_empty() {
            Err("the model produced no text".into())
        } else {
            Ok(text)
        }
    }
}

/// Llama 3 chat template around the system persona and the turns so far.
fn build_prompt(history: &[(bool, String)]) -> String {
    let mut p = String::from("<|begin_of_text|><|start_header_id|>system<|end_header_id|>\n\n");
    p.push_str(CLIPPY_SYSTEM);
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
        let p = build_prompt(&[(true, "hi".into()), (false, "hello".into()), (true, "what is ELF?".into())]);
        assert!(p.contains("You are Clippy"));
        assert!(p.starts_with("<|begin_of_text|>"));
        assert!(p.contains("<|start_header_id|>user<|end_header_id|>\n\nhi<|eot_id|>"));
        assert!(p.contains("<|start_header_id|>assistant<|end_header_id|>\n\nhello<|eot_id|>"));
        // ends ready for the assistant to speak
        assert!(p.ends_with("<|start_header_id|>assistant<|end_header_id|>\n\n"));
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
        let paths = download_default().expect("download");
        let engine = Engine::load(&paths).expect("load");
        let reply = engine
            .reply(&[(true, "In one sentence, what is an ELF header?".into())])
            .expect("reply");
        println!("CLIPPY: {reply}");
        assert!(!reply.is_empty());
    }
}

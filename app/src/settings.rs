//! Persisted UI preferences (theme + accent). Stored in the OS config dir as a
//! small JSON file. Update checks live in `update.rs`, not here.

use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
pub struct Settings {
    pub theme: u8,   // crate::theme id
    pub accent: u32, // crate::theme accent
    pub clippy_claude: bool, // Clippy answers through the Claude API instead of the local model
    pub clippy_sound: bool,  // play Clippy's sound effects
    pub vlinux_limit_gb: u32, // disk budget for each Linux system
    pub clippy_claude_model: usize, // index into claude::MODELS
    pub clippy_effort: usize,       // index into claude::EFFORTS
    pub clippy_openrouter: bool,    // Clippy answers through a cloud provider (OpenAI-compatible)
    pub clippy_provider: usize,     // index into providers::PROVIDERS
    pub clippy_or_model: usize,     // index into that provider's models
}

impl Default for Settings {
    fn default() -> Self {
        Settings { theme: crate::theme::DEFAULT_ID, accent: crate::theme::DEFAULT.accent, clippy_claude: false, clippy_sound: true, vlinux_limit_gb: 8, clippy_claude_model: 0, clippy_effort: 1, clippy_openrouter: false, clippy_provider: 0, clippy_or_model: 0 }
    }
}

/// `<config dir>/reverse-toolkit/settings.json`, cross-platform.
pub fn config_path() -> Option<PathBuf> {
    let base = if cfg!(target_os = "windows") {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    };
    base.map(|b| b.join("reverse-toolkit").join("settings.json"))
}

impl Settings {
    pub fn load() -> Self {
        let mut s = Settings::default();
        let Some(txt) = config_path().and_then(|p| std::fs::read_to_string(p).ok()) else { return s };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else { return s };
        if let Some(t) = v.get("theme").and_then(|x| x.as_u64()) {
            s.theme = t as u8;
        }
        if let Some(a) = v.get("accent").and_then(|x| x.as_u64()) {
            s.accent = a as u32;
        }
        if let Some(b) = v.get("clippy_claude").and_then(|x| x.as_bool()) {
            s.clippy_claude = b;
        }
        if let Some(b) = v.get("clippy_sound").and_then(|x| x.as_bool()) {
            s.clippy_sound = b;
        }
        if let Some(i) = v.get("clippy_claude_model").and_then(|x| x.as_u64()).filter(|i| (*i as usize) < crate::claude::MODELS.len()) {
            s.clippy_claude_model = i as usize;
        }
        if let Some(i) = v.get("clippy_effort").and_then(|x| x.as_u64()).filter(|i| (*i as usize) < crate::claude::EFFORTS.len()) {
            s.clippy_effort = i as usize;
        }
        if let Some(g) = v.get("vlinux_limit_gb").and_then(|x| x.as_u64()).filter(|g| (1..=1_000_000).contains(g)) {
            s.vlinux_limit_gb = g as u32;
        }
        if let Some(b) = v.get("clippy_openrouter").and_then(|x| x.as_bool()) {
            s.clippy_openrouter = b;
        }
        if let Some(i) = v.get("clippy_provider").and_then(|x| x.as_u64()).filter(|i| (*i as usize) < crate::providers::PROVIDERS.len()) {
            s.clippy_provider = i as usize;
        }
        if let Some(i) = v.get("clippy_or_model").and_then(|x| x.as_u64()) {
            s.clippy_or_model = i as usize; // clamped against the chosen provider's model list at use
        }
        s
    }

    /// Best-effort write; a failure (e.g. read-only home) is silently ignored.
    pub fn save(&self) {
        let Some(path) = config_path() else { return };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let v = serde_json::json!({ "theme": self.theme, "accent": self.accent, "clippy_claude": self.clippy_claude, "clippy_sound": self.clippy_sound, "vlinux_limit_gb": self.vlinux_limit_gb, "clippy_claude_model": self.clippy_claude_model, "clippy_effort": self.clippy_effort, "clippy_openrouter": self.clippy_openrouter, "clippy_provider": self.clippy_provider, "clippy_or_model": self.clippy_or_model });
        let _ = std::fs::write(path, serde_json::to_string_pretty(&v).unwrap_or_default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let s = Settings::default();
        assert_eq!(s.theme, crate::theme::DEFAULT_ID);
        assert_eq!(s.accent, crate::theme::DEFAULT.accent);
    }
}

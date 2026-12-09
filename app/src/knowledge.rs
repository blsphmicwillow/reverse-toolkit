//! Clippy's knowledge of this app: the README, the tool audit, the tool catalogue and
//! the BlackArch tracker (2,877 tools with descriptions and port status). Indexed for
//! BM25 search; the best passages for each question go into the prompt, so the local
//! model answers from the material instead of from memory. The copy built into the app
//! is replaced by a fresher one from the repository's main branch whenever `refresh`
//! runs (on every update check), so the knowledge stays current between releases.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

const REPO_RAW: &str = "https://raw.githubusercontent.com/blsphmicwillow/reverse-toolkit/main";

/// (file name, path in the repo, built-in copy)
const SOURCES: &[(&str, &str, &str)] = &[
    ("README.md", "README.md", include_str!("../../README.md")),
    ("TOOL_AUDIT.md", "TOOL_AUDIT.md", include_str!("../../TOOL_AUDIT.md")),
    ("catalog.txt", "app/catalog.txt", include_str!("../catalog.txt")),
    ("blackarch.tsv", "blackarch.tsv", include_str!("../../blackarch.tsv")),
];

pub struct Index {
    chunks: Vec<(String, String)>, // (source, text)
    postings: HashMap<String, Vec<(usize, u32)>>,
    lens: Vec<u32>,
    avg: f64,
    pub fetched: Option<String>, // when the fresh copy was downloaded, if any
}

const STOP: &[&str] = &["the", "is", "are", "was", "what", "does", "do", "did", "how", "can", "could", "would", "should", "it", "its", "this", "that", "of", "to", "in", "on", "for", "and", "or", "an", "be", "with", "me", "my", "you", "your", "about", "which", "who", "why", "there", "tell", "use", "using"];

fn words(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-').filter(|w| w.len() > 1).map(str::to_lowercase).filter(|w| !STOP.contains(&w.as_str()))
}

/// Split one source into passages: a line per TSV row / catalogue entry, a paragraph per
/// markdown block (headings stay with their text), capped so no passage floods the prompt.
fn split(name: &str, text: &str) -> Vec<String> {
    if name.ends_with(".tsv") {
        return text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                let status = f.get(3).copied().unwrap_or("");
                let port = if let Some(e) = status.strip_prefix("native: ") {
                    format!("Yes, reverse-toolkit has it natively: the {e} engine.")
                } else if let Some(why) = status.strip_prefix("excluded: ") {
                    format!("No, deliberately not ported ({why}).")
                } else {
                    "Not ported to reverse-toolkit yet.".to_string()
                };
                format!("BlackArch tool {} ({}): {} Ported? {port} Homepage: {}", f[0], f.get(1).unwrap_or(&""), f.get(4).unwrap_or(&""), f.get(2).unwrap_or(&""))
            })
            .collect();
    }
    if name.ends_with(".txt") {
        return text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(|l| format!("Catalogue: {}", l.trim())).collect();
    }
    let mut out = Vec::new();
    let mut heading = String::new();
    for block in text.split("\n\n") {
        let b = block.trim();
        if b.is_empty() {
            continue;
        }
        if b.starts_with('#') && !b.contains('\n') {
            heading = b.trim_start_matches('#').trim().to_string();
            continue;
        }
        let mut b = b.to_string();
        if b.len() > 1500 {
            let cut = (0..=1500).rev().find(|i| b.is_char_boundary(*i)).unwrap_or(0);
            b.truncate(cut);
        }
        out.push(if heading.is_empty() { b } else { format!("{heading}: {b}") });
    }
    out
}

impl Index {
    pub fn build(sources: &[(String, String)], fetched: Option<String>) -> Index {
        let mut chunks = Vec::new();
        for (name, text) in sources {
            chunks.extend(split(name, text).into_iter().map(|c| (name.clone(), c)));
        }
        let mut postings: HashMap<String, Vec<(usize, u32)>> = HashMap::new();
        let mut lens = Vec::with_capacity(chunks.len());
        for (i, (_, c)) in chunks.iter().enumerate() {
            let mut tf: HashMap<String, u32> = HashMap::new();
            let mut n = 0;
            for w in words(c) {
                *tf.entry(w).or_default() += 1;
                n += 1;
            }
            lens.push(n);
            for (w, f) in tf {
                postings.entry(w).or_default().push((i, f));
            }
        }
        let avg = lens.iter().map(|&l| l as f64).sum::<f64>() / lens.len().max(1) as f64;
        Index { chunks, postings, lens, avg, fetched }
    }

    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    /// Top `k` passages for `query` by BM25.
    pub fn search(&self, query: &str, k: usize) -> Vec<&str> {
        let (k1, b) = (1.2, 0.75);
        let n = self.chunks.len() as f64;
        let mut score: HashMap<usize, f64> = HashMap::new();
        let mut q: Vec<String> = words(query).collect();
        q.sort();
        q.dedup();
        for w in &q {
            let Some(p) = self.postings.get(w) else { continue };
            let idf = ((n - p.len() as f64 + 0.5) / (p.len() as f64 + 0.5) + 1.0).ln();
            for &(i, f) in p {
                let f = f as f64;
                let norm = f * (k1 + 1.0) / (f + k1 * (1.0 - b + b * self.lens[i] as f64 / self.avg));
                *score.entry(i).or_default() += idf * norm;
            }
        }
        let mut ranked: Vec<(usize, f64)> = score.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        ranked.into_iter().take(k).map(|(i, _)| self.chunks[i].1.as_str()).collect()
    }
}

/// "YYYY-MM-DD" (UTC) for today.
fn today() -> String {
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 86_400).unwrap_or(0) as i64;
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

/// (name, description, status) for every BlackArch tool, from the freshest copy of the
/// tracker: the emulated systems' package catalogue.
pub fn blackarch_rows() -> Vec<(String, String, String)> {
    static ROWS: OnceLock<Vec<(String, String, String)>> = OnceLock::new();
    ROWS.get_or_init(|| {
        let (srcs, _) = load_sources();
        let tsv = srcs.iter().find(|s| s.0 == "blackarch.tsv").map(|s| s.1.clone()).unwrap_or_default();
        tsv.lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .filter_map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                // excluded categories (dos, backdoor, ...) are not offered as packages
                (!f.get(3).is_some_and(|s| s.starts_with("excluded"))).then(|| (f[0].to_string(), f.get(4).unwrap_or(&"").to_string(), f.get(3).unwrap_or(&"").to_string()))
            })
            .collect()
    })
    .clone()
}

fn cache_dir() -> Option<PathBuf> {
    crate::settings::config_path().and_then(|p| p.parent().map(|d| d.join("knowledge")))
}

/// Built-in material, overridden file by file by a downloaded copy when one exists.
fn load_sources() -> (Vec<(String, String)>, Option<String>) {
    let dir = cache_dir();
    let stamp = dir.as_ref().and_then(|d| std::fs::read_to_string(d.join("fetched")).ok());
    let srcs = SOURCES
        .iter()
        .map(|(name, _, builtin)| {
            let fresh = dir.as_ref().and_then(|d| std::fs::read_to_string(d.join(name)).ok()).filter(|t| !t.trim().is_empty());
            (name.to_string(), fresh.unwrap_or_else(|| builtin.to_string()))
        })
        .collect();
    (srcs, stamp)
}

fn slot() -> &'static Mutex<Option<Arc<Index>>> {
    static S: OnceLock<Mutex<Option<Arc<Index>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(None))
}

/// The current index, built on first use.
pub fn index() -> Arc<Index> {
    let mut s = slot().lock().unwrap_or_else(|e| e.into_inner());
    s.get_or_insert_with(|| {
        let (srcs, stamp) = load_sources();
        Arc::new(Index::build(&srcs, stamp))
    })
    .clone()
}

/// Download the current material from the repository and rebuild the index. Blocking.
/// Files that fail to download keep their previous copy.
pub fn refresh() -> Result<String, String> {
    let dir = cache_dir().ok_or("no config directory")?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let client = crate::net::Client::new(Some(std::time::Duration::from_secs(30)));
    let mut got = 0;
    for (name, path, _) in SOURCES {
        let url = format!("{REPO_RAW}/{path}");
        let Ok(mut resp) = client.run(|a| a.get(&url).call()) else { continue };
        let Ok(text) = resp.body_mut().with_config().limit(8 << 20).read_to_string() else { continue };
        if !text.trim().is_empty() && std::fs::write(dir.join(name), text).is_ok() {
            got += 1;
        }
    }
    if got == 0 {
        return Err("could not reach the repository; keeping the current knowledge".into());
    }
    let stamp = today();
    let _ = std::fs::write(dir.join("fetched"), &stamp);
    let (srcs, stamp) = load_sources();
    let idx = Index::build(&srcs, stamp);
    let msg = format!("Knowledge refreshed: {} passages from {got} of {} files.", idx.len(), SOURCES.len());
    *slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(idx));
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_right_passages() {
        let idx = Index::build(&SOURCES.iter().map(|s| (s.0.to_string(), s.2.to_string())).collect::<Vec<_>>(), None);
        assert!(idx.len() > 2900, "{}", idx.len());
        let top = idx.search("what does dirsearch do", 3);
        assert!(top[0].starts_with("BlackArch tool dirsearch ("), "{top:?}");
        let top = idx.search("is dirble ported natively", 3);
        assert!(top[0].contains("dirble") && top[0].contains("Yes, reverse-toolkit has it natively: the webdisco"), "{top:?}");
        let top = idx.search("TLS certificate scanning sslscan", 4);
        assert!(top.iter().any(|t| t.contains("tlsinspect")), "{top:?}");
        assert!(idx.search("", 3).is_empty());
        assert!(idx.search("zzzqqqxxx", 3).is_empty());
        assert!(today().starts_with("20") && today().len() == 10, "{}", today());
    }
}

#[cfg(test)]
mod manual {
    /// RT_ASK="Which tools does the webdisco engine replace?" cargo test -- --ignored ask_with_knowledge --nocapture
    #[test]
    #[ignore]
    fn ask_with_knowledge() {
        let Ok(q) = std::env::var("RT_ASK") else { return };
        let idx = super::index();
        let refs: Vec<String> = idx.search(&q, 6).iter().map(|h| format!("- {h}")).collect();
        let system = format!("{}\n\n# Reference material from this app (current; prefer it over memory when relevant)\n{}", crate::llm::CLIPPY_SYSTEM, refs.join("\n"));
        println!("REFS:\n{}\n", refs.join("\n"));
        let eng = crate::llm::Engine::load(&crate::llm::resolve(None).unwrap()).unwrap();
        println!("ANSWER: {}", eng.reply_live(&system, &[(true, q)], &crate::llm::Live::default()).unwrap());
    }
}

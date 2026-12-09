//! Built-in GitReverse: turn a GitHub repo into a "reverse-engineered prompt"
//! (a brief an AI coding assistant can use to rebuild the project).

use serde_json::{Value, json};

use crate::claude::MODEL;
const README_LIMIT: usize = 12_000;
const TREE_LIMIT: usize = 300;

pub struct Repo {
    pub full_name: String,
    pub description: String,
    pub language: String,
    pub license: String,
    pub stars: u64,
    pub topics: Vec<String>,
    pub readme: String,
    pub tree: Vec<String>,
}

pub struct Reversed {
    pub repo: Repo,
    pub prompt: String,
    pub source: String, // how the prompt was produced, shown in the UI
}

/// Accepts "owner/repo", github.com / gitreverse.com URLs. Returns None for org-only links.
pub fn parse_repo(input: &str) -> Option<(String, String)> {
    let s = input.trim().trim_end_matches('/');
    let s = s.split_once("://").map_or(s, |(_, rest)| rest);
    let s = ["github.com/", "www.github.com/", "gitreverse.com/", "www.gitreverse.com/"]
        .iter()
        .find_map(|p| s.strip_prefix(p))
        .unwrap_or(s);
    let mut parts = s.split('/');
    let (owner, repo) = (parts.next()?, parts.next()?.trim_end_matches(".git"));
    let ok = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    (ok(owner) && ok(repo)).then(|| (owner.to_string(), repo.to_string()))
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn gh(path: &str, raw: bool) -> Result<String, String> {
    let url = format!("https://api.github.com{path}");
    let token = env("GITHUB_TOKEN");
    let client = crate::net::Client::new(Some(std::time::Duration::from_secs(30)));
    let mut resp = client
        .run(|a| {
            let mut req = a.get(&url).header("Accept", if raw { "application/vnd.github.raw" } else { "application/vnd.github+json" });
            if let Some(t) = &token {
                req = req.header("Authorization", &format!("Bearer {t}"));
            }
            req.call()
        })
        .map_err(|e| match e {
        ureq::Error::StatusCode(403 | 429) => "GitHub rate limit hit; set GITHUB_TOKEN and retry".to_string(),
        ureq::Error::StatusCode(404) => "Repository not found (or private)".to_string(),
        e => format!("GitHub request failed: {e}"),
    })?;
    resp.body_mut().with_config().limit(20 << 20).read_to_string().map_err(|e| e.to_string())
}

fn fetch(owner: &str, name: &str) -> Result<Repo, String> {
    let meta: Value = serde_json::from_str(&gh(&format!("/repos/{owner}/{name}"), false)?).map_err(|e| e.to_string())?;
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    let branch = s(&meta["default_branch"]);
    let readme = gh(&format!("/repos/{owner}/{name}/readme"), true).unwrap_or_default();
    let tree: Vec<String> = gh(&format!("/repos/{owner}/{name}/git/trees/{branch}?recursive=1"), false)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|t| t["tree"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|e| format!("{}{}", s(&e["path"]), if e["type"] == "tree" { "/" } else { "" }))
        .collect();
    Ok(Repo {
        full_name: s(&meta["full_name"]),
        description: s(&meta["description"]),
        language: s(&meta["language"]),
        license: s(&meta["license"]["spdx_id"]),
        stars: meta["stargazers_count"].as_u64().unwrap_or(0),
        topics: meta["topics"].as_array().map(|a| a.iter().map(s).collect()).unwrap_or_default(),
        readme,
        tree,
    })
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Shallowest paths first so the overview survives the cut on huge repos.
fn tree_summary(tree: &[String]) -> String {
    let mut t: Vec<&String> = tree.iter().collect();
    t.sort_by_key(|p| (p.trim_end_matches('/').matches('/').count(), p.as_str()));
    let mut out: Vec<&str> = t.iter().take(TREE_LIMIT).map(|p| p.as_str()).collect();
    out.sort();
    let mut s = out.join("\n");
    if tree.len() > TREE_LIMIT {
        s += &format!("\n... ({} more paths)", tree.len() - TREE_LIMIT);
    }
    s
}

fn context(r: &Repo) -> String {
    format!(
        "Repository: {}\nDescription: {}\nPrimary language: {}\nLicense: {}\nStars: {}\nTopics: {}\n\n<file_tree>\n{}\n</file_tree>\n\n<readme>\n{}\n</readme>",
        r.full_name,
        r.description,
        r.language,
        r.license,
        r.stars,
        r.topics.join(", "),
        tree_summary(&r.tree),
        truncate(&r.readme, README_LIMIT),
    )
}

/// Offline prompt when no Claude credentials are configured.
fn template(r: &Repo) -> String {
    let manifests: Vec<&str> = r
        .tree
        .iter()
        .map(String::as_str)
        .filter(|p| {
            let f = p.rsplit('/').next().unwrap_or(p);
            [
                "Cargo.toml", "package.json", "pyproject.toml", "setup.py", "go.mod", "CMakeLists.txt",
                "Makefile", "meson.build", "build.gradle", "pom.xml", "Dockerfile", "configure.ac",
            ]
            .contains(&f)
        })
        .take(15)
        .collect();
    let top: Vec<&str> = r.tree.iter().map(String::as_str).filter(|p| !p.trim_end_matches('/').contains('/')).collect();
    format!(
        "Build a project equivalent to {name}: {desc}\n\n\
         Use {lang} as the primary language.{topics}\n\n\
         Reproduce this top-level layout:\n{top}\n\n\
         Build system / manifests to recreate:\n{manifests}\n\n\
         Follow the behaviour, features, CLI/API surface and build steps described in the project's README below. \
         Deliver a runnable project with build instructions and tests.\n\n--- README (excerpt) ---\n{readme}",
        name = r.full_name,
        desc = if r.description.is_empty() { "(no description)" } else { &r.description },
        lang = if r.language.is_empty() { "the original project's language" } else { &r.language },
        topics = if r.topics.is_empty() { String::new() } else { format!(" Domain: {}.", r.topics.join(", ")) },
        top = top.iter().map(|p| format!("- {p}")).collect::<Vec<_>>().join("\n"),
        manifests = if manifests.is_empty() { "- (none detected)".into() } else { manifests.iter().map(|p| format!("- {p}")).collect::<Vec<_>>().join("\n") },
        readme = truncate(&r.readme, 3000),
    )
}

const SYSTEM: &str = "You reverse-engineer GitHub repositories into a single prompt. Given a repository's metadata, \
file tree and README, write one self-contained prompt that an AI coding assistant could follow to build an \
equivalent project from scratch: purpose, core features, architecture and module layout, languages, \
dependencies and build system, interfaces (CLI/API/UI), and how to verify it works. Write only the prompt, \
in plain prose with short lists where useful. No preamble.";

fn claude(r: &Repo) -> Result<String, String> {
    let cred = crate::claude::auth().ok_or("no credentials")?;
    let system = if cred.oauth {
        json!([{"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."}, {"type": "text", "text": SYSTEM}])
    } else {
        json!(SYSTEM)
    };
    let mut body = json!({
        "model": MODEL,
        "max_tokens": 16000,
        "output_config": {"effort": "medium"},
        "system": system,
        "messages": [{"role": "user", "content": context(r)}],
    });
    if !cred.oauth {
        body["fallbacks"] = json!("default");
    }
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
    let v: Value = resp.body_mut().read_json().map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("Claude API {}: {}", status.as_u16(), v["error"]["message"].as_str().unwrap_or("unknown error")));
    }
    if v["stop_reason"] == "refusal" {
        return Err("Claude declined this repository".into());
    }
    let text: String = v["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["type"] == "text")
        .filter_map(|b| b["text"].as_str())
        .collect();
    if text.trim().is_empty() { Err("Claude returned no text".into()) } else { Ok(text) }
}

/// Blocking: run on a background thread.
pub fn reverse(owner: &str, name: &str) -> Result<Reversed, String> {
    let repo = fetch(owner, name)?;
    let (prompt, source) = match claude(&repo) {
        Ok(p) => (p, format!("Generated by {MODEL}")),
        Err(e) if e == "no credentials" => {
            (template(&repo), "Offline template. Set ANTHROPIC_API_KEY for an AI-written prompt.".into())
        }
        Err(e) => (template(&repo), format!("{e}. Showing offline template instead.")),
    };
    Ok(Reversed { repo, prompt, source })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_repo_inputs() {
        let ghidra = Some(("NationalSecurityAgency".into(), "ghidra".into()));
        assert_eq!(parse_repo("NationalSecurityAgency/ghidra"), ghidra);
        assert_eq!(parse_repo("https://github.com/NationalSecurityAgency/ghidra/"), ghidra);
        assert_eq!(parse_repo("https://gitreverse.com/NationalSecurityAgency/ghidra"), ghidra);
        assert_eq!(parse_repo("github.com/x/y.git"), Some(("x".into(), "y".into())));
        assert_eq!(parse_repo("https://gitreverse.com/mandiant"), None); // org only
        assert_eq!(parse_repo("ghidra"), None);
        assert_eq!(parse_repo("a b/c"), None);
    }

    #[test]
    fn template_and_tree_are_bounded() {
        let tree: Vec<String> = (0..1000).map(|i| format!("src/deep/f{i}.rs")).chain(["Cargo.toml".into(), "src/".into()]).collect();
        let r = Repo {
            full_name: "o/r".into(), description: String::new(), language: "Rust".into(), license: String::new(),
            stars: 0, topics: vec![], readme: "é".repeat(10_000), tree,
        };
        let s = tree_summary(&r.tree);
        assert!(s.contains("Cargo.toml") && s.contains("(702 more paths)"));
        assert!(template(&r).contains("- Cargo.toml"));
        assert!(context(&r).len() < 40_000);
    }
}

#[cfg(test)]
mod live {
    #[test]
    #[ignore = "network"]
    fn reverses_real_repo() {
        let r = super::reverse("x64dbg", "x64dbg").unwrap();
        assert_eq!(r.repo.full_name, "x64dbg/x64dbg");
        assert!(!r.repo.tree.is_empty() && !r.repo.readme.is_empty());
        println!("{}\n---\n{}", r.source, &r.prompt[..r.prompt.len().min(800)]);
    }
}

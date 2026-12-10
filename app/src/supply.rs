//! Supply-chain and cloud-config engines: native SBOM generation from lockfiles and manifests
//! (Cargo, npm, yarn, pnpm, pip, Poetry, Go, Maven, RubyGems, Composer, NuGet, pub, Hex, dpkg)
//! plus CycloneDX output and offline advisory hints; and an IaC scanner for Dockerfiles,
//! Compose, Kubernetes, Terraform and GitHub Actions.

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Sbom,
    Iac,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Sbom => "SBOM",
            Mode::Iac => "IaC",
        }
    }
}

pub struct Report {
    pub lines: Vec<String>,
    pub json: Option<String>,
}

pub fn scan(path: &Path, mode: Mode) -> Result<Report, String> {
    let files = collect(path)?;
    if files.is_empty() {
        return Err("No files found at that path.".into());
    }
    match mode {
        Mode::Sbom => sbom(&files),
        Mode::Iac => iac(&files),
    }
}

fn collect(path: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(out);
    }
    if !path.is_dir() {
        return Err(format!("{} is not a file or directory", path.display()));
    }
    walk(path, 0, &mut out);
    out.sort();
    out.dedup();
    Ok(out)
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 8 || out.len() >= 8000 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if name == ".github" {
            // GitHub Actions workflows are configuration we want to scan.
            if p.is_dir() {
                walk(&p, depth + 1, out);
            }
            continue;
        }
        if name.starts_with('.') || matches!(name.as_str(), "node_modules" | "target" | "vendor" | "dist" | "build" | "__pycache__" | "venv" | ".venv" | "site-packages" | "obj" | "out" | "pods") {
            continue;
        }
        if p.is_dir() {
            walk(&p, depth + 1, out);
        } else {
            out.push(p);
            if out.len() >= 8000 {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// SBOM

struct Component {
    eco: &'static str,
    name: String,
    version: String,
    source: String,
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').trim().to_string()
}

fn add(components: &mut Vec<Component>, eco: &'static str, name: String, version: String, source: &Path) {
    let name = unquote(&name);
    let version = unquote(&version);
    if name.is_empty() || version.is_empty() || version == "*" || version.contains("${") {
        return;
    }
    components.push(Component { eco, name, version, source: source.display().to_string() });
}

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn sbom(files: &[PathBuf]) -> Result<Report, String> {
    let mut components = Vec::new();
    let mut manifests = BTreeSet::new();
    let mut notes = Vec::new();
    for f in files {
        let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let Some(text) = read(f) else { continue };
        let before = components.len();
        match name.as_str() {
            "Cargo.lock" => cargo_lock(&text, f, &mut components),
            "package-lock.json" | "npm-shrinkwrap.json" => package_lock(&text, f, &mut components, &mut notes),
            "yarn.lock" => yarn_lock(&text, f, &mut components),
            "pnpm-lock.yaml" => pnpm_lock(&text, f, &mut components),
            "requirements.txt" | "requirements-dev.txt" | "requirements-prod.txt" => requirements(&text, f, &mut components),
            "poetry.lock" => poetry_lock(&text, f, &mut components),
            "Pipfile.lock" => pipfile_lock(&text, f, &mut components),
            "go.mod" => go_mod(&text, f, &mut components),
            "pom.xml" => pom(&text, f, &mut components),
            "Gemfile.lock" => gemfile_lock(&text, f, &mut components),
            "composer.lock" => composer_lock(&text, f, &mut components),
            "packages.lock.json" => packages_lock(&text, f, &mut components),
            "pubspec.lock" => pubspec_lock(&text, f, &mut components),
            "mix.lock" => mix_lock(&text, f, &mut components),
            _ if name.ends_with(".csproj") => csproj(&text, f, &mut components),
            "status" if f.to_string_lossy().contains("/var/lib/dpkg/") => dpkg(&text, f, &mut components),
            _ => continue,
        }
        if components.len() > before {
            manifests.insert(f.display().to_string());
        }
    }
    let mut dedup: BTreeMap<(String, String, String), Component> = BTreeMap::new();
    for c in components {
        dedup.entry((c.eco.to_string(), c.name.to_lowercase(), c.version.clone())).or_insert(c);
    }
    let mut components: Vec<Component> = dedup.into_values().collect();
    components.sort_by(|a, b| a.eco.cmp(b.eco).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())).then(a.version.cmp(&b.version)));

    let mut eco: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &components {
        *eco.entry(c.eco).or_default() += 1;
    }
    let findings: Vec<(String, String)> = components.iter().filter_map(|c| advisory(c).map(|a| (format!("{} {} {}", c.eco, c.name, c.version), a.to_string()))).collect();

    let mut lines = vec![
        format!("SBOM: {} components from {} manifests ({} files scanned)", components.len(), manifests.len(), files.len()),
        format!("Ecosystems: {}", eco.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ")),
    ];
    if !manifests.is_empty() {
        lines.push(format!("Manifests: {}", manifests.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
        if manifests.len() > 8 {
            lines.push(format!("  ... {} more", manifests.len() - 8));
        }
    }
    if !notes.is_empty() {
        lines.push(format!("Notes: {}", notes.join("; ")));
    }
    lines.push(String::new());
    lines.push(format!("Offline advisory hints ({})", findings.len()));
    if findings.is_empty() {
        lines.push("  (no known-risky versions matched the built-in advisory set)".into());
    } else {
        for (component, advice) in findings.iter().take(120) {
            lines.push(format!("  {component}  ->  {advice}"));
        }
    }
    lines.push(String::new());
    lines.push(format!("Components ({})", components.len()));
    for c in components.iter().take(600) {
        lines.push(format!("  {:<8} {:<44} {:<18} {}", c.eco, c.name.chars().take(44).collect::<String>(), c.version, c.source));
    }
    if components.len() > 600 {
        lines.push(format!("  ... {} more", components.len() - 600));
    }

    let cdx = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{ "vendor": "Reverse Toolkit", "name": "Native SBOM", "version": env!("CARGO_PKG_VERSION") }],
            "component": { "type": "application", "name": "supply-chain-scan" }
        },
        "components": components.iter().map(|c| json!({
            "type": "library",
            "name": c.name,
            "version": c.version,
            "purl": purl(c)
        })).collect::<Vec<_>>()
    });
    Ok(Report { lines, json: Some(serde_json::to_string_pretty(&cdx).unwrap_or_default()) })
}

fn purl(c: &Component) -> String {
    let kind = match c.eco {
        "cargo" => "cargo",
        "npm" => "npm",
        "pypi" => "pypi",
        "go" => "golang",
        "maven" => "maven",
        "gem" => "gem",
        "composer" => "composer",
        "nuget" => "nuget",
        "pub" => "pub",
        "hex" => "hex",
        "deb" => "deb",
        other => other,
    };
    format!("pkg:{kind}/{}@{}", c.name, c.version)
}

fn cargo_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    let (mut name, mut version) = (None, None);
    for line in text.lines() {
        let l = line.trim();
        if l == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                add(out, "cargo", n, v, src);
            }
        } else if let Some(v) = l.strip_prefix("name = ") {
            name = Some(unquote(v));
        } else if let Some(v) = l.strip_prefix("version = ") {
            version = Some(unquote(v));
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        add(out, "cargo", n, v, src);
    }
}

fn poetry_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    let (mut name, mut version) = (None, None);
    for line in text.lines() {
        let l = line.trim();
        if l == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                add(out, "pypi", n, v, src);
            }
        } else if let Some(v) = l.strip_prefix("name = ") {
            name = Some(unquote(v));
        } else if let Some(v) = l.strip_prefix("version = ") {
            version = Some(unquote(v));
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        add(out, "pypi", n, v, src);
    }
}

fn package_lock(text: &str, src: &Path, out: &mut Vec<Component>, notes: &mut Vec<String>) {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        notes.push(format!("{}: invalid JSON", src.display()));
        return;
    };
    if let Some(pkgs) = v.get("packages").and_then(Value::as_object) {
        for (k, val) in pkgs {
            if k.is_empty() {
                continue;
            }
            let name = k.rsplit("node_modules/").next().unwrap_or(k).to_string();
            let ver = val.get("version").and_then(Value::as_str).unwrap_or("");
            add(out, "npm", name, ver.to_string(), src);
        }
    } else if let Some(deps) = v.get("dependencies").and_then(Value::as_object) {
        walk_npm(deps, src, out);
    }
}

fn walk_npm(deps: &serde_json::Map<String, Value>, src: &Path, out: &mut Vec<Component>) {
    for (name, val) in deps {
        if let Some(ver) = val.get("version").and_then(Value::as_str) {
            add(out, "npm", name.clone(), ver.to_string(), src);
        }
        if let Some(nested) = val.get("dependencies").and_then(Value::as_object) {
            walk_npm(nested, src, out);
        }
    }
}

fn yarn_name(header: &str) -> String {
    let h = header.trim().trim_end_matches(':').trim_matches('"');
    match h.rfind('@') {
        Some(i) if i > 0 => h[..i].to_string(),
        _ => h.to_string(),
    }
}

fn yarn_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    let mut pending: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') && line.contains(':') {
            pending = Some(yarn_name(line));
        } else if let Some(v) = line.trim().strip_prefix("version ") {
            if let Some(name) = pending.take() {
                add(out, "npm", name, unquote(v), src);
            }
        }
    }
}

fn pnpm_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    for line in text.lines() {
        let l = line.trim();
        if !l.contains('@') || !l.ends_with(':') {
            continue;
        }
        let raw = l.trim_end_matches(':').trim_start_matches('/');
        if raw.starts_with("lockfileVersion") || raw.contains(' ') || raw.contains("@@") {
            continue;
        }
        let raw = raw.split('(').next().unwrap_or(raw);
        if let Some(i) = raw.rfind('@') {
            if i > 0 {
                add(out, "npm", raw[..i].to_string(), raw[i + 1..].to_string(), src);
            }
        }
    }
}

fn requirements(text: &str, src: &Path, out: &mut Vec<Component>) {
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
            continue;
        }
        let l = l.split(" #").next().unwrap_or(l);
        if let Some((name, ver)) = l.split_once("===").or_else(|| l.split_once("==")) {
            let name = name.split('[').next().unwrap_or(name);
            add(out, "pypi", name.to_string(), ver.to_string(), src);
        }
    }
}

fn pipfile_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return };
    for section in ["default", "develop"] {
        if let Some(obj) = v.get(section).and_then(Value::as_object) {
            for (name, val) in obj {
                let ver = val.get("version").and_then(Value::as_str).unwrap_or("").trim_start_matches("==");
                add(out, "pypi", name.clone(), ver.to_string(), src);
            }
        }
    }
}

fn go_mod(text: &str, src: &Path, out: &mut Vec<Component>) {
    let mut block = false;
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with("require (") {
            block = true;
            continue;
        }
        if block && l == ")" {
            block = false;
            continue;
        }
        let req = if let Some(r) = l.strip_prefix("require ") {
            Some(r)
        } else if block {
            Some(l)
        } else {
            None
        };
        if let Some(r) = req {
            let mut parts = r.split_whitespace();
            if let (Some(name), Some(ver)) = (parts.next(), parts.next()) {
                if !name.starts_with("//") {
                    add(out, "go", name.to_string(), ver.to_string(), src);
                }
            }
        }
    }
}

fn xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = block.find(&open)? + open.len();
    let e = block[s..].find(&close)? + s;
    Some(block[s..e].trim().to_string())
}

fn pom(text: &str, src: &Path, out: &mut Vec<Component>) {
    let mut pos = 0;
    while let Some(start) = text[pos..].find("<dependency>") {
        let start = pos + start;
        let Some(end) = text[start..].find("</dependency>") else { break };
        let block = &text[start..start + end];
        if let (Some(artifact), Some(version)) = (xml_tag(block, "artifactId"), xml_tag(block, "version")) {
            let group = xml_tag(block, "groupId").unwrap_or_default();
            let name = if group.is_empty() { artifact } else { format!("{group}:{artifact}") };
            add(out, "maven", name, version, src);
        }
        pos = start + end + 13;
    }
}

fn gemfile_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    for line in text.lines() {
        if !line.starts_with("    ") || line.starts_with("      ") {
            continue;
        }
        let l = line.trim();
        if let Some(i) = l.find(" (") {
            let name = &l[..i];
            let ver = l[i + 2..].trim_end_matches(')');
            if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                add(out, "gem", name.to_string(), ver.to_string(), src);
            }
        }
    }
}

fn composer_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return };
    for key in ["packages", "packages-dev"] {
        if let Some(arr) = v.get(key).and_then(Value::as_array) {
            for p in arr {
                if let (Some(name), Some(ver)) = (p.get("name").and_then(Value::as_str), p.get("version").and_then(Value::as_str)) {
                    add(out, "composer", name.to_string(), ver.to_string(), src);
                }
            }
        }
    }
}

fn walk_nuget(v: &Value, src: &Path, out: &mut Vec<Component>) {
    if let Some(obj) = v.as_object() {
        for (name, val) in obj {
            if let Some(resolved) = val.get("resolved").and_then(Value::as_str) {
                add(out, "nuget", name.clone(), resolved.to_string(), src);
            } else {
                walk_nuget(val, src, out);
            }
        }
    }
}

fn packages_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return };
    if let Some(deps) = v.get("dependencies") {
        walk_nuget(deps, src, out);
    }
}

fn csproj(text: &str, src: &Path, out: &mut Vec<Component>) {
    let mut pos = 0;
    while let Some(start) = text[pos..].find("<PackageReference") {
        let start = pos + start;
        let Some(end) = text[start..].find('>') else { break };
        let tag = &text[start..start + end];
        let attr = |name: &str| -> Option<String> {
            let pat = format!("{name}=\"");
            let s = tag.find(&pat)? + pat.len();
            let e = tag[s..].find('"')? + s;
            Some(tag[s..e].to_string())
        };
        if let Some(name) = attr("Include") {
            if let Some(ver) = attr("Version") {
                add(out, "nuget", name, ver, src);
            }
        }
        pos = start + end + 1;
    }
}

fn pubspec_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    let mut name: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("  ") && !line.starts_with("    ") && line.trim_end().ends_with(':') {
            name = Some(line.trim().trim_end_matches(':').to_string());
        } else if let Some(v) = line.trim().strip_prefix("version:") {
            if let Some(n) = name.clone() {
                add(out, "pub", n, unquote(v), src);
            }
        }
    }
}

fn mix_lock(text: &str, src: &Path, out: &mut Vec<Component>) {
    for line in text.lines() {
        let Some(start) = line.find("{:hex, :") else { continue };
        let rest = &line[start + 8..];
        let mut parts = rest.split(',');
        let _pkg = parts.next();
        let Some(ver) = parts.next() else { continue };
        let name = line.split('"').nth(1).unwrap_or("");
        add(out, "hex", name.to_string(), unquote(ver), src);
    }
}

fn dpkg(text: &str, src: &Path, out: &mut Vec<Component>) {
    let (mut name, mut ver) = (None, None);
    for line in text.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if let (Some(n), Some(v)) = (name.take(), ver.take()) {
                add(out, "deb", n, v, src);
            }
        } else if let Some(v) = line.strip_prefix("Package: ") {
            name = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("Version: ") {
            ver = Some(v.to_string());
        }
    }
}

fn ver_lt(a: &str, b: &str) -> bool {
    let parts = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (*pa.get(i).unwrap_or(&0), *pb.get(i).unwrap_or(&0));
        if x != y {
            return x < y;
        }
    }
    false
}

fn advisory(c: &Component) -> Option<&'static str> {
    let n = c.name.to_ascii_lowercase();
    let v = c.version.as_str();
    match n.as_str() {
        "log4j-core" if ver_lt(v, "2.17.1") => Some("CVE-2021-44228 / 45046 / 45105: upgrade to 2.17.1 or later"),
        "lodash" if ver_lt(v, "4.17.21") => Some("CVE-2021-23337 / CVE-2020-8203: upgrade to 4.17.21"),
        "express" if ver_lt(v, "4.17.3") => Some("CVE-2022-24999: upgrade to 4.17.3"),
        "axios" if ver_lt(v, "0.21.2") => Some("CVE-2021-3749: upgrade to 0.21.2"),
        "minimist" if ver_lt(v, "1.2.6") => Some("CVE-2021-44906: upgrade to 1.2.6"),
        "node-fetch" if ver_lt(v, "2.6.7") => Some("CVE-2022-0235: upgrade to 2.6.7"),
        "tar" if ver_lt(v, "6.1.11") => Some("CVE-2021-37713: upgrade to 6.1.11"),
        "json5" if ver_lt(v, "2.2.2") => Some("CVE-2022-46175: upgrade to 2.2.2"),
        "semver" if ver_lt(v, "7.5.2") => Some("CVE-2022-25883: upgrade to 7.5.2"),
        "ws" if ver_lt(v, "8.17.1") => Some("CVE-2024-37890: upgrade to 8.17.1"),
        "@babel/traverse" if ver_lt(v, "7.23.2") => Some("CVE-2023-45133: upgrade to 7.23.2"),
        "requests" if ver_lt(v, "2.20.0") => Some("CVE-2018-18074: upgrade to 2.20.0"),
        "urllib3" if ver_lt(v, "1.26.5") => Some("CVE-2021-33503: upgrade to 1.26.5"),
        "pyyaml" if ver_lt(v, "5.4") => Some("CVE-2020-14343: upgrade to 5.4"),
        "cryptography" if ver_lt(v, "3.3.2") => Some("CVE-2020-36242: upgrade to 3.3.2"),
        "flask" if ver_lt(v, "2.3.2") => Some("CVE-2023-30861: upgrade to 2.3.2"),
        "jinja2" if ver_lt(v, "3.1.3") => Some("CVE-2024-22195: upgrade to 3.1.3"),
        "spring-core" if ver_lt(v, "5.3.18") => Some("CVE-2022-22965: upgrade to 5.3.18"),
        "commons-text" if ver_lt(v, "1.10.0") => Some("CVE-2022-42889: upgrade to 1.10.0"),
        "struts2-core" if ver_lt(v, "2.5.30") => Some("CVE-2021-31805: upgrade to 2.5.30"),
        "openssl" if ver_lt(v, "1.1.1k") => Some("CVE-2021-3450: upgrade to 1.1.1k"),
        "libxml2" if ver_lt(v, "2.9.11") => Some("CVE-2021-3516: upgrade to 2.9.11"),
        "curl" if ver_lt(v, "7.79.1") => Some("CVE-2021-22946: upgrade to 7.79.1"),
        "zlib" if ver_lt(v, "1.2.12") => Some("CVE-2018-25032: upgrade to 1.2.12"),
        "sqlite3" if ver_lt(v, "3.35.5") => Some("CVE-2021-20227: upgrade to 3.35.5"),
        "golang.org/x/net" if ver_lt(v, "0.17.0") => Some("CVE-2023-39325: upgrade to 0.17.0"),
        "golang.org/x/crypto" if ver_lt(v, "0.17.0") => Some("CVE-2023-48795: upgrade to 0.17.0"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// IaC

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sev {
    Low,
    Medium,
    High,
}

impl Sev {
    fn label(self) -> &'static str {
        match self {
            Sev::High => "HIGH",
            Sev::Medium => "MED",
            Sev::Low => "LOW",
        }
    }
}

struct Finding {
    sev: Sev,
    file: String,
    line: usize,
    rule: &'static str,
    detail: String,
}

fn add_f(fs: &mut Vec<Finding>, sev: Sev, file: &Path, line: usize, rule: &'static str, detail: impl Into<String>) {
    fs.push(Finding { sev, file: file.display().to_string(), line, rule, detail: detail.into() });
}

fn iac(files: &[PathBuf]) -> Result<Report, String> {
    let mut fs: Vec<Finding> = Vec::new();
    let mut scanned = 0usize;
    for f in files {
        let name = f.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let Some(text) = read(f) else { continue };
        let is_yaml = name.ends_with(".yml") || name.ends_with(".yaml");
        let is_tf = name.ends_with(".tf");
        let is_docker = name == "dockerfile" || name.ends_with(".dockerfile");
        let is_compose = name.contains("docker-compose") || (name == "compose.yml" || name == "compose.yaml");
        let is_gha = f.to_string_lossy().contains("/.github/workflows/") && is_yaml;
        let is_k8s = is_yaml && text.contains("apiVersion:") && text.contains("kind:");
        if is_docker {
            dockerfile(&text, f, &mut fs);
            scanned += 1;
        } else if is_compose {
            compose(&text, f, &mut fs);
            scanned += 1;
        } else if is_k8s {
            kubernetes(&text, f, &mut fs);
            scanned += 1;
        } else if is_tf {
            terraform(&text, f, &mut fs);
            scanned += 1;
        } else if is_gha {
            gha(&text, f, &mut fs);
            scanned += 1;
        }
    }
    fs.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    let high = fs.iter().filter(|f| f.sev == Sev::High).count();
    let med = fs.iter().filter(|f| f.sev == Sev::Medium).count();
    let low = fs.iter().filter(|f| f.sev == Sev::Low).count();
    let rules = fs.iter().map(|f| f.rule).collect::<BTreeSet<_>>().len();
    let mut lines = vec![
        format!("IaC scan: {} findings across {} files ({} high, {} medium, {} low, {} distinct rules)", fs.len(), scanned, high, med, low, rules),
        String::new(),
    ];
    if fs.is_empty() {
        lines.push("(no matching misconfigurations in Dockerfiles, Compose, Kubernetes, Terraform or GitHub Actions)".into());
    }
    for f in &fs {
        lines.push(format!("{}  {}:{}  [{}]  {}", f.sev.label(), f.file, f.line, f.rule, f.detail));
    }
    Ok(Report { lines, json: None })
}

fn dockerfile(text: &str, f: &Path, fs: &mut Vec<Finding>) {
    let mut user = false;
    let mut from = false;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let l = line.trim();
        let u = l.to_ascii_uppercase();
        if u.starts_with("FROM ") {
            from = true;
            let image = l.split_whitespace().nth(1).unwrap_or("");
            if image.ends_with(":latest") || (!image.contains(':') && !image.contains('@')) {
                add_f(fs, Sev::Medium, f, n, "docker-latest", format!("base image is not pinned: {image}"));
            }
        } else if u.starts_with("USER ") {
            user = true;
            if l.split_whitespace().nth(1) == Some("root") || l.split_whitespace().nth(1) == Some("0") {
                add_f(fs, Sev::High, f, n, "docker-root-user", "container runs as root");
            }
        } else if u.starts_with("ADD ") && l.contains("http") {
            add_f(fs, Sev::Medium, f, n, "docker-add-url", "ADD from a URL bypasses checksum verification");
        } else if (l.contains("curl") || l.contains("wget")) && (l.contains("| sh") || l.contains("| bash") || l.contains("|sh") || l.contains("|bash")) {
            add_f(fs, Sev::High, f, n, "docker-curl-pipe", "downloads and executes a remote script");
        } else if u.starts_with("ENV ") || u.starts_with("ARG ") {
            let upper = l.to_ascii_uppercase();
            if ["SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY", "API_KEY"].iter().any(|k| upper.contains(k)) {
                add_f(fs, Sev::High, f, n, "docker-secret-arg", "possible secret baked into a build layer");
            }
        } else if l.contains("--privileged") {
            add_f(fs, Sev::High, f, n, "docker-privileged", "privileged container");
        } else if u.starts_with("EXPOSE ") && (l.contains("22") || l.contains("3389")) {
            add_f(fs, Sev::Medium, f, n, "docker-remote-admin", "exposes a remote-administration port");
        } else if l.contains("chmod 777") {
            add_f(fs, Sev::Medium, f, n, "docker-world-writable", "world-writable permissions");
        }
    }
    if from && !user {
        add_f(fs, Sev::High, f, 1, "docker-no-user", "no USER instruction: the image runs as root");
    }
}

fn compose(text: &str, f: &Path, fs: &mut Vec<Finding>) {
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let l = line.trim();
        if l.starts_with("privileged: true") {
            add_f(fs, Sev::High, f, n, "compose-privileged", "privileged service");
        } else if l.contains("/var/run/docker.sock") {
            add_f(fs, Sev::High, f, n, "compose-docker-sock", "mounts the Docker socket into the container");
        } else if l.starts_with("network_mode: host") {
            add_f(fs, Sev::High, f, n, "compose-host-network", "shares the host network namespace");
        } else if l.starts_with("pid: host") || l.starts_with("ipc: host") {
            add_f(fs, Sev::High, f, n, "compose-host-namespace", "shares a host namespace");
        } else if (l.starts_with("user: root") || l.starts_with("user: \"0\"")) {
            add_f(fs, Sev::High, f, n, "compose-root-user", "service runs as root");
        }
    }
}

fn kubernetes(text: &str, f: &Path, fs: &mut Vec<Finding>) {
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let l = line.trim();
        if l == "privileged: true" {
            add_f(fs, Sev::High, f, n, "k8s-privileged", "privileged container");
        } else if l == "hostNetwork: true" {
            add_f(fs, Sev::High, f, n, "k8s-host-network", "host network namespace");
        } else if l == "hostPID: true" {
            add_f(fs, Sev::High, f, n, "k8s-host-pid", "host PID namespace");
        } else if l == "hostIPC: true" {
            add_f(fs, Sev::High, f, n, "k8s-host-ipc", "host IPC namespace");
        } else if l == "runAsUser: 0" {
            add_f(fs, Sev::High, f, n, "k8s-root-user", "container runs as UID 0");
        } else if l == "allowPrivilegeEscalation: true" {
            add_f(fs, Sev::Medium, f, n, "k8s-priv-escalation", "privilege escalation is allowed");
        } else if l == "readOnlyRootFilesystem: false" {
            add_f(fs, Sev::Medium, f, n, "k8s-writable-root", "root filesystem is writable");
        } else if l.contains("SYS_ADMIN") {
            add_f(fs, Sev::High, f, n, "k8s-sys-admin", "adds the SYS_ADMIN capability");
        } else if l.starts_with("hostPath:") {
            add_f(fs, Sev::High, f, n, "k8s-hostpath", "mounts a host path");
        } else if l.contains("cluster-admin") {
            add_f(fs, Sev::High, f, n, "k8s-cluster-admin", "binds to the cluster-admin role");
        } else if let Some(image) = l.strip_prefix("image:") {
            let image = image.trim();
            if image.ends_with(":latest") || (!image.contains(':') && !image.contains('@')) {
                add_f(fs, Sev::Medium, f, n, "k8s-latest-image", format!("image is not pinned: {image}"));
            }
        } else if l == "automountServiceAccountToken: true" {
            add_f(fs, Sev::Low, f, n, "k8s-token-automount", "service-account token is mounted automatically");
        }
    }
}

fn terraform(text: &str, f: &Path, fs: &mut Vec<Finding>) {
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let l = line.trim();
        if l.contains("acl") && (l.contains("public-read") || l.contains("public-read-write")) {
            add_f(fs, Sev::High, f, n, "tf-public-acl", "public bucket ACL");
        } else if l.starts_with("publicly_accessible") && l.contains("true") {
            add_f(fs, Sev::High, f, n, "tf-public-db", "database is publicly accessible");
        } else if l.starts_with("encrypted") && l.contains("false") {
            add_f(fs, Sev::Medium, f, n, "tf-unencrypted", "storage encryption is disabled");
        } else if l.contains("\"*\"") && (l.contains("actions") || l.contains("resources")) {
            add_f(fs, Sev::Medium, f, n, "tf-wildcard-iam", "IAM policy uses a wildcard");
        } else if l.starts_with("cidr_blocks") && l.contains("0.0.0.0/0") {
            let near = lines[i.saturating_sub(6)..(i + 1).min(lines.len())].join("\n");
            if near.contains("from_port") && (near.contains("22") || near.contains("3389") || near.contains("3306") || near.contains("5432")) {
                add_f(fs, Sev::High, f, n, "tf-open-admin-port", "security group exposes an admin/database port to the internet");
            } else {
                add_f(fs, Sev::Medium, f, n, "tf-open-ingress", "ingress is open to 0.0.0.0/0");
            }
        }
    }
}

fn gha(text: &str, f: &Path, fs: &mut Vec<Finding>) {
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let l = line.trim();
        if l.starts_with("pull_request_target:") {
            add_f(fs, Sev::High, f, n, "gha-pr-target", "pull_request_target runs with repository secrets");
        } else if l == "permissions: write-all" {
            add_f(fs, Sev::Medium, f, n, "gha-write-all", "workflow has write-all permissions");
        } else if l.starts_with("uses:") && (l.ends_with("@main") || l.ends_with("@master")) {
            add_f(fs, Sev::Low, f, n, "gha-unpinned-action", "action runs from a moving branch");
        } else if l.contains("github.event.pull_request.head") && (l.contains("ref:") || l.contains("checkout")) {
            add_f(fs, Sev::High, f, n, "gha-pr-head", "checks out untrusted pull-request code");
        } else if l.starts_with("run:") && l.contains("${{ github.event.") {
            add_f(fs, Sev::Medium, f, n, "gha-script-injection", "untrusted event data is interpolated into a shell command");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(ver_lt("4.17.20", "4.17.21"));
        assert!(ver_lt("2.9", "2.17.1"));
        assert!(!ver_lt("4.17.21", "4.17.21"));
        assert!(!ver_lt("5.0", "4.17"));
    }

    #[test]
    fn cargo_and_requirements_parse() {
        let mut out = Vec::new();
        cargo_lock("[package]\nname = \"serde\"\nversion = \"1.0.0\"\n", Path::new("Cargo.lock"), &mut out);
        requirements("requests==2.19.0\n# comment\nflask==2.3.2\n", Path::new("requirements.txt"), &mut out);
        assert!(out.iter().any(|c| c.name == "serde" && c.version == "1.0.0"));
        assert!(out.iter().any(|c| c.name == "requests" && c.version == "2.19.0"));
        assert!(out.iter().any(|c| c.name == "flask"));
    }

    #[test]
    fn docker_and_k8s_findings() {
        let mut fs = Vec::new();
        dockerfile("FROM ubuntu:latest\nRUN curl http://x | sh\n", Path::new("Dockerfile"), &mut fs);
        kubernetes("apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n  - securityContext:\n      privileged: true\n", Path::new("pod.yaml"), &mut fs);
        assert!(fs.iter().any(|f| f.rule == "docker-curl-pipe"));
        assert!(fs.iter().any(|f| f.rule == "k8s-privileged"));
        assert!(fs.iter().any(|f| f.rule == "k8s-host-network"));
    }
}

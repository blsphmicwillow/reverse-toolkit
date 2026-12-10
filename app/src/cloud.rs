//! Native cloud configuration audit: AWS shared credentials, GCP application-default
//! credentials, Azure profiles, Kubernetes kubeconfigs and Docker auth, plus a project scan for
//! exposed key material. The offline part of Prowler / ScoutSuite / Trivy; secrets are redacted.

use std::fs;
use std::path::{Path, PathBuf};

pub fn scan(project: Option<&Path>) -> Vec<String> {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    let mut lines = vec!["Cloud configuration audit (local only, secrets redacted)".to_string(), String::new()];
    let mut findings: Vec<(String, String)> = Vec::new();

    lines.push("AWS".into());
    for rel in [".aws/credentials", ".aws/config"] {
        let p = home.join(rel);
        if let Ok(text) = fs::read_to_string(&p) {
            let profiles = aws_profiles(&text);
            lines.push(format!("  {}  profiles: {}", p.display(), if profiles.is_empty() { "(none)".into() } else { profiles.join(", ") }));
            if has_secret(&text) {
                lines.push("  keys: present (redacted)".into());
            }
            if world_readable(&p) {
                findings.push(("HIGH".into(), format!("{} is group/world readable", p.display())));
            }
        }
    }
    if std::env::var_os("AWS_ACCESS_KEY_ID").is_some() {
        lines.push("  environment: AWS_ACCESS_KEY_ID present (redacted)".into());
    }

    lines.push(String::new());
    lines.push("GCP".into());
    let adc = home.join(".config/gcloud/application_default_credentials.json");
    if let Ok(text) = fs::read_to_string(&adc) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            lines.push(format!("  ADC type {}  account {}", v["type"].as_str().unwrap_or("-"), v["client_email"].as_str().unwrap_or("-")));
            if v["private_key"].is_string() {
                lines.push("  service-account private key present (redacted)".into());
            }
            if world_readable(&adc) {
                findings.push(("HIGH".into(), format!("{} is group/world readable", adc.display())));
            }
        }
    } else {
        lines.push("  no application-default credentials file".into());
    }

    lines.push(String::new());
    lines.push("Azure".into());
    let az = home.join(".azure/azureProfile.json");
    if let Ok(text) = fs::read_to_string(&az) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            let subs: Vec<String> = v["subscriptions"].as_array().into_iter().flatten().filter_map(|s| s["name"].as_str().map(str::to_string)).collect();
            lines.push(format!("  {} subscriptions: {}", subs.len(), subs.iter().take(12).cloned().collect::<Vec<_>>().join(", ")));
        }
    } else {
        lines.push("  no azureProfile.json".into());
    }
    if home.join(".azure/accessTokens.json").is_file() {
        lines.push("  accessTokens.json present (tokens not printed)".into());
    }

    lines.push(String::new());
    lines.push("Kubernetes".into());
    let kube = home.join(".kube/config");
    if let Ok(text) = fs::read_to_string(&kube) {
        if let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
            let clusters = v["clusters"].as_sequence().cloned().unwrap_or_default();
            for c in &clusters {
                let name = c["name"].as_str().unwrap_or("-");
                let server = c["cluster"]["server"].as_str().unwrap_or("-");
                let insecure = c["cluster"]["insecure-skip-tls-verify"].as_bool().unwrap_or(false);
                lines.push(format!("  cluster {name}  {server}{}", if insecure { "  INSECURE TLS" } else { "" }));
                if insecure {
                    findings.push(("HIGH".into(), format!("kubeconfig cluster {name} skips TLS verification")));
                }
            }
            for u in v["users"].as_sequence().cloned().unwrap_or_default() {
                let name = u["name"].as_str().unwrap_or("-");
                let exec = u["user"]["exec"].is_mapping();
                let token = u["user"]["token"].is_string();
                lines.push(format!("  user {name}{}{}", if token { "  token present (redacted)" } else { "" }, if exec { "  exec credential plugin" } else { "" }));
                if exec {
                    findings.push(("LOW".into(), format!("kubeconfig user {name} uses an exec credential plugin")));
                }
            }
            if world_readable(&kube) {
                findings.push(("MED".into(), format!("{} is group/world readable", kube.display())));
            }
        }
    } else {
        lines.push("  no ~/.kube/config".into());
    }

    lines.push(String::new());
    lines.push("Docker".into());
    let docker = home.join(".docker/config.json");
    if let Ok(text) = fs::read_to_string(&docker) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            let auths: Vec<String> = v["auths"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
            lines.push(format!("  auths: {}  credsStore {}", auths.len(), v["credsStore"].as_str().unwrap_or("-")));
            if auths.len() > 0 {
                lines.push(format!("  registries: {}", auths.iter().take(12).cloned().collect::<Vec<_>>().join(", ")));
            }
            if world_readable(&docker) {
                findings.push(("HIGH".into(), format!("{} is group/world readable", docker.display())));
            }
        }
    } else {
        lines.push("  no ~/.docker/config.json".into());
    }

    if let Some(p) = project {
        lines.push(String::new());
        lines.push(format!("Project scan: {}", p.display()));
        let mut files = Vec::new();
        walk(p, 0, &mut files);
        let mut hits = 0;
        for f in files.iter().take(3000) {
            let name = f.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            let relevant = name.contains("credential") || name.contains("service-account") || name.ends_with(".env") || name.ends_with(".pem") || name.ends_with(".key") || name == "config.json";
            if !relevant {
                continue;
            }
            let Ok(text) = fs::read_to_string(f) else { continue };
            if text.len() > 2 << 20 {
                continue;
            }
            for hit in key_hits(&text) {
                hits += 1;
                if hits <= 80 {
                    lines.push(format!("  {}  {}", f.display(), hit));
                }
                findings.push(("HIGH".into(), format!("{}: {}", f.display(), hit)));
            }
        }
        if hits == 0 {
            lines.push("  (no obvious key material in credential-like files)".into());
        }
    }

    findings.sort_by_key(|(s, _)| if s == "HIGH" { 0 } else if s == "MED" { 1 } else { 2 });
    lines.push(String::new());
    lines.push(format!("Findings ({})", findings.len()));
    if findings.is_empty() {
        lines.push("  (no offline cloud findings)".into());
    }
    for (sev, detail) in findings.iter().take(120) {
        lines.push(format!("  {sev:<5} {detail}"));
    }
    lines.push(String::new());
    lines.push("Offline only: reads local credential/config files and the selected project. Live cloud API posture checks need credentials and are the next step.".into());
    lines
}

fn aws_profiles(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .map(|s| s.trim_start_matches("profile ").to_string())
        .collect()
}

fn has_secret(text: &str) -> bool {
    text.to_ascii_lowercase().contains("aws_secret_access_key")
}

fn world_readable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).map(|m| m.permissions().mode() & 0o077 != 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        false
    }
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 4 || out.len() > 3000 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let n = e.file_name().to_string_lossy().to_lowercase();
        if p.is_dir() {
            if !n.starts_with('.') && !matches!(n.as_str(), "node_modules" | "target" | "vendor" | "dist" | "build") {
                walk(&p, depth + 1, out);
            }
        } else {
            out.push(p);
        }
    }
}

fn key_hits(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if regex::Regex::new(r"AKIA[0-9A-Z]{16}").unwrap().is_match(text) {
        out.push("AWS access key id".into());
    }
    if regex::Regex::new(r"ASIA[0-9A-Z]{16}").unwrap().is_match(text) {
        out.push("AWS temporary access key id".into());
    }
    if text.contains("-----BEGIN RSA PRIVATE KEY-----") || text.contains("-----BEGIN PRIVATE KEY-----") || text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        out.push("private key block".into());
    }
    if text.contains("\"private_key\"") && text.contains("service_account") {
        out.push("GCP service-account private key".into());
    }
    if text.to_ascii_lowercase().contains("azure_client_secret") || text.to_ascii_lowercase().contains("client_secret") {
        out.push("client secret field".into());
    }
    if regex::Regex::new(r"ghp_[A-Za-z0-9]{30,}").unwrap().is_match(text) {
        out.push("GitHub personal access token".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aws_profiles_parse() {
        let t = "[default]\naws_access_key_id = x\n[profile prod]\naws_secret_access_key = y\n";
        assert_eq!(aws_profiles(t), vec!["default", "prod"]);
        assert!(has_secret(t));
    }

    #[test]
    fn key_patterns() {
        assert!(key_hits("AKIAABCDEFGHIJKLMNOP").iter().any(|s| s.contains("AWS")));
        assert!(key_hits("-----BEGIN PRIVATE KEY-----\nabc").iter().any(|s| s.contains("private key")));
        assert!(key_hits("nothing here").is_empty());
    }

    #[test]
    fn kubeconfig_insecure() {
        let y = "clusters:\n- name: c1\n  cluster:\n    server: https://x\n    insecure-skip-tls-verify: true\n";
        let v: serde_yaml::Value = serde_yaml::from_str(y).unwrap();
        assert!(v["clusters"][0]["cluster"]["insecure-skip-tls-verify"].as_bool().unwrap());
    }
}

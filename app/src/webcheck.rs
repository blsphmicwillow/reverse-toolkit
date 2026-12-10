//! Native web security checks: response headers, cookie flags, CORS, allowed methods and a
//! low-impact sensitive-path probe with soft-404 avoidance. The safe, read-only part of ZAP /
//! Nuclei; no exploitation and no brute force.

use serde_yaml::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn client() -> crate::net::Client {
    crate::net::Client::new(Some(Duration::from_secs(10)))
}

fn get(agent: &crate::net::Client, url: &str, extra: &[(&str, &str)]) -> Result<Resp, String> {
    let mut req = agent.run(|a| {
        let mut r = a.get(url);
        for (k, v) in extra {
            r = r.header(*k, *v);
        }
        r.call()
    });
    match &mut req {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let headers = resp.headers().iter().map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string())).collect();
            let body = resp.body_mut().with_config().limit(256 << 10).read_to_string().unwrap_or_default();
            Ok(Resp { status, headers, body })
        }
        Err(ureq::Error::StatusCode(code)) => Ok(Resp { status: *code, headers: Vec::new(), body: String::new() }),
        Err(e) => Err(e.to_string()),
    }
}

pub fn scan(spec: &str) -> Vec<String> {
    let (target, tpl_path) = match spec.split_once('|') {
        Some((t, p)) => (t.trim(), Some(p.trim().to_string())),
        None => (spec.trim(), None),
    };
    let target = target.trim_end_matches('/');
    if target.is_empty() {
        return vec!["Enter a URL or host first, optionally: url | templates.yaml".into()];
    }
    let base = if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        format!("https://{target}")
    };
    let agent = client();
    let mut lines = vec![format!("Target       {base}")];
    let resp = match get(&agent, &base, &[]) {
        Ok(r) => r,
        Err(e) => return vec![format!("Request failed: {e}")],
    };
    let server = header(&resp.headers, "server").unwrap_or("-");
    lines.push(format!("HTTP         {}   server {server}", resp.status));
    lines.push(format!("Body         {} bytes", resp.body.len()));
    lines.push(String::new());

    let mut findings: Vec<(String, String, String)> = Vec::new();
    header_findings(&base, &resp.headers, &mut findings);
    cookie_findings(&resp.headers, &mut findings);

    // CORS: a reflected or wildcard origin is worth reporting.
    if let Ok(cors) = get(&agent, &base, &[("Origin", "https://reverse-toolkit.invalid")]) {
        let allow = header(&cors.headers, "access-control-allow-origin").unwrap_or("");
        let creds = header(&cors.headers, "access-control-allow-credentials").unwrap_or("");
        if allow == "*" && creds.eq_ignore_ascii_case("true") {
            findings.push(("HIGH".into(), "CORS".into(), "wildcard origin with credentials".into()));
        } else if allow.eq_ignore_ascii_case("https://reverse-toolkit.invalid") {
            findings.push(("HIGH".into(), "CORS".into(), "origin is reflected without validation".into()));
        } else if allow == "*" {
            findings.push(("MED".into(), "CORS".into(), "wildcard Access-Control-Allow-Origin".into()));
        }
    }

    // Allowed methods.
    if let Ok(opt) = get(&agent, &base, &[("Access-Control-Request-Method", "TRACE")]) {
        if let Some(allow) = header(&opt.headers, "allow").or_else(|| header(&opt.headers, "access-control-allow-methods")) {
            if allow.to_ascii_uppercase().contains("TRACE") {
                findings.push(("MED".into(), "methods".into(), format!("TRACE advertised: {allow}")));
            }
            if allow.to_ascii_uppercase().contains("PUT") || allow.to_ascii_uppercase().contains("DELETE") {
                findings.push(("LOW".into(), "methods".into(), format!("write methods advertised: {allow}")));
            }
        }
    }

    // Soft 404 baseline.
    let jam = format!("{base}/reverse-toolkit-404-{}", std::process::id());
    let soft = get(&agent, &jam, &[]).ok().map(|r| (r.status, r.body.len()));
    let paths = [
        (".git/HEAD", "HIGH", "Git metadata"),
        (".env", "HIGH", "environment file"),
        ("db.sql", "HIGH", "database dump"),
        ("backup.zip", "HIGH", "backup archive"),
        ("server-status", "MED", "Apache server-status"),
        ("phpinfo.php", "MED", "phpinfo"),
        ("actuator/env", "HIGH", "Spring actuator env"),
        ("actuator/health", "LOW", "Spring actuator health"),
        ("swagger-ui/index.html", "LOW", "Swagger UI"),
        ("v2/api-docs", "LOW", "OpenAPI document"),
        (".well-known/security.txt", "INFO", "security.txt"),
        ("robots.txt", "INFO", "robots.txt"),
    ];
    lines.push("Sensitive paths".into());
    for (path, sev, what) in paths {
        let url = format!("{base}/{path}");
        if let Ok(r) = get(&agent, &url, &[]) {
            if r.status == 200 && !r.body.is_empty() {
                if let Some((ss, sl)) = soft {
                    if ss == 200 && r.body.len().abs_diff(sl) < (sl / 10).max(32) {
                        continue;
                    }
                }
                if looks_like_404(&r.body) {
                    continue;
                }
                lines.push(format!("  {sev:<5} /{path}  {what}  ({} bytes)", r.body.len()));
                if sev != "INFO" {
                    findings.push((sev.into(), "exposed path".into(), format!("/{path} ({what})")));
                }
            }
        }
    }
    if lines.last().map(|l| l == "Sensitive paths").unwrap_or(false) {
        lines.push("  (none of the checked paths answered with distinct content)".into());
    }

    if let Some(tp) = tpl_path {
        lines.push(String::new());
        let (tlines, tfindings) = template_scan(&agent, &base, Path::new(&tp));
        lines.extend(tlines);
        findings.extend(tfindings);
    }

    lines.push(String::new());
    findings.sort_by_key(|(s, _, _)| match s.as_str() { "HIGH" => 0, "MED" => 1, "LOW" => 2, _ => 3 });
    lines.push(format!("Findings ({})", findings.len()));
    if findings.is_empty() {
        lines.push("  (no built-in web checks fired)".into());
    }
    for (sev, cat, detail) in findings.iter().take(120) {
        lines.push(format!("  {sev:<5} {cat:<14} {detail}"));
    }
    lines.push(String::new());
    lines.push("Headers observed".into());
    for (k, v) in resp.headers.iter().filter(|(k, _)| ["server", "content-type", "strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "access-control-allow-origin"].contains(&k.as_str())) {
        lines.push(format!("  {k}: {v}"));
    }
    lines.push(String::new());
    lines.push("Low-impact checks only: a handful of GET/OPTIONS requests. No SQLi, no brute force, no payloads. Authorized targets only.".into());
    lines
}

fn header<'a>(headers: &'a [(String, String)], key: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn header_findings(base: &str, headers: &[(String, String)], out: &mut Vec<(String, String, String)>) {
    let https = base.starts_with("https://");
    if https {
        match header(headers, "strict-transport-security") {
            None => out.push(("MED".into(), "headers".into(), "missing Strict-Transport-Security".into())),
            Some(h) => {
                let low = h.to_ascii_lowercase();
                let max_age = low.split("max-age=").nth(1).and_then(|x| x.split([';', ' ']).next()).and_then(|x| x.trim().parse::<u64>().ok()).unwrap_or(0);
                if max_age < 15_552_000 {
                    out.push(("LOW".into(), "tls".into(), format!("HSTS max-age {max_age} is below six months")));
                }
                if !low.contains("includesubdomains") {
                    out.push(("LOW".into(), "tls".into(), "HSTS does not includeSubDomains".into()));
                }
            }
        }
    }
    if header(headers, "content-security-policy").is_none() {
        out.push(("MED".into(), "headers".into(), "missing Content-Security-Policy".into()));
    }
    if header(headers, "x-content-type-options").map(|v| !v.eq_ignore_ascii_case("nosniff")).unwrap_or(true) {
        out.push(("LOW".into(), "headers".into(), "missing X-Content-Type-Options: nosniff".into()));
    }
    if header(headers, "x-frame-options").is_none() && header(headers, "content-security-policy").map(|v| !v.contains("frame-ancestors")).unwrap_or(true) {
        out.push(("LOW".into(), "headers".into(), "no clickjacking protection".into()));
    }
    if header(headers, "referrer-policy").is_none() {
        out.push(("LOW".into(), "headers".into(), "missing Referrer-Policy".into()));
    }
    if header(headers, "permissions-policy").is_none() {
        out.push(("LOW".into(), "headers".into(), "missing Permissions-Policy".into()));
    }
    if header(headers, "server").is_some_and(|v| v.contains('/')) {
        out.push(("LOW".into(), "headers".into(), format!("server version disclosed: {}", header(headers, "server").unwrap_or(""))));
    }
    if header(headers, "x-powered-by").is_some() {
        out.push(("LOW".into(), "headers".into(), format!("X-Powered-By disclosed: {}", header(headers, "x-powered-by").unwrap_or(""))));
    }
}

fn cookie_findings(headers: &[(String, String)], out: &mut Vec<(String, String, String)>) {
    for (_, v) in headers.iter().filter(|(k, _)| k == "set-cookie") {
        let low = v.to_ascii_lowercase();
        let name = v.split('=').next().unwrap_or("cookie");
        if !low.contains("secure") {
            out.push(("MED".into(), "cookie".into(), format!("{name}: no Secure flag")));
        }
        if !low.contains("httponly") {
            out.push(("MED".into(), "cookie".into(), format!("{name}: no HttpOnly flag")));
        }
        if !low.contains("samesite") {
            out.push(("LOW".into(), "cookie".into(), format!("{name}: no SameSite")));
        }
        if low.contains("samesite=none") && !low.contains("secure") {
            out.push(("HIGH".into(), "cookie".into(), format!("{name}: SameSite=None without Secure")));
        }
        let sensitive_name = ["session", "auth", "token", "sid", "jwt"].iter().any(|k| name.to_ascii_lowercase().contains(k));
        if sensitive_name && (!low.contains("secure") || !low.contains("httponly")) {
            out.push(("MED".into(), "cookie".into(), format!("{name}: session/token cookie lacks Secure+HttpOnly")));
        }
        if name.starts_with("__Host-") && (!low.contains("secure") || !low.contains("path=/") || low.contains("domain=")) {
            out.push(("MED".into(), "cookie".into(), format!("{name}: __Host- prefix contract violated")));
        }
    }
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = false;
    let mut escape = false;
    for c in s.chars() {
        if escape {
            cur.push(c);
            escape = false;
        } else if c == '\\' {
            cur.push(c);
            escape = true;
        } else if c == '"' {
            quote = !quote;
            cur.push(c);
        } else if c == ',' && !quote {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn dsl_text(part: &str, r: &Resp) -> Option<String> {
    let p = part.trim();
    if p.eq_ignore_ascii_case("body") {
        Some(r.body.clone())
    } else if p.eq_ignore_ascii_case("header") || p.eq_ignore_ascii_case("headers") {
        Some(r.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n"))
    } else if p.eq_ignore_ascii_case("all") {
        Some(format!("{}\n{}", r.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n"), r.body))
    } else if p.eq_ignore_ascii_case("tolower(body)") {
        Some(r.body.to_ascii_lowercase())
    } else {
        None
    }
}

fn dsl_eval(expr: &str, r: &Resp) -> bool {
    let e = expr.trim();
    if let Some((a, b)) = e.split_once(" && ") {
        return dsl_eval(a, r) && dsl_eval(b, r);
    }
    if let Some((a, b)) = e.split_once(" || ") {
        return dsl_eval(a, r) || dsl_eval(b, r);
    }
    for op in [">=", "<=", "==", "!=", ">", "<"] {
        if let Some((lhs, rhs)) = e.split_once(op) {
            let Ok(want) = rhs.trim().parse::<i64>() else { return false };
            let got = match lhs.trim() {
                "status_code" => r.status as i64,
                "len(body)" => r.body.len() as i64,
                _ => return false,
            };
            return match op {
                ">=" => got >= want,
                "<=" => got <= want,
                "==" => got == want,
                "!=" => got != want,
                ">" => got > want,
                _ => got < want,
            };
        }
    }
    if let Some(args) = e.strip_prefix("contains(").and_then(|x| x.strip_suffix(')')) {
        let a = split_args(args);
        if a.len() == 2 {
            if let Some(hay) = dsl_text(&a[0], r) {
                let needle = a[1].trim().trim_matches('"');
                return hay.contains(needle);
            }
        }
    }
    if let Some(args) = e.strip_prefix("regex(").and_then(|x| x.strip_suffix(')')) {
        let a = split_args(args);
        if a.len() == 2 {
            let pat = a[0].trim().trim_matches('"');
            if let Some(hay) = dsl_text(&a[1], r) {
                return regex::Regex::new(pat).map(|re| re.is_match(&hay)).unwrap_or(false);
            }
        }
    }
    false
}

fn template_files(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if path.is_file() {
        out.push(path.to_path_buf());
        return out;
    }
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        if depth > 4 || out.len() > 500 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, depth + 1, out);
            } else if p.extension().map(|x| x.to_string_lossy().eq_ignore_ascii_case("yaml") || x.to_string_lossy().eq_ignore_ascii_case("yml")).unwrap_or(false) {
                out.push(p);
            }
        }
    }
    walk(path, 0, &mut out);
    out
}

fn values(v: &Value) -> Vec<String> {
    match v {
        Value::Sequence(s) => s.iter().filter_map(|x| match x {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }).collect(),
        Value::String(s) => vec![s.clone()],
        Value::Number(n) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn matcher_pass(m: &Value, r: &Resp) -> bool {
    let kind = m.get("type").and_then(|x| x.as_str()).unwrap_or("");
    let part = m.get("part").and_then(|x| x.as_str()).unwrap_or("body").to_ascii_lowercase();
    let headers = r.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
    let text = match part.as_str() {
        "header" | "headers" => headers,
        "all" => format!("{headers}\n{}", r.body),
        _ => r.body.clone(),
    };
    let negative = m.get("negative").and_then(|x| x.as_bool()).unwrap_or(false);
    let ok = match kind {
        "status" => {
            let codes = values(m.get("status").unwrap_or(&Value::Null));
            codes.iter().any(|c| c.parse::<u16>().ok() == Some(r.status))
        }
        "size" => {
            let sizes = values(m.get("size").unwrap_or(&Value::Null));
            sizes.iter().any(|c| c.parse::<usize>().ok() == Some(r.body.len()))
        }
        "dsl" => {
            let exprs = m.get("dsl").map(values).unwrap_or_default();
            let all = m.get("condition").and_then(|x| x.as_str()).unwrap_or("and").eq_ignore_ascii_case("and");
            if exprs.is_empty() {
                false
            } else if all {
                exprs.iter().all(|e| dsl_eval(e, r))
            } else {
                exprs.iter().any(|e| dsl_eval(e, r))
            }
        }
        "binary" => {
            let pats = m.get("binary").map(values).unwrap_or_default();
            pats.iter().any(|hex| {
                let compact: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
                let bytes: Vec<u8> = (0..compact.len() / 2).filter_map(|i| u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16).ok()).collect();
                !bytes.is_empty() && r.body.as_bytes().windows(bytes.len()).any(|w| w == bytes.as_slice())
            })
        }
        "word" => {
            let words = m.get("words").map(values).unwrap_or_default();
            let all = m.get("condition").and_then(|x| x.as_str()).unwrap_or("or").eq_ignore_ascii_case("and");
            if words.is_empty() {
                false
            } else if all {
                words.iter().all(|w| text.contains(w))
            } else {
                words.iter().any(|w| text.contains(w))
            }
        }
        "regex" => {
            let pats = m.get("regex").map(values).unwrap_or_default();
            let all = m.get("condition").and_then(|x| x.as_str()).unwrap_or("or").eq_ignore_ascii_case("and");
            let check = |p: &String| regex::Regex::new(p).map(|re| re.is_match(&text)).unwrap_or(false);
            if pats.is_empty() {
                false
            } else if all {
                pats.iter().all(check)
            } else {
                pats.iter().any(check)
            }
        }
        _ => false,
    };
    if negative { !ok } else { ok }
}

fn supported_matchers(req: &Value) -> bool {
    req.get("matchers").and_then(|x| x.as_sequence()).map(|ms| {
        !ms.is_empty() && ms.iter().all(|m| matches!(m.get("type").and_then(|x| x.as_str()).unwrap_or(""), "status" | "word" | "regex" | "size" | "dsl" | "binary"))
    }).unwrap_or(false)
}

fn template_scan(agent: &crate::net::Client, base: &str, path: &Path) -> (Vec<String>, Vec<(String, String, String)>) {
    let mut lines = Vec::new();
    let mut findings = Vec::new();
    let files = template_files(path);
    if files.is_empty() {
        lines.push(format!("Templates    {} (no YAML files found)", path.display()));
        return (lines, findings);
    }
    let mut loaded = 0usize;
    let mut skipped = 0usize;
    let mut requests = 0usize;
    for f in files.iter().take(300) {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        let Ok(t) = serde_yaml::from_str::<Value>(&text) else {
            skipped += 1;
            continue;
        };
        let id = t.get("id").and_then(|x| x.as_str()).unwrap_or("template");
        let name = t.get("info").and_then(|i| i.get("name")).and_then(|x| x.as_str()).unwrap_or(id);
        let severity = t.get("info").and_then(|i| i.get("severity")).and_then(|x| x.as_str()).unwrap_or("info").to_ascii_uppercase();
        let reqs = t.get("http").or_else(|| t.get("requests")).and_then(|x| x.as_sequence()).cloned().unwrap_or_default();
        if reqs.is_empty() {
            skipped += 1;
            continue;
        }
        loaded += 1;
        for req in reqs.iter().take(10) {
            if !supported_matchers(req) {
                skipped += 1;
                continue;
            }
            let method = req.get("method").and_then(|x| x.as_str()).unwrap_or("GET").to_ascii_uppercase();
            if method != "GET" {
                skipped += 1;
                continue;
            }
            let paths = req.get("path").map(values).unwrap_or_default();
            let headers: Vec<(String, String)> = req.get("headers").and_then(|x| x.as_mapping()).map(|m| {
                m.iter().filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_str()?.to_string()))).collect()
            }).unwrap_or_default();
            for p in paths.iter().take(10) {
                if requests >= 300 {
                    break;
                }
                requests += 1;
                let url = p.replace("{{BaseURL}}", base).replace("{{Hostname}}", base.trim_start_matches("https://").trim_start_matches("http://"));
                let url = if url.starts_with("http://") || url.starts_with("https://") { url } else { format!("{base}/{}", url.trim_start_matches('/')) };
                let extra: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                if let Ok(r) = get(agent, &url, &extra) {
                    let ms = req.get("matchers").and_then(|x| x.as_sequence()).cloned().unwrap_or_default();
                    let any = req.get("matchers-condition").or_else(|| req.get("condition")).and_then(|x| x.as_str()).unwrap_or("and").eq_ignore_ascii_case("or");
                    let hit = !ms.is_empty() && if any { ms.iter().any(|m| matcher_pass(m, &r)) } else { ms.iter().all(|m| matcher_pass(m, &r)) };
                    if hit {
                        lines.push(format!("  {severity:<5} {name}  [{id}]  {}", url.replace(base, "")));
                        findings.push((severity.clone(), format!("template {id}"), format!("{name}  {}", url)));
                    }
                }
            }
        }
    }
    lines.insert(0, format!("Templates    {} loaded, {skipped} skipped, {requests} requests from {}", loaded, path.display()));
    if requests == 0 {
        lines.push("  (no supported GET templates to run)".into());
    }
    (lines, findings)
}

fn looks_like_404(body: &str) -> bool {
    let b = body.to_ascii_lowercase();
    ["404 not found", "page not found", "not found", "does not exist", "cannot be found"].iter().any(|m| b.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_checks_find_missing_controls() {
        let headers = vec![("server".to_string(), "nginx/1.2.3".to_string()), ("set-cookie".to_string(), "sid=abc; Path=/".to_string())];
        let mut out = Vec::new();
        header_findings("https://example.com", &headers, &mut out);
        cookie_findings(&headers, &mut out);
        assert!(out.iter().any(|(_, c, d)| c == "headers" && d.contains("Strict-Transport-Security")));
        assert!(out.iter().any(|(_, c, d)| c == "cookie" && d.contains("Secure")));
        assert!(out.iter().any(|(_, c, d)| c == "headers" && d.contains("server version")));
    }

    #[test]
    fn nuclei_style_matchers() {
        let r = Resp { status: 200, headers: vec![("content-type".into(), "text/html".into())], body: "ref: refs/heads/main".into() };
        let yaml = r#"
- type: status
  status: [200]
- type: word
  words: ["ref: refs/", "refs/heads"]
  condition: and
- type: regex
  regex: ["refs/(heads|tags)/"]
"#;
        let ms: Value = serde_yaml::from_str(yaml).unwrap();
        let list = ms.as_sequence().unwrap();
        assert!(list.iter().all(|m| matcher_pass(m, &r)));
        let miss = r#"
- type: word
  words: ["not present"]
"#;
        let m: Value = serde_yaml::from_str(miss).unwrap();
        assert!(!matcher_pass(m.as_sequence().unwrap().first().unwrap(), &r));
    }

    #[test]
    fn nuclei_dsl_and_binary() {
        let r = Resp { status: 200, headers: vec![("content-type".into(), "text/html".into())], body: "Hello Evil".into() };
        assert!(dsl_eval("status_code == 200 && contains(body, \"Evil\")", &r));
        assert!(dsl_eval("len(body) > 5", &r));
        assert!(dsl_eval("regex(\"Evil$\", body)", &r));
        assert!(dsl_eval("contains(tolower(body), \"evil\")", &r));
        let m: Value = serde_yaml::from_str("- type: binary\n  binary: [\"48656c6c6f\"]\n").unwrap();
        assert!(matcher_pass(m.as_sequence().unwrap().first().unwrap(), &r));
    }

    #[test]
    fn session_cookie_rules() {
        let headers = vec![
            ("set-cookie".to_string(), "session=abc; SameSite=None".to_string()),
            ("set-cookie".to_string(), "__Host-token=abc; Secure; Path=/; Domain=example.com".to_string()),
        ];
        let mut out = Vec::new();
        cookie_findings(&headers, &mut out);
        let text = out.iter().map(|(_, _, d)| d.clone()).collect::<Vec<_>>().join("\n");
        assert!(text.contains("SameSite=None without Secure"), "{text}");
        assert!(text.contains("__Host- prefix contract violated"), "{text}");
    }

    #[test]
    fn good_headers_pass() {
        let headers = vec![
            ("strict-transport-security".into(), "max-age=31536000; includeSubDomains".into()),
            ("content-security-policy".into(), "default-src 'self'; frame-ancestors 'none'".into()),
            ("x-content-type-options".into(), "nosniff".into()),
            ("referrer-policy".into(), "no-referrer".into()),
            ("permissions-policy".into(), "geolocation=()".into()),
            ("set-cookie".into(), "sid=abc; Secure; HttpOnly; SameSite=Strict".into()),
        ];
        let mut out = Vec::new();
        header_findings("https://example.com", &headers, &mut out);
        cookie_findings(&headers, &mut out);
        assert!(out.is_empty(), "{out:?}");
    }
}

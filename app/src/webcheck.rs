//! Native web security checks: response headers, cookie flags, CORS, allowed methods and a
//! low-impact sensitive-path probe with soft-404 avoidance. The safe, read-only part of ZAP /
//! Nuclei; no exploitation and no brute force.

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

pub fn scan(target: &str) -> Vec<String> {
    let target = target.trim().trim_end_matches('/');
    if target.is_empty() {
        return vec!["Enter a URL or host first.".into()];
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
    if https && header(headers, "strict-transport-security").is_none() {
        out.push(("MED".into(), "headers".into(), "missing Strict-Transport-Security".into()));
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
    }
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
    fn good_headers_pass() {
        let headers = vec![
            ("strict-transport-security".into(), "max-age=31536000".into()),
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

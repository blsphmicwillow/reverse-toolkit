//! Native web content discovery (dirb / gobuster dir / dirsearch / feroxbuster / ffuf
//! style): request candidate paths under a base URL from a wordlist and report what
//! exists, by status code, size and redirect target. Soft-404 aware: a random path is
//! probed first, and responses that look like it are dropped. Redirects are reported, not
//! followed, and 401/403 count as found (the path exists, it is just protected).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Built-in starter list: the paths that most often turn up something on a web server.
pub const COMMON: &[&str] = &[
    ".env", ".git/HEAD", ".git/config", ".gitignore", ".htaccess", ".htpasswd", ".DS_Store", ".svn/entries",
    ".well-known/security.txt", ".well-known/openid-configuration", "admin", "admin/", "administrator", "admin.php",
    "api", "api/v1", "api/v2", "api-docs", "app", "assets", "backup", "backup.zip", "backup.sql", "backups", "bin",
    "cgi-bin/", "config", "config.json", "config.php", "config.yml", "console", "dashboard", "data", "db", "debug",
    "dev", "docker-compose.yml", "Dockerfile", "docs", "download", "downloads", "dump.sql", "env", "files", "graphql",
    "health", "healthz", "images", "img", "include", "includes", "index.php", "info.php", "install", "js", "login",
    "login.php", "logs", "manager/html", "metrics", "old", "panel", "phpinfo.php", "phpmyadmin/", "private",
    "readme.md", "README.md", "robots.txt", "server-status", "setup", "sitemap.xml", "static", "status", "swagger",
    "swagger.json", "swagger-ui.html", "temp", "test", "tmp", "upload", "uploads", "user", "users", "v1", "v2",
    "vendor", "web.config", "wp-admin/", "wp-content/", "wp-login.php", "xmlrpc.php",
];

pub struct Hit {
    pub path: String,
    pub status: u16,
    pub size: u64,
    pub location: String,
}

pub struct Report {
    pub lines: Vec<String>,
}

/// Status, body length and Location header for one URL. Redirects are not followed.
fn probe(client: &crate::net::Client, url: &str) -> Option<(u16, u64, String)> {
    let mut resp = client
        .run(|a| a.get(url).config().max_redirects(0).max_redirects_will_error(false).http_status_as_error(false).build().call())
        .ok()?;
    let status = resp.status().as_u16();
    let location = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    // read at most 1 MiB: enough to size a page, bounded for huge files
    let size = resp.body_mut().with_config().limit(1 << 20).read_to_vec().map(|b| b.len() as u64).unwrap_or(0);
    Some((status, size, location))
}

/// Normalise the base: must be http(s), ends with exactly one slash.
pub fn base_url(input: &str) -> Result<String, String> {
    let b = input.trim();
    let rest = b.strip_prefix("http://").or_else(|| b.strip_prefix("https://")).ok_or("base URL must start with http:// or https://")?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)) {
        return Err(format!("bad host in {b:?}"));
    }
    Ok(format!("{}/", b.trim_end_matches('/')))
}

/// Scan `base` with `words`. Blocking; run it off the UI thread.
pub fn discover(base: &str, words: &[String], workers: usize) -> Result<(Vec<Hit>, String), String> {
    let base = base_url(base)?;
    let client = crate::net::Client::new(Some(Duration::from_secs(10)));
    // soft-404 baseline: what does a path that cannot exist look like?
    let canary = format!("{base}rt-{:x}-does-not-exist", Instant::now().elapsed().as_nanos() ^ 0x5eed_1234);
    let baseline = probe(&client, &canary).ok_or_else(|| format!("{base} did not answer"))?;
    let looks_missing = |status: u16, size: u64| {
        status == 404 || (status == baseline.0 && baseline.0 != 404 && size.abs_diff(baseline.1) <= baseline.1 / 20 + 16)
    };
    let next = AtomicUsize::new(0);
    let hits: Mutex<Vec<Hit>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers.clamp(1, 64).min(words.len().max(1)) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(word) = words.get(i) else { break };
                let path = word.trim().trim_start_matches('/');
                if path.is_empty() || path.starts_with('#') || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    continue;
                }
                if let Some((status, size, location)) = probe(&client, &format!("{base}{path}")) {
                    if !looks_missing(status, size) {
                        hits.lock().unwrap().push(Hit { path: path.to_string(), status, size, location });
                    }
                }
            });
        }
    });
    let mut hits = hits.into_inner().unwrap_or_default();
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    let note = if baseline.0 == 404 { "missing paths return 404".to_string() } else { format!("soft-404: missing paths return {} ({} B); filtered", baseline.0, baseline.1) };
    Ok((hits, note))
}

/// UI entry: "<base url> [extra words...]"; the open file (if any) adds a wordlist.
pub fn run(input: &str, wordlist: &[String]) -> Report {
    let mut parts = input.split_whitespace();
    let base = parts.next().unwrap_or("");
    let mut words: Vec<String> = COMMON.iter().map(|s| s.to_string()).collect();
    words.extend(parts.map(str::to_string));
    words.extend(wordlist.iter().take(200_000).cloned());
    words.sort();
    words.dedup();
    let started = Instant::now();
    match discover(base, &words, 32) {
        Err(e) => Report { lines: vec![e] },
        Ok((hits, note)) => {
            let mut lines = vec![
                format!("{} paths tried in {:.1}s, {} found ({note})", words.len(), started.elapsed().as_secs_f64(), hits.len()),
                String::new(),
                format!("{:<6} {:>9}  path", "STATUS", "SIZE"),
            ];
            for h in &hits {
                let to = if h.location.is_empty() { String::new() } else { format!("  -> {}", h.location) };
                lines.push(format!("{:<6} {:>9}  /{}{to}", h.status, h.size, h.path));
            }
            Report { lines }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// Tiny HTTP server: `routes` maps path -> (status, body, location); everything else
    /// gets `fallback` (use 200 to imitate a soft-404 site).
    fn serve(routes: Vec<(&'static str, u16, &'static str, &'static str)>, fallback: u16) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut line = String::new();
                let mut r = BufReader::new(c.try_clone().unwrap());
                let _ = r.read_line(&mut line);
                while let Ok(n) = r.read_line(&mut String::new()) {
                    if n <= 2 {
                        break;
                    }
                }
                let path = line.split(' ').nth(1).unwrap_or("/").to_string();
                let (status, body, loc) = routes.iter().find(|r| r.0 == path).map(|r| (r.1, r.2, r.3)).unwrap_or((fallback, "Sorry, page not found here.", ""));
                let loc = if loc.is_empty() { String::new() } else { format!("Location: {loc}\r\n") };
                let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{loc}Connection: close\r\n\r\n{body}", body.len());
            }
        });
        format!("http://{addr}")
    }

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn finds_paths_reports_redirects_and_protected() {
        let base = serve(
            vec![("/admin", 301, "", "/admin/"), ("/.git/HEAD", 200, "ref: refs/heads/main\n", ""), ("/private", 403, "no", "")],
            404,
        );
        let (hits, note) = discover(&base, &words(&["admin", ".git/HEAD", "private", "nothing-here"]), 4).unwrap();
        let found: Vec<(&str, u16)> = hits.iter().map(|h| (h.path.as_str(), h.status)).collect();
        assert_eq!(found, vec![(".git/HEAD", 200), ("admin", 301), ("private", 403)]);
        assert_eq!(hits.iter().find(|h| h.path == "admin").unwrap().location, "/admin/");
        assert!(note.contains("404"));
    }

    #[test]
    fn filters_soft_404_sites() {
        // every unknown path answers 200 with the same page; only the real one differs
        let base = serve(vec![("/backup.zip", 200, "PK\x03\x04 a real backup archive with plenty of bytes in it", "")], 200);
        let (hits, note) = discover(&base, &words(&["backup.zip", "a", "b", "c"]), 4).unwrap();
        assert_eq!(hits.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(), vec!["backup.zip"]);
        assert!(note.starts_with("soft-404"), "{note}");
    }

    #[test]
    fn validates_base_url() {
        assert_eq!(base_url("http://example.com").unwrap(), "http://example.com/");
        assert_eq!(base_url("https://example.com/app/").unwrap(), "https://example.com/app/");
        assert!(base_url("example.com").is_err());
        assert!(base_url("http://exa mple.com").is_err());
        assert!(base_url("ftp://x").is_err());
    }
}

#[cfg(test)]
mod manual {
    /// RT_WEB="http://127.0.0.1:8000" cargo test -- --ignored web_target --nocapture
    #[test]
    #[ignore]
    fn web_target() {
        let Ok(t) = std::env::var("RT_WEB") else { return };
        super::run(&t, &[]).lines.iter().for_each(|l| println!("{l}"));
    }
}

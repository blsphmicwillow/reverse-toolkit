//! Live network recon for the OSINT / recon and threat-intel tools: given a
//! domain or IP the user types, it actually hits the network - DNS-over-HTTPS
//! (keyless, via Cloudflare 1.1.1.1) for A/AAAA/MX/TXT/NS or reverse PTR, plus an
//! HTTP(S) banner probe. No API key, no account; the target is whatever the user
//! enters. This is the piece that makes the recon tools do real lookups instead
//! of only parsing a local file.

use serde_json::Value;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use std::time::Duration;

pub struct Recon {
    pub lines: Vec<String>,
}

/// Only hostnames/IPs reach the network, so the target can be dropped straight
/// into a URL: letters, digits, dot, hyphen, colon (IPv6). Rejects everything
/// else (spaces, slashes, query chars) to keep it off the URL trust boundary.
pub fn is_valid_target(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 253
        && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}

/// `a.b.c.d` -> `d.c.b.a.in-addr.arpa` for reverse DNS.
fn ptr_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

fn agent() -> crate::net::Client {
    crate::net::Client::new(Some(Duration::from_secs(10)))
}

/// One DNS-over-HTTPS question; returns the answer rdata strings.
fn doh(agent: &crate::net::Client, name: &str, rtype: &str) -> Vec<String> {
    let url = format!("https://cloudflare-dns.com/dns-query?name={name}&type={rtype}");
    let Ok(mut resp) = agent.run(|a| a.get(&url).header("Accept", "application/dns-json").call()) else {
        return Vec::new();
    };
    let Ok(v) = resp.body_mut().read_json::<Value>() else {
        return Vec::new();
    };
    v["Answer"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x["data"].as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

fn push_records(out: &mut Vec<String>, agent: &crate::net::Client, name: &str, rtype: &str, label: &str) {
    let recs = doh(agent, name, rtype);
    if recs.is_empty() {
        out.push(format!("{label:<8} (none)"));
    } else {
        for r in recs {
            out.push(format!("{label:<8} {r}"));
        }
    }
}

/// Probe HTTP(S): status line and the headers worth knowing for recon.
fn http_probe(agent: &crate::net::Client, host: &str, out: &mut Vec<String>) {
    let mut last_err = String::from("no response");
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{host}/");
        match agent.run(|a| a.get(&url).call()) {
            Ok(resp) => {
                out.push(format!("{} -> HTTP {}", scheme.to_uppercase(), resp.status().as_u16()));
                let h = resp.headers();
                for key in ["server", "x-powered-by", "location", "content-type", "strict-transport-security"] {
                    if let Some(val) = h.get(key).and_then(|v| v.to_str().ok()) {
                        out.push(format!("  {key}: {val}"));
                    }
                }
                return; // first scheme that answers wins
            }
            Err(ureq::Error::StatusCode(code)) => {
                out.push(format!("{} -> HTTP {code}", scheme.to_uppercase()));
                return;
            }
            Err(e) => last_err = e.to_string(), // try http if https failed to connect
        }
    }
    out.push(format!("HTTP/HTTPS: {last_err}"));
}

/// A username is safe to paste into a URL template and into a JSON API path.
pub fn is_valid_username(t: &str) -> bool {
    !t.is_empty() && t.len() <= 64 && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Sherlock / Maigret style username enumeration. The requests run in parallel with short
/// timeouts; a site that blocks automated clients is reported as blocked, not as absent.
pub fn username(name: &str) -> Recon {
    let name = name.trim();
    if !is_valid_username(name) {
        return Recon { lines: vec!["Enter a username (letters, digits, dot, underscore, hyphen).".into()] };
    }
    const SITES: &[(&str, &str)] = &[
        ("GitHub", "https://github.com/{u}"),
        ("GitLab", "https://gitlab.com/{u}"),
        ("Codeberg", "https://codeberg.org/{u}"),
        ("Bitbucket", "https://bitbucket.org/{u}/"),
        ("Reddit", "https://www.reddit.com/user/{u}"),
        ("Hacker News", "https://hacker-news.firebaseio.com/v0/user/{u}.json"),
        ("Keybase", "https://keybase.io/{u}"),
        ("PyPI", "https://pypi.org/pypi/{u}/json"),
        ("npm", "https://registry.npmjs.org/-/user/org.couchdb.user:{u}"),
        ("Docker Hub", "https://hub.docker.com/v2/users/{u}/"),
        ("Dev.to", "https://dev.to/{u}"),
        ("Medium", "https://medium.com/@{u}"),
        ("Mastodon", "https://mastodon.social/@{u}"),
        ("Bluesky", "https://bsky.app/profile/{u}.bsky.social"),
        ("YouTube", "https://www.youtube.com/@{u}"),
        ("Twitch", "https://www.twitch.tv/{u}"),
        ("Steam", "https://steamcommunity.com/id/{u}"),
        ("SoundCloud", "https://soundcloud.com/{u}"),
        ("Spotify", "https://open.spotify.com/user/{u}"),
        ("Pinterest", "https://www.pinterest.com/{u}/"),
        ("Flickr", "https://www.flickr.com/people/{u}"),
        ("Vimeo", "https://vimeo.com/{u}"),
        ("Kaggle", "https://www.kaggle.com/{u}"),
        ("Replit", "https://replit.com/@{u}"),
        ("HackerOne", "https://hackerone.com/{u}"),
        ("Bugcrowd", "https://bugcrowd.com/{u}"),
        ("TryHackMe", "https://tryhackme.com/p/{u}"),
        ("Hack The Box", "https://app.hackthebox.com/users/{u}"),
        ("Telegram", "https://t.me/{u}"),
        ("Instagram", "https://www.instagram.com/{u}/"),
        ("X / Twitter", "https://x.com/{u}"),
        ("LinkedIn", "https://www.linkedin.com/in/{u}"),
    ];
    let mut results: Vec<(String, String, u16, &'static str)> = Vec::new();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        for chunk in SITES.chunks(7) {
            let tx = tx.clone();
            let name = name.to_string();
            scope.spawn(move || {
                let agent = agent();
                for (site, template) in chunk {
                    let url = template.replace("{u}", &name);
                    let (status, verdict) = check_profile(&agent, &url);
                    let _ = tx.send((site.to_string(), url, status, verdict));
                }
            });
        }
        drop(tx);
        results.extend(rx);
    });
    results.sort_by_key(|(_, _, status, verdict)| {
        (if *verdict == "FOUND" { 0 } else if *verdict == "blocked" { 1 } else if *verdict == "not found" { 3 } else { 2 }, *status)
    });
    let found = results.iter().filter(|(_, _, _, v)| *v == "FOUND").count();
    let mut lines = vec![
        format!("Username search: {name}"),
        format!("Sites checked: {}   found: {found}", results.len()),
        String::new(),
        "FOUND".into(),
    ];
    for (site, url, _, verdict) in &results {
        if *verdict == "FOUND" {
            lines.push(format!("  {:<14} {url}", site));
        }
    }
    if found == 0 {
        lines.push("  (none of the checked sites confirmed the username)".into());
    }
    lines.push(String::new());
    lines.push("Other results".into());
    for (site, url, status, verdict) in &results {
        if *verdict != "FOUND" {
            lines.push(format!("  {:<14} {:<10} {}  {url}", site, verdict, status));
        }
    }
    lines.push(String::new());
    lines.push("Sites that block automated clients (403/429/999) are marked blocked, not absent.".into());
    Recon { lines }
}

fn check_profile(agent: &crate::net::Client, url: &str) -> (u16, &'static str) {
    match agent.run(|a| a.get(url).call()) {
        Ok(mut r) => {
            let status = r.status().as_u16();
            let body = r.body_mut().with_config().limit(256 << 10).read_to_string().unwrap_or_default().to_ascii_lowercase();
            if [ "not found", "page not found", "doesn't exist", "does not exist", "no such user", "user not found", "\"error\":\"not_found\"" ]
                .iter()
                .any(|m| body.contains(*m))
            {
                (status, "not found")
            } else {
                (status, "FOUND")
            }
        }
        Err(ureq::Error::StatusCode(code)) => match code {
            404 => (code, "not found"),
            403 | 401 | 429 | 999 => (code, "blocked"),
            _ => (code, "http error"),
        },
        Err(_) => (0, "error"),
    }
}

fn crt_subdomains(agent: &crate::net::Client, domain: &str) -> Vec<String> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let Ok(mut resp) = agent.run(|a| a.get(&url).call()) else { return Vec::new() };
    let Ok(body) = resp.body_mut().with_config().limit(16 << 20).read_to_string() else { return Vec::new() };
    let Ok(v) = serde_json::from_str::<Value>(&body) else { return Vec::new() };
    let mut set = BTreeSet::new();
    for row in v.as_array().into_iter().flatten() {
        for key in ["name_value", "common_name"] {
            if let Some(text) = row.get(key).and_then(Value::as_str) {
                for name in text.split(|c: char| c == '\n' || c == '\r' || c == ' ') {
                    let name = name.trim().trim_start_matches("*.").to_ascii_lowercase();
                    if !name.is_empty() && (name == domain || name.ends_with(&format!(".{domain}"))) {
                        set.insert(name);
                    }
                }
            }
        }
    }
    set.into_iter().take(300).collect()
}

fn common_subdomains(agent: &crate::net::Client, domain: &str) -> Vec<String> {
    let mut out = Vec::new();
    for prefix in ["www", "mail", "api", "dev", "staging", "admin", "vpn", "git", "cdn", "test"] {
        let name = format!("{prefix}.{domain}");
        if !doh(agent, &name, "A").is_empty() || !doh(agent, &name, "AAAA").is_empty() {
            out.push(name);
        }
    }
    out
}

/// Run live recon against a domain or IP. Network calls happen here, so run it
/// off the UI thread.
pub fn lookup(target: &str) -> Recon {
    let target = target.trim().to_string();
    if !is_valid_target(&target) {
        return Recon {
            lines: vec!["Enter a domain or IP (letters, digits, dot, hyphen, colon only).".into()],
        };
    }
    let agent = agent();
    let mut lines = Vec::new();

    match target.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            lines.push(format!("Target is IPv4 {ip}"));
            push_records(&mut lines, &agent, &ptr_name(ip), "PTR", "rDNS");
        }
        Ok(IpAddr::V6(ip)) => {
            lines.push(format!("Target is IPv6 {ip}"));
        }
        Err(_) => {
            lines.push(format!("Target is host {target}"));
            push_records(&mut lines, &agent, &target, "A", "A");
            push_records(&mut lines, &agent, &target, "AAAA", "AAAA");
            push_records(&mut lines, &agent, &target, "MX", "MX");
            push_records(&mut lines, &agent, &target, "NS", "NS");
            push_records(&mut lines, &agent, &target, "TXT", "TXT");
        }
    }

    if target.parse::<IpAddr>().is_err() {
        lines.push(String::new());
        lines.push("Subdomains (crt.sh certificate transparency):".into());
        let mut subs = crt_subdomains(&agent, &target);
        if subs.is_empty() {
            lines.push("  crt.sh returned nothing usable; probing common names over DoH".into());
            subs = common_subdomains(&agent, &target);
        }
        if subs.is_empty() {
            lines.push("  (no subdomains found)".into());
        } else {
            for s in subs.iter().take(200) {
                lines.push(format!("  {s}"));
            }
            if subs.len() > 200 {
                lines.push(format!("  ... {} more", subs.len() - 200));
            }
        }
    }

    lines.push(String::new());
    lines.push("HTTP banner:".into());
    http_probe(&agent, &target, &mut lines);
    Recon { lines }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_validation_guards_the_url() {
        assert!(is_valid_target("example.com"));
        assert!(is_valid_target("1.1.1.1"));
        assert!(is_valid_target("2606:4700:4700::1111"));
        assert!(!is_valid_target("example.com/path"));
        assert!(!is_valid_target("a b.com"));
        assert!(!is_valid_target("evil.com?x=1"));
        assert!(!is_valid_target(""));
    }

    #[test]
    fn reverse_dns_name_is_well_formed() {
        assert_eq!(ptr_name(Ipv4Addr::new(8, 8, 4, 4)), "4.4.8.8.in-addr.arpa");
    }

    #[test]
    fn username_validation() {
        assert!(is_valid_username("alice"));
        assert!(is_valid_username("alice.dev"));
        assert!(is_valid_username("a_b-c"));
        assert!(!is_valid_username("a b"));
        assert!(!is_valid_username("a/b"));
        assert!(!is_valid_username(""));
    }

    #[test]
    fn username_templates_are_safe() {
        for (_, t) in [("GitHub", "https://github.com/{u}")] {
            assert!(t.replace("{u}", "alice").starts_with("https://"));
        }
    }
}

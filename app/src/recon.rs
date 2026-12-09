//! Live network recon for the OSINT / recon and threat-intel tools: given a
//! domain or IP the user types, it actually hits the network - DNS-over-HTTPS
//! (keyless, via Cloudflare 1.1.1.1) for A/AAAA/MX/TXT/NS or reverse PTR, plus an
//! HTTP(S) banner probe. No API key, no account; the target is whatever the user
//! enters. This is the piece that makes the recon tools do real lookups instead
//! of only parsing a local file.

use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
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

fn agent() -> ureq::Agent {
    ureq::config::Config::builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .user_agent("reverse-toolkit")
        .build()
        .into()
}

/// One DNS-over-HTTPS question; returns the answer rdata strings.
fn doh(agent: &ureq::Agent, name: &str, rtype: &str) -> Vec<String> {
    let url = format!("https://cloudflare-dns.com/dns-query?name={name}&type={rtype}");
    let Ok(mut resp) = agent.get(&url).header("Accept", "application/dns-json").call() else {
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

fn push_records(out: &mut Vec<String>, agent: &ureq::Agent, name: &str, rtype: &str, label: &str) {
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
fn http_probe(agent: &ureq::Agent, host: &str, out: &mut Vec<String>) {
    let mut last_err = String::from("no response");
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{host}/");
        match agent.get(&url).call() {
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
}

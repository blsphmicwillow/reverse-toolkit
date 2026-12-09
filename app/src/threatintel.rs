//! Live threat-intel feeds for the blue-team / threat-intel tools (MISP, OpenCTI).
//! Keyless public feeds, queried on demand - no account, no API key:
//!   - a CVE id -> CISA Known Exploited Vulnerabilities (is it actively exploited?)
//!   - an IPv4  -> abuse.ch Feodo Tracker (is it a known botnet C2?)
//! The query is matched against the downloaded feed, never interpolated into a URL,
//! so there is no injection surface. This is the networked counterpart to the local
//! Indicators engine.

use serde_json::Value;
use std::net::Ipv4Addr;
use std::time::Duration;

const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.json";

pub struct Report {
    pub lines: Vec<String>,
}

fn agent() -> ureq::Agent {
    ureq::config::Config::builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent("reverse-toolkit")
        .build()
        .into()
}

fn is_cve(q: &str) -> bool {
    let u = q.to_ascii_uppercase();
    let Some(rest) = u.strip_prefix("CVE-") else { return false };
    let mut parts = rest.splitn(2, '-');
    matches!((parts.next(), parts.next()), (Some(y), Some(n))
        if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit())
        && n.len() >= 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Fetch a feed JSON (size-capped) and parse it.
fn fetch_json(agent: &ureq::Agent, url: &str) -> Result<Value, String> {
    let mut resp = agent.get(url).call().map_err(|e| format!("feed unreachable: {e}"))?;
    let body = resp.body_mut().with_config().limit(32 << 20).read_to_string().map_err(|e| e.to_string())?;
    serde_json::from_str(&body).map_err(|e| format!("bad feed JSON: {e}"))
}

fn kev_lookup(agent: &ureq::Agent, cve: &str, out: &mut Vec<String>) {
    let cve = cve.to_ascii_uppercase();
    out.push(format!("CISA KEV lookup for {cve}:"));
    let v = match fetch_json(agent, KEV_URL) {
        Ok(v) => v,
        Err(e) => return out.push(format!("  {e}")),
    };
    let found = v["vulnerabilities"].as_array().and_then(|a| a.iter().find(|x| x["cveID"].as_str() == Some(cve.as_str())));
    match found {
        Some(e) => {
            let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
            out.push("  KNOWN EXPLOITED (in CISA KEV catalog)".into());
            out.push(format!("  Vendor/Product: {} / {}", s("vendorProject"), s("product")));
            out.push(format!("  Name: {}", s("vulnerabilityName")));
            out.push(format!("  Added: {}   Due: {}", s("dateAdded"), s("dueDate")));
            out.push(format!("  Ransomware use: {}", s("knownRansomwareCampaignUse")));
            out.push(format!("  Action: {}", s("requiredAction")));
        }
        None => out.push("  Not in CISA KEV (not on the known-exploited list; this does not mean it is safe).".into()),
    }
}

fn feodo_lookup(agent: &ureq::Agent, ip: Ipv4Addr, out: &mut Vec<String>) {
    out.push(format!("abuse.ch Feodo Tracker lookup for {ip}:"));
    let v = match fetch_json(agent, FEODO_URL) {
        Ok(v) => v,
        Err(e) => return out.push(format!("  {e}")),
    };
    let ip = ip.to_string();
    let found = v.as_array().and_then(|a| a.iter().find(|x| x["ip_address"].as_str() == Some(ip.as_str())));
    match found {
        Some(e) => {
            let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
            out.push("  LISTED as a botnet C2".into());
            out.push(format!("  Malware: {}", s("malware")));
            out.push(format!("  Port: {}   Status: {}", e["port"], s("status")));
            out.push(format!("  First seen: {}   Last online: {}", s("first_seen"), s("last_online")));
            out.push(format!("  AS: {} {}   Country: {}", e["as_number"], s("as_name"), s("country")));
        }
        None => out.push("  Not in the Feodo C2 blocklist (not a currently tracked C2).".into()),
    }
}

/// Run a live threat-intel lookup. Routes on the shape of the query.
pub fn lookup(query: &str) -> Report {
    let q = query.trim();
    let agent = agent();
    let mut lines = Vec::new();
    if is_cve(q) {
        kev_lookup(&agent, q, &mut lines);
    } else if let Ok(ip) = q.parse::<Ipv4Addr>() {
        feodo_lookup(&agent, ip, &mut lines);
    } else {
        lines.push("Enter a CVE id (CVE-2021-44228) for CISA KEV, or an IPv4 for abuse.ch Feodo C2.".into());
    }
    Report { lines }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_by_query_shape() {
        assert!(is_cve("CVE-2021-44228"));
        assert!(is_cve("cve-2024-0001"));
        assert!(!is_cve("CVE-21-44228"));
        assert!(!is_cve("CVE-2021-abc"));
        assert!(!is_cve("1.2.3.4"));
        assert!("8.8.8.8".parse::<Ipv4Addr>().is_ok());
    }

    #[test]
    fn empty_query_gives_guidance() {
        let r = lookup("not-an-indicator");
        assert!(r.lines[0].contains("CVE"));
    }
}

//! Native web technology and WAF fingerprinting (WhatWeb / Wappalyzer / webtech / wig /
//! CMSeek / wafw00f / identYwaf style): fetch a page, then match headers, cookies, meta
//! generator and page markers against a signature table, pulling versions where the
//! server exposes them. WAF detection is passive (headers/cookies) plus wafw00f's probe:
//! the same URL with an obvious attack string in the query, to see if something blocks it.

use std::time::Duration;

#[derive(Clone, Copy)]
enum On {
    Header(&'static str), // header name; pattern matched in its value ("" = header present)
    Cookie,               // Set-Cookie name prefix
    Body,                 // substring of the HTML
    Generator,            // <meta name="generator" content="...">
}

struct Sig {
    name: &'static str,
    kind: &'static str,
    on: On,
    pat: &'static str,
}

const fn s(name: &'static str, kind: &'static str, on: On, pat: &'static str) -> Sig {
    Sig { name, kind, on, pat }
}

use On::*;
const SIGS: &[Sig] = &[
    // servers
    s("nginx", "web server", Header("server"), "nginx"),
    s("Apache", "web server", Header("server"), "apache"),
    s("Microsoft IIS", "web server", Header("server"), "microsoft-iis"),
    s("LiteSpeed", "web server", Header("server"), "litespeed"),
    s("Caddy", "web server", Header("server"), "caddy"),
    s("OpenResty", "web server", Header("server"), "openresty"),
    s("Envoy", "proxy", Header("server"), "envoy"),
    s("Apache Tomcat", "app server", Body, "Apache Tomcat"),
    s("Jetty", "app server", Header("server"), "jetty"),
    s("gunicorn", "app server", Header("server"), "gunicorn"),
    s("uvicorn", "app server", Header("server"), "uvicorn"),
    s("Werkzeug", "app server", Header("server"), "werkzeug"),
    s("Kestrel", "app server", Header("server"), "kestrel"),
    // languages and frameworks
    s("PHP", "language", Header("x-powered-by"), "php"),
    s("PHP", "language", Cookie, "PHPSESSID"),
    s("ASP.NET", "framework", Header("x-powered-by"), "asp.net"),
    s("ASP.NET", "framework", Header("x-aspnet-version"), ""),
    s("ASP.NET", "framework", Cookie, "ASP.NET_SessionId"),
    s("Express", "framework", Header("x-powered-by"), "express"),
    s("Next.js", "framework", Header("x-powered-by"), "next.js"),
    s("Next.js", "framework", Body, "/_next/static/"),
    s("Nuxt", "framework", Body, "/_nuxt/"),
    s("Django", "framework", Cookie, "csrftoken"),
    s("Laravel", "framework", Cookie, "laravel_session"),
    s("Ruby on Rails", "framework", Body, "csrf-param\" content=\"authenticity_token"),
    s("Java servlet", "framework", Cookie, "JSESSIONID"),
    s("Spring", "framework", Body, "Whitelabel Error Page"),
    s("React", "JS library", Body, "data-reactroot"),
    s("Angular", "JS library", Body, "ng-version="),
    s("Vue.js", "JS library", Body, "data-v-app"),
    s("jQuery", "JS library", Body, "jquery"),
    s("Bootstrap", "UI framework", Body, "bootstrap"),
    // CMS and platforms
    s("WordPress", "CMS", Generator, "wordpress"),
    s("WordPress", "CMS", Body, "/wp-content/"),
    s("Joomla", "CMS", Generator, "joomla"),
    s("Drupal", "CMS", Generator, "drupal"),
    s("Drupal", "CMS", Header("x-generator"), "drupal"),
    s("Ghost", "CMS", Generator, "ghost"),
    s("Hugo", "static site", Generator, "hugo"),
    s("Jekyll", "static site", Generator, "jekyll"),
    s("Shopify", "e-commerce", Header("x-shopid"), ""),
    s("Shopify", "e-commerce", Body, "cdn.shopify.com"),
    s("Magento", "e-commerce", Cookie, "frontend="),
    s("WooCommerce", "e-commerce", Body, "/wp-content/plugins/woocommerce/"),
    s("MediaWiki", "CMS", Generator, "mediawiki"),
    s("Grafana", "app", Body, "grafana"),
    s("Jenkins", "app", Header("x-jenkins"), ""),
    s("GitLab", "app", Body, "gitlab"),
    s("phpMyAdmin", "app", Body, "phpmyadmin"),
    // CDN / WAF (wafw00f set)
    s("Cloudflare", "CDN/WAF", Header("cf-ray"), ""),
    s("Cloudflare", "CDN/WAF", Header("server"), "cloudflare"),
    s("Amazon CloudFront", "CDN/WAF", Header("x-amz-cf-id"), ""),
    s("AWS WAF / ELB", "CDN/WAF", Cookie, "AWSALB"),
    s("Akamai", "CDN/WAF", Header("server"), "akamaighost"),
    s("Akamai", "CDN/WAF", Header("x-akamai-transformed"), ""),
    s("Imperva Incapsula", "CDN/WAF", Header("x-iinfo"), ""),
    s("Imperva Incapsula", "CDN/WAF", Cookie, "incap_ses_"),
    s("Imperva Incapsula", "CDN/WAF", Cookie, "visid_incap_"),
    s("Sucuri", "CDN/WAF", Header("x-sucuri-id"), ""),
    s("F5 BIG-IP", "load balancer/WAF", Cookie, "BIGipServer"),
    s("F5 BIG-IP ASM", "WAF", Cookie, "TS01"),
    s("Fastly", "CDN", Header("x-fastly-request-id"), ""),
    s("Fastly", "CDN", Header("x-served-by"), "cache-"),
    s("Azure Front Door", "CDN/WAF", Header("x-azure-ref"), ""),
    s("Barracuda", "WAF", Cookie, "barra_counter_session"),
    s("FortiWeb", "WAF", Cookie, "FORTIWAFSID"),
    s("ModSecurity", "WAF", Header("server"), "mod_security"),
    s("DDoS-Guard", "CDN/WAF", Header("server"), "ddos-guard"),
    s("StackPath", "CDN/WAF", Header("x-sp-url"), ""),
    s("Wordfence", "WAF", Body, "Generated by Wordfence"),
    s("Varnish", "cache", Header("via"), "varnish"),
    s("Vercel", "hosting", Header("x-vercel-id"), ""),
    s("Netlify", "hosting", Header("x-nf-request-id"), ""),
    s("GitHub", "hosting", Header("server"), "github.com"),
];

pub struct Page {
    pub status: u16,
    pub headers: Vec<(String, String)>, // lowercase name, value
    pub body: String,
}

/// "nginx/1.25.3 (Ubuntu)" with pattern "nginx" -> "1.25.3"
fn version_after(value: &str, pat: &str) -> String {
    let low = value.to_ascii_lowercase();
    let Some(i) = low.find(pat) else { return String::new() };
    let rest = &value[i + pat.len()..];
    let rest = rest.trim_start_matches(|c: char| c == '/' || c == ' ' || c == '-' || c == 'v');
    let v: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    if v.chars().any(|c| c.is_ascii_digit()) { v.trim_end_matches('.').to_string() } else { String::new() }
}

fn generator(body: &str) -> Option<String> {
    let low = body.to_ascii_lowercase();
    let i = low.find("name=\"generator\"").or_else(|| low.find("name='generator'"))?;
    let tag_start = low[..i].rfind('<')?;
    let tag_end = tag_start + low[tag_start..].find('>')?;
    let tag = &body[tag_start..tag_end];
    let c = tag.to_ascii_lowercase().find("content=")? + 8;
    let q = tag[c..].chars().next()?;
    let v = &tag[c + 1..];
    Some(v[..v.find(q)?].to_string())
}

/// Match a fetched page against the signature table. Returns "name version (kind)" lines,
/// one per technology.
pub fn identify(page: &Page) -> Vec<(String, String, &'static str)> {
    let body_low = page.body.to_ascii_lowercase();
    let gen = generator(&page.body);
    let cookies: Vec<&str> = page.headers.iter().filter(|(k, _)| k == "set-cookie").map(|(_, v)| v.as_str()).collect();
    let mut found: Vec<(String, String, &'static str)> = Vec::new();
    for sig in SIGS {
        let version = match sig.on {
            Header(h) => page
                .headers
                .iter()
                .find(|(k, v)| k == h && (sig.pat.is_empty() || v.to_ascii_lowercase().contains(sig.pat)))
                .map(|(_, v)| if sig.pat.is_empty() { String::new() } else { version_after(v, sig.pat) }),
            Cookie => cookies.iter().any(|c| c.starts_with(sig.pat)).then(String::new),
            Body => body_low.contains(&sig.pat.to_ascii_lowercase()).then(String::new),
            Generator => gen.as_deref().filter(|g| g.to_ascii_lowercase().contains(sig.pat)).map(|g| version_after(g, sig.pat)),
        };
        if let Some(v) = version {
            match found.iter_mut().find(|f| f.0 == sig.name) {
                Some(f) if f.1.is_empty() => f.1 = v,
                Some(_) => {}
                None => found.push((sig.name.to_string(), v, sig.kind)),
            }
        }
    }
    found
}

fn fetch(client: &crate::net::Client, url: &str) -> Result<Page, String> {
    let mut resp = client.run(|a| a.get(url).config().http_status_as_error(false).build().call()).map_err(|e| format!("{url}: {e}"))?;
    let status = resp.status().as_u16();
    let headers = resp.headers().iter().map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string())).collect();
    let body = resp.body_mut().with_config().limit(2 << 20).read_to_string().unwrap_or_default();
    Ok(Page { status, headers, body })
}

pub struct Report {
    pub lines: Vec<String>,
}

/// UI entry: a URL (http/https added if missing). Blocking; run off the UI thread.
pub fn run(input: &str) -> Report {
    let raw = input.trim();
    let url = if raw.starts_with("http://") || raw.starts_with("https://") { raw.to_string() } else { format!("https://{raw}") };
    let base = match crate::webdisco::base_url(&url) {
        Ok(b) => b,
        Err(e) => return Report { lines: vec![format!("Enter a URL or host, e.g. example.com ({e})")] },
    };
    let client = crate::net::Client::new(Some(Duration::from_secs(15)));
    let page = match fetch(&client, &base) {
        Ok(p) => p,
        Err(e) => return Report { lines: vec![e] },
    };
    let mut lines = vec![format!("{base}  ->  HTTP {}", page.status), String::new()];
    let techs = identify(&page);
    if techs.is_empty() {
        lines.push("No known technology signatures matched.".into());
    } else {
        lines.push(format!("{:<22} {:<12} kind", "TECHNOLOGY", "VERSION"));
        for (name, ver, kind) in &techs {
            lines.push(format!("{name:<22} {:<12} {kind}", if ver.is_empty() { "-" } else { ver }));
        }
    }
    // wafw00f-style active check: does an obvious attack string get blocked?
    let probe = format!("{base}?id=1%27%20OR%201=1--&q=%3Cscript%3Ealert(1)%3C/script%3E");
    lines.push(String::new());
    match fetch(&client, &probe) {
        Ok(p) if p.status != page.status && matches!(p.status, 403 | 406 | 419 | 429 | 501 | 503) => {
            let mut wafs: Vec<String> = identify(&p).into_iter().chain(techs.iter().cloned()).filter(|t| t.2.contains("WAF")).map(|t| t.0).collect();
            wafs.sort();
            wafs.dedup();
            let who = if wafs.is_empty() { String::new() } else { format!(" Likely: {}.", wafs.join(", ")) };
            lines.push(format!("WAF probe: an attack-looking query was answered HTTP {} (normal page: {}). A WAF or filter is blocking.{who}", p.status, page.status));
        }
        Ok(p) => lines.push(format!("WAF probe: attack-looking query answered HTTP {} like the normal page; nothing blocked it.", p.status)),
        Err(e) => lines.push(format!("WAF probe failed: {e} (a dropped connection can itself mean a WAF)")),
    }
    let security: Vec<&str> = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"]
        .into_iter()
        .filter(|h| !page.headers.iter().any(|(k, _)| k == h))
        .collect();
    if !security.is_empty() {
        lines.push(format!("Missing security headers: {}", security.join(", ")));
    }
    Report { lines }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(headers: &[(&str, &str)], body: &str) -> Page {
        Page { status: 200, headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), body: body.into() }
    }

    #[test]
    fn identifies_stack_with_versions() {
        let p = page(
            &[("server", "nginx/1.25.3 (Ubuntu)"), ("x-powered-by", "PHP/8.2.12"), ("set-cookie", "PHPSESSID=abc; path=/"), ("cf-ray", "8a1b-AMS")],
            r#"<html><head><meta name="generator" content="WordPress 6.4.2"><link href="/wp-content/themes/x.css"></head></html>"#,
        );
        let t = identify(&p);
        let get = |n: &str| t.iter().find(|x| x.0 == n).map(|x| x.1.clone());
        assert_eq!(get("nginx").as_deref(), Some("1.25.3"));
        assert_eq!(get("PHP").as_deref(), Some("8.2.12"));
        assert_eq!(get("WordPress").as_deref(), Some("6.4.2"));
        assert!(get("Cloudflare").is_some());
        assert_eq!(t.iter().filter(|x| x.0 == "PHP").count(), 1, "one row per technology");
        assert!(get("Apache").is_none());
    }

    #[test]
    fn parses_generator_and_versions_safely() {
        assert_eq!(generator("<meta content='Hugo 0.120.4' name='generator'>").as_deref(), Some("Hugo 0.120.4"));
        assert_eq!(generator("<p>no meta</p>"), None);
        assert_eq!(version_after("Apache", "apache"), "");
        assert_eq!(version_after("Microsoft-IIS/10.0", "microsoft-iis"), "10.0");
        // weird inputs never panic
        for b in ["<", "name=\"generator\"", "<meta name=\"generator\" content=\"x", "<meta name=\"generator\" content="] {
            let _ = generator(b);
        }
    }
}

#[cfg(test)]
mod manual {
    /// Passive only (one normal GET, no WAF probe):
    /// RT_FP="wordpress.org python.org" cargo test -- --ignored fp_passive --nocapture
    #[test]
    #[ignore]
    fn fp_passive() {
        let Ok(list) = std::env::var("RT_FP") else { return };
        let client = crate::net::Client::new(Some(std::time::Duration::from_secs(15)));
        for host in list.split_whitespace() {
            match super::fetch(&client, &format!("https://{host}/")) {
                Ok(p) => println!("{host}: {:?}", super::identify(&p).iter().map(|t| format!("{} {}", t.0, t.1)).collect::<Vec<_>>()),
                Err(e) => println!("{host}: {e}"),
            }
        }
    }

    /// Active WAF probe against a local server that blocks the attack string.
    #[test]
    fn waf_probe_detects_a_blocking_server() {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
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
                let (st, extra) = if line.contains("script") { (403, "Set-Cookie: incap_ses_1=x\r\n") } else { (200, "") };
                let _ = write!(c, "HTTP/1.1 {st} X\r\nServer: nginx\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let out = super::run(&format!("http://{addr}")).lines.join("\n");
        assert!(out.contains("answered HTTP 403 (normal page: 200). A WAF or filter is blocking. Likely: Imperva Incapsula."), "{out}");
        assert!(out.contains("nginx") && out.contains("Missing security headers"), "{out}");
    }
}

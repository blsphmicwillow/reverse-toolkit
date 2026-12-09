//! Native TLS and certificate inspection (sslscan / testssl.sh / sslyze / tlssled style):
//! which protocol versions a server accepts (TLS 1.3 and 1.2 by real handshakes, TLS 1.0
//! and 1.1 by a hand-built ClientHello, since rustls does not speak them), the negotiated
//! cipher suites, whether the chain validates against the Mozilla root store, and the
//! certificate itself (subject, issuer, SANs, validity, key, signature), with findings.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedProtocolVersion};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(8);

// ---------- minimal DER reader (untrusted input: every read is bounds-checked) ----------

/// (tag, content start, content end) of the TLV at `o`.
fn tlv(d: &[u8], o: usize) -> Option<(u8, usize, usize)> {
    let tag = *d.get(o)?;
    let b = *d.get(o + 1)? as usize;
    let (len, start) = if b < 0x80 {
        (b, o + 2)
    } else {
        let n = b & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *d.get(o + 2 + i)? as usize;
        }
        (len, o + 2 + n)
    };
    let end = start.checked_add(len)?;
    (end <= d.len()).then_some((tag, start, end))
}

fn children(d: &[u8], start: usize, end: usize) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut o = start;
    while o < end && out.len() < 256 {
        let Some(t) = tlv(d, o) else { break };
        if t.2 > end {
            break;
        }
        out.push(t);
        o = t.2;
    }
    out
}

fn oid_name(oid: &[u8]) -> Option<&'static str> {
    Some(match oid {
        [0x55, 0x04, 0x03] => "CN",
        [0x55, 0x04, 0x0a] => "O",
        [0x55, 0x04, 0x0b] => "OU",
        [0x55, 0x04, 0x06] => "C",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04] => "md5WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05] => "sha1WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => "sha256WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] => "sha384WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => "sha512WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => "RSASSA-PSS",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] => "ecdsa-with-SHA1",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => "ecdsa-with-SHA256",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => "ecdsa-with-SHA384",
        [0x2b, 0x65, 0x70] => "Ed25519",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => "RSA",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => "EC",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => "P-256",
        [0x2b, 0x81, 0x04, 0x00, 0x22] => "P-384",
        [0x2b, 0x81, 0x04, 0x00, 0x23] => "P-521",
        _ => return None,
    })
}

fn name(d: &[u8], s: usize, e: usize) -> String {
    let mut parts = Vec::new();
    for (_, ss, se) in children(d, s, e) {
        for (_, as_, ae) in children(d, ss, se) {
            let kv = children(d, as_, ae);
            if let [(0x06, os, oe), (_, vs, ve), ..] = kv[..] {
                if let Some(k) = oid_name(&d[os..oe]) {
                    parts.push(format!("{k}={}", String::from_utf8_lossy(&d[vs..ve])));
                }
            }
        }
    }
    parts.join(", ")
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// UTCTime / GeneralizedTime -> (unix seconds, "YYYY-MM-DD").
fn time(d: &[u8], tag: u8, s: usize, e: usize) -> Option<(i64, String)> {
    let t = std::str::from_utf8(&d[s..e]).ok()?;
    let (y, rest) = match tag {
        0x17 => {
            let yy: i64 = t.get(0..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, t.get(2..)?)
        }
        0x18 => (t.get(0..4)?.parse().ok()?, t.get(4..)?),
        _ => return None,
    };
    let n = |a: usize| rest.get(a..a + 2).and_then(|x| x.parse::<i64>().ok());
    let (mo, da, h, mi, se) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8).unwrap_or(0));
    Some((days_from_civil(y, mo, da) * 86_400 + h * 3600 + mi * 60 + se, format!("{y:04}-{mo:02}-{da:02}")))
}

#[derive(Default, Debug)]
pub struct Cert {
    pub subject: String,
    pub issuer: String,
    pub not_before: (i64, String),
    pub not_after: (i64, String),
    pub sans: Vec<String>,
    pub key: String,
    pub key_bits: usize,
    pub sig: String,
}

pub fn parse_cert(d: &[u8]) -> Option<Cert> {
    let (_, s, e) = tlv(d, 0)?;
    let top = children(d, s, e);
    let (_, ts, te) = *top.first()?;
    let mut tbs = children(d, ts, te).into_iter().peekable();
    if tbs.peek()?.0 == 0xa0 {
        tbs.next(); // explicit version
    }
    let _serial = tbs.next()?;
    let (_, sa, sb) = tbs.next()?;
    let mut c = Cert::default();
    c.sig = children(d, sa, sb).first().and_then(|o| oid_name(&d[o.1..o.2])).unwrap_or("unknown").to_string();
    let issuer = tbs.next()?;
    c.issuer = name(d, issuer.1, issuer.2);
    let validity = tbs.next()?;
    let v = children(d, validity.1, validity.2);
    c.not_before = time(d, v.first()?.0, v[0].1, v[0].2)?;
    c.not_after = time(d, v.get(1)?.0, v[1].1, v[1].2)?;
    let subject = tbs.next()?;
    c.subject = name(d, subject.1, subject.2);
    let (_, ks, ke) = tbs.next()?;
    let spki = children(d, ks, ke);
    if let [(_, as_, ae), (0x03, bs, be)] = spki[..] {
        let alg = children(d, as_, ae);
        let algo = alg.first().and_then(|o| oid_name(&d[o.1..o.2])).unwrap_or("unknown");
        c.key = algo.to_string();
        match algo {
            // BIT STRING: unused-bits byte, then RSAPublicKey SEQ { modulus, exponent }
            "RSA" => {
                if let Some((_, ms, me)) = tlv(d, bs + 1).and_then(|(_, rs, re)| children(d, rs, re).first().copied()) {
                    let m = &d[ms..me];
                    let lead = m.iter().take_while(|&&b| b == 0).count();
                    c.key_bits = (m.len() - lead) * 8;
                }
            }
            "EC" => {
                let curve = alg.get(1).and_then(|o| oid_name(&d[o.1..o.2])).unwrap_or("unknown curve");
                c.key = format!("EC {curve}");
                c.key_bits = match curve {
                    "P-256" => 256,
                    "P-384" => 384,
                    "P-521" => 521,
                    _ => 0,
                };
            }
            "Ed25519" => c.key_bits = 256,
            _ => c.key_bits = (be - bs).saturating_sub(1) * 8,
        }
    }
    for t in tbs {
        if t.0 != 0xa3 {
            continue;
        }
        let Some(&(_, es, ee)) = children(d, t.1, t.2).first() else { continue };
        for (_, xs, xe) in children(d, es, ee) {
            let x = children(d, xs, xe);
            let (Some(oid), Some(val)) = (x.first(), x.last()) else { continue };
            if d[oid.1..oid.2] == [0x55, 0x1d, 0x11] && val.0 == 0x04 {
                if let Some((_, ss, se)) = tlv(d, val.1) {
                    for (tag, gs, ge) in children(d, ss, se) {
                        match (tag, ge - gs) {
                            (0x82, _) => c.sans.push(String::from_utf8_lossy(&d[gs..ge]).into_owned()),
                            (0x87, 4) => c.sans.push(d[gs..ge].iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".")),
                            (0x87, 16) => c.sans.push(d[gs..ge].chunks(2).map(|p| format!("{:x}", u16::from_be_bytes([p[0], p[1]]))).collect::<Vec<_>>().join(":")),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    Some(c)
}

// ---------- handshakes ----------

/// Accepts any certificate so the chain can be read even when it is broken; validity is
/// judged separately by a verifying handshake.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn connect(addr: SocketAddr) -> Result<TcpStream, String> {
    let s = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| format!("connect failed: {e}"))?;
    let _ = s.set_read_timeout(Some(TIMEOUT));
    let _ = s.set_write_timeout(Some(TIMEOUT));
    Ok(s)
}

struct Shake {
    suite: String,
    chain: Vec<Vec<u8>>,
}

fn handshake(addr: SocketAddr, host: &str, versions: &[&'static SupportedProtocolVersion], verify: Option<&RootCertStore>) -> Result<Shake, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions).map_err(|e| e.to_string())?;
    let cfg = match verify {
        Some(roots) => builder.with_root_certificates(roots.clone()).with_no_client_auth(),
        None => builder.dangerous().with_custom_certificate_verifier(Arc::new(AcceptAny(provider))).with_no_client_auth(),
    };
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("bad server name: {e}"))?;
    let mut conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut sock = connect(addr)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    let suite = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_default();
    let chain = conn.peer_certificates().map(|c| c.iter().map(|x| x.as_ref().to_vec()).collect()).unwrap_or_default();
    Ok(Shake { suite, chain })
}

/// sslscan's trick for protocols rustls refuses to speak: send a TLS 1.0/1.1 ClientHello
/// by hand and see whether the server answers with a ServerHello of that version.
pub fn client_hello(version: u16, host: &str) -> Vec<u8> {
    let mut ext = Vec::new();
    if host.parse::<std::net::IpAddr>().is_err() && !host.is_empty() {
        let h = host.as_bytes();
        ext.extend([0x00, 0x00]);
        ext.extend(((h.len() + 5) as u16).to_be_bytes());
        ext.extend(((h.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend((h.len() as u16).to_be_bytes());
        ext.extend(h);
    }
    ext.extend([0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]); // groups: x25519, P-256, P-384
    ext.extend([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // EC point formats: uncompressed
    ext.extend([0xff, 0x01, 0x00, 0x01, 0x00]); // renegotiation_info
    let suites: [u16; 8] = [0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035, 0x000a, 0x0005];
    let mut hello = version.to_be_bytes().to_vec();
    hello.extend(std::iter::repeat_n(0x42u8, 32)); // client random
    hello.push(0); // no session id
    hello.extend(((suites.len() * 2) as u16).to_be_bytes());
    suites.iter().for_each(|s| hello.extend(s.to_be_bytes()));
    hello.extend([1, 0]); // compression: null
    hello.extend((ext.len() as u16).to_be_bytes());
    hello.extend(ext);
    let mut hs = vec![1u8];
    hs.extend(&(hello.len() as u32).to_be_bytes()[1..]);
    hs.extend(hello);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

fn legacy_supported(addr: SocketAddr, host: &str, version: u16) -> Result<bool, String> {
    let mut sock = connect(addr)?;
    sock.write_all(&client_hello(version, host)).map_err(|e| e.to_string())?;
    let mut head = [0u8; 11];
    match sock.read_exact(&mut head) {
        // handshake record, ServerHello, server_version echoes ours
        Ok(()) => Ok(head[0] == 0x16 && head[5] == 0x02 && u16::from_be_bytes([head[9], head[10]]) == version),
        Err(_) => Ok(false), // alert, reset or close: refused
    }
}

pub struct Report {
    pub lines: Vec<String>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Inspect host:port (default 443). Blocking; run off the UI thread.
pub fn inspect(host: &str, port: u16, roots: &RootCertStore) -> Result<Report, String> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| format!("cannot resolve {host}: {e}"))?.collect();
    let addr = *addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).ok_or("no address")?;
    let mut lines = vec![format!("{host}:{port} ({})", addr.ip()), String::new(), "Protocols:".into()];
    let mut findings = Vec::new();
    let mut chain = Vec::new();
    let mut modern = false;
    for (label, v) in [("TLS 1.3", &rustls::version::TLS13), ("TLS 1.2", &rustls::version::TLS12)] {
        match handshake(addr, host, &[v], None) {
            Ok(s) => {
                modern = true;
                lines.push(format!("  {label}  yes   {}", s.suite));
                if chain.is_empty() {
                    chain = s.chain;
                }
            }
            Err(e) => {
                lines.push(format!("  {label}  no    ({e})"));
                if label == "TLS 1.3" {
                    findings.push("No TLS 1.3 support".to_string());
                }
            }
        }
    }
    for (label, v) in [("TLS 1.1", 0x0302u16), ("TLS 1.0", 0x0301u16)] {
        let yes = legacy_supported(addr, host, v).unwrap_or(false);
        lines.push(format!("  {label}  {}", if yes { "YES   (deprecated, RFC 8996)" } else { "no" }));
        if yes {
            findings.push(format!("{label} is still enabled (deprecated since 2021)"));
        }
    }
    if !modern {
        lines.push(String::new());
        if findings.iter().any(|f| f.contains("still enabled")) {
            lines.push("Only deprecated TLS 1.0/1.1 is accepted. Certificate details need a TLS 1.2+ handshake and are not shown.".into());
            lines.push(String::new());
            lines.push("Findings:".into());
            lines.extend(findings.iter().filter(|f| !f.starts_with("No TLS 1.3")).map(|f| format!("  [!] {f}")));
            lines.push("  [!] No TLS 1.2 or 1.3 support".into());
        } else {
            lines.push("No TLS handshake succeeded on any version; this is not a TLS service.".into());
        }
        return Ok(Report { lines });
    }
    let trust = match handshake(addr, host, &[&rustls::version::TLS13, &rustls::version::TLS12], Some(roots)) {
        Ok(_) => "valid (chains to a trusted root, name matches)".to_string(),
        Err(e) => {
            findings.push(format!("Certificate not trusted: {e}"));
            format!("NOT TRUSTED: {e}")
        }
    };
    lines.push(String::new());
    lines.push(format!("Chain: {} certificate(s), {trust}", chain.len()));
    let t = now();
    for (i, der) in chain.iter().enumerate() {
        let Some(c) = parse_cert(der) else {
            lines.push(format!("  [{i}] (could not parse certificate)"));
            continue;
        };
        let days = (c.not_after.0 - t) / 86_400;
        lines.push(format!("  [{i}] subject: {}", c.subject));
        lines.push(format!("      issuer:  {}", c.issuer));
        lines.push(format!("      valid:   {} -> {}  ({days} days left)", c.not_before.1, c.not_after.1));
        lines.push(format!("      key:     {} {} bits   signature: {}", c.key, c.key_bits, c.sig));
        if !c.sans.is_empty() {
            let shown: Vec<&String> = c.sans.iter().take(12).collect();
            lines.push(format!("      SANs:    {}{}", shown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "), if c.sans.len() > 12 { format!(" (+{} more)", c.sans.len() - 12) } else { String::new() }));
        }
        if i == 0 {
            if c.not_after.0 < t {
                findings.push(format!("Leaf certificate EXPIRED on {}", c.not_after.1));
            } else if days < 30 {
                findings.push(format!("Leaf certificate expires in {days} days"));
            }
            if c.not_before.0 > t {
                findings.push("Leaf certificate is not valid yet".into());
            }
            if c.subject == c.issuer {
                findings.push("Self-signed leaf certificate".into());
            }
            if c.key == "RSA" && c.key_bits < 2048 {
                findings.push(format!("Weak RSA key: {} bits", c.key_bits));
            }
        }
        if (c.sig.contains("sha1") || c.sig.contains("SHA1") || c.sig.contains("md5")) && c.subject != c.issuer {
            findings.push(format!("Certificate [{i}] uses a weak signature: {}", c.sig));
        }
    }
    lines.push(String::new());
    if findings.is_empty() {
        lines.push("Findings: none".into());
    } else {
        lines.push("Findings:".into());
        lines.extend(findings.iter().map(|f| format!("  [!] {f}")));
    }
    Ok(Report { lines })
}

pub fn mozilla_roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

/// UI entry: "host[:port]" or a URL.
pub fn run(input: &str) -> Report {
    let t = input.trim().trim_start_matches("https://").trim_start_matches("http://");
    let hostport = t.split('/').next().unwrap_or("");
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>().unwrap_or(0)),
        _ => (hostport, 443),
    };
    if port == 0 || !crate::recon::is_valid_target(host) {
        return Report { lines: vec!["Enter a host, host:port or https:// URL, e.g. example.com or mail.example.com:993".into()] };
    }
    inspect(host, port, &mozilla_roots()).unwrap_or_else(|e| Report { lines: vec![e] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;

    const CERT: &[u8] = include_bytes!("testdata/tls_cert.der"); // throwaway self-signed test cert, CN=localhost
    const KEY: &[u8] = include_bytes!("testdata/tls_key.der"); // its key (test fixture only)

    #[test]
    fn parses_certificate_fields() {
        let c = parse_cert(CERT).unwrap();
        assert_eq!(c.subject, "CN=localhost, O=reverse-toolkit test");
        assert_eq!(c.subject, c.issuer);
        assert_eq!((c.key.as_str(), c.key_bits), ("RSA", 2048));
        assert_eq!(c.sig, "sha256WithRSA");
        assert_eq!(c.sans, vec!["localhost", "127.0.0.1"]);
        assert_eq!(c.not_before.1, "2026-12-09");
        assert_eq!(c.not_after.1, "2126-11-15");
        // truncated or garbage DER never panics
        for n in [0, 1, 5, 100, CERT.len() - 1] {
            let _ = parse_cert(&CERT[..n]);
        }
        assert!(parse_cert(b"\x30\x84\xff\xff\xff\xff").is_none());
    }

    #[test]
    fn dates_convert() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(time(b"491231235959Z", 0x17, 0, 13).unwrap().1, "2049-12-31");
        assert_eq!(time(b"500101000000Z", 0x17, 0, 13).unwrap().1, "1950-01-01");
    }

    #[test]
    fn client_hello_is_well_formed() {
        let h = client_hello(0x0301, "example.com");
        assert_eq!(&h[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5, "record length");
        assert_eq!(h[5], 1, "ClientHello");
        assert_eq!(u16::from_be_bytes([h[9], h[10]]), 0x0301);
        assert!(h.windows(11).any(|w| w == b"example.com"), "SNI present");
        assert!(!client_hello(0x0302, "127.0.0.1").windows(9).any(|w| w == b"127.0.0.1"), "no SNI for IPs");
    }

    /// Full run against a real rustls server on localhost using the test certificate.
    #[test]
    fn inspects_a_local_tls_server() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(CERT.to_vec())], PrivateKeyDer::try_from(KEY.to_vec()).unwrap())
            .unwrap();
        let cfg = Arc::new(cfg);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for sock in l.incoming().flatten() {
                let cfg = cfg.clone();
                std::thread::spawn(move || {
                    let mut sock = sock;
                    let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut sock).is_err() {
                            return;
                        }
                    }
                    let _ = conn.complete_io(&mut sock);
                });
            }
        });
        // trust the test cert as a root: chain valid, name "localhost" matches
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(CERT.to_vec())).unwrap();
        let out = inspect("localhost", port, &roots).unwrap().lines.join("\n");
        assert!(out.contains("TLS 1.3  yes   TLS13_"), "{out}");
        assert!(out.contains("TLS 1.2  yes   TLS_ECDHE_RSA_"), "{out}");
        assert!(out.contains("TLS 1.0  no") && out.contains("TLS 1.1  no"), "{out}");
        assert!(out.contains("valid (chains to a trusted root"), "{out}");
        assert!(out.contains("Self-signed leaf certificate"), "{out}");
        // with the public roots instead, the same server is untrusted
        let out = inspect("localhost", port, &mozilla_roots()).unwrap().lines.join("\n");
        assert!(out.contains("NOT TRUSTED"), "{out}");
    }
}

#[cfg(test)]
mod manual {
    /// RT_TLS="example.com expired.badssl.com tls-v1-0.badssl.com:1010" cargo test -- --ignored tls_target --nocapture
    #[test]
    #[ignore]
    fn tls_target() {
        let Ok(list) = std::env::var("RT_TLS") else { return };
        for t in list.split_whitespace() {
            println!("==== {t}");
            super::run(t).lines.iter().for_each(|l| println!("{l}"));
        }
    }
}

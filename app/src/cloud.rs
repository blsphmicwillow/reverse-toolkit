//! Native cloud configuration audit: AWS shared credentials, GCP application-default
//! credentials, Azure profiles, Kubernetes kubeconfigs and Docker auth, plus a project scan for
//! exposed key material. The offline part of Prowler / ScoutSuite / Trivy; secrets are redacted.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

pub fn live_aws() -> Vec<String> {
    let Some((key, secret, token)) = aws_credentials() else {
        return vec![
            "No AWS credentials found.".into(),
            "Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or create ~/.aws/credentials.".into(),
        ];
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (amz_date, date_stamp) = utc_stamp(now);
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let (auth, headers) = sigv4("POST", "sts.amazonaws.com", "/", "", "sts", "us-east-1", body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    let mut lines = vec!["AWS live identity (SigV4, no SDK)".to_string()];
    match signed_call("POST", "https://sts.amazonaws.com/", &headers, &auth, Some(body)) {
        Ok(xml) => {
            lines.push(format!("Account      {}", tag(&xml, "Account").unwrap_or_else(|| "-".into())));
            lines.push(format!("Arn          {}", tag(&xml, "Arn").unwrap_or_else(|| "-".into())));
            lines.push(format!("UserId       {}", tag(&xml, "UserId").unwrap_or_else(|| "-".into())));
        }
        Err(e) => {
            lines.push(format!("STS failed: {e}"));
            return lines;
        }
    }
    let (auth, headers) = sigv4("GET", "s3.amazonaws.com", "/", "", "s3", "us-east-1", "", &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    match signed_call("GET", "https://s3.amazonaws.com/", &headers, &auth, None) {
        Ok(xml) => {
            let names = tags(&xml, "Name");
            lines.push(format!("S3 buckets   {}", names.len()));
            for n in names.iter().take(100) {
                lines.push(format!("  {n}"));
            }
            if !names.is_empty() {
                lines.push(String::new());
                lines.push("S3 public access block".into());
                for b in names.iter().take(20) {
                    let path = format!("/{b}");
                    let (auth, headers) = sigv4("GET", "s3.amazonaws.com", &path, "publicAccessBlock=", "s3", "us-east-1", "", &key, &secret, token.as_deref(), &amz_date, &date_stamp);
                    let url = format!("https://s3.amazonaws.com/{b}?publicAccessBlock");
                    match signed_call("GET", &url, &headers, &auth, None) {
                        Ok(xml) => {
                            let flags = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"];
                            let ok = flags.iter().all(|f| tag(&xml, f).map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false));
                            lines.push(format!("  {:<40} {}", b, if ok { "public access blocked" } else { "INCOMPLETE public access block" }));
                        }
                        Err(e) => lines.push(format!("  {:<40} {}", b, if e.contains("404") { "no public access block" } else if e.contains("403") { "access denied" } else { "check failed" })),
                    }
                }
                lines.push(String::new());
                lines.push("S3 default encryption".into());
                for b in names.iter().take(20) {
                    let path = format!("/{b}");
                    let (auth, headers) = sigv4("GET", "s3.amazonaws.com", &path, "encryption=", "s3", "us-east-1", "", &key, &secret, token.as_deref(), &amz_date, &date_stamp);
                    let url = format!("https://s3.amazonaws.com/{b}?encryption");
                    match signed_call("GET", &url, &headers, &auth, None) {
                        Ok(xml) => lines.push(format!("  {:<40} {}", b, s3_encryption_state(&xml))),
                        Err(e) => lines.push(format!("  {:<40} {}", b, if e.contains("404") { "no default encryption" } else if e.contains("403") { "access denied" } else { "check failed" })),
                    }
                }
            }
        }
        Err(e) => lines.push(format!("S3 ListBuckets failed: {e}")),
    }
    lines.push(String::new());
    lines.push("IAM account password policy".into());
    let body = "Action=GetAccountPasswordPolicy&Version=2010-05-08";
    let (auth, headers) = sigv4("POST", "iam.amazonaws.com", "/", "", "iam", "us-east-1", body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    match signed_call("POST", "https://iam.amazonaws.com/", &headers, &auth, Some(body)) {
        Ok(xml) if xml.contains("<Error>") => lines.push(format!("  access denied ({})", tag(&xml, "Code").unwrap_or_else(|| "error".into()))),
        Ok(xml) => lines.extend(password_policy_lines(&xml)),
        Err(e) => lines.push(format!("  request failed: {e}")),
    }
    lines.push(String::new());
    lines.push("IAM users and MFA devices".into());
    let body = "Action=ListUsers&Version=2010-05-08";
    let (auth, headers) = sigv4("POST", "iam.amazonaws.com", "/", "", "iam", "us-east-1", body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    match signed_call("POST", "https://iam.amazonaws.com/", &headers, &auth, Some(body)) {
        Ok(xml) if xml.contains("<Error>") => lines.push(format!("  access denied ({})", tag(&xml, "Code").unwrap_or_else(|| "error".into()))),
        Ok(xml) => {
            let users = xml_tag_items(xml_section(&xml, "Users"), "member");
            let mut no_mfa = 0usize;
            lines.push(format!("  users {} (MFA and key age checked for the first 5)", users.len()));
            let today = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64 / 86_400).unwrap_or(0);
            for user in users.iter().take(5) {
                let name = tag(user, "UserName").unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                let body = format!("Action=ListMFADevices&Version=2010-05-08&UserName={}", pe(&name));
                let (auth, headers) = sigv4("POST", "iam.amazonaws.com", "/", "", "iam", "us-east-1", &body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
                match signed_call("POST", "https://iam.amazonaws.com/", &headers, &auth, Some(&body)) {
                    Ok(x) if x.contains("<Error>") => lines.push(format!("  {name:<40} MFA check denied")),
                    Ok(x) => {
                        let n = xml_tag_items(xml_section(&x, "MFADevices"), "member").len();
                        if n == 0 {
                            no_mfa += 1;
                            let admin = name.to_ascii_lowercase().contains("admin") || name.eq_ignore_ascii_case("root");
                            lines.push(format!("  {} {name:<40} no MFA device", if admin { "HIGH" } else { "MED " }));
                        }
                    }
                    Err(_) => lines.push(format!("  {name:<40} MFA check failed")),
                }
                let body = format!("Action=ListAccessKeys&Version=2010-05-08&UserName={}", pe(&name));
                let (auth, headers) = sigv4("POST", "iam.amazonaws.com", "/", "", "iam", "us-east-1", &body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
                if let Ok(x) = signed_call("POST", "https://iam.amazonaws.com/", &headers, &auth, Some(&body)) {
                    for key in xml_tag_items(xml_section(&x, "AccessKeyMetadata"), "member").iter().take(10) {
                        if tag(key, "Status").as_deref() != Some("Active") {
                            continue;
                        }
                        let id = tag(key, "AccessKeyId").unwrap_or_default();
                        let created = tag(key, "CreateDate").unwrap_or_default();
                        if let Some(days) = iso_days(&created).map(|d| today - d) {
                            if days > 365 {
                                lines.push(format!("  {} {name:<30} key {id} active for {days} days", if days > 730 { "HIGH" } else { "MED " }));
                            }
                        }
                    }
                }
            }
            if no_mfa == 0 && !users.is_empty() {
                lines.push("  every checked user has at least one MFA device".into());
            }
        }
        Err(e) => lines.push(format!("  request failed: {e}")),
    }
    lines.push(String::new());
    let region = std::env::var("AWS_REGION").or_else(|_| std::env::var("AWS_DEFAULT_REGION")).unwrap_or_else(|_| "us-east-1".into());
    let ec2_host = format!("ec2.{region}.amazonaws.com");
    let body = "Action=DescribeSecurityGroups&Version=2016-11-15";
    let (auth, headers) = sigv4("POST", &ec2_host, "/", "", "ec2", &region, body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    lines.push(format!("EC2 security groups open to the internet ({region})"));
    match signed_call("POST", &format!("https://{ec2_host}/"), &headers, &auth, Some(body)) {
        Ok(xml) if xml.contains("<Error>") => lines.push(format!("  access denied ({})", tag(&xml, "Code").unwrap_or_else(|| "error".into()))),
        Ok(xml) => {
            let groups = parse_security_groups(&xml);
            if groups.is_empty() {
                lines.push("  no inbound rule allows 0.0.0.0/0 or ::/0".into());
            }
            for e in groups.iter().take(80) {
                lines.push(sg_comment(e));
            }
        }
        Err(e) => lines.push(format!("  request failed: {e}")),
    }
    lines.push(String::new());
    let body = "Action=DescribeDBInstances&Version=2014-10-31";
    let (auth, headers) = sigv4("POST", &format!("rds.{region}.amazonaws.com"), "/", "", "rds", &region, body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    lines.push(format!("RDS instances: public or unencrypted ({region})"));
    match signed_call("POST", &format!("https://rds.{region}.amazonaws.com/"), &headers, &auth, Some(body)) {
        Ok(xml) if xml.contains("<Error>") => lines.push(format!("  access denied ({})", tag(&xml, "Code").unwrap_or_else(|| "error".into()))),
        Ok(xml) => {
            let f = rds_findings(&xml);
            if f.is_empty() {
                lines.push("  no public or unencrypted RDS instance reported".into());
            }
            lines.extend(f);
        }
        Err(e) => lines.push(format!("  request failed: {e}")),
    }
    lines.push(String::new());
    let gd_host = format!("guardduty.{region}.amazonaws.com");
    let body = "Action=ListDetectors&Version=2017-11-28";
    let (auth, headers) = sigv4("POST", &gd_host, "/", "", "guardduty", &region, body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    lines.push(format!("GuardDuty ({region})"));
    match signed_call("POST", &format!("https://{gd_host}/"), &headers, &auth, Some(body)) {
        Ok(xml) if xml.contains("<Error>") => lines.push(format!("  access denied ({})", tag(&xml, "Code").unwrap_or_else(|| "error".into()))),
        Ok(xml) => {
            let d = guardduty_detectors(&xml);
            if d.is_empty() {
                lines.push("  HIGH no GuardDuty detector in this region".into());
            } else {
                lines.push(format!("  {} detector(s)", d.len()));
                lines.extend(d);
            }
        }
        Err(e) => lines.push(format!("  request failed: {e}")),
    }
    lines.push(String::new());
    let ct_host = format!("cloudtrail.{region}.amazonaws.com");
    let body = "Action=DescribeTrails&Version=2013-11-01";
    let (auth, headers) = sigv4("POST", &ct_host, "/", "", "cloudtrail", &region, body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
    lines.push(format!("CloudTrail ({region})"));
    match signed_call("POST", &format!("https://{ct_host}/"), &headers, &auth, Some(body)) {
        Ok(xml) if xml.contains("<Error>") => lines.push(format!("  access denied ({})", tag(&xml, "Code").unwrap_or_else(|| "error".into()))),
        Ok(xml) => {
            let trails = cloudtrail_findings(&xml);
            if trails.is_empty() {
                lines.push("  HIGH no CloudTrail trail in this region".into());
            }
            for (name, multi, home) in trails.iter().take(5) {
                let body = format!("Action=GetTrailStatus&Version=2013-11-01&Name={}", pe(name));
                let (auth, headers) = sigv4("POST", &ct_host, "/", "", "cloudtrail", &region, &body, &key, &secret, token.as_deref(), &amz_date, &date_stamp);
                let logging = match signed_call("POST", &format!("https://{ct_host}/"), &headers, &auth, Some(&body)) {
                    Ok(x) => tag(&x, "IsLogging").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false),
                    Err(_) => false,
                };
                lines.push(format!("  {} {name:<40} multi-region={multi}  home={home}  logging={logging}", if logging { "OK  " } else { "HIGH" }));
            }
        }
        Err(e) => lines.push(format!("  request failed: {e}")),
    }
    lines.push(String::new());
    lines.push("Read-only: STS, S3, IAM password policy/users/MFA/keys, EC2 security groups, RDS, GuardDuty and CloudTrail. Secrets are never printed.".into());
    lines
}

pub fn live_azure() -> Vec<String> {
    let (tenant, client, secret) = match (std::env::var("AZURE_TENANT_ID"), std::env::var("AZURE_CLIENT_ID"), std::env::var("AZURE_CLIENT_SECRET")) {
        (Ok(t), Ok(c), Ok(s)) if !t.is_empty() && !c.is_empty() && !s.is_empty() => (t, c, s),
        _ => {
            return vec![
                "No Azure service-principal credentials found.".into(),
                "Set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET.".into(),
            ]
        }
    };
    let body = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope=https%3A%2F%2Fmanagement.azure.com%2F.default",
        pe(&client),
        pe(&secret)
    );
    let token_url = format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", pe(&tenant));
    let agent = crate::net::Client::new(Some(Duration::from_secs(20)));
    let mut lines = vec!["Azure live subscriptions (client credentials)".to_string()];
    let token = agent.run(|a| a.post(&token_url).header("content-type", "application/x-www-form-urlencoded").send(body.as_str()));
    let token = match token {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(1 << 20).read_to_string().unwrap_or_default();
            match serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v["access_token"].as_str().map(str::to_string)) {
                Some(t) => t,
                None => {
                    lines.push("Token response did not contain access_token.".into());
                    return lines;
                }
            }
        }
        Err(e) => {
            lines.push(format!("Token request failed: {e}"));
            return lines;
        }
    };
    let resp = agent.run(|a| a.get("https://management.azure.com/subscriptions?api-version=2020-01-01").header("authorization", &format!("Bearer {token}")).call());
    match resp {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let subs = v["value"].as_array().cloned().unwrap_or_default();
                lines.push(format!("Subscriptions {}", subs.len()));
                for s in subs.iter().take(100) {
                    lines.push(format!("  {:<38} {}  {}", s["subscriptionId"].as_str().unwrap_or("-"), s["displayName"].as_str().unwrap_or("-"), s["state"].as_str().unwrap_or("-")));
                }
                let ids: Vec<String> = subs.iter().filter_map(|s| s["subscriptionId"].as_str().map(str::to_string)).collect();
                if !ids.is_empty() {
                    lines.push(String::new());
                    lines.push("Posture: NSG exposure and storage account settings (first 5 subscriptions)".into());
                    for id in ids.iter().take(5) {
                        azure_subscription_posture(&agent, &token, id, &mut lines);
                    }
                }
            } else {
                lines.push("Subscription response was not JSON.".into());
            }
        }
        Err(e) => lines.push(format!("Subscription request failed: {e}")),
    }
    lines.push(String::new());
    lines.push("Read-only: token exchange and subscription listing. Secrets and tokens are never printed.".into());
    lines
}

fn iso_days(s: &str) -> Option<i64> {
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn azure_port_sensitive(port: &str) -> bool {
    if port == "*" || port.eq_ignore_ascii_case("any") {
        return true;
    }
    port.split(',').any(|p| {
        if let Some((a, b)) = p.trim().split_once('-') {
            let a = a.trim().parse::<u16>().unwrap_or(0);
            let b = b.trim().parse::<u16>().unwrap_or(65535);
            [22u16, 139, 445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017].iter().any(|s| a <= *s && b >= *s)
        } else {
            matches!(p.trim().parse::<u16>(), Ok(22 | 139 | 445 | 1433 | 1521 | 2375 | 2376 | 3306 | 3389 | 5432 | 5900 | 5985 | 5986 | 6379 | 9200 | 11211 | 27017))
        }
    })
}

fn azure_nsg_findings(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for nsg in v["value"].as_array().into_iter().flatten() {
        let name = nsg["name"].as_str().unwrap_or("-");
        for rule in nsg["properties"]["securityRules"].as_array().into_iter().flatten() {
            let p = &rule["properties"];
            if !p["access"].as_str().unwrap_or("").eq_ignore_ascii_case("Allow") || !p["direction"].as_str().unwrap_or("").eq_ignore_ascii_case("Inbound") {
                continue;
            }
            let proto = p["protocol"].as_str().unwrap_or("*");
            if !(proto == "*" || proto.eq_ignore_ascii_case("Tcp")) {
                continue;
            }
            let mut world = p["sourceAddressPrefix"].as_str().map(|s| matches!(s, "*" | "0.0.0.0/0" | "::/0" | "Internet" | "any")).unwrap_or(false);
            if let Some(list) = p["sourceAddressPrefixes"].as_array() {
                world |= list.iter().filter_map(|x| x.as_str()).any(|s| matches!(s, "*" | "0.0.0.0/0" | "::/0" | "Internet" | "any"));
            }
            if !world {
                continue;
            }
            let mut ports: Vec<String> = Vec::new();
            if let Some(r) = p["destinationPortRange"].as_str() {
                ports.push(r.to_string());
            }
            if let Some(list) = p["destinationPortRanges"].as_array() {
                ports.extend(list.iter().filter_map(|x| x.as_str()).map(str::to_string));
            }
            if ports.is_empty() {
                ports.push("*".into());
            }
            let sensitive = ports.iter().any(|x| azure_port_sensitive(x));
            out.push(format!(
                "  {} {}  rule {}  {}/{}  ports {}  source internet",
                if sensitive { "HIGH" } else { "MED" },
                name,
                rule["name"].as_str().unwrap_or("-"),
                proto,
                p["direction"].as_str().unwrap_or("-"),
                ports.join(",")
            ));
        }
    }
    out
}

fn azure_storage_findings(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for acct in v["value"].as_array().into_iter().flatten() {
        let name = acct["name"].as_str().unwrap_or("-");
        let p = &acct["properties"];
        let https = p["supportsHttpsTrafficOnly"].as_bool().unwrap_or(true);
        let tls = p["minimumTlsVersion"].as_str().unwrap_or("TLS1_2");
        let public_blob = p["allowBlobPublicAccess"].as_bool().unwrap_or(false);
        let shared_key = p["allowSharedKeyAccess"].as_bool().unwrap_or(true);
        let mut issues = Vec::new();
        let mut high = false;
        if public_blob {
            issues.push("public blob access".to_string());
            high = true;
        }
        if !https {
            issues.push("HTTP allowed".to_string());
        }
        if tls != "TLS1_2" {
            issues.push(format!("minimum TLS {tls}"));
        }
        if shared_key {
            issues.push("shared key access".to_string());
        }
        if !issues.is_empty() {
            out.push(format!("  {} {}  {}", if high { "HIGH" } else { "MED" }, name, issues.join("; ")));
        }
    }
    out
}

fn azure_keyvault_findings(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for vault in v["value"].as_array().into_iter().flatten() {
        let name = vault["name"].as_str().unwrap_or("-");
        let p = &vault["properties"];
        let soft = p["enableSoftDelete"].as_bool().unwrap_or(false);
        let purge = p["enablePurgeProtection"].as_bool().unwrap_or(false);
        let public = p["publicNetworkAccess"].as_str().unwrap_or("Enabled");
        let action = p["networkAcls"]["defaultAction"].as_str().unwrap_or("Allow");
        let mut issues = Vec::new();
        let mut high = false;
        if !soft {
            issues.push("soft delete off".to_string());
        }
        if !purge {
            issues.push("purge protection off".to_string());
        }
        if public.eq_ignore_ascii_case("Enabled") && action.eq_ignore_ascii_case("Allow") {
            issues.push("public network access with default allow".to_string());
            high = true;
        }
        if !issues.is_empty() {
            out.push(format!("  {} {}  {}", if high { "HIGH" } else { "MED" }, name, issues.join("; ")));
        }
    }
    out
}

fn azure_public_ips(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for ip in v["value"].as_array().into_iter().flatten() {
        let name = ip["name"].as_str().unwrap_or("-");
        let addr = ip["properties"]["ipAddress"].as_str().unwrap_or("-");
        let alloc = ip["properties"]["publicIPAllocationMethod"].as_str().unwrap_or("-");
        let fqdn = ip["properties"]["dnsSettings"]["fqdn"].as_str().unwrap_or("");
        out.push(format!("  {name:<38} {addr:<16} {alloc}{}{}", if fqdn.is_empty() { "" } else { "  " }, fqdn));
        if out.len() >= 40 {
            break;
        }
    }
    out
}

fn azure_vms(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for vm in v["value"].as_array().into_iter().flatten() {
        let name = vm["name"].as_str().unwrap_or("-");
        let loc = vm["location"].as_str().unwrap_or("-");
        let size = vm["properties"]["hardwareProfile"]["vmSize"].as_str().unwrap_or("-");
        let os = vm["properties"]["storageProfile"]["osDisk"]["osType"].as_str().unwrap_or("-");
        let state = vm["properties"]["provisioningState"].as_str().unwrap_or("-");
        out.push(format!("  {name:<38} {loc:<14} {size:<20} {os:<8} {state}"));
        if out.len() >= 60 {
            break;
        }
    }
    out
}

fn guardduty_detectors(xml: &str) -> Vec<String> {
    xml_tag_items(xml_section(xml, "detectorIds"), "member")
        .into_iter()
        .map(|id| format!("  detector {id}"))
        .take(20)
        .collect()
}

fn cloudtrail_findings(xml: &str) -> Vec<(String, bool, String)> {
    let mut out = Vec::new();
    for trail in xml_tag_items(xml_section(xml, "trailList"), "member") {
        let name = tag(&trail, "Name").unwrap_or_else(|| "-".into());
        let multi = tag(&trail, "IsMultiRegionTrail").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
        let region = tag(&trail, "HomeRegion").unwrap_or_else(|| "-".into());
        out.push((name, multi, region));
        if out.len() >= 20 {
            break;
        }
    }
    out
}

fn rds_findings(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    for db in xml_tag_items(xml_section(xml, "DBInstances"), "DBInstance") {
        let id = tag(&db, "DBInstanceIdentifier").unwrap_or_else(|| "-".into());
        let public = tag(&db, "PubliclyAccessible").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
        let encrypted = tag(&db, "StorageEncrypted").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
        let engine = tag(&db, "Engine").unwrap_or_else(|| "-".into());
        if public || !encrypted {
            out.push(format!("  {} {id:<40} engine {engine}  public={public}  encrypted={encrypted}", if public { "HIGH" } else { "MED " }));
        }
        if out.len() >= 40 {
            break;
        }
    }
    out
}

fn azure_sql_findings(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for srv in v["value"].as_array().into_iter().flatten() {
        let name = srv["name"].as_str().unwrap_or("-");
        let p = &srv["properties"];
        let public = p["publicNetworkAccess"].as_str().unwrap_or("Enabled");
        let tls = p["minimalTlsVersion"].as_str().unwrap_or("-");
        let state = p["state"].as_str().unwrap_or("-");
        if public.eq_ignore_ascii_case("Enabled") || tls != "1.2" {
            let high = tls != "1.2";
            out.push(format!("  {} {}  public={public}  TLS={tls}  {state}", if high { "HIGH" } else { "MED " }, name));
        }
    }
    out
}

fn azure_disk_findings(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for disk in v["value"].as_array().into_iter().flatten() {
        let name = disk["name"].as_str().unwrap_or("-");
        let p = &disk["properties"];
        let policy = p["networkAccessPolicy"].as_str().unwrap_or("AllowAll");
        let public = p["publicNetworkAccess"].as_str().unwrap_or("Disabled");
        let enc = p["encryption"]["type"].as_str().unwrap_or("-");
        if !policy.eq_ignore_ascii_case("DenyAll") || public.eq_ignore_ascii_case("Enabled") {
            out.push(format!("  HIGH {name}  networkAccess={policy}  public={public}  encryption={enc}"));
        }
    }
    out
}

fn azure_subscription_posture(agent: &crate::net::Client, token: &str, sub: &str, lines: &mut Vec<String>) {
    let nsg_url = format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-09-01");
    match agent.run(|a| a.get(&nsg_url).header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let f = azure_nsg_findings(&v);
                lines.push(format!("  NSG exposure {sub}: {}", if f.is_empty() { "no inbound internet allow rule".into() } else { format!("{} findings", f.len()) }));
                lines.extend(f.into_iter().take(40));
            } else {
                lines.push(format!("  NSG {sub}: response was not JSON"));
            }
        }
        Err(e) => lines.push(format!("  NSG {sub}: {e}")),
    }
    let storage_url = format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01");
    match agent.run(|a| a.get(&storage_url).header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let f = azure_storage_findings(&v);
                lines.push(format!("  Storage posture {sub}: {}", if f.is_empty() { "no weak account setting".into() } else { format!("{} findings", f.len()) }));
                lines.extend(f.into_iter().take(40));
            } else {
                lines.push(format!("  Storage {sub}: response was not JSON"));
            }
        }
        Err(e) => lines.push(format!("  Storage {sub}: {e}")),
    }
    let vault_url = format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01");
    match agent.run(|a| a.get(&vault_url).header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let f = azure_keyvault_findings(&v);
                lines.push(format!("  Key Vault {sub}: {}", if f.is_empty() { "no weak vault setting".into() } else { format!("{} findings", f.len()) }));
                lines.extend(f.into_iter().take(20));
            }
        }
        Err(e) => lines.push(format!("  Key Vault {sub}: {e}")),
    }
    let ip_url = format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Network/publicIPAddresses?api-version=2023-09-01");
    match agent.run(|a| a.get(&ip_url).header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let ips = azure_public_ips(&v);
                lines.push(format!("  Public IPs {sub}: {}", ips.len()));
                lines.extend(ips);
            }
        }
        Err(e) => lines.push(format!("  Public IPs {sub}: {e}")),
    }
    let vm_url = format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01");
    match agent.run(|a| a.get(&vm_url).header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let vms = azure_vms(&v);
                lines.push(format!("  Virtual machines {sub}: {}", vms.len()));
                lines.extend(vms);
            }
        }
        Err(e) => lines.push(format!("  Virtual machines {sub}: {e}")),
    }
    let sql_url = format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Sql/servers?api-version=2023-08-01-preview");
    match agent.run(|a| a.get(&sql_url).header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let f = azure_sql_findings(&v);
                lines.push(format!("  SQL servers {sub}: {}", f.len()));
                lines.extend(f.into_iter().take(20));
            }
        }
        Err(e) => lines.push(format!("  SQL servers {sub}: {e}")),
    }
    let disk_url = format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Compute/disks?api-version=2024-07-01");
    match agent.run(|a| a.get(&disk_url).header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let f = azure_disk_findings(&v);
                lines.push(format!("  Disks {sub}: {}", f.len()));
                lines.extend(f.into_iter().take(20));
            }
        }
        Err(e) => lines.push(format!("  Disks {sub}: {e}")),
    }
}

pub fn live_gcp() -> Vec<String> {
    let path = std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/gcloud/application_default_credentials.json")));
    let Some(path) = path else { return vec!["No GCP ADC path.".into()] };
    let Ok(text) = fs::read_to_string(&path) else { return vec![format!("No GCP ADC file at {}", path.display())] };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return vec!["GCP ADC is not JSON.".into()] };
    let kind = v["type"].as_str().unwrap_or("");
    if kind == "service_account" {
        return gcp_service_account(&v);
    }
    if kind != "authorized_user" {
        return vec![format!("Unsupported GCP ADC type {kind:?}.")];
    }
    let body = format!(
        "client_id={}&client_secret={}&refresh_token={}&grant_type=refresh_token",
        pe(v["client_id"].as_str().unwrap_or("")),
        pe(v["client_secret"].as_str().unwrap_or("")),
        pe(v["refresh_token"].as_str().unwrap_or(""))
    );
    let agent = crate::net::Client::new(Some(Duration::from_secs(20)));
    let mut lines = vec!["GCP live projects (ADC authorized_user)".to_string()];
    let token = match agent.run(|a| a.post("https://oauth2.googleapis.com/token").header("content-type", "application/x-www-form-urlencoded").send(body.as_str())) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(1 << 20).read_to_string().unwrap_or_default();
            match serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v["access_token"].as_str().map(str::to_string)) {
                Some(t) => t,
                None => {
                    lines.push("Token response did not contain access_token.".into());
                    return lines;
                }
            }
        }
        Err(e) => {
            lines.push(format!("Token request failed: {e}"));
            return lines;
        }
    };
    gcp_projects(&agent, &token, &mut lines);
    lines.push(String::new());
    lines.push("Read-only: token refresh and project listing. Tokens are never printed.".into());
    lines
}

fn gcp_projects(agent: &crate::net::Client, token: &str, lines: &mut Vec<String>) {
    match agent.run(|a| a.get("https://cloudresourcemanager.googleapis.com/v1/projects?filter=lifecycleState%3AACTIVE").header("authorization", &format!("Bearer {token}")).call()) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(4 << 20).read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let projects = v["projects"].as_array().cloned().unwrap_or_default();
                lines.push(format!("Projects     {}", projects.len()));
                for p in projects.iter().take(100) {
                    lines.push(format!("  {:<34} {}  {}", p["projectId"].as_str().unwrap_or("-"), p["name"].as_str().unwrap_or("-"), p["lifecycleState"].as_str().unwrap_or("-")));
                }
            } else {
                lines.push("Project response was not JSON.".into());
            }
        }
        Err(e) => lines.push(format!("Project request failed: {e}")),
    }
}

fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn gcp_service_account(v: &serde_json::Value) -> Vec<String> {
    let email = v["client_email"].as_str().unwrap_or("");
    let pem = v["private_key"].as_str().unwrap_or("");
    let token_uri = v["token_uri"].as_str().unwrap_or("https://oauth2.googleapis.com/token");
    let mut lines = vec!["GCP live projects (service_account JWT RS256)".to_string()];
    let Ok(key) = RsaPrivateKey::from_pkcs8_pem(pem) else {
        lines.push("Could not decode the service-account private key.".into());
        return lines;
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let header = b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = serde_json::json!({
        "iss": email,
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "aud": token_uri,
        "iat": now,
        "exp": now + 3600
    });
    let Ok(claims_json) = serde_json::to_vec(&claims) else { return vec!["JWT claims failed".into()] };
    let claims = b64url(&claims_json);
    let signing = SigningKey::<Sha256>::new(key);
    let signature = signing.sign(format!("{header}.{claims}").as_bytes());
    let jwt = format!("{header}.{claims}.{}", b64url(&signature.to_vec()));
    let body = format!("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}", pe(&jwt));
    let agent = crate::net::Client::new(Some(Duration::from_secs(20)));
    let token = match agent.run(|a| a.post(token_uri).header("content-type", "application/x-www-form-urlencoded").send(body.as_str())) {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(1 << 20).read_to_string().unwrap_or_default();
            match serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v["access_token"].as_str().map(str::to_string)) {
                Some(t) => t,
                None => {
                    lines.push("Token response did not contain access_token.".into());
                    return lines;
                }
            }
        }
        Err(e) => {
            lines.push(format!("Token request failed: {e}"));
            return lines;
        }
    };
    gcp_projects(&agent, &token, &mut lines);
    lines.push(String::new());
    lines.push("Read-only: signed JWT exchange and project listing. Private keys and tokens are never printed.".into());
    lines
}

fn pe(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn aws_credentials() -> Option<(String, String, Option<String>)> {
    if let (Ok(k), Ok(s)) = (std::env::var("AWS_ACCESS_KEY_ID"), std::env::var("AWS_SECRET_ACCESS_KEY")) {
        if !k.is_empty() && !s.is_empty() {
            return Some((k, s, std::env::var("AWS_SESSION_TOKEN").ok().filter(|t| !t.is_empty())));
        }
    }
    let profile = std::env::var("AWS_PROFILE").unwrap_or_else(|_| "default".into());
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let text = fs::read_to_string(home.join(".aws/credentials")).ok()?;
    let mut current = String::new();
    let (mut key, mut secret, mut token) = (None, None, None);
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            current = l.trim_matches(['[', ']']).trim().to_string();
        } else if current == profile {
            if let Some((k, v)) = l.split_once('=') {
                match k.trim() {
                    "aws_access_key_id" => key = Some(v.trim().to_string()),
                    "aws_secret_access_key" => secret = Some(v.trim().to_string()),
                    "aws_session_token" => token = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
    }
    Some((key?, secret?, token))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    type H = Hmac<Sha256>;
    let mut m = <H as Mac>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    hmac(&k_service, b"aws4_request")
}

fn sigv4(method: &str, host: &str, path: &str, query: &str, service: &str, region: &str, body: &str, key: &str, secret: &str, token: Option<&str>, amz_date: &str, date: &str) -> (String, Vec<(String, String)>) {
    let payload_hash = sha256_hex(body.as_bytes());
    let mut headers = vec![
        ("host".to_string(), host.to_string()),
        ("x-amz-date".to_string(), amz_date.to_string()),
    ];
    if service == "s3" {
        headers.push(("x-amz-content-sha256".to_string(), payload_hash.clone()));
    }
    if let Some(t) = token {
        headers.push(("x-amz-security-token".to_string(), t.to_string()));
    }
    if method == "POST" {
        headers.push(("content-type".to_string(), "application/x-www-form-urlencoded; charset=utf-8".to_string()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical = format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(canonical.as_bytes()));
    let signature: String = hmac(&signing_key(secret, date, region, service), string_to_sign.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    let auth = format!("AWS4-HMAC-SHA256 Credential={key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}");
    (auth, headers)
}

fn signed_call(method: &str, url: &str, headers: &[(String, String)], auth: &str, body: Option<&str>) -> Result<String, String> {
    let client = crate::net::Client::new(Some(Duration::from_secs(15)));
    let mut resp = if method == "POST" {
        client.run(|a| {
            let mut r = a.post(url);
            for (k, v) in headers {
                r = r.header(k, v);
            }
            r.header("authorization", auth).send(body.unwrap_or(""))
        })
    } else {
        client.run(|a| {
            let mut r = a.get(url);
            for (k, v) in headers {
                r = r.header(k, v);
            }
            r.header("authorization", auth).call()
        })
    }
    .map_err(|e| e.to_string())?;
    resp.body_mut().with_config().limit(4 << 20).read_to_string().map_err(|e| e.to_string())
}

fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    Some(xml[s..e].to_string())
}

fn tags(xml: &str, name: &str) -> Vec<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let mut out = Vec::new();
    let mut p = 0;
    while let Some(s) = xml[p..].find(&open) {
        let s = p + s + open.len();
        let Some(e) = xml[s..].find(&close) else { break };
        out.push(xml[s..s + e].to_string());
        p = s + e + close.len();
        if out.len() > 500 {
            break;
        }
    }
    out
}

/// Inner content of every top-level `<item>` in an XML section. Nested `<item>` elements
/// (for example EC2 ipRanges inside ipPermissions) are kept inside their parent.
fn xml_tag_items(section: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut p = 0usize;
    while let Some(found) = section[p..].find(&open) {
        let start = p + found + open.len();
        let mut depth = 1usize;
        let mut at = start;
        let end;
        loop {
            let next_open = section[at..].find(&open).map(|x| at + x);
            let next_close = section[at..].find(&close).map(|x| at + x);
            match (next_open, next_close) {
                (Some(o), Some(c)) if o < c => {
                    depth += 1;
                    at = o + open.len();
                }
                (_, Some(c)) => {
                    depth -= 1;
                    if depth == 0 {
                        end = c;
                        break;
                    }
                    at = c + close.len();
                }
                _ => return out,
            }
        }
        out.push(section[start..end].to_string());
        p = end + close.len();
        if out.len() > 500 {
            break;
        }
    }
    out
}

fn xml_items(section: &str) -> Vec<String> {
    xml_tag_items(section, "item")
}

fn xml_section<'a>(xml: &'a str, name: &str) -> &'a str {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    xml.find(&open).and_then(|i| {
        let start = i + open.len();
        xml[start..].find(&close).map(|e| &xml[start..start + e])
    }).unwrap_or("")
}

fn s3_encryption_state(xml: &str) -> String {
    let algos = tags(xml, "SSEAlgorithm");
    if algos.is_empty() {
        "no default encryption".into()
    } else if algos.iter().any(|a| a.eq_ignore_ascii_case("aws:kms")) {
        "default encryption aws:kms".into()
    } else {
        "default encryption AES256".into()
    }
}

fn password_policy_lines(xml: &str) -> Vec<String> {
    let min = tag(xml, "MinimumPasswordLength").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    let max_age = tag(xml, "MaxPasswordAge").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    let reuse = tag(xml, "PasswordReusePrevention").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    let flag = |name: &str| tag(xml, name).map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
    let mut weak = Vec::new();
    if min < 12 {
        weak.push(format!("minimum length {min} (<12)"));
    }
    if !flag("RequireSymbols") {
        weak.push("symbols not required".into());
    }
    if !flag("RequireNumbers") {
        weak.push("numbers not required".into());
    }
    if max_age == 0 {
        weak.push("password never expires".into());
    }
    if reuse < 12 {
        weak.push(format!("reuse prevention {reuse} (<12)"));
    }
    let mut out = vec![format!(
        "  minimum length {min}, max age {}, reuse {}, symbols {}, numbers {}",
        if max_age == 0 { "never".to_string() } else { format!("{max_age}d") },
        reuse,
        if flag("RequireSymbols") { "yes" } else { "no" },
        if flag("RequireNumbers") { "yes" } else { "no" }
    )];
    if weak.is_empty() {
        out.push("  policy meets the baseline".into());
    } else {
        out.push(format!("  WEAK: {}", weak.join("; ")));
    }
    out
}

struct SgExposure {
    group: String,
    name: String,
    proto: String,
    from: i32,
    to: i32,
    cidr: String,
}

fn parse_security_groups(xml: &str) -> Vec<SgExposure> {
    let mut out = Vec::new();
    for g in xml_items(xml_section(xml, "securityGroupInfo")) {
        let group = tag(&g, "groupId").unwrap_or_else(|| "-".into());
        let name = tag(&g, "groupName").unwrap_or_else(|| "-".into());
        for perm in xml_items(xml_section(&g, "ipPermissions")) {
            let proto = tag(&perm, "ipProtocol").unwrap_or_else(|| "-".into());
            let from = tag(&perm, "fromPort").and_then(|v| v.parse::<i32>().ok()).unwrap_or(-1);
            let to = tag(&perm, "toPort").and_then(|v| v.parse::<i32>().ok()).unwrap_or(-1);
            let mut cidrs = tags(&perm, "cidrIp");
            cidrs.extend(tags(&perm, "cidrIpv6"));
            for cidr in cidrs {
                if cidr == "0.0.0.0/0" || cidr == "::/0" {
                    out.push(SgExposure { group: group.clone(), name: name.clone(), proto: proto.clone(), from, to, cidr });
                }
            }
        }
    }
    out
}

fn sg_comment(e: &SgExposure) -> String {
    let all = e.proto == "-1" || (e.from <= 0 && e.to >= 65535);
    let sensitive = all || [22, 139, 445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017]
        .iter()
        .any(|p| e.from <= *p && e.to >= *p);
    format!(
        "  {} {}  {}  {}-{}/{}  {}{}",
        if sensitive { "HIGH" } else { "MED" },
        e.group,
        e.name,
        e.from,
        e.to,
        e.proto,
        e.cidr,
        if sensitive { "  sensitive port exposed" } else { "" }
    )
}

fn utc_stamp(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let date = format!("{y:04}{m:02}{d:02}");
    let amz = format!("{date}T{:02}{:02}{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60);
    (amz, date)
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
    fn security_group_xml() {
        let xml = r#"<DescribeSecurityGroupsResponse><securityGroupInfo>
<item><groupId>sg-1</groupId><groupName>web</groupName><ipPermissions>
<item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
<item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort><ipRanges><item><cidrIp>10.0.0.0/8</cidrIp></item></ipRanges></item>
</ipPermissions></item>
<item><groupId>sg-2</groupId><groupName>db</groupName><ipPermissions>
<item><ipProtocol>tcp</ipProtocol><fromPort>3306</fromPort><toPort>3306</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
</ipPermissions></item>
</securityGroupInfo></DescribeSecurityGroupsResponse>"#;
        let g = parse_security_groups(xml);
        assert_eq!(g.len(), 2);
        let c1 = sg_comment(&g[0]);
        assert!(c1.contains("HIGH") && c1.contains("22") && c1.contains("sensitive"), "{c1}");
        let c2 = sg_comment(&g[1]);
        assert!(c2.contains("3306"));
    }

    #[test]
    fn key_age_dates() {
        assert_eq!(iso_days("1970-01-01"), Some(0));
        assert_eq!(iso_days("2026-12-10"), Some(20_797));
        assert!(iso_days("not-a-date").is_none());
    }

    #[test]
    fn iam_user_xml() {
        let xml = r#"<ListUsersResponse><ListUsersResult><Users>
<member><UserName>alice</UserName><Arn>arn:aws:iam::1:user/alice</Arn></member>
<member><UserName>svc</UserName><Arn>arn:aws:iam::1:user/svc</Arn></member>
</Users><IsTruncated>false</IsTruncated></ListUsersResult></ListUsersResponse>"#;
        let users = xml_tag_items(xml_section(xml, "Users"), "member");
        assert_eq!(users.len(), 2);
        assert_eq!(tag(&users[0], "UserName").as_deref(), Some("alice"));
        let mfa = r#"<ListMFADevicesResponse><ListMFADevicesResult><MFADevices><member><SerialNumber>arn:aws:iam::1:mfa/alice</SerialNumber></member></MFADevices></ListMFADevicesResult></ListMFADevicesResponse>"#;
        assert_eq!(xml_tag_items(xml_section(mfa, "MFADevices"), "member").len(), 1);
    }

    #[test]
    fn guardduty_and_cloudtrail_xml() {
        let gd = r#"<ListDetectorsResponse><detectorIds><member>abc123</member><member>def456</member></detectorIds></ListDetectorsResponse>"#;
        assert_eq!(guardduty_detectors(gd).len(), 2);
        let ct = r#"<DescribeTrailsResponse><trailList><member><Name>org-trail</Name><IsMultiRegionTrail>true</IsMultiRegionTrail><HomeRegion>eu-west-1</HomeRegion></member></trailList></DescribeTrailsResponse>"#;
        let t = cloudtrail_findings(ct);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].0, "org-trail");
        assert!(t[0].1);
    }

    #[test]
    fn rds_posture_xml() {
        let xml = r#"<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances>
<DBInstance><DBInstanceIdentifier>db1</DBInstanceIdentifier><Engine>mysql</Engine><PubliclyAccessible>true</PubliclyAccessible><StorageEncrypted>false</StorageEncrypted></DBInstance>
<DBInstance><DBInstanceIdentifier>db2</DBInstanceIdentifier><Engine>postgres</Engine><PubliclyAccessible>false</PubliclyAccessible><StorageEncrypted>true</StorageEncrypted></DBInstance>
</DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>"#;
        let f = rds_findings(xml);
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("HIGH") && f[0].contains("db1"), "{f:?}");
    }

    #[test]
    fn encryption_and_password_policy() {
        assert!(s3_encryption_state("<ServerSideEncryptionConfiguration><Rules><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rules></ServerSideEncryptionConfiguration>").contains("aws:kms"));
        assert_eq!(s3_encryption_state("<x/>"), "no default encryption");
        let xml = r#"<GetAccountPasswordPolicyResponse><PasswordPolicy><MinimumPasswordLength>8</MinimumPasswordLength><RequireSymbols>false</RequireSymbols><RequireNumbers>true</RequireNumbers><MaxPasswordAge>0</MaxPasswordAge><PasswordReusePrevention>5</PasswordReusePrevention></PasswordPolicy></GetAccountPasswordPolicyResponse>"#;
        let lines = password_policy_lines(xml);
        let text = lines.join("\n");
        assert!(text.contains("WEAK") && text.contains("minimum length 8") && text.contains("never expires"), "{text}");
    }

    #[test]
    fn azure_nsg_and_storage() {
        let nsg = serde_json::json!({"value":[{"name":"nsg1","properties":{"securityRules":[
            {"name":"rdp","properties":{"access":"Allow","direction":"Inbound","protocol":"Tcp","sourceAddressPrefix":"*","destinationPortRange":"3389"}},
            {"name":"web","properties":{"access":"Allow","direction":"Inbound","protocol":"Tcp","sourceAddressPrefix":"*","destinationPortRange":"443"}},
            {"name":"internal","properties":{"access":"Allow","direction":"Inbound","protocol":"Tcp","sourceAddressPrefix":"10.0.0.0/8","destinationPortRange":"*"}}
        ]}}]});
        let f = azure_nsg_findings(&nsg);
        assert_eq!(f.len(), 2);
        assert!(f[0].contains("HIGH") && f[0].contains("3389"));
        assert!(f[1].contains("MED"));
        let st = serde_json::json!({"value":[
            {"name":"good","properties":{"supportsHttpsTrafficOnly":true,"minimumTlsVersion":"TLS1_2","allowBlobPublicAccess":false,"allowSharedKeyAccess":false}},
            {"name":"bad","properties":{"supportsHttpsTrafficOnly":false,"minimumTlsVersion":"TLS1_0","allowBlobPublicAccess":true,"allowSharedKeyAccess":true}}
        ]});
        let f = azure_storage_findings(&st);
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("HIGH") && f[0].contains("public blob"));
    }

    #[test]
    fn azure_sql_and_disk_posture() {
        let sql = serde_json::json!({"value":[{"name":"sql1","properties":{"publicNetworkAccess":"Enabled","minimalTlsVersion":"1.0","state":"Ready"}}]});
        let f = azure_sql_findings(&sql);
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("HIGH") && f[0].contains("TLS=1.0"), "{f:?}");
        let disks = serde_json::json!({"value":[{"name":"d1","properties":{"networkAccessPolicy":"AllowAll","publicNetworkAccess":"Enabled","encryption":{"type":"EncryptionAtRestWithPlatformKey"}}}]});
        let f = azure_disk_findings(&disks);
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("d1") && f[0].contains("AllowAll"), "{f:?}");
    }

    #[test]
    fn azure_vm_inventory() {
        let v = serde_json::json!({"value":[{"name":"vm1","location":"westeurope","properties":{"hardwareProfile":{"vmSize":"Standard_B1s"},"storageProfile":{"osDisk":{"osType":"Linux"}},"provisioningState":"Succeeded"}}]});
        let out = azure_vms(&v);
        assert!(out[0].contains("vm1") && out[0].contains("Standard_B1s") && out[0].contains("Linux"), "{out:?}");
    }

    #[test]
    fn azure_vault_and_ips() {
        let v = serde_json::json!({"value":[
            {"name":"vault1","properties":{"enableSoftDelete":true,"enablePurgeProtection":false,"publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Allow"}}},
            {"name":"vault2","properties":{"enableSoftDelete":true,"enablePurgeProtection":true,"publicNetworkAccess":"Disabled","networkAcls":{"defaultAction":"Deny"}}}
        ]});
        let f = azure_keyvault_findings(&v);
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("vault1") && f[0].contains("public network"), "{f:?}");
        let ips = serde_json::json!({"value":[{"name":"pip1","properties":{"ipAddress":"203.0.113.5","publicIPAllocationMethod":"Static","dnsSettings":{"fqdn":"host.example"}}}]});
        let out = azure_public_ips(&ips);
        assert!(out[0].contains("203.0.113.5") && out[0].contains("host.example"), "{out:?}");
    }

    #[test]
    fn sigv4_signing_key_vector() {
        // AWS SigV4 documentation example (2015-08-30, us-east-1, iam).
        let k = signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830", "us-east-1", "iam");
        let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9");
    }

    #[test]
    fn jwt_header_encoding() {
        assert_eq!(b64url(br#"{"alg":"RS256","typ":"JWT"}"#), "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9");
    }

    #[test]
    fn form_encoding() {
        assert_eq!(pe("a b+c"), "a%20b%2Bc");
    }

    #[test]
    fn utc_stamp_shape() {
        assert_eq!(utc_stamp(0), ("19700101T000000Z".into(), "19700101".into()));
    }

    #[test]
    fn kubeconfig_insecure() {
        let y = "clusters:\n- name: c1\n  cluster:\n    server: https://x\n    insecure-skip-tls-verify: true\n";
        let v: serde_yaml::Value = serde_yaml::from_str(y).unwrap();
        assert!(v["clusters"][0]["cluster"]["insecure-skip-tls-verify"].as_bool().unwrap());
    }
}

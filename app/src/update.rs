//! Built-in updater: asks GitHub for the newest release and the newest commit on `main`,
//! compares them with this build, and downloads the matching release asset.
//! It never replaces a running binary; the user installs the saved asset.

use serde_json::Value;

const REPO: &str = "blsphmicwillow/reverse-toolkit";
const UA: &str = "reverse-toolkit-updater";

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_SHA: &str = match option_env!("GIT_SHA") {
    Some(s) => s,
    None => "unknown",
};

pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

pub struct Release {
    pub tag: String,
    pub url: String,
    pub date: String,
    pub assets: Vec<Asset>,
}

pub struct Commit {
    pub sha: String,
    pub message: String,
    pub date: String,
    pub url: String,
}

pub struct Status {
    pub release: Option<Release>,
    pub main: Option<Commit>,
    pub behind: bool,          // this build is not the newest commit on main
    pub update_available: bool,
    pub notes: Vec<String>,
}

fn get_json(path: &str) -> Result<Value, String> {
    let url = format!("https://api.github.com{path}");
    let token = std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.trim().is_empty());
    let client = crate::net::Client::new(Some(std::time::Duration::from_secs(20)));
    let mut resp = client
        .run(|a| {
            let mut req = a.get(&url).header("User-Agent", UA).header("Accept", "application/vnd.github+json");
            if let Some(t) = &token {
                req = req.header("Authorization", &format!("Bearer {t}"));
            }
            req.call()
        })
        .map_err(|e| match e {
        ureq::Error::StatusCode(code) => format!("HTTP {code}"),
        e => format!("GitHub request failed: {e}"),
    })?;
    let body = resp.body_mut().with_config().limit(2 << 20).read_to_string().map_err(|e| e.to_string())?;
    serde_json::from_str(&body).map_err(|e| format!("bad JSON: {e}"))
}

fn str_of(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn parse_release(v: &Value) -> Release {
    Release {
        tag: str_of(v, "tag_name"),
        url: str_of(v, "html_url"),
        date: str_of(v, "published_at").chars().take(10).collect(),
        assets: v
            .get("assets")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|x| Asset {
                        name: str_of(x, "name"),
                        url: str_of(x, "browser_download_url"),
                        size: x.get("size").and_then(Value::as_u64).unwrap_or(0),
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn parse_commit(v: &Value) -> Commit {
    Commit {
        sha: str_of(v, "sha"),
        message: v.pointer("/commit/message").and_then(Value::as_str).unwrap_or("").to_string(),
        date: v.pointer("/commit/author/date").and_then(Value::as_str).unwrap_or("").chars().take(10).collect(),
        url: str_of(v, "html_url"),
    }
}

fn version_parts(s: &str) -> Vec<u32> {
    s.trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

pub fn newer(latest: &str, current: &str) -> bool {
    let (a, b) = (version_parts(latest), version_parts(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (*a.get(i).unwrap_or(&0), *b.get(i).unwrap_or(&0));
        if x != y {
            return x > y;
        }
    }
    false
}

/// The release asset that fits this build, using the names the workflow publishes.
pub fn asset_name() -> Option<&'static str> {
    if cfg!(target_os = "windows") {
        Some("reverse-toolkit-windows-x86_64.exe")
    } else if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            Some("reverse-toolkit-macos-arm64.zip")
        } else {
            Some("reverse-toolkit-macos-x86_64.zip")
        }
    } else if cfg!(target_os = "linux") {
        Some("reverse-toolkit-linux-x86_64.AppImage")
    } else if cfg!(target_os = "freebsd") {
        Some("reverse-toolkit-freebsd-x86_64.tar.gz")
    } else {
        None
    }
}

/// An update is offered only when a strictly newer release than `version` exists.
/// Deliberately independent of `behind` so being on the latest release never loops.
fn release_is_newer(release: Option<&Release>, version: &str) -> bool {
    release.is_some_and(|r| newer(&r.tag, version))
}

pub fn check() -> Result<Status, String> {
    let mut notes = Vec::new();
    let release = match get_json(&format!("/repos/{REPO}/releases/latest")) {
        Ok(v) => Some(parse_release(&v)),
        Err(e) if e.starts_with("HTTP 404") => {
            notes.push("No published release yet.".to_string());
            None
        }
        Err(e) => return Err(e),
    };
    let main = match get_json(&format!("/repos/{REPO}/commits/main")) {
        Ok(v) => Some(parse_commit(&v)),
        Err(e) => {
            notes.push(format!("main commit: {e}"));
            None
        }
    };
    let behind = match (&main, BUILD_SHA) {
        (Some(c), sha) if sha != "unknown" && !c.sha.is_empty() => !c.sha.starts_with(sha),
        _ => false,
    };
    // The updater can only install a published release, so an update is "available"
    // only when a strictly newer release exists. `behind` (main is ahead of this
    // build's commit) is informational - it must NOT drive update_available, or a
    // user on the latest release keeps reinstalling it in a loop while main moves on.
    let update_available = release_is_newer(release.as_ref(), VERSION);
    Ok(Status { release, main, behind, update_available, notes })
}

pub fn download_dir() -> std::path::PathBuf {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(home) = std::env::var(key) {
            let d = std::path::Path::new(&home).join("Downloads");
            if d.is_dir() {
                return d;
            }
        }
    }
    std::env::temp_dir()
}

pub fn download(url: &str, dest: &std::path::Path) -> Result<u64, String> {
    let mut resp = crate::net::Client::new(None).run(|a| a.get(url).header("User-Agent", UA).call()).map_err(|e| format!("download failed: {e}"))?;
    let bytes = resp.body_mut().with_config().limit(512 << 20).read_to_vec().map_err(|e| e.to_string())?;
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(dest, &bytes).map_err(|e| e.to_string())?;
    Ok(bytes.len() as u64)
}

/// The executable to replace/relaunch. When running as a Linux AppImage,
/// `current_exe()` points inside the mount, so prefer $APPIMAGE.
fn self_path() -> Result<std::path::PathBuf, String> {
    if let Some(ai) = std::env::var_os("APPIMAGE") {
        return Ok(std::path::PathBuf::from(ai));
    }
    std::env::current_exe().map_err(|e| e.to_string())
}

/// Replace the running build with a freshly downloaded single-file build and return
/// the path to relaunch. Only for platforms whose asset is a runnable binary (Linux
/// AppImage, Windows .exe); archive builds (macOS .zip, FreeBSD .tar.gz) are rejected
/// so the caller can fall back to a manual-install message.
pub fn apply(downloaded: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let name = downloaded.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.ends_with(".zip") || name.ends_with(".tar.gz") {
        return Err("this build ships as an archive; extract and replace it manually".into());
    }
    let target = self_path()?;
    #[cfg(windows)]
    {
        // A running .exe cannot be overwritten; move it aside, then copy the new one in.
        let old = target.with_extension("old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&target, &old).map_err(|e| format!("set aside current exe: {e}"))?;
        std::fs::copy(downloaded, &target).map_err(|e| format!("write new exe: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        // Replace in place; a cross-filesystem rename falls back to copy.
        if std::fs::rename(downloaded, &target).is_err() {
            std::fs::copy(downloaded, &target).map_err(|e| format!("write new build: {e}"))?;
        }
        let mut perm = std::fs::metadata(&target).map_err(|e| e.to_string())?.permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&target, perm).map_err(|e| e.to_string())?;
    }
    Ok(target)
}

/// Spawn the updated build and exit, so the app reloads into the new version.
pub fn relaunch(exe: &std::path::Path) -> ! {
    let _ = std::process::Command::new(exe).spawn();
    std::process::exit(0);
}

pub fn summary(s: &Status) -> Vec<String> {
    let mut out = vec![format!("This build: {} (commit {})", VERSION, BUILD_SHA)];
    match &s.release {
        Some(r) => {
            out.push(format!("Latest release: {}   published {}", r.tag, r.date));
            out.push(format!("Release page: {}", r.url));
            if r.assets.is_empty() {
                out.push("Assets: (none)".into());
            } else {
                out.push("Assets:".into());
                for a in &r.assets {
                    out.push(format!("  {:<46} {} bytes", a.name, a.size));
                }
            }
        }
        None => out.push("Latest release: none yet".into()),
    }
    match &s.main {
        Some(c) => {
            out.push(format!("main is at {}   {}", &c.sha[..c.sha.len().min(12)], c.date));
            out.push(format!("  {}", c.message.lines().next().unwrap_or("")));
            out.push(format!("  {}", c.url));
        }
        None => out.push("main: commit not available".into()),
    }
    out.extend(s.notes.iter().map(|n| format!("note: {n}")));
    out.push(format!("Update available: {}", if s.update_available { "yes" } else { "no" }));
    if s.behind {
        out.push("Note: main has newer commits than this build; they ship in the next release.".into());
    }
    if let Some(name) = asset_name() {
        out.push(format!("Asset for this system: {name}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(tag: &str) -> Release {
        Release { tag: tag.into(), url: String::new(), date: String::new(), assets: Vec::new() }
    }

    #[test]
    fn update_only_for_a_newer_release_never_for_being_behind() {
        // A newer release is an update.
        assert!(release_is_newer(Some(&rel("v1.0.6")), "1.0.5"));
        // Same release is NOT an update (this was the relaunch loop).
        assert!(!release_is_newer(Some(&rel("v1.0.5")), "1.0.5"));
        // An older release is not an update.
        assert!(!release_is_newer(Some(&rel("v1.0.4")), "1.0.5"));
        // No release at all is not an update.
        assert!(!release_is_newer(None, "1.0.5"));
    }

    #[test]
    fn version_compare() {
        assert!(newer("v0.2.0", "0.1.0"));
        assert!(newer("v0.1.1", "0.1.0"));
        assert!(!newer("v0.1.0", "0.1.0"));
        assert!(!newer("v0.0.9", "0.1.0"));
        assert!(newer("1.0", "0.9.9"));
        assert!(!newer("latest", "0.1.0"));
    }

    #[test]
    fn parse_github_shapes() {
        let rel = serde_json::json!({
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/x/y/releases/tag/v0.2.0",
            "published_at": "2026-12-08T10:00:00Z",
            "assets": [{"name": "a.zip", "browser_download_url": "https://x/a.zip", "size": 42}]
        });
        let r = parse_release(&rel);
        assert_eq!(r.tag, "v0.2.0");
        assert_eq!(r.date, "2026-12-08");
        assert_eq!(r.assets[0].name, "a.zip");
        assert_eq!(r.assets[0].size, 42);

        let c = serde_json::json!({
            "sha": "0123456789abcdef0123",
            "html_url": "https://github.com/x/y/commit/0123",
            "commit": {"message": "Fix build\n\nbody", "author": {"date": "2026-12-07T09:00:00Z"}}
        });
        let cm = parse_commit(&c);
        assert_eq!(cm.date, "2026-12-07");
        assert!(cm.message.starts_with("Fix build"));
    }

    #[test]
    fn summary_is_readable_without_network() {
        let s = Status {
            release: Some(Release {
                tag: "v0.2.0".into(),
                url: "https://example.test/rel".into(),
                date: "2026-12-01".into(),
                assets: vec![Asset { name: "reverse-toolkit-linux-x86_64.AppImage".into(), url: "https://example.test/a".into(), size: 7 }],
            }),
            main: Some(Commit { sha: "abcdef0123456789".into(), message: "Add engine".into(), date: "2026-12-02".into(), url: "https://example.test/c".into() }),
            behind: false,
            update_available: true,
            notes: vec!["note text".into()],
        };
        let text = summary(&s).join("\n");
        assert!(text.contains("Latest release: v0.2.0"));
        assert!(text.contains("main is at abcdef012345"));
        assert!(text.contains("Update available: yes"));
        assert!(text.contains("note text"));
    }

    #[test]
    fn this_platform_has_an_asset() {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", target_os = "freebsd"))]
        assert!(asset_name().is_some());
        assert!(download_dir().is_absolute());
    }
}

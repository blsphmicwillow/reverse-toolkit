//! Import conversations that OpenCode and Freebuff already store locally in SQLite into
//! Clippy's own chat history. No accounts, no network: both apps keep their chats in plain
//! SQLite files under the user's home, and this reads them (read-only) and re-saves each as a
//! Clippy chat. Re-importing is idempotent: a chat's id is derived from its source id, so the
//! same conversation overwrites rather than duplicates.

use rusqlite::{Connection, OpenFlags};
use std::path::PathBuf;

/// One conversation ready to store: a stable id, a title and the (is_user, text) turns.
pub struct Imported {
    pub id: String,
    pub title: String,
    pub log: Vec<(bool, String)>,
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// FNV-1a 64 of the source id, as decimal: a numeric chat id (clippy only accepts digits) that
/// is stable across imports, so a conversation lands in the same file each time.
fn stable_id(prefix: &str, source: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in prefix.bytes().chain(source.bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h.to_string()
}

fn open_ro(path: &std::path::Path) -> Option<Connection> {
    // Read-only, and tolerate the app running: open the file without touching its WAL.
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()
}

/// Text parts of a Freebuff `parts_json` array, joined. Only `kind == "text"` (skip reasoning,
/// tool calls, compaction summaries).
fn freebuff_text(parts_json: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(parts_json) else { return String::new() };
    let Some(arr) = v.as_array() else { return String::new() };
    arr.iter()
        .filter(|p| p.get("kind").and_then(|k| k.as_str()) == Some("text"))
        .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// OpenCode: `~/.local/share/opencode/opencode.db`. One chat per session; user text from the
/// message's `metadata.displayText`, assistant text from its `text` parts in order.
pub fn from_opencode() -> Vec<Imported> {
    let Some(db) = home().map(|h| h.join(".local/share/opencode/opencode.db")) else { return Vec::new() };
    let Some(conn) = open_ro(&db) else { return Vec::new() };
    let mut out = Vec::new();
    let Ok(mut sess_stmt) = conn.prepare("SELECT id, COALESCE(title, slug) FROM session_v2") else { return out };
    let sessions: Vec<(String, String)> = match sess_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
        Ok(rows) => rows.flatten().collect(),
        Err(_) => return out,
    };
    for (sid, title) in sessions {
        let mut log = Vec::new();
        let Ok(mut m) = conn.prepare("SELECT id, type, data FROM session_message WHERE session_id = ?1 ORDER BY seq") else { continue };
        let msgs: Vec<(String, String, String)> = m
            .query_map([&sid], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        for (mid, kind, data) in msgs {
            let is_user = kind == "user";
            let text = if is_user {
                serde_json::from_str::<serde_json::Value>(&data).ok().and_then(|v| v.get("metadata").and_then(|md| md.get("displayText")).and_then(|t| t.as_str()).map(String::from)).unwrap_or_default()
            } else {
                let mut p = match conn.prepare("SELECT data FROM session_part WHERE message_id = ?1 AND type = 'text' ORDER BY ordinal") {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let parts: Vec<String> = p
                    .query_map([&mid], |r| r.get::<_, String>(0))
                    .map(|rows| rows.flatten().collect())
                    .unwrap_or_default();
                parts.iter().filter_map(|d| serde_json::from_str::<serde_json::Value>(d).ok().and_then(|v| v.get("text").and_then(|t| t.as_str()).map(String::from))).collect::<Vec<_>>().join("\n")
            };
            let text = text.trim();
            if !text.is_empty() {
                log.push((is_user, text.to_string()));
            }
        }
        if !log.is_empty() {
            out.push(Imported { id: stable_id("oc", &sid), title, log });
        }
    }
    out
}

/// Freebuff: `~/.config/freebuff-desktop/projects/*/desktop-v2.db`. One chat per thread.
pub fn from_freebuff() -> Vec<Imported> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| home().map(|h| h.join(".config"))) {
        Some(b) => b.join("freebuff-desktop").join("projects"),
        None => return Vec::new(),
    };
    let Ok(dirs) = std::fs::read_dir(&base) else { return Vec::new() };
    let mut out = Vec::new();
    for e in dirs.flatten() {
        let db = e.path().join("desktop-v2.db");
        if !db.exists() {
            continue;
        }
        let Some(conn) = open_ro(&db) else { continue };
        let Ok(mut t) = conn.prepare("SELECT id, title FROM threads") else { continue };
        let threads: Vec<(String, String)> = t
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        for (tid, title) in threads {
            let mut log = Vec::new();
            let Ok(mut m) = conn.prepare("SELECT role, parts_json FROM messages WHERE thread_id = ?1 ORDER BY seq") else { continue };
            let rows: Vec<(String, String)> = m
                .query_map([&tid], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map(|rows| rows.flatten().collect())
                .unwrap_or_default();
            for (role, parts) in rows {
                let text = freebuff_text(&parts);
                let text = text.trim();
                if !text.is_empty() {
                    log.push((role == "user", text.to_string()));
                }
            }
            if !log.is_empty() {
                out.push(Imported { id: stable_id("fb", &tid), title, log });
            }
        }
    }
    out
}

/// Import everything from both apps into Clippy's chat store. Returns how many chats were written.
pub fn import_all() -> usize {
    let mut n = 0;
    for c in from_opencode().into_iter().chain(from_freebuff()) {
        crate::clippy::save_chat_as(&c.id, &c.title, &c.log);
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_id_is_numeric_and_stable() {
        let a = stable_id("oc", "ses_abc");
        assert_eq!(a, stable_id("oc", "ses_abc"));
        assert_ne!(a, stable_id("fb", "ses_abc"));
        assert!(a.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    #[ignore] // reads the real OpenCode/Freebuff DBs on this machine; run with --ignored
    fn reads_real_dbs() {
        let oc = from_opencode();
        println!("opencode: {} chats", oc.len());
        for c in &oc {
            println!("  [{}] {} ({} turns)", c.id, c.title, c.log.len());
        }
        let fb = from_freebuff();
        println!("freebuff: {} chats", fb.len());
        for c in &fb {
            println!("  [{}] {} ({} turns)", c.id, c.title, c.log.len());
        }
        // Each imported chat must have at least one turn, numeric id, non-empty first text.
        for c in oc.iter().chain(fb.iter()) {
            assert!(!c.log.is_empty());
            assert!(c.id.bytes().all(|b| b.is_ascii_digit()));
            assert!(!c.log[0].1.trim().is_empty());
        }
    }

    #[test]
    fn freebuff_text_keeps_only_text_parts() {
        let j = r#"[{"kind":"reasoning","text":"thinking"},{"kind":"text","text":"hello"},{"kind":"text","text":"world"}]"#;
        assert_eq!(freebuff_text(j), "hello\nworld");
        assert_eq!(freebuff_text("not json"), "");
    }
}

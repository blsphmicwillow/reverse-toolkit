//! Native Windows event log (EVTX) engine: parse the file with the Rust EVTX reader, flatten
//! each event's System/EventData fields, build timelines and event-ID/provider counts, and run
//! Chainsaw / Hayabusa style high-signal detections. No Windows, no Python, no external tools.

use evtx::EvtxParser;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Cursor;

#[derive(Clone)]
pub struct Event {
    pub record_id: u64,
    pub time: String,
    pub id: u32,
    pub level: u8,
    pub provider: String,
    pub channel: String,
    pub computer: String,
    pub task: u32,
    pub opcode: u32,
    pub keywords: String,
    pub user: String,
    pub data: Vec<(String, String)>,
}

pub struct Log {
    pub events: Vec<Event>,
    pub total: usize,
    pub by_id: Vec<(u32, usize)>,
    pub by_provider: Vec<(String, usize)>,
    pub first: Option<String>,
    pub last: Option<String>,
    pub suspicious: Vec<String>,
    pub notes: Vec<String>,
}

pub fn is_evtx(data: &[u8]) -> bool {
    data.starts_with(b"ElfFile\0")
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Object(o) => o.get("#text").map(text).unwrap_or_default(),
        Value::Array(a) => a.iter().map(text).collect::<Vec<_>>().join(", "),
        Value::Null => String::new(),
    }
}

fn at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |cur, key| cur.get(*key))
}

fn attr<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.get("#attributes")?.get(name)
}

fn number(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        Some(Value::Object(o)) => o.get("#text").and_then(|t| t.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0),
        _ => 0,
    }
}

fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>, depth: usize) {
    if out.len() >= 40 || depth > 3 {
        return;
    }
    match v {
        Value::Object(o) => {
            for (k, val) in o {
                if k == "#attributes" || k == "#text" {
                    continue;
                }
                let name = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten(&name, val, out, depth + 1);
            }
            if let Some(t) = o.get("#text") {
                if !prefix.is_empty() {
                    out.push((prefix.to_string(), text(t)));
                }
            }
        }
        Value::Array(a) => {
            for (i, val) in a.iter().enumerate() {
                flatten(&format!("{prefix}[{i}]"), val, out, depth + 1);
            }
        }
        Value::Null => {}
        _ => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), text(v)));
            }
        }
    }
}

fn event_data(event: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(data) = at(event, &["EventData"]) else {
        if let Some(user) = at(event, &["UserData"]) {
            flatten("UserData", user, &mut out, 0);
        }
        return out;
    };
    if let Some(d) = data.get("Data") {
        let items: Vec<&Value> = match d {
            Value::Array(a) => a.iter().collect(),
            v => vec![v],
        };
        for item in items {
            let name = attr(item, "Name").map(text).unwrap_or_default();
            let value = text(item);
            if !name.is_empty() || !value.is_empty() {
                out.push((if name.is_empty() { "Data".into() } else { name }, value));
            }
        }
    }
    for (k, v) in data.as_object().into_iter().flatten() {
        if k == "Data" || k == "#attributes" || k == "#text" {
            continue;
        }
        flatten(k, v, &mut out, 0);
    }
    if let Some(user) = at(event, &["UserData"]) {
        flatten("UserData", user, &mut out, 0);
    }
    out
}

fn data_get<'a>(e: &'a Event, name: &str) -> &'a str {
    e.data.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn suspicious(e: &Event) -> Option<String> {
    let d = |n: &str| data_get(e, n).to_ascii_lowercase();
    let cmd = d("CommandLine");
    let image = d("Image");
    let proc = if image.is_empty() { d("NewProcessName") } else { image };
    let detail = match e.id {
        1102 => Some("audit log was cleared".to_string()),
        104 => Some("system event log was cleared".to_string()),
        4625 => Some(format!("failed logon: {}  user={}", d("LogonType"), d("TargetUserName"))),
        4648 => Some(format!("explicit credentials: {} -> {}", d("SubjectUserName"), d("TargetServerName"))),
        4672 => Some(format!("special privileges: {}", d("SubjectUserName"))),
        4688 => {
            let hay = format!("{proc} {cmd}");
            let hit = ["powershell", "pwsh", "cmd.exe", "certutil", "bitsadmin", "mshta", "rundll32", "regsvr32", "wmic", "schtasks", "curl", "wget", "net user", "whoami"]
                .iter()
                .any(|n| hay.contains(n));
            hit.then(|| format!("process create: {} {}", proc, cmd.chars().take(180).collect::<String>()))
        }
        4697 => Some(format!("service installed: {}", d("ServiceName"))),
        4698 => Some(format!("scheduled task created: {}", d("TaskName"))),
        4720 => Some(format!("user account created: {}", d("TargetUserName"))),
        4728 | 4732 | 4756 => Some(format!("group member added: {} -> {}", d("MemberName"), d("TargetUserName"))),
        7045 => Some(format!("service installed: {} {}", d("ServiceName"), d("ImagePath"))),
        4104 => Some(format!("PowerShell script block: {}", d("ScriptBlockText").chars().take(180).collect::<String>())),
        1116 | 1117 => Some(format!("Defender detection: {}", d("ThreatName"))),
        5140 | 5145 => Some(format!("network share access: {} {}", d("ShareName"), d("RelativeTargetName"))),
        _ => None,
    }?;
    Some(format!("{}  {:<5} {:<34} {}", e.time, e.id, e.provider.chars().take(34).collect::<String>(), detail))
}

pub fn parse(data: &[u8], max: usize) -> Result<Log, String> {
    let mut parser = EvtxParser::from_read_seek(Cursor::new(data)).map_err(|e| format!("EVTX header: {e}"))?;
    let mut events = Vec::new();
    let mut total = 0usize;
    let mut notes = Vec::new();
    let mut errors = 0usize;
    for rec in parser.records_json_value() {
        total += 1;
        if total > 200_000 {
            notes.push("scan capped at 200000 records".into());
            break;
        }
        let rec = match rec {
            Ok(r) => r,
            Err(e) => {
                errors += 1;
                if errors <= 5 {
                    notes.push(format!("record error: {e}"));
                }
                continue;
            }
        };
        if events.len() >= max {
            continue;
        }
        let v = &rec.data;
        let event = match at(v, &["Event"]) {
            Some(e) => e,
            None => v,
        };
        let system = at(event, &["System"]).unwrap_or(&Value::Null);
        let id = number(at(system, &["EventID"])) as u32;
        let level = number(at(system, &["Level"])) as u8;
        let provider = at(system, &["Provider"]).and_then(|p| attr(p, "Name")).map(text).unwrap_or_default();
        let channel = at(system, &["Channel"]).map(text).unwrap_or_default();
        let computer = at(system, &["Computer"]).map(text).unwrap_or_default();
        let task = number(at(system, &["Task"])) as u32;
        let opcode = number(at(system, &["Opcode"])) as u32;
        let keywords = at(system, &["Keywords"]).map(text).unwrap_or_default();
        let user = at(system, &["Security"]).and_then(|s| attr(s, "UserID")).map(text).unwrap_or_default();
        let time = at(system, &["TimeCreated"]).and_then(|t| attr(t, "SystemTime")).map(text).unwrap_or_else(|| rec.timestamp.to_string());
        let data = event_data(event);
        events.push(Event { record_id: rec.event_record_id, time, id, level, provider, channel, computer, task, opcode, keywords, user, data });
    }

    let mut ids: BTreeMap<u32, usize> = BTreeMap::new();
    let mut provs: BTreeMap<String, usize> = BTreeMap::new();
    let mut first: Option<String> = None;
    let mut last: Option<String> = None;
    let mut suspicious_lines = Vec::new();
    for e in &events {
        *ids.entry(e.id).or_default() += 1;
        *provs.entry(if e.provider.is_empty() { "(unknown)".into() } else { e.provider.clone() }).or_default() += 1;
        if !e.time.is_empty() {
            if first.as_deref().map_or(true, |f| e.time.as_str() < f) {
                first = Some(e.time.clone());
            }
            if last.as_deref().map_or(true, |l| e.time.as_str() > l) {
                last = Some(e.time.clone());
            }
        }
        if let Some(line) = suspicious(e) {
            if suspicious_lines.len() < 300 {
                suspicious_lines.push(line);
            }
        }
    }
    let mut by_id: Vec<(u32, usize)> = ids.into_iter().collect();
    by_id.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let mut by_provider: Vec<(String, usize)> = provs.into_iter().collect();
    by_provider.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    if errors > 0 {
        notes.push(format!("{errors} unreadable records"));
    }
    Ok(Log { events, total, by_id, by_provider, first, last, suspicious: suspicious_lines, notes })
}

pub fn describe(log: &Log, max: usize) -> Vec<String> {
    let mut out = vec![
        format!("Records      {} parsed, {} kept", log.total, log.events.len()),
        format!("Time range   {}  ->  {}", log.first.as_deref().unwrap_or("-"), log.last.as_deref().unwrap_or("-")),
        format!("Providers    {}", log.by_provider.len()),
    ];
    if !log.notes.is_empty() {
        out.push(format!("Notes        {}", log.notes.join("; ")));
    }
    out.push(String::new());
    out.push(format!("{:<28} {:>8}", "event id", "count"));
    for (id, n) in log.by_id.iter().take(max) {
        out.push(format!("{:<28} {:>8}", id, n));
    }
    out.push(String::new());
    out.push(format!("{:<60} {:>8}", "provider", "count"));
    for (p, n) in log.by_provider.iter().take(max) {
        out.push(format!("{:<60} {:>8}", p.chars().take(60).collect::<String>(), n));
    }
    out
}


pub fn event_detail(e: &Event) -> Vec<String> {
    let mut out = vec![
        format!("Record ID   {}", e.record_id),
        format!("Time        {}", e.time),
        format!("Event ID    {}", e.id),
        format!("Level       {}", e.level),
        format!("Provider    {}", e.provider),
        format!("Channel     {}", e.channel),
        format!("Computer    {}", e.computer),
        format!("User        {}", if e.user.is_empty() { "-" } else { &e.user }),
        format!("Task        {}   Opcode {}   Keywords {}", e.task, e.opcode, e.keywords),
    ];
    if !e.data.is_empty() {
        out.push(String::new());
        for (k, v) in &e.data {
            out.push(format!("{k:<28} {}", v.chars().take(500).collect::<String>()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_is_checked() {
        assert!(is_evtx(b"ElfFile\0rest"));
        assert!(!is_evtx(b"ElfFile"));
        assert!(!is_evtx(b""));
    }

    #[test]
    fn event_data_flattens() {
        let v: Value = serde_json::json!({
            "EventData": {
                "Data": [
                    {"#attributes": {"Name": "TargetUserName"}, "#text": "alice"},
                    {"#attributes": {"Name": "LogonType"}, "#text": 3}
                ]
            }
        });
        let d = event_data(&v);
        assert_eq!(d, vec![("TargetUserName".into(), "alice".into()), ("LogonType".into(), "3".into())]);
    }
}

#[cfg(test)]
mod sample_tests {
    /// RT_EVTX=/path/to/log.evtx cargo test -- --ignored evtx_sample --nocapture
    #[test]
    #[ignore]
    fn evtx_sample() {
        let Ok(p) = std::env::var("RT_EVTX") else { return };
        let data = std::fs::read(&p).expect("read sample");
        let log = super::parse(&data, 50).expect("parse sample");
        println!("total={} kept={} first={:?} last={:?}", log.total, log.events.len(), log.first, log.last);
        for line in super::describe(&log, 8) {
            println!("{line}");
        }
        println!("suspicious={}", log.suspicious.len());
        for line in log.suspicious.iter().take(5) {
            println!("{line}");
        }
        if let Some(e) = log.events.first() {
            for line in super::event_detail(e).iter().take(12) {
                println!("{line}");
            }
        }
    }
}

//! Native Sigma detection: load YAML rules, parse field modifiers, evaluate boolean conditions,
//! and match them against the events from the EVTX engine. The detection half of Sigma + Chainsaw.

use serde_yaml::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct Rule {
    pub title: String,
    pub id: String,
    pub level: String,
    pub description: String,
    pub selections: BTreeMap<String, Value>,
    pub condition: Expr,
    pub logsource: String,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Sel(String),
    AnyOf(String),
    AllOf(String),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    False,
}

pub fn scan(spec: &str) -> Vec<String> {
    let mut parts = spec.split('|');
    let rules_path = parts.next().unwrap_or("").trim();
    let evtx_path = parts.next().map(str::trim).unwrap_or("");
    if rules_path.is_empty() {
        return vec!["Enter: rules-directory | evtx-file".into(), "Example: ./sigma/rules | Security.evtx".into()];
    }
    let (rules, notes) = load_rules(Path::new(rules_path));
    let mut lines = vec![
        format!("Rules path   {rules_path}"),
        format!("Rules        {} loaded", rules.len()),
    ];
    for n in notes.iter().take(20) {
        lines.push(format!("Note         {n}"));
    }
    if evtx_path.is_empty() {
        lines.push(String::new());
        lines.push("Rules".into());
        for r in rules.iter().take(300) {
            lines.push(format!("  {:<8} {:<50} {}", r.level, r.title, r.id));
        }
        lines.push(String::new());
        lines.push("Add ` | path/to/log.evtx` to match these rules against an event log.".into());
        return lines;
    }
    let data = match std::fs::read(evtx_path) {
        Ok(d) => d,
        Err(e) => {
            lines.push(format!("EVTX read failed: {e}"));
            return lines;
        }
    };
    let log = match crate::evtx::parse(&data, 5000) {
        Ok(l) => l,
        Err(e) => {
            lines.push(format!("EVTX parse failed: {e}"));
            return lines;
        }
    };
    lines.push(format!("Events       {} parsed, {} kept", log.total, log.events.len()));
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut matches = Vec::new();
    for event in &log.events {
        for rule in &rules {
            if rule.matches(event) {
                *by_rule.entry(rule.title.clone()).or_default() += 1;
                if matches.len() < 300 {
                    matches.push(format!(
                        "{:<10} {:<8} id {:<6} {:<34} {}",
                        event.time.chars().take(10).collect::<String>(),
                        rule.level,
                        event.id,
                        rule.title.chars().take(34).collect::<String>(),
                        event.computer
                    ));
                }
            }
        }
    }
    lines.push(String::new());
    lines.push(format!("Matches ({})", matches.len()));
    if matches.is_empty() {
        lines.push("  (no rule matched)".into());
    }
    lines.extend(matches);
    lines.push(String::new());
    lines.push("Matches by rule".into());
    if by_rule.is_empty() {
        lines.push("  (none)".into());
    }
    for (title, n) in by_rule.iter().take(80) {
        lines.push(format!("  {n:>5}  {title}"));
    }
    lines.push(String::new());
    lines.push("Logsource selection is advisory in this pass; field conditions are evaluated against the event data and system fields.".into());
    lines
}

impl Rule {
    pub fn matches(&self, e: &crate::evtx::Event) -> bool {
        eval(&self.condition, self, e)
    }
}

fn eval(expr: &Expr, rule: &Rule, e: &crate::evtx::Event) -> bool {
    match expr {
        Expr::Sel(name) => rule.selections.get(name).map(|v| selection(v, e)).unwrap_or(false),
        Expr::AnyOf(prefix) => rule.selections.iter().filter(|(k, _)| k.starts_with(prefix)).any(|(_, v)| selection(v, e)),
        Expr::AllOf(prefix) => {
            let mut any = false;
            for (k, v) in rule.selections.iter().filter(|(k, _)| k.starts_with(prefix)) {
                any = true;
                if !selection(v, e) {
                    return false;
                }
            }
            any
        }
        Expr::And(a, b) => eval(a, rule, e) && eval(b, rule, e),
        Expr::Or(a, b) => eval(a, rule, e) || eval(b, rule, e),
        Expr::Not(a) => !eval(a, rule, e),
        Expr::False => false,
    }
}

fn selection(v: &Value, e: &crate::evtx::Event) -> bool {
    match v {
        Value::Mapping(m) => m.iter().all(|(k, val)| {
            let key = k.as_str().unwrap_or("");
            field_match(key, val, e)
        }),
        Value::Sequence(items) => items.iter().any(|item| selection(item, e)),
        _ => false,
    }
}

fn field_match(key: &str, expected: &Value, e: &crate::evtx::Event) -> bool {
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or(key);
    let mods: Vec<&str> = parts.collect();
    let Some(actual) = event_field_owned(e, field) else { return false };
    let actual = actual.to_ascii_lowercase();
    let list: Vec<&Value> = match expected {
        Value::Sequence(s) => s.iter().collect(),
        v => vec![v],
    };
    let all = mods.iter().any(|m| m.eq_ignore_ascii_case("all"));
    let check = |v: &Value| value_match(&actual, v, &mods);
    if all {
        !list.is_empty() && list.iter().all(|v| check(v))
    } else {
        list.iter().any(|v| check(v))
    }
}

fn value_match(actual: &str, expected: &Value, mods: &[&str]) -> bool {
    let raw = match expected {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => return actual.is_empty(),
        _ => return false,
    };
    let want = raw.to_ascii_lowercase();
    if mods.iter().any(|m| m.eq_ignore_ascii_case("contains")) {
        actual.contains(&want)
    } else if mods.iter().any(|m| m.eq_ignore_ascii_case("startswith")) {
        actual.starts_with(&want)
    } else if mods.iter().any(|m| m.eq_ignore_ascii_case("endswith")) {
        actual.ends_with(&want)
    } else if mods.iter().any(|m| m.eq_ignore_ascii_case("re")) {
        regex::Regex::new(&raw).map(|r| r.is_match(actual)).unwrap_or(false)
    } else if mods.iter().any(|m| m.eq_ignore_ascii_case("cidr")) {
        false // CIDR needs address parsing; keep the field exact for now
    } else {
        actual == want
    }
}


/// Events expose numeric system fields separately, so compare them through owned strings.
fn event_field_owned(e: &crate::evtx::Event, field: &str) -> Option<String> {
    match field {
        "EventID" => Some(e.id.to_string()),
        "Level" => Some(e.level.to_string()),
        "Task" => Some(e.task.to_string()),
        "Opcode" => Some(e.opcode.to_string()),
        "Provider_Name" | "Provider" => Some(e.provider.clone()),
        "Channel" => Some(e.channel.clone()),
        "Computer" => Some(e.computer.clone()),
        "User" | "SubjectUserName" => Some(e.user.clone()),
        _ => e.data.iter().find(|(k, _)| k.eq_ignore_ascii_case(field)).map(|(_, v)| v.clone()),
    }
}

fn load_rules(path: &Path) -> (Vec<Rule>, Vec<String>) {
    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_path_buf());
    } else {
        walk(path, 0, &mut files);
    }
    let mut rules = Vec::new();
    let mut notes = Vec::new();
    for f in files.iter().take(2000) {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        let Ok(v) = serde_yaml::from_str::<Value>(&text) else {
            notes.push(format!("{}: invalid YAML", f.display()));
            continue;
        };
        match Rule::parse(&v) {
            Some(r) => rules.push(r),
            None => notes.push(format!("{}: no detection/condition", f.display())),
        }
    }
    (rules, notes)
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 5 || out.len() > 3000 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, depth + 1, out);
        } else if p.extension().map(|x| x.to_string_lossy().eq_ignore_ascii_case("yml") || x.to_string_lossy().eq_ignore_ascii_case("yaml")).unwrap_or(false) {
            out.push(p);
        }
    }
}

impl Rule {
    fn parse(v: &Value) -> Option<Self> {
        let title = v.get("title")?.as_str()?.to_string();
        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let level = v.get("level").and_then(|x| x.as_str()).unwrap_or("medium").to_string();
        let description = v.get("description").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let detection = v.get("detection")?.as_mapping()?;
        let condition = detection.get("condition")?.as_str()?.to_string();
        let mut selections = BTreeMap::new();
        for (k, val) in detection {
            let name = k.as_str().unwrap_or("");
            if name == "condition" || name == "timeframe" {
                continue;
            }
            selections.insert(name.to_string(), val.clone());
        }
        let logsource = v
            .get("logsource")
            .and_then(|l| l.as_mapping())
            .map(|m| {
                ["product", "category", "service"]
                    .iter()
                    .filter_map(|k| m.get(Value::String((*k).into())).and_then(|v| v.as_str()).map(|v| format!("{k}={v}")))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let expr = parse_condition(&condition, &selections).unwrap_or(Expr::False);
        Some(Rule { title, id, level, description, selections, condition: expr, logsource })
    }
}

fn parse_condition(condition: &str, selections: &BTreeMap<String, Value>) -> Option<Expr> {
    let cond = condition.split('|').next().unwrap_or(condition);
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for c in cond.chars() {
        if c == '(' || c == ')' {
            if !cur.is_empty() {
                tokens.push(cur.clone());
                cur.clear();
            }
            tokens.push(c.to_string());
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(cur.clone());
                cur.clear();
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    let mut pos = 0usize;
    let expr = parse_or(&tokens, &mut pos, selections)?;
    if pos != tokens.len() {
        return None;
    }
    Some(expr)
}

fn parse_or(tokens: &[String], pos: &mut usize, sels: &BTreeMap<String, Value>) -> Option<Expr> {
    let mut left = parse_and(tokens, pos, sels)?;
    while tokens.get(*pos).map(|t| t.eq_ignore_ascii_case("or")).unwrap_or(false) {
        *pos += 1;
        let right = parse_and(tokens, pos, sels)?;
        left = Expr::Or(Box::new(left), Box::new(right));
    }
    Some(left)
}

fn parse_and(tokens: &[String], pos: &mut usize, sels: &BTreeMap<String, Value>) -> Option<Expr> {
    let mut left = parse_not(tokens, pos, sels)?;
    while tokens.get(*pos).map(|t| t.eq_ignore_ascii_case("and")).unwrap_or(false) {
        *pos += 1;
        let right = parse_not(tokens, pos, sels)?;
        left = Expr::And(Box::new(left), Box::new(right));
    }
    Some(left)
}

fn parse_not(tokens: &[String], pos: &mut usize, sels: &BTreeMap<String, Value>) -> Option<Expr> {
    if tokens.get(*pos).map(|t| t.eq_ignore_ascii_case("not")).unwrap_or(false) {
        *pos += 1;
        return Some(Expr::Not(Box::new(parse_not(tokens, pos, sels)?)));
    }
    parse_primary(tokens, pos, sels)
}

fn parse_primary(tokens: &[String], pos: &mut usize, sels: &BTreeMap<String, Value>) -> Option<Expr> {
    let t = tokens.get(*pos)?;
    if t == "(" {
        *pos += 1;
        let e = parse_or(tokens, pos, sels)?;
        if tokens.get(*pos).map(|x| x == ")").unwrap_or(false) {
            *pos += 1;
            return Some(e);
        }
        return None;
    }
    if t.eq_ignore_ascii_case("1") || t.eq_ignore_ascii_case("all") {
        let quant = t.to_ascii_lowercase();
        *pos += 1;
        if !tokens.get(*pos).map(|x| x.eq_ignore_ascii_case("of")).unwrap_or(false) {
            return None;
        }
        *pos += 1;
        let pat = tokens.get(*pos)?.trim_end_matches('*').to_string();
        *pos += 1;
        return Some(if quant == "all" { Expr::AllOf(pat) } else { Expr::AnyOf(pat) });
    }
    *pos += 1;
    if sels.contains_key(t) {
        Some(Expr::Sel(t.clone()))
    } else {
        Some(Expr::False)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> crate::evtx::Event {
        crate::evtx::Event {
            record_id: 1,
            time: "2026-01-01T00:00:00Z".into(),
            id: 4688,
            level: 4,
            provider: "Microsoft-Windows-Security-Auditing".into(),
            channel: "Security".into(),
            computer: "host".into(),
            task: 1,
            opcode: 0,
            keywords: "0".into(),
            user: "alice".into(),
            data: vec![("CommandLine".into(), "powershell -enc AAAA".into()), ("Image".into(), "C:\\Windows\\System32\\cmd.exe".into())],
        }
    }

    #[test]
    fn condition_and_modifiers() {
        let yaml = r#"
title: Suspicious PowerShell
id: 11111111-1111-1111-1111-111111111111
level: high
detection:
  selection:
    EventID: 4688
    CommandLine|contains: '-enc'
  filter:
    User: SYSTEM
  condition: selection and not filter
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).expect("rule");
        assert!(rule.matches(&event()));
        let mut e = event();
        e.user = "SYSTEM".into();
        assert!(!rule.matches(&e));
    }

    #[test]
    fn quantifiers() {
        let yaml = r#"
title: Either
id: x
level: low
detection:
  sel_one:
    EventID: 1
  sel_two:
    EventID: 4688
  condition: 1 of sel_*
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).unwrap();
        assert!(rule.matches(&event()));
    }
}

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
    pub aggregation: Option<Aggregation>,
    pub timeframe: u64,
    pub near: Option<(Box<Expr>, Box<Expr>)>,
    pub ordered: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AggFunc {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AggCmp {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
}

impl AggCmp {
    fn test(self, value: f64, threshold: f64) -> bool {
        match self {
            AggCmp::Gt => value > threshold,
            AggCmp::Ge => value >= threshold,
            AggCmp::Lt => value < threshold,
            AggCmp::Le => value <= threshold,
            AggCmp::Eq => (value - threshold).abs() < f64::EPSILON,
            AggCmp::Ne => (value - threshold).abs() >= f64::EPSILON,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Aggregation {
    pub func: AggFunc,
    pub field: Option<String>,
    pub group_by: Vec<String>,
    pub cmp: AggCmp,
    pub threshold: f64,
}

pub struct AggHit {
    pub group: String,
    pub value: f64,
    pub window: u64,
    pub first: String,
    pub last: String,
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
    let mut aggregations = Vec::new();
    let mut near_hits = Vec::new();
    for rule in &rules {
        let hit: Vec<&crate::evtx::Event> = log.events.iter().filter(|e| rule.matches(e)).collect();
        if !hit.is_empty() {
            *by_rule.entry(rule.title.clone()).or_default() += hit.len();
        }
        if let Some((left, right)) = &rule.near {
            for (ta, tb) in rule.near_pairs(&log.events, left, right) {
                if near_hits.len() < 200 {
                    near_hits.push(format!("{:<8} {:<36} {}  {}  {}", rule.level, rule.title.chars().take(36).collect::<String>(), ta, if rule.ordered { "->" } else { "<->" }, tb));
                }
                *by_rule.entry(rule.title.clone()).or_default() += 1;
            }
        } else if rule.aggregation.is_some() {
            for h in rule.aggregate(&hit) {
                if aggregations.len() < 200 {
                    let agg = rule.aggregation.as_ref().unwrap();
                    let op = match agg.cmp {
                        AggCmp::Gt => ">",
                        AggCmp::Ge => ">=",
                        AggCmp::Lt => "<",
                        AggCmp::Le => "<=",
                        AggCmp::Eq => "==",
                        AggCmp::Ne => "!=",
                    };
                    let measure = format!("{}{}", agg_name(agg.func), if agg.field.is_some() { format!("({})", agg.field.as_deref().unwrap_or("")) } else { "()".into() });
                    aggregations.push(format!(
                        "{:<8} {:<34} {:<24} {} {} {} in {}s  {} -> {}",
                        rule.level,
                        rule.title.chars().take(34).collect::<String>(),
                        h.group.chars().take(24).collect::<String>(),
                        measure,
                        op,
                        fmt_num(agg.threshold),
                        h.window,
                        h.first,
                        h.last
                    ));
                }
            }
        } else {
            for event in hit {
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
    if !aggregations.is_empty() {
        lines.push(String::new());
        lines.push(format!("Aggregations ({})", aggregations.len()));
        lines.extend(aggregations);
    }
    if !near_hits.is_empty() {
        lines.push(String::new());
        lines.push(format!("Correlations: near ({})", near_hits.len()));
        lines.extend(near_hits);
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
    lines.push("Logsource service/category filters and aggregation windows are evaluated natively. Field conditions read event data and system fields.".into());
    lines
}

fn agg_name(f: AggFunc) -> &'static str {
    match f {
        AggFunc::Count => "count",
        AggFunc::Sum => "sum",
        AggFunc::Avg => "avg",
        AggFunc::Min => "min",
        AggFunc::Max => "max",
    }
}

fn fmt_num(v: f64) -> String {
    if (v.fract()).abs() < f64::EPSILON {
        format!("{}", v as i64)
    } else {
        format!("{v:.2}")
    }
}

/// ISO 8601 (or a bare date) to Unix seconds, using the civil-date algorithm.
fn time_secs(s: &str) -> Option<i64> {
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13).and_then(|x| x.parse().ok()).unwrap_or(0);
    let minute: i64 = s.get(14..16).and_then(|x| x.parse().ok()).unwrap_or(0);
    let second: i64 = s.get(17..19).and_then(|x| x.parse().ok()).unwrap_or(0);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

fn parse_timeframe(s: &str) -> u64 {
    let s = s.trim().to_ascii_lowercase();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        Some('w') => (&s[..s.len() - 1], 604_800),
        _ => (s.as_str(), 1),
    };
    num.trim().parse::<u64>().unwrap_or(300).saturating_mul(mult).max(1)
}

fn parse_aggregation(spec: &str) -> Option<Aggregation> {
    let spec = spec.trim();
    let (lhs, cmp, rhs) = [
        (">=", AggCmp::Ge),
        ("<=", AggCmp::Le),
        ("==", AggCmp::Eq),
        ("!=", AggCmp::Ne),
        (">", AggCmp::Gt),
        ("<", AggCmp::Lt),
    ]
    .into_iter()
    .find_map(|(op, cmp)| spec.split_once(op).map(|(a, b)| (a.trim(), cmp, b.trim())))?;
    let threshold = rhs.parse::<f64>().ok()?;
    let (measure, group) = match lhs.split_once(" by ") {
        Some((m, g)) => (m.trim(), Some(g)),
        None => (lhs, None),
    };
    let (func, field) = if let Some(inner) = measure.strip_prefix("count(").and_then(|x| x.strip_suffix(')')) {
        (AggFunc::Count, if inner.trim().is_empty() { None } else { Some(inner.trim().to_string()) })
    } else if let Some(inner) = measure.strip_prefix("sum(").and_then(|x| x.strip_suffix(')')) {
        (AggFunc::Sum, Some(inner.trim().to_string()))
    } else if let Some(inner) = measure.strip_prefix("avg(").and_then(|x| x.strip_suffix(')')) {
        (AggFunc::Avg, Some(inner.trim().to_string()))
    } else if let Some(inner) = measure.strip_prefix("min(").and_then(|x| x.strip_suffix(')')) {
        (AggFunc::Min, Some(inner.trim().to_string()))
    } else if let Some(inner) = measure.strip_prefix("max(").and_then(|x| x.strip_suffix(')')) {
        (AggFunc::Max, Some(inner.trim().to_string()))
    } else {
        return None;
    };
    let group_by: Vec<String> = group
        .map(|g| g.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    Some(Aggregation { func, field, group_by, cmp, threshold })
}

impl Rule {
    pub fn matches(&self, e: &crate::evtx::Event) -> bool {
        self.near.is_none() && self.logsource_matches(e) && eval(&self.condition, self, e)
    }

    fn near_pairs(&self, events: &[crate::evtx::Event], left: &Expr, right: &Expr) -> Vec<(String, String)> {
        let window = if self.timeframe > 0 { self.timeframe } else { 300 };
        let lhs: Vec<&crate::evtx::Event> = events.iter().filter(|e| self.logsource_matches(e) && eval(left, self, e)).collect();
        let rhs: Vec<&crate::evtx::Event> = events.iter().filter(|e| self.logsource_matches(e) && eval(right, self, e)).collect();
        let mut out = Vec::new();
        for a in lhs.iter().take(300) {
            let Some(ta) = time_secs(&a.time) else { continue };
            for b in rhs.iter().take(300) {
                let Some(tb) = time_secs(&b.time) else { continue };
                if self.ordered && ta > tb {
                    continue;
                }
                if (ta - tb).unsigned_abs() <= window {
                    out.push((a.time.clone(), b.time.clone()));
                    if out.len() >= 100 {
                        return out;
                    }
                    break;
                }
            }
        }
        out
    }

    fn logsource_matches(&self, e: &crate::evtx::Event) -> bool {
        if self.logsource.is_empty() {
            return true;
        }
        for token in self.logsource.split_whitespace() {
            if let Some(service) = token.strip_prefix("service=") {
                let ok = match service {
                    "security" => e.channel.eq_ignore_ascii_case("Security"),
                    "system" => e.channel.eq_ignore_ascii_case("System"),
                    "application" => e.channel.eq_ignore_ascii_case("Application"),
                    "sysmon" => e.provider.to_ascii_lowercase().contains("sysmon"),
                    "powershell" => e.provider.to_ascii_lowercase().contains("powershell"),
                    _ => true,
                };
                if !ok {
                    return false;
                }
            } else if let Some(category) = token.strip_prefix("category=") {
                let ok = match category {
                    "process_creation" => e.id == 4688 || e.id == 1,
                    "network_connection" => e.id == 3 || e.id == 5156,
                    "file_event" => e.id == 11,
                    "registry_event" => (12..=14).contains(&e.id),
                    "ps_script" | "ps_module" => e.id == 4104,
                    "image_load" => e.id == 7,
                    "driver_load" => e.id == 6,
                    _ => true,
                };
                if !ok {
                    return false;
                }
            }
        }
        true
    }

    pub fn aggregate(&self, events: &[&crate::evtx::Event]) -> Vec<AggHit> {
        let Some(agg) = &self.aggregation else { return Vec::new() };
        let window = if self.timeframe > 0 { self.timeframe } else { 300 };
        let mut groups: BTreeMap<String, Vec<(i64, bool, Option<f64>)>> = BTreeMap::new();
        for e in events {
            let Some(t) = time_secs(&e.time) else { continue };
            let key = agg
                .group_by
                .iter()
                .map(|f| event_field_owned(e, f).unwrap_or_else(|| "(none)".into()))
                .collect::<Vec<_>>()
                .join(" | ");
            let key = if key.is_empty() { "(all)".to_string() } else { key };
            let present = agg.field.as_ref().map(|f| event_field_owned(e, f).is_some()).unwrap_or(true);
            let value = agg
                .field
                .as_ref()
                .and_then(|f| event_field_owned(e, f))
                .and_then(|v| v.replace(',', "").trim().parse::<f64>().ok());
            groups.entry(key).or_default().push((t, present, value));
        }
        let mut hits = Vec::new();
        for (key, mut rows) in groups {
            rows.sort_by_key(|r| r.0);
            for i in 0..rows.len() {
                let start = rows[i].0;
                let mut count = 0usize;
                let mut used = 0usize;
                let mut sum = 0.0f64;
                let mut min = f64::INFINITY;
                let mut max = f64::NEG_INFINITY;
                let mut last = start;
                for row in &rows[i..] {
                    if row.0 > start + window as i64 {
                        break;
                    }
                    last = row.0;
                    match agg.func {
                        AggFunc::Count => {
                            if agg.field.is_none() || row.1 {
                                count += 1;
                            }
                        }
                        _ => {
                            if let Some(v) = row.2 {
                                used += 1;
                                sum += v;
                                min = min.min(v);
                                max = max.max(v);
                            }
                        }
                    }
                }
                let value = match agg.func {
                    AggFunc::Count => count as f64,
                    AggFunc::Sum => sum,
                    AggFunc::Avg => {
                        if used == 0 {
                            continue;
                        }
                        sum / used as f64
                    }
                    AggFunc::Min => min,
                    AggFunc::Max => max,
                };
                if (agg.func == AggFunc::Count && value == 0.0) || (matches!(agg.func, AggFunc::Min | AggFunc::Max) && used == 0) {
                    continue;
                }
                if agg.cmp.test(value, agg.threshold) {
                    hits.push(AggHit { group: key.clone(), value, window, first: short_time(start), last: short_time(last) });
                    break;
                }
            }
        }
        hits
    }
}

fn short_time(secs: i64) -> String {
    // Render the epoch back as a compact UTC timestamp without pulling in a date crate.
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

fn eval(expr: &Expr, rule: &Rule, e: &crate::evtx::Event) -> bool {
    match expr {
        Expr::Sel(name) => rule.selections.get(name).map(|v| selection(v, e)).unwrap_or(false),
        Expr::AnyOf(prefix) => rule.selections.iter().filter(|(k, _)| k.starts_with(prefix)).any(|(_, v)| selection(v, e)),
        Expr::AllOf(prefix) => {
            let mut any = false;
            for (_, v) in rule.selections.iter().filter(|(k, _)| k.starts_with(prefix)) {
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
        cidr_match(actual, &raw)
    } else {
        actual == want
    }
}


fn cidr_match(actual: &str, cidr: &str) -> bool {
    use std::net::IpAddr;
    let (net, prefix) = match cidr.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok()),
        None => (cidr, None),
    };
    let Ok(addr) = actual.trim().parse::<IpAddr>() else { return false };
    let Ok(net) = net.trim().parse::<IpAddr>() else { return false };
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let bits = prefix.unwrap_or(32).min(32) as u32;
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let bits = prefix.unwrap_or(128).min(128) as u32;
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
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
        let timeframe = detection.get("timeframe").and_then(|x| x.as_str()).map(parse_timeframe).unwrap_or(0);
        let aggregation = condition.rsplit_once('|').and_then(|(_, agg)| parse_aggregation(agg));
        let mut selections = BTreeMap::new();
        for (k, val) in detection {
            let name = k.as_str().unwrap_or("");
            if name == "condition" || name == "timeframe" {
                continue;
            }
            selections.insert(name.to_string(), val.clone());
        }
        let (near, ordered) = if let Some((a, b)) = condition.split_once(" sequence ") {
            let l = parse_condition(a, &selections)?;
            let r = parse_condition(b, &selections)?;
            (Some((Box::new(l), Box::new(r))), true)
        } else if let Some((a, b)) = condition.split_once(" near ") {
            let l = parse_condition(a, &selections)?;
            let r = parse_condition(b, &selections)?;
            (Some((Box::new(l), Box::new(r))), false)
        } else {
            (None, false)
        };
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
        let expr = if near.is_some() { Expr::False } else { parse_condition(&condition, &selections).unwrap_or(Expr::False) };
        Some(Rule { title, id, level, description, selections, condition: expr, logsource, aggregation, timeframe, near, ordered })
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
    fn aggregation_window() {
        let yaml = r#"
title: Brute force
id: y
level: high
detection:
  selection:
    EventID: 4688
  condition: selection | count() by User > 1
  timeframe: 5m
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).unwrap();
        assert_eq!(rule.aggregation.as_ref().unwrap().func, AggFunc::Count);
        assert_eq!(rule.timeframe, 300);
        let mut a = event();
        a.time = "2026-01-01T00:00:00Z".into();
        let mut b = event();
        b.time = "2026-01-01T00:01:00Z".into();
        let hits = rule.aggregate(&[&a, &b]);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].value, 2.0);
        assert_eq!(hits[0].group, "alice");
        b.time = "2026-01-01T00:10:00Z".into();
        assert!(rule.aggregate(&[&a, &b]).is_empty());
    }

    #[test]
    fn aggregation_sum_and_avg() {
        let yaml = r#"
title: Large transfer
id: z
level: medium
detection:
  selection:
    EventID: 4688
  condition: selection | sum(Bytes) > 100
  timeframe: 1h
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).unwrap();
        let mut a = event();
        a.data.push(("Bytes".into(), "60".into()));
        a.data.push(("Bytes".into(), "0".into()));
        let mut b = event();
        b.data.push(("Bytes".into(), "50".into()));
        let hits = rule.aggregate(&[&a, &b]);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].value, 110.0);
        assert_eq!(rule.aggregate(&[&a]).len(), 0);
    }

    #[test]
    fn near_correlation() {
        let yaml = r#"
title: Login then process
id: near-test
level: high
detection:
  sel_a:
    EventID: 1
  sel_b:
    EventID: 2
  condition: sel_a near sel_b
  timeframe: 5m
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).unwrap();
        assert!(rule.near.is_some());
        let mut a = event();
        a.id = 1;
        a.time = "2026-01-01T00:00:00Z".into();
        let mut b = event();
        b.id = 2;
        b.time = "2026-01-01T00:02:00Z".into();
        let pairs = rule.near_pairs(&[a.clone(), b.clone()], &rule.near.as_ref().unwrap().0, &rule.near.as_ref().unwrap().1);
        assert_eq!(pairs.len(), 1);
        b.time = "2026-01-01T00:20:00Z".into();
        assert!(rule.near_pairs(&[a, b], &rule.near.as_ref().unwrap().0, &rule.near.as_ref().unwrap().1).is_empty());
    }

    #[test]
    fn ordered_sequence() {
        let yaml = r#"
title: A then B
id: seq-test
level: high
detection:
  sel_a:
    EventID: 1
  sel_b:
    EventID: 2
  condition: sel_a sequence sel_b
  timeframe: 5m
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).unwrap();
        assert!(rule.ordered);
        let mut a = event();
        a.id = 1;
        a.time = "2026-01-01T00:00:00Z".into();
        let mut b = event();
        b.id = 2;
        b.time = "2026-01-01T00:02:00Z".into();
        let pair = &rule.near.as_ref().unwrap();
        assert_eq!(rule.near_pairs(&[a.clone(), b.clone()], &pair.0, &pair.1).len(), 1);
        let mut late_a = a;
        late_a.time = "2026-01-01T00:04:00Z".into();
        assert!(rule.near_pairs(&[late_a, b], &pair.0, &pair.1).is_empty());
    }

    #[test]
    fn logsource_filters_channel() {
        let yaml = r#"
title: System only
id: s
level: low
logsource:
  product: windows
  service: system
detection:
  selection:
    EventID: 4688
  condition: selection
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).unwrap();
        assert!(!rule.matches(&event()));
        let mut e = event();
        e.channel = "System".into();
        assert!(rule.matches(&e));
    }

    #[test]
    fn cidr_modifier() {
        let yaml = r#"
title: Internal destination
id: c
level: low
detection:
  selection:
    DestinationIp|cidr: 10.0.0.0/8
  condition: selection
"#;
        let v: Value = serde_yaml::from_str(yaml).unwrap();
        let rule = Rule::parse(&v).unwrap();
        let mut e = event();
        e.data.push(("DestinationIp".into(), "10.20.30.40".into()));
        assert!(rule.matches(&e));
        e.data.retain(|(k, _)| k != "DestinationIp");
        e.data.push(("DestinationIp".into(), "192.168.1.1".into()));
        assert!(!rule.matches(&e));
    }

    #[test]
    fn time_roundtrip() {
        assert_eq!(short_time(time_secs("2026-12-10T06:36:00Z").unwrap()), "2026-12-10T06:36:00Z");
        assert_eq!(parse_timeframe("5m"), 300);
        assert_eq!(parse_timeframe("2h"), 7200);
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

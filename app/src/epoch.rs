//! Native Unix-timestamp converter: read an epoch value (auto-detecting seconds, millis,
//! micros or nanos by its size) and show the UTC date, weekday and the value in every unit.
//! `now` gives the current time. Pure Rust, offline; reuses the shared civil-date formatter.

const WEEKDAYS: [&str; 7] = ["Thursday", "Friday", "Saturday", "Sunday", "Monday", "Tuesday", "Wednesday"];

/// Seconds since the epoch, and the unit we guessed, from a numeric string.
fn to_seconds(digits: &str) -> Option<(i64, &'static str)> {
    let neg = digits.starts_with('-');
    let body = digits.trim_start_matches('-');
    if body.is_empty() || !body.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let raw: i128 = body.parse().ok()?;
    let raw = if neg { -raw } else { raw };
    // Guess the unit by magnitude of the absolute value.
    let abs = raw.unsigned_abs();
    let (secs, unit) = if abs >= 1_000_000_000_000_000_000 {
        (raw / 1_000_000_000, "nanoseconds")
    } else if abs >= 1_000_000_000_000_000 {
        (raw / 1_000_000, "microseconds")
    } else if abs >= 1_000_000_000_000 {
        (raw / 1_000, "milliseconds")
    } else {
        (raw, "seconds")
    };
    Some((secs as i64, unit))
}

fn weekday(secs: i64) -> &'static str {
    WEEKDAYS[secs.div_euclid(86400).rem_euclid(7) as usize]
}

/// Convert `input` (an epoch number, or "now") to a readable report. Empty on bad input.
pub fn convert(input: &str) -> Vec<String> {
    let input = input.trim();
    if input.is_empty() {
        return Vec::new();
    }
    let secs = if input.eq_ignore_ascii_case("now") {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    } else {
        match to_seconds(input) {
            Some((s, unit)) => {
                return vec![
                    format!("Input    : {input}  (read as {unit})"),
                    format!("UTC      : {}", crate::jwt::date(s)),
                    format!("Weekday  : {}", weekday(s)),
                    format!("Seconds  : {s}"),
                    format!("Millis   : {}", s as i128 * 1000),
                    format!("Relative : {}", relative(s)),
                ];
            }
            None => return vec!["Not a timestamp. Enter a Unix epoch (seconds, millis, micros or nanos) or 'now'.".into()],
        }
    };
    vec![
        format!("Now (UTC): {}", crate::jwt::date(secs)),
        format!("Weekday  : {}", weekday(secs)),
        format!("Seconds  : {secs}"),
        format!("Millis   : {}", secs as i128 * 1000),
    ]
}

fn relative(ts: i64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let d = now - ts;
    let (ago, mag) = if d >= 0 { ("ago", d) } else { ("from now", -d) };
    let unit = [(31_536_000, "year"), (86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")].into_iter().find(|(s, _)| mag >= *s);
    match unit {
        Some((s, name)) => format!("{} {name}{} {ago}", mag / s, if mag / s == 1 { "" } else { "s" }),
        None => "just now".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_units_and_dates() {
        // 1_700_000_000 s = 2023-11-14 22:13:20 UTC, a Tuesday.
        let r = convert("1700000000");
        assert!(r.iter().any(|l| l.contains("read as seconds")));
        assert!(r.iter().any(|l| l.contains("2023-11-14")));
        assert!(r.iter().any(|l| l.contains("Tuesday")));
        // Same instant in millis and nanos: the date resolves and the unit is named.
        let ms = convert("1700000000000");
        assert!(ms.iter().any(|l| l.contains("2023-11-14")) && ms.iter().any(|l| l.contains("milliseconds")));
        let ns = convert("1700000000000000000");
        assert!(ns.iter().any(|l| l.contains("2023-11-14")) && ns.iter().any(|l| l.contains("nanoseconds")));
    }

    #[test]
    fn now_and_bad_input() {
        assert!(convert("now").iter().any(|l| l.starts_with("Now (UTC)")));
        assert!(convert("notatime")[0].contains("Not a timestamp"));
        assert!(convert("").is_empty());
    }
}

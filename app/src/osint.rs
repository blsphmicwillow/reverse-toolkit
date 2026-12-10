// OSINT location lookup: for a lat,lon it names the place (OpenStreetMap Nominatim reverse geocode)
// and lists nearby fixed surveillance / ALPR cameras (OpenStreetMap Overpass). Both are keyless and
// public; only the coordinate you type is sent, nothing about you.
use crate::net::Client;
use serde_json::Value;
use std::time::Duration;

const CAMERA_RADIUS_M: u32 = 2000;

fn client() -> Client {
    Client::new(Some(Duration::from_secs(25)))
}

/// Parse "lat, lon" (also space- or comma-separated). Latitude -90..90, longitude -180..180.
pub fn parse(input: &str) -> Option<(f64, f64)> {
    let nums: Vec<f64> = input.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
    match nums[..] {
        [lat, lon, ..] if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) => Some((lat, lon)),
        _ => None,
    }
}

/// Minimal percent-encoding for an Overpass query placed in a URL (keeps unreserved chars only).
fn pe(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn nominatim_url(lat: f64, lon: f64) -> String {
    format!("https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=18&lat={lat}&lon={lon}")
}

fn overpass_url(lat: f64, lon: f64) -> String {
    // Fixed surveillance cameras near the point; ALPR ones are flagged when parsing.
    let ql = format!("[out:json][timeout:25];node(around:{CAMERA_RADIUS_M},{lat},{lon})[\"man_made\"=\"surveillance\"];out tags 80;");
    format!("https://overpass-api.de/api/interpreter?data={}", pe(&ql))
}

/// Format one surveillance node into a line, flagging ALPR / Flock cameras.
fn camera_line(el: &Value) -> String {
    let t = &el["tags"];
    let get = |k: &str| t[k].as_str().unwrap_or("");
    let lat = el["lat"].as_f64().unwrap_or(0.0);
    let lon = el["lon"].as_f64().unwrap_or(0.0);
    let brand = [get("brand"), get("operator"), get("manufacturer")].into_iter().find(|s| !s.is_empty()).unwrap_or("");
    let stype = [get("surveillance:type"), get("camera:type"), get("surveillance")].into_iter().find(|s| !s.is_empty()).unwrap_or("camera");
    let is_alpr = [stype, brand, get("name")].iter().any(|s| {
        let s = s.to_ascii_lowercase();
        s.contains("alpr") || s.contains("anpr") || s.contains("number plate") || s.contains("flock")
    });
    let flag = if is_alpr { "[ALPR] " } else { "" };
    let dir = get("direction");
    let dir = if dir.is_empty() { String::new() } else { format!("  facing {dir}") };
    let who = if brand.is_empty() { String::new() } else { format!("  {brand}") };
    format!("  {flag}{lat:.5},{lon:.5}  {stype}{who}{dir}")
}

/// Look up a place name and nearby surveillance cameras for a coordinate.
pub fn lookup(input: &str) -> Vec<String> {
    let Some((lat, lon)) = parse(input) else {
        return vec!["Enter a location as lat, lon  (e.g. 37.7749, -122.4194).".into()];
    };
    let mut out = vec![format!("Location {lat:.5}, {lon:.5}")];

    // Place name (Nominatim requires a descriptive User-Agent).
    let url = nominatim_url(lat, lon);
    match client().run(|a| a.get(&url).header("User-Agent", "reverse-toolkit OSINT tool").call()) {
        Ok(mut resp) => {
            let body = resp.body_mut().with_config().limit(256 * 1024).read_to_string().unwrap_or_default();
            match serde_json::from_str::<Value>(&body) {
                Ok(v) if v["display_name"].is_string() => out.push(format!("  Place: {}", v["display_name"].as_str().unwrap_or(""))),
                _ => out.push("  Place: (no match)".into()),
            }
        }
        Err(e) => out.push(format!("  Place: lookup failed: {e}")),
    }

    // Nearby surveillance / ALPR cameras.
    out.push(String::new());
    out.push(format!("Surveillance cameras within {} m (OpenStreetMap):", CAMERA_RADIUS_M));
    let url = overpass_url(lat, lon);
    match client().run(|a| a.get(&url).call()) {
        Ok(mut resp) => {
            let body = resp.body_mut().with_config().limit(2 * 1024 * 1024).read_to_string().unwrap_or_default();
            match serde_json::from_str::<Value>(&body) {
                Ok(v) => {
                    let els = v["elements"].as_array().cloned().unwrap_or_default();
                    if els.is_empty() {
                        out.push("  none mapped here (absence of data, not of cameras).".into());
                    } else {
                        let mut lines: Vec<String> = els.iter().map(camera_line).collect();
                        let alpr = lines.iter().filter(|l| l.contains("[ALPR]")).count();
                        lines.sort();
                        out.push(format!("  {} camera(s), {alpr} tagged ALPR/plate-reader:", lines.len()));
                        out.extend(lines);
                    }
                }
                Err(e) => out.push(format!("  camera feed: bad response: {e}")),
            }
        }
        Err(e) => out.push(format!("  camera feed unreachable: {e}")),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_coordinates_and_rejects_junk() {
        assert_eq!(parse("37.7749, -122.4194"), Some((37.7749, -122.4194)));
        assert_eq!(parse("37.7749 -122.4194"), Some((37.7749, -122.4194)));
        assert_eq!(parse("91, 0"), None);
        assert_eq!(parse("abc"), None);
    }

    #[test]
    fn urls_are_clean_and_encoded() {
        assert_eq!(nominatim_url(1.5, -2.5), "https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=18&lat=1.5&lon=-2.5");
        let u = overpass_url(1.0, 2.0);
        assert!(u.starts_with("https://overpass-api.de/api/interpreter?data="));
        assert!(!u.contains('[') && !u.contains(' ') && !u.contains('"')); // QL is percent-encoded
    }

    #[test]
    fn flags_alpr_cameras() {
        let flock = json!({"lat":1.0,"lon":2.0,"tags":{"man_made":"surveillance","brand":"Flock Safety"}});
        let plain = json!({"lat":1.0,"lon":2.0,"tags":{"man_made":"surveillance","surveillance:type":"camera"}});
        assert!(camera_line(&flock).contains("[ALPR]"));
        assert!(!camera_line(&plain).contains("[ALPR]"));
    }
}

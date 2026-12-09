//! Live flight tracking (the "FlightRadar" tool) over the keyless public ADS-B feed at
//! api.adsb.lol. Three lookups, chosen from the input shape:
//!   - "lat, lon [, radius_nm]"  -> aircraft near a point
//!   - a 6-hex ICAO address      -> that airframe
//!   - anything else             -> a flight callsign (e.g. UAL1628)
//! Numbers are parsed and re-formatted into the URL (never interpolated raw), so there is no
//! injection surface.

use serde_json::Value;
use std::time::Duration;

const BASE: &str = "https://api.adsb.lol/v2";

#[derive(Debug, PartialEq)]
enum Query {
    Near(f64, f64, u32),
    Hex(String),
    Callsign(String),
}

/// Decide what the user typed.
fn parse(input: &str) -> Option<Query> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    // Two or three comma/space separated numbers -> a point (+ optional radius in nm).
    let nums: Vec<&str> = s.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()).collect();
    if (2..=3).contains(&nums.len()) {
        if let (Ok(lat), Ok(lon)) = (nums[0].parse::<f64>(), nums[1].parse::<f64>()) {
            if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) {
                let dist = nums.get(2).and_then(|d| d.parse::<u32>().ok()).unwrap_or(50).clamp(1, 250);
                return Some(Query::Near(lat, lon, dist));
            }
        }
    }
    let compact = s.replace(' ', "");
    if compact.len() == 6 && compact.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(Query::Hex(compact.to_ascii_lowercase()));
    }
    // A callsign: letters and digits only (guard the URL).
    if compact.chars().all(|c| c.is_ascii_alphanumeric()) && compact.len() <= 10 {
        return Some(Query::Callsign(compact.to_ascii_uppercase()));
    }
    None
}

fn url(q: &Query) -> String {
    match q {
        Query::Near(lat, lon, d) => format!("{BASE}/lat/{lat}/lon/{lon}/dist/{d}"),
        Query::Hex(h) => format!("{BASE}/hex/{h}"),
        Query::Callsign(c) => format!("{BASE}/callsign/{c}"),
    }
}

/// Great-circle distance in nautical miles (haversine), for sorting/annotating nearby hits.
fn nm_between(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let r = 3440.065_f64; // Earth radius in nautical miles
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let (dp, dl) = ((lat2 - lat1).to_radians(), (lon2 - lon1).to_radians());
    let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * r * a.sqrt().asin()
}

/// One aircraft as a line. `origin` (the query point) adds a distance when present.
fn describe(ac: &Value, origin: Option<(f64, f64)>) -> String {
    let flight = ac["flight"].as_str().unwrap_or("").trim();
    let reg = ac["r"].as_str().unwrap_or("");
    let kind = ac["t"].as_str().unwrap_or("");
    let hex = ac["hex"].as_str().unwrap_or("");
    let alt = ac["alt_baro"].as_i64().map(|a| format!("{a} ft")).unwrap_or_else(|| ac["alt_baro"].as_str().unwrap_or("-").to_string());
    let gs = ac["gs"].as_f64().map(|g| format!("{g:.0} kt")).unwrap_or_else(|| "-".into());
    let trk = ac["track"].as_f64().map(|t| format!("{t:.0}\u{00B0}")).unwrap_or_else(|| "-".into());
    let id = if !flight.is_empty() { flight } else if !reg.is_empty() { reg } else { hex };
    let mut line = format!("{id:<9} {kind:<5} {alt:>9}  {gs:>6}  hdg {trk:>4}");
    if let (Some((olat, olon)), Some(lat), Some(lon)) = (origin, ac["lat"].as_f64(), ac["lon"].as_f64()) {
        line.push_str(&format!("  {:>4.0} nm", nm_between(olat, olon, lat, lon)));
    }
    line
}

/// One aircraft's position for the radar scope.
pub struct Ac {
    pub id: String,
    pub lat: f64,
    pub lon: f64,
    pub track: f64,
    pub ground: bool,
}

/// Data for the radar plot: the query point, its radius, and the located aircraft.
pub struct Scope {
    pub center: (f64, f64),
    pub radius_nm: f64,
    pub acs: Vec<Ac>,
}

fn is_ground(ac: &Value) -> bool {
    ac["alt_baro"].as_str() == Some("ground") || ac["gs"].as_f64().is_some_and(|g| g < 1.0)
}

/// Run a lookup; returns the text lines and, for a location query, the radar scope.
pub fn lookup(input: &str) -> (Vec<String>, Option<Scope>) {
    let Some(q) = parse(input) else {
        return (vec!["Enter a location (lat, lon [, radius_nm]), a flight callsign (UAL1628), or a 6-hex ICAO address (a12ac9).".into()], None);
    };
    let origin = if let Query::Near(lat, lon, _) = &q { Some((*lat, *lon)) } else { None };
    let header = match &q {
        Query::Near(lat, lon, d) => format!("Aircraft within {d} nm of {lat:.4}, {lon:.4}:"),
        Query::Hex(h) => format!("ICAO {h}:"),
        Query::Callsign(c) => format!("Callsign {c}:"),
    };
    let client = crate::net::Client::new(Some(Duration::from_secs(20)));
    let body = match client.run(|a| a.get(&url(&q)).call()).and_then(|mut r| r.body_mut().with_config().limit(16 << 20).read_to_string()) {
        Ok(b) => b,
        Err(e) => return (vec![header, format!("  feed unreachable: {e}")], None),
    };
    let v: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return (vec![header, format!("  bad feed response: {e}")], None),
    };
    let mut acs: Vec<&Value> = v["ac"].as_array().map(|a| a.iter().collect()).unwrap_or_default();
    if acs.is_empty() {
        return (vec![header, "  no aircraft (none in range, or none transmitting right now).".into()], None);
    }
    if let Some((olat, olon)) = origin {
        acs.sort_by(|a, b| {
            let d = |x: &Value| x["lat"].as_f64().zip(x["lon"].as_f64()).map(|(la, lo)| nm_between(olat, olon, la, lo)).unwrap_or(f64::MAX);
            d(a).partial_cmp(&d(b)).unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    let mut out = vec![header, format!("{:<9} {:<5} {:>9}  {:>6}  {:>8}{}", "FLIGHT", "TYPE", "ALT", "SPD", "HEADING", if origin.is_some() { "  DIST" } else { "" })];
    for ac in acs.iter().take(40) {
        out.push(describe(ac, origin));
    }
    if acs.len() > 40 {
        out.push(format!("  ... and {} more", acs.len() - 40));
    }
    // Radar scope for a location query: every aircraft with a position, within the radius.
    let scope = if let Query::Near(clat, clon, d) = &q {
        let plot: Vec<Ac> = acs
            .iter()
            .filter_map(|ac| {
                let lat = ac["lat"].as_f64()?;
                let lon = ac["lon"].as_f64()?;
                let id = ac["flight"].as_str().map(|f| f.trim().to_string()).filter(|s| !s.is_empty()).or_else(|| ac["r"].as_str().map(String::from)).or_else(|| ac["hex"].as_str().map(String::from)).unwrap_or_default();
                Some(Ac { id, lat, lon, track: ac["track"].as_f64().unwrap_or(0.0), ground: is_ground(ac) })
            })
            .collect();
        (!plot.is_empty()).then(|| Scope { center: (*clat, *clon), radius_nm: *d as f64, acs: plot })
    } else {
        None
    };
    (out, scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_input_to_the_right_query() {
        assert_eq!(parse("40.71, -74.0"), Some(Query::Near(40.71, -74.0, 50)));
        assert_eq!(parse("40.71 -74.0 25"), Some(Query::Near(40.71, -74.0, 25)));
        assert_eq!(parse("a12ac9"), Some(Query::Hex("a12ac9".into())));
        assert_eq!(parse("ual1628"), Some(Query::Callsign("UAL1628".into())));
        assert_eq!(parse(""), None);
        assert_eq!(parse("91, 0"), None); // latitude out of range
        // radius is clamped
        assert_eq!(parse("1,2,9999"), Some(Query::Near(1.0, 2.0, 250)));
    }

    #[test]
    fn urls_have_no_injected_junk() {
        assert_eq!(url(&Query::Near(40.71, -74.0, 25)), "https://api.adsb.lol/v2/lat/40.71/lon/-74/dist/25");
        assert_eq!(url(&Query::Callsign("UAL1628".into())), "https://api.adsb.lol/v2/callsign/UAL1628");
    }

    #[test]
    fn describes_an_aircraft() {
        let ac = serde_json::json!({"flight":"UAL1628 ","t":"B39M","r":"N17429","hex":"a12ac9","alt_baro":4850,"gs":263.8,"track":52.39,"lat":40.77,"lon":-74.5});
        let line = describe(&ac, Some((40.71, -74.0)));
        assert!(line.contains("UAL1628") && line.contains("B39M") && line.contains("4850 ft") && line.contains("nm"));
    }
}

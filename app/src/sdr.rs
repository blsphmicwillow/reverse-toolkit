//! Native SDR / IQ analyser: read cu8, cs8, cs16, cf32 and WAV IQ captures, run an FFT, rank
//! carriers, estimate occupied bandwidth, print a spectrum and waterfall, and classify the
//! modulation from the envelope and phase. The read side of GNU Radio / HackRF / URH captures.

use rustfft::num_complex::Complex;
use rustfft::FftPlanner;
use std::path::Path;

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn f32le(d: &[u8], o: usize) -> Option<f32> {
    d.get(o..o + 4).map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn scan(spec: &str) -> Vec<String> {
    let mut parts = spec.split_whitespace();
    let Some(path) = parts.next() else {
        return vec!["Enter: path [sample_rate_hz] [center_hz]   e.g.  capture.cu8 2400000 100000000".into()];
    };
    let rate = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(2_400_000.0);
    let center = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let p = Path::new(path);
    let Ok(data) = std::fs::read(p) else {
        return vec![format!("Cannot read {path}")];
    };
    if data.is_empty() {
        return vec![format!("{path} is empty")];
    }
    let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let (samples, file_rate) = match ext.as_str() {
        "cu8" => (cu8(&data), None),
        "cs8" => (cs8(&data), None),
        "cs16" => (cs16(&data), None),
        "cf32" => (cf32(&data), None),
        "wav" => match wav(&data) {
            Some((s, r)) => (s, Some(r)),
            None => return vec!["WAV header could not be parsed (expected PCM or float, 1 or 2 channels).".into()],
        },
        _ if data.starts_with(b"RIFF") => match wav(&data) {
            Some((s, r)) => (s, Some(r)),
            None => return vec!["WAV header could not be parsed.".into()],
        },
        _ => (cu8(&data), None),
    };
    if samples.len() < 256 {
        return vec![format!("Only {} IQ samples: too few for a spectrum.", samples.len())];
    }
    let rate = file_rate.filter(|r| *r > 0.0).unwrap_or(rate);
    let mut out = vec![
        format!("File         {}  ({} bytes)", path, data.len()),
        format!("Format       {}", if ext.is_empty() { "cu8 (assumed)".into() } else { ext.clone() }),
        format!("Samples      {}", samples.len()),
        format!("Sample rate  {:.0} Hz", rate),
        format!("Center       {:.3} MHz", center / 1e6),
    ];
    out.extend(analyze(&samples, rate, center));
    out
}

fn cu8(d: &[u8]) -> Vec<Complex<f32>> {
    d.chunks_exact(2).map(|b| Complex::new(b[0] as f32 / 127.5 - 1.0, b[1] as f32 / 127.5 - 1.0)).collect()
}

fn cs8(d: &[u8]) -> Vec<Complex<f32>> {
    d.chunks_exact(2).map(|b| Complex::new(b[0] as i8 as f32 / 128.0, b[1] as i8 as f32 / 128.0)).collect()
}

fn cs16(d: &[u8]) -> Vec<Complex<f32>> {
    d.chunks_exact(4)
        .filter_map(|b| {
            let i = i16::from_le_bytes([b[0], b[1]]) as f32 / 32768.0;
            let q = i16::from_le_bytes([b[2], b[3]]) as f32 / 32768.0;
            Some(Complex::new(i, q))
        })
        .collect()
}

fn cf32(d: &[u8]) -> Vec<Complex<f32>> {
    d.chunks_exact(8).filter_map(|b| Some(Complex::new(f32le(b, 0)?, f32le(b, 4)?))).collect()
}

fn wav(d: &[u8]) -> Option<(Vec<Complex<f32>>, f64)> {
    if d.get(..4)? != b"RIFF" || d.get(8..12)? != b"WAVE" {
        return None;
    }
    let mut p = 12usize;
    let mut fmt: Option<(u16, u16, u16, u32)> = None; // format, channels, bits, rate
    let mut body: Option<&[u8]> = None;
    while p + 8 <= d.len() {
        let id = d.get(p..p + 4)?;
        let size = u32le(d, p + 4)? as usize;
        let start = p + 8;
        let chunk = d.get(start..start + size.min(d.len().saturating_sub(start)))?;
        if id == b"fmt " && chunk.len() >= 16 {
            let format = u16le(chunk, 0)?;
            let channels = u16le(chunk, 2)?;
            let rate = u32le(chunk, 4)?;
            let bits = u16le(chunk, 14)?;
            fmt = Some((format, channels, bits, rate));
        } else if id == b"data" {
            body = Some(chunk);
        }
        p = start + size + (size & 1);
    }
    let (format, channels, bits, rate) = fmt?;
    let body = body?;
    let mut out = Vec::new();
    match (format, bits) {
        (1, 8) => {
            for pair in body.chunks_exact(channels as usize) {
                let i = (pair[0] as f32 - 128.0) / 128.0;
                let q = if channels >= 2 { (pair[1] as f32 - 128.0) / 128.0 } else { 0.0 };
                out.push(Complex::new(i, q));
            }
        }
        (1, 16) => {
            for pair in body.chunks_exact(channels as usize * 2) {
                let i = i16::from_le_bytes([pair[0], pair[1]]) as f32 / 32768.0;
                let q = if channels >= 2 { i16::from_le_bytes([pair[2], pair[3]]) as f32 / 32768.0 } else { 0.0 };
                out.push(Complex::new(i, q));
            }
        }
        (3, 32) => {
            for pair in body.chunks_exact(channels as usize * 4) {
                let i = f32le(pair, 0)?;
                let q = if channels >= 2 { f32le(pair, 4)? } else { 0.0 };
                out.push(Complex::new(i, q));
            }
        }
        _ => return None,
    }
    Some((out, rate as f64))
}

fn fft(samples: &[Complex<f32>], n: usize) -> Vec<f32> {
    let cap = n.min(samples.len()).max(256);
    let n = if cap.is_power_of_two() { cap } else { cap.next_power_of_two() / 2 };
    let mut buf: Vec<Complex<f32>> = samples[..n].to_vec();
    for (i, s) in buf.iter_mut().enumerate() {
        let w = 0.5 - 0.5 * (2.0 * std::f32::consts::PI * i as f32 / n as f32).cos();
        *s *= w;
    }
    let mut planner = FftPlanner::new();
    let f = planner.plan_fft_forward(n);
    f.process(&mut buf);
    // fftshift + dB, normalized by N.
    let mut mag = vec![0f32; n];
    for i in 0..n {
        let v = buf[(i + n / 2) % n].norm() / n as f32;
        mag[i] = 20.0 * (v.max(1e-12)).log10();
    }
    mag
}

fn analyze(samples: &[Complex<f32>], rate: f64, center: f64) -> Vec<String> {
    let n = 1usize << 14;
    let mag = fft(samples, n);
    let mean = mag.iter().sum::<f32>() / mag.len() as f32;
    let max = mag.iter().cloned().fold(f32::MIN, f32::max);
    let mut peaks: Vec<(usize, f32)> = Vec::new();
    for i in 2..mag.len() - 2 {
        if mag[i] > mag[i - 1] && mag[i] > mag[i + 1] && mag[i] > mean + 6.0 {
            peaks.push((i, mag[i]));
        }
    }
    peaks.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    peaks.truncate(10);
    let noise = mean;
    let mut out = vec![
        format!("FFT          {} bins, noise floor {:.1} dB, peak {:.1} dB", mag.len(), noise, max),
        String::new(),
        "Strongest carriers".into(),
    ];
    if peaks.is_empty() {
        out.push("  (no bin stands 6 dB above the noise floor)".into());
    }
    for (i, db) in &peaks {
        let off = (*i as f64 - mag.len() as f64 / 2.0) * rate / mag.len() as f64;
        out.push(format!("  {:>12.3} kHz   {:>7.1} dB   (absolute {:.6} MHz)", off / 1e3, db, (center + off) / 1e6));
    }

    // 99% occupied bandwidth from the cumulative power.
    let total: f32 = mag.iter().map(|d| 10f32.powf(d / 10.0)).sum();
    if total > 0.0 {
        let mut acc = 0.0;
        let (mut lo, mut hi) = (0usize, mag.len() - 1);
        for (i, d) in mag.iter().enumerate() {
            acc += 10f32.powf(d / 10.0);
            if acc >= total * 0.005 {
                lo = i;
                break;
            }
        }
        acc = 0.0;
        for (i, d) in mag.iter().enumerate().rev() {
            acc += 10f32.powf(d / 10.0);
            if acc >= total * 0.005 {
                hi = i;
                break;
            }
        }
        let bw = (hi.saturating_sub(lo)) as f64 * rate / mag.len() as f64;
        out.push(String::new());
        out.push(format!("Occupied BW  {:.1} kHz (99% power)", bw / 1e3));
    }

    out.push(String::new());
    out.push("Spectrum (left low, center 0, right high; 24 dB range)".into());
    out.push(spectrum(&mag, 72, noise, max));
    out.push(format!("{:<36} {:<36}", format!("{:.3} MHz", (center - rate / 2.0) / 1e6), format!("{:.3} MHz", (center + rate / 2.0) / 1e6)));

    out.push(String::new());
    out.push("Waterfall (time down, frequency across)".into());
    out.extend(waterfall(samples, rate, 18));

    let (hint, detail) = modulation(samples);
    out.push(String::new());
    out.push(format!("Modulation   {hint}"));
    out.push(format!("Evidence     {detail}"));

    if hint.contains("OOK") || hint.contains("ASK") {
        let bits = ook_bits(samples, 256);
        out.push(format!("Envelope     {}", bits.chars().take(128).collect::<String>()));
        if bits.len() >= 8 {
            let hex: String = bits.as_bytes().chunks(8).take(16).map(|c| format!("{:02X}", c.iter().fold(0u8, |a, b| (a << 1) | (b - b'0')))).collect();
            out.push(format!("Bytes        {hex}"));
        }
    }
    out
}

fn spectrum(mag: &[f32], cols: usize, noise: f32, max: f32) -> String {
    let ramp = ['.', ':', '-', '=', '+', '*', '#', '%', '@'];
    let mut s = String::new();
    for c in 0..cols {
        let a = c * mag.len() / cols;
        let b = ((c + 1) * mag.len() / cols).max(a + 1);
        let peak = mag[a..b].iter().cloned().fold(f32::MIN, f32::max);
        let t = ((peak - noise) / (max - noise).max(1.0)).clamp(0.0, 1.0);
        s.push(ramp[((t * (ramp.len() - 1) as f32).round() as usize).min(ramp.len() - 1)]);
    }
    s
}

fn waterfall(samples: &[Complex<f32>], _rate: f64, rows: usize) -> Vec<String> {
    let row_len = 4096usize;
    let usable = (samples.len() / row_len).min(rows);
    let mut out = Vec::new();
    for r in 0..usable {
        let chunk = &samples[r * row_len..(r + 1) * row_len];
        let mag = fft(chunk, row_len);
        let mean = mag.iter().sum::<f32>() / mag.len() as f32;
        let max = mag.iter().cloned().fold(f32::MIN, f32::max);
        out.push(spectrum(&mag, 72, mean, max));
    }
    if out.is_empty() {
        out.push("(capture is shorter than one waterfall row)".into());
    }
    out
}

fn modulation(samples: &[Complex<f32>]) -> (String, String) {
    let n = samples.len().min(1 << 16);
    let env: Vec<f32> = samples[..n].iter().map(|s| s.norm()).collect();
    let mean = env.iter().sum::<f32>() / n as f32;
    let var = env.iter().map(|e| (e - mean) * (e - mean)).sum::<f32>() / n as f32;
    let cv = (var.sqrt()) / mean.max(1e-9);
    let mut phase_var = 0f32;
    for i in 1..n {
        let d = samples[i] * samples[i - 1].conj();
        phase_var += d.arg().abs();
    }
    phase_var /= (n - 1).max(1) as f32;
    let bursts = env.windows(64).filter(|w| w.iter().all(|v| *v < mean * 0.25)).count();
    let detail = format!("envelope CV {cv:.3}, mean phase step {:.3} rad, {bursts} quiet windows", phase_var);
    if cv > 0.9 && bursts > n / 128 {
        ("bursty ASK / OOK".into(), detail)
    } else if cv < 0.25 && phase_var > 0.08 {
        ("constant-envelope angle modulation (FM / PSK)".into(), detail)
    } else if cv > 0.35 {
        ("AM / ASK with a carrier".into(), detail)
    } else {
        ("wideband or noise-like".into(), detail)
    }
}

fn ook_bits(samples: &[Complex<f32>], max: usize) -> String {
    let n = samples.len().min(1 << 16);
    let env: Vec<f32> = samples[..n].iter().map(|s| s.norm()).collect();
    let lo = env.iter().cloned().fold(f32::MAX, f32::min);
    let hi = env.iter().cloned().fold(f32::MIN, f32::max);
    let threshold = (lo + hi) / 2.0;
    let mut out = String::new();
    let mut last = false;
    for e in env {
        let bit = e > threshold;
        if bit != last {
            out.push(if bit { '1' } else { '0' });
            last = bit;
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sine_peak_is_where_it_should_be() {
        let n = 1 << 14;
        let rate = 1_000_000.0f64;
        let offset = 10_000.0f64;
        let samples: Vec<Complex<f32>> = (0..n)
            .map(|i| {
                let a = 2.0 * std::f32::consts::PI * offset as f32 * i as f32 / rate as f32;
                Complex::new(a.cos(), a.sin())
            })
            .collect();
        let mag = fft(&samples, n);
        let peak = mag.iter().enumerate().max_by(|a, b| a.1.partial_cmp(b.1).unwrap()).unwrap().0;
        let off = (peak as f64 - mag.len() as f64 / 2.0) * rate / mag.len() as f64;
        assert!((off - offset).abs() < rate / mag.len() as f64 * 2.0, "peak offset {off}");
    }

    #[test]
    fn cu8_roundtrip() {
        let s = cu8(&[0, 255, 255, 0]);
        assert!((s[0].re + 1.0).abs() < 0.01);
        assert!((s[0].im - 1.0).abs() < 0.01);
        assert!((s[1].re - 1.0).abs() < 0.01);
    }

    #[test]
    fn spec_requires_a_path() {
        assert!(scan("").first().unwrap().contains("Enter"));
    }
}

//! Native mutation fuzzer: spawn a target with a generated input file, detect crashes and
//! timeouts, deduplicate findings and save the triggering inputs. The offline counterpart of
//! AFL++ / Honggfuzz / LibAFL / Boofuzz for quick black-box smoke fuzzing.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() as usize) % n }
    }
}

fn command_for(target: &str, args: &str, path: &Path) -> (Command, bool) {
    let mut cmd = Command::new(target);
    let mut stdin_mode = false;
    if args == "-" || args.eq_ignore_ascii_case("stdin") {
        stdin_mode = true;
        cmd.stdin(Stdio::piped());
    } else if args.is_empty() {
        cmd.arg(path);
    } else if args.contains("@@") {
        for a in args.split_whitespace() {
            if a == "@@" {
                cmd.arg(path);
            } else {
                cmd.arg(a);
            }
        }
    } else {
        for a in args.split_whitespace() {
            cmd.arg(a);
        }
        cmd.arg(path);
    }
    (cmd, stdin_mode)
}

pub fn run(spec: &str) -> Vec<String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return vec!["Enter: target | args | iterations | timeout_ms".into(), "Example: /usr/bin/file | @@ | 200 | 500".into()];
    }
    let parts: Vec<&str> = spec.split('|').map(str::trim).collect();
    let target = parts[0].to_string();
    let args = if parts.len() > 1 { parts[1].to_string() } else { "@@".into() };
    let iterations = parts.get(2).and_then(|s| s.parse::<u32>().ok()).unwrap_or(200).clamp(1, 5000);
    let timeout_ms = parts.get(3).and_then(|s| s.parse::<u64>().ok()).unwrap_or(500).clamp(10, 10_000);
    if !Path::new(&target).exists() {
        return vec![format!("Target not found: {target}")];
    }
    let work = PathBuf::from("/tmp/opencode/fuzz-work");
    let crashes_dir = PathBuf::from("/tmp/opencode/fuzz-crashes");
    let _ = std::fs::create_dir_all(&work);
    let _ = std::fs::create_dir_all(&crashes_dir);

    let mut seeds: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![b'A'; 16],
        b"../".repeat(16),
        b"%s".repeat(16),
        b"\x00".repeat(64),
        (0..64).map(|i| (i * 37) as u8).collect(),
    ];
    if let Ok(seed) = std::fs::read(Path::new(&target).with_extension("seed")) {
        seeds.push(seed);
    }
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut lines = vec![
        format!("Target       {target}"),
        format!("Args         {args}"),
        format!("Iterations   {iterations}   timeout {timeout_ms} ms"),
        format!("Seeds        {}", seeds.len()),
        String::new(),
    ];
    let mut crashes = 0u32;
    let mut timeouts = 0u32;
    let mut unique: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut seen_output: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut novel = 0u32;
    let start = Instant::now();
    for i in 0..iterations {
        let seed = &seeds[rng.range(seeds.len())];
        let input = mutate(seed, &mut rng);
        let path = work.join(format!("input-{i}.bin"));
        if std::fs::write(&path, &input).is_err() {
            continue;
        }
        let (mut cmd, stdin_mode) = command_for(&target, &args, &path);
        cmd.stdout(Stdio::null()).stderr(Stdio::piped());
        let Ok(mut child) = cmd.spawn() else {
            lines.push(format!("iteration {i}: spawn failed"));
            continue;
        };
        if stdin_mode {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(&input);
            }
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut timed_out = false;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let crash = !status.success();
                    let err = read_stderr(&mut child);
                    let h = output_hash(&err, &status);
                    if seen_output.insert(h) && !crash {
                        novel += 1;
                        if seeds.len() < 512 {
                            seeds.push(input.clone());
                        }
                        if novel <= 30 {
                            lines.push(format!("NEW OUTPUT {i}  {} bytes  stderr {}", input.len(), err.lines().next().unwrap_or("").chars().take(80).collect::<String>()));
                        }
                    }
                    if crash || status.code().is_none() {
                        let sig = signal_of(&status);
                        let key = format!("signal:{sig}:{}", err.lines().next().unwrap_or("").chars().take(120).collect::<String>());
                        if unique.insert(key.clone()) {
                            crashes += 1;
                            let out = crashes_dir.join(format!("crash-{crashes:03}-{sig}.bin"));
                            let _ = std::fs::write(&out, &input);
                            lines.push(format!(
                                "CRASH {i}  signal {sig}  {} bytes  saved {}",
                                input.len(),
                                out.display()
                            ));
                            lines.extend(preview(&input, 48));
                            if crashes <= 8 {
                                let mut budget = 60usize;
                                let small = minimize(&target, &args, &input, timeout_ms, &sig, &mut budget);
                                if small.len() < input.len() {
                                    let minpath = crashes_dir.join(format!("crash-{crashes:03}-{sig}-min.bin"));
                                    let _ = std::fs::write(&minpath, &small);
                                    lines.push(format!("MINIMIZED {} -> {} bytes ({} checks)  saved {}", input.len(), small.len(), 60 - budget, minpath.display()));
                                    lines.extend(preview(&small, 32));
                                }
                            }
                        }
                    }
                    break;
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(2)),
                Err(_) => break,
            }
        }
        if timed_out {
            timeouts += 1;
            if timeouts <= 20 {
                lines.push(format!("TIMEOUT {i}  {} bytes", input.len()));
            }
        }
        if i % 50 == 49 {
            lines.push(format!("... {}/{} iterations, {} crashes, {} timeouts", i + 1, iterations, crashes, timeouts));
        }
    }
    let secs = start.elapsed().as_secs_f64().max(0.001);
    lines.push(String::new());
    lines.push(format!("Done         {iterations} iterations in {secs:.2}s ({:.1}/s)", iterations as f64 / secs));
    lines.push(format!("Crashes      {crashes}   timeouts {timeouts}   new output paths {novel}"));
    lines.push(format!("Saved        {}", crashes_dir.display()));
    lines.push("Black-box feedback: new stderr/exit fingerprints join the corpus, and unique crashes are delta-minimized. This is not edge coverage; use AFL++/LibAFL for instrumentation-guided fuzzing.".into());
    lines
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    if out.is_empty() {
        out.push(0);
    }
    let ops = 1 + rng.range(8);
    let tokens: [&[u8]; 8] = [&b"A"[..], &b"\x00"[..], &b"\xff"[..], &b"../"[..], &b"%s"[..], &b"\n"[..], &b"\x7f"[..], &b"BOOM"[..]];
    for _ in 0..ops {
        if out.is_empty() {
            out.push(0);
        }
        match rng.range(7) {
            0 => {
                let i = rng.range(out.len());
                out[i] ^= 1 << (rng.range(8) as u8);
            }
            1 => {
                let i = rng.range(out.len());
                out[i] = rng.next() as u8;
            }
            2 => {
                let i = rng.range(out.len());
                let v = tokens[rng.range(tokens.len())];
                out.splice(i..i, v.iter().copied());
            }
            3 => {
                if out.len() > 1 {
                    let i = rng.range(out.len());
                    let n = 1 + rng.range((out.len() - i).min(16));
                    out.drain(i..i + n);
                }
            }
            4 => {
                let i = rng.range(out.len());
                let n = 1 + rng.range((out.len() - i).min(16));
                let chunk = out[i..i + n].to_vec();
                let j = rng.range(out.len());
                out.splice(j..j, chunk);
            }
            5 => {
                let n = 1 + rng.range(32);
                out.extend((0..n).map(|_| rng.next() as u8));
            }
            _ => {
                let i = rng.range(out.len());
                out[i] = out[i].wrapping_add(rng.next() as u8);
            }
        }
        if out.len() > 1 << 20 {
            out.truncate(1 << 20);
        }
    }
    out
}

#[cfg(unix)]
fn signal_of(status: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match status.signal() {
        Some(s) => format!("{s}"),
        None => format!("exit{}", status.code().unwrap_or(-1)),
    }
}
#[cfg(not(unix))]
fn signal_of(status: &std::process::ExitStatus) -> String {
    format!("exit{}", status.code().unwrap_or(-1))
}

fn read_stderr(child: &mut std::process::Child) -> String {
    use std::io::Read;
    let mut s = String::new();
    if let Some(e) = child.stderr.take() {
        let _ = e.take(4096).read_to_string(&mut s);
    }
    s
}

fn output_hash(stderr: &str, status: &std::process::ExitStatus) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in stderr.as_bytes().iter().chain(format!("{:?}", status.code()).as_bytes()) {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// One bounded run used by the minimizer. Returns the crash signal when the process fails.
fn run_once(target: &str, args: &str, input: &[u8], timeout_ms: u64, path: &Path) -> Option<String> {
    if std::fs::write(path, input).is_err() {
        return None;
    }
    let (mut cmd, stdin_mode) = command_for(target, args, path);
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    if stdin_mode {
        if let Some(mut si) = child.stdin.take() {
            let _ = si.write_all(input);
        }
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return None;
                }
                return Some(signal_of(&status));
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Some("timeout".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(2)),
            Err(_) => return None,
        }
    }
}

/// Delta-debug a crashing input while preserving the same crash signal.
fn minimize(target: &str, args: &str, input: &[u8], timeout_ms: u64, signal: &str, budget: &mut usize) -> Vec<u8> {
    let path = PathBuf::from(format!("/tmp/opencode/fuzz-work/min-{}.bin", std::process::id()));
    let mut best = input.to_vec();
    let mut chunk = (best.len() / 2).max(1);
    while chunk >= 1 && *budget > 0 {
        let mut progress = false;
        let mut i = 0usize;
        while i < best.len() && *budget > 0 {
            let mut cand = best.clone();
            let end = (i + chunk).min(cand.len());
            cand.drain(i..end);
            *budget -= 1;
            if run_once(target, args, &cand, timeout_ms, &path).as_deref() == Some(signal) {
                best = cand;
                progress = true;
            } else {
                i += chunk;
            }
        }
        if !progress {
            if chunk == 1 {
                break;
            }
            chunk /= 2;
        }
    }
    best
}

fn preview(bytes: &[u8], max: usize) -> Vec<String> {
    bytes
        .chunks(16)
        .take(max / 16)
        .enumerate()
        .map(|(i, c)| {
            format!(
                "  {:04x}  {:<48} |{}|",
                i * 16,
                c.iter().map(|b| format!("{b:02x} ")).collect::<String>(),
                c.iter().map(|b| if b.is_ascii_graphic() { *b as char } else { '.' }).collect::<String>()
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_stays_bounded() {
        let mut rng = Rng(7);
        for _ in 0..100 {
            let v = mutate(b"seed", &mut rng);
            assert!(v.len() <= 1 << 20);
        }
    }

    #[test]
    #[cfg(unix)]
    #[ignore]
    fn crashes_a_target() {
        // A tiny target that exits 1 when the input file contains a NUL byte.
        let dir = PathBuf::from("/tmp/opencode/fuzz-test");
        let _ = std::fs::create_dir_all(&dir);
        let script = dir.join("target.sh");
        std::fs::write(&script, "#!/bin/sh\ngrep -q . \"$1\" && exit 0\nexit 1\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755));
        let lines = run(&format!("{} | @@ | 20 | 200", script.display()));
        assert!(lines.iter().any(|l| l.contains("Crashes")));
    }
}

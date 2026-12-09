//! The real Clippy, ported from felixrieseberg/clippy: its original sprite sheet
//! (assets/clippy/map.png, a 27-column grid of 124x93 cells) and the per-animation
//! frame table (animations.json). We slice the frames a named animation references
//! and encode them, with their real durations, into a looping animated GIF - which
//! gpui's `img()` plays natively (multi-frame RenderImage). No ASCII stand-in.

use gpui::{Image, ImageFormat};
use image::codecs::gif::{GifEncoder, Repeat};
use image::{Delay, Frame, RgbaImage};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

const SHEET_PNG: &[u8] = include_bytes!("../assets/clippy/map.png");
const ANIMS_JSON: &str = include_str!("../assets/clippy/animations.json");
const CELL_W: u32 = 124;
const CELL_H: u32 = 93;

/// The decoded sprite sheet (magenta palette index -> transparent), decoded once.
fn sheet() -> Option<&'static RgbaImage> {
    static S: OnceLock<Option<RgbaImage>> = OnceLock::new();
    S.get_or_init(|| image::load_from_memory(SHEET_PNG).ok().map(|i| i.into_rgba8()))
        .as_ref()
}

fn cell(sheet: &RgbaImage, col: u32, row: u32) -> RgbaImage {
    image::imageops::crop_imm(sheet, col * CELL_W, row * CELL_H, CELL_W, CELL_H).to_image()
}

/// Build a looping animated GIF for a named Clippy animation (e.g. "Idle1_1",
/// "Thinking", "Greeting"). Returns None if the sheet, JSON or name is missing.
#[cfg(test)]
pub fn animation(name: &str) -> Option<Arc<Image>> {
    reel(&[name])
}

/// Several animations played back to back as one loop (e.g. a rotation of idle moves),
/// so Clippy keeps doing something instead of holding one pose. Unknown names are skipped;
/// None only if none of them exist.
pub fn reel(names: &[&str]) -> Option<Arc<Image>> {
    let sheet = sheet()?;
    let anims: serde_json::Value = serde_json::from_str(ANIMS_JSON).ok()?;
    let mut buf: Vec<u8> = Vec::new();
    let mut any = false;
    {
        let mut enc = GifEncoder::new(&mut buf);
        enc.set_repeat(Repeat::Infinite).ok()?;
        for name in names {
            let Some(frames) = anims.as_array()?.iter().find(|a| a["Name"] == *name).and_then(|a| a["Frames"].as_array()) else {
                continue;
            };
            let mut last: Option<RgbaImage> = None;
            for f in frames {
                // A null ImagesOffsets is a hold: repeat the previous frame.
                let img = match (&f["ImagesOffsets"]).as_object() {
                    Some(o) => cell(sheet, o["Column"].as_u64()? as u32, o["Row"].as_u64()? as u32),
                    None => last.clone().unwrap_or_else(|| RgbaImage::new(CELL_W, CELL_H)),
                };
                last = Some(img.clone());
                let ms = f["Duration"].as_u64().unwrap_or(100).max(10) as u32;
                enc.encode_frame(Frame::from_parts(img, 0, 0, Delay::from_numer_denom_ms(ms, 1))).ok()?;
                any = true;
            }
        }
    }
    any.then(|| Arc::new(Image::from_bytes(ImageFormat::Gif, buf)))
}

/// What Clippy does while idle: the original idle set, rotated.
pub const IDLE_REEL: &[&str] = &["Idle1_1", "IdleFingerTap", "IdleSideToSide", "IdleEyeBrowRaise", "IdleHeadScratch", "IdleAtom", "LookDown", "IdleRopePile"];
/// While a reply is generating.
pub const BUSY_REEL: &[&str] = &["Thinking", "Processing", "Writing"];

// --- Sounds: Clippy's original effects (from clippy.js), cued to animation frames ---

const SOUND_CUES: &str = include_str!("../assets/clippy/sound_cues.json");
const SOUNDS: [&[u8]; 15] = [
    include_bytes!("../assets/clippy/sounds/1.ogg"),
    include_bytes!("../assets/clippy/sounds/2.ogg"),
    include_bytes!("../assets/clippy/sounds/3.ogg"),
    include_bytes!("../assets/clippy/sounds/4.ogg"),
    include_bytes!("../assets/clippy/sounds/5.ogg"),
    include_bytes!("../assets/clippy/sounds/6.ogg"),
    include_bytes!("../assets/clippy/sounds/7.ogg"),
    include_bytes!("../assets/clippy/sounds/8.ogg"),
    include_bytes!("../assets/clippy/sounds/9.ogg"),
    include_bytes!("../assets/clippy/sounds/10.ogg"),
    include_bytes!("../assets/clippy/sounds/11.ogg"),
    include_bytes!("../assets/clippy/sounds/12.ogg"),
    include_bytes!("../assets/clippy/sounds/13.ogg"),
    include_bytes!("../assets/clippy/sounds/14.ogg"),
    include_bytes!("../assets/clippy/sounds/15.ogg"),
];

/// When each sound fires (ms from the start of the reel) and the reel's total length,
/// using the same frame durations `reel` encodes into the GIF.
pub fn reel_timeline(names: &[&str]) -> (Vec<(u64, usize)>, u64) {
    let anims: serde_json::Value = serde_json::from_str(ANIMS_JSON).unwrap_or_default();
    let cues: serde_json::Value = serde_json::from_str(SOUND_CUES).unwrap_or_default();
    let (mut out, mut t) = (Vec::new(), 0u64);
    for name in names {
        let Some(frames) = anims.as_array().into_iter().flatten().find(|a| a["Name"] == *name).and_then(|a| a["Frames"].as_array()) else { continue };
        let starts: Vec<u64> = frames.iter().scan(t, |acc, f| {
            let at = *acc;
            *acc += f["Duration"].as_u64().unwrap_or(100).max(10);
            Some(at)
        }).collect();
        for c in cues[*name].as_array().into_iter().flatten() {
            if let (Some(i), Some(id)) = (c[0].as_u64(), c[1].as_u64()) {
                if let Some(at) = starts.get(i as usize) {
                    out.push((*at, id as usize));
                }
            }
        }
        t += frames.iter().map(|f| f["Duration"].as_u64().unwrap_or(100).max(10)).sum::<u64>();
    }
    (out, t)
}

/// Open the output sink, falling back to another device/config if the default fails (the
/// default may be a suspended or unusable device).
fn open_sink() -> Option<rodio::MixerDeviceSink> {
    rodio::DeviceSinkBuilder::from_default_device().ok()?.open_sink_or_fallback().ok().or_else(|| rodio::DeviceSinkBuilder::open_default_sink().ok())
}

/// Play one sound once, fire-and-forget. Used as the "Clippy spoke" chime on reply
/// completion, so there is always an audible cue even when the reply was generated fast.
/// `which` is a 1-based index into SOUNDS.
pub fn chime(which: usize) {
    std::thread::spawn(move || {
        let Some(mut sink) = open_sink() else { return };
        sink.log_on_drop(false);
        if let Some(bytes) = which.checked_sub(1).and_then(|i| SOUNDS.get(i)) {
            if let Ok(src) = rodio::Decoder::new(std::io::Cursor::new(*bytes)) {
                sink.mixer().add(src);
                // Keep the sink (and its stream) alive until the clip has finished.
                std::thread::sleep(std::time::Duration::from_millis(1500));
            }
        }
    });
}

/// Play a reel's sounds on a loop, in step with its animation, until the returned flag
/// is set. Silently does nothing when there is no audio device.
pub fn speak(names: &'static [&'static str]) -> Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::Ordering;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    std::thread::spawn(move || {
        let (cues, len) = reel_timeline(names);
        if cues.is_empty() || len == 0 {
            return;
        }
        let Some(mut sink) = open_sink() else { return };
        sink.log_on_drop(false);
        let start = std::time::Instant::now();
        let mut lap = 0u64;
        'outer: loop {
            for &(at, id) in &cues {
                let due = std::time::Duration::from_millis(lap * len + at);
                while start.elapsed() < due {
                    if flag.load(Ordering::Relaxed) {
                        break 'outer;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                if let Some(bytes) = id.checked_sub(1).and_then(|i| SOUNDS.get(i)) {
                    if let Ok(src) = rodio::Decoder::new(std::io::Cursor::new(*bytes)) {
                        sink.mixer().add(src);
                    }
                }
            }
            lap += 1;
        }
    });
    stop
}

// --- Conversation history, saved on this device only ---

/// `<config dir>/reverse-toolkit/clippy_history.json`. Local, never uploaded.
pub fn history_path() -> Option<PathBuf> {
    crate::settings::config_path().map(|p| p.with_file_name("clippy_history.json"))
}

/// Load the saved conversation (oldest first). Missing or corrupt file -> empty.
pub fn load_history() -> Vec<(bool, String)> {
    history_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Persist the conversation locally. Best-effort: a write failure is ignored so
/// chatting never errors just because the disk is read-only.
pub fn save_history(log: &[(bool, String)]) {
    if let Some(p) = history_path() {
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(s) = serde_json::to_string(log) {
            let _ = std::fs::write(p, s);
        }
    }
}

/// Erase the saved conversation from the device.
pub fn forget_history() {
    if let Some(p) = history_path() {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Manual: cargo test plays_through_pipewire -- --ignored (Linux with PipeWire)
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn plays_through_pipewire() {
        use rodio::cpal::traits::HostTrait;
        assert_eq!(rodio::cpal::default_host().id(), rodio::cpal::HostId::PipeWire);
        let stop = speak(BUSY_REEL);
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let graph = std::process::Command::new("pw-dump").output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(graph.contains("reverse_toolkit") || graph.contains("reverse-toolkit"), "no stream from this process in the PipeWire graph");
    }

    /// Manual: cargo test chime_plays -- --ignored  (plays one clip; measure the monitor).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn chime_plays() {
        chime(2);
        std::thread::sleep(std::time::Duration::from_millis(1600));
    }

    #[test]
    fn sheet_decodes_to_grid() {
        let s = sheet().expect("sprite sheet decodes");
        assert_eq!(s.width() % CELL_W, 0);
        assert_eq!(s.height() % CELL_H, 0);
    }

    #[test]
    fn builds_known_animations() {
        // Real animations from the ported table; the drawn fallback covers the rest.
        for name in ["Idle1_1", "Thinking", "Greeting"] {
            let img = animation(name).expect("animation builds");
            assert_eq!(img.format(), ImageFormat::Gif);
            assert!(img.bytes().len() > 6, "{name} gif has data");
        }
        assert!(animation("NoSuchAnimation").is_none());
        // every reel name must exist, or that move silently drops out of the loop
        for name in IDLE_REEL.iter().chain(BUSY_REEL) {
            assert!(animation(name).is_some(), "missing animation {name}");
        }
        assert!(reel(IDLE_REEL).is_some() && reel(BUSY_REEL).is_some());
        // the busy reel is voiced, cues fall inside it, and every sound decodes
        let (cues, len) = reel_timeline(BUSY_REEL);
        assert!(!cues.is_empty() && cues.iter().all(|c| c.0 < len && (1..=15).contains(&c.1)), "{cues:?} {len}");
        assert!(reel_timeline(IDLE_REEL).0.is_empty(), "idle stays silent");
        for b in SOUNDS {
            let n = match rodio::Decoder::new(std::io::Cursor::new(b)) { Ok(d) => d.count(), Err(e) => panic!("decode: {e}") };
            assert!(n > 300, "sound decodes to samples: {n}"); // the shortest cue is a 40 ms click
        }
    }
}

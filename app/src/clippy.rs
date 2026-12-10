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
    let mut sink = rodio::DeviceSinkBuilder::from_default_device().ok().and_then(|b| b.open_sink_or_fallback().ok()).or_else(|| rodio::DeviceSinkBuilder::open_default_sink().ok())?;
    sink.log_on_drop(false);
    Some(sink)
}

/// One output sink kept open for the whole app. Opening a fresh device sink per sound makes
/// PipeWire/PulseAudio drop the first clip: the stream's link isn't routed and unmuted until
/// tens of milliseconds after it opens, so a short cue finishes before anything is audible.
/// A warm, persistent sink has its link already established, so even brief clips play.
static SINK: std::sync::OnceLock<std::sync::Mutex<Option<rodio::MixerDeviceSink>>> = std::sync::OnceLock::new();

/// Mix `src` into the shared sink. Opens it on first use and retries if a previous open failed
/// (a device can appear after launch). Returns false when no audio device is available.
fn play(src: rodio::buffer::SamplesBuffer) -> bool {
    let cell = SINK.get_or_init(|| std::sync::Mutex::new(open_sink()));
    let Ok(mut guard) = cell.lock() else { return false };
    if guard.is_none() {
        *guard = open_sink();
    }
    match guard.as_mut() {
        Some(sink) => {
            sink.mixer().add(src);
            true
        }
        None => false,
    }
}

/// Decode one bundled ogg (1-based index into SOUNDS) into a buffered source, so the whole clip
/// is in memory and can be handed to the shared sink without holding a decoder across threads.
fn clip(which: usize) -> Option<rodio::buffer::SamplesBuffer> {
    use rodio::Source;
    let bytes = which.checked_sub(1).and_then(|i| SOUNDS.get(i))?;
    let dec = rodio::Decoder::new(std::io::Cursor::new(*bytes)).ok()?;
    let ch = dec.channels();
    let hz = dec.sample_rate();
    Some(rodio::buffer::SamplesBuffer::new(ch, hz, dec.collect::<Vec<f32>>()))
}

/// Play one sound once, fire-and-forget. Used as the "Clippy spoke" chime on reply completion,
/// so there is always an audible cue even when the reply was generated fast.
pub fn chime(which: usize) {
    if let Some(src) = clip(which) {
        play(src);
    }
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
                if let Some(src) = clip(id) {
                    play(src);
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

// --- Multiple saved conversations ---------------------------------------------------
// Each chat is one JSON file under `clippy_chats/<id>.json`: {id, title, updated, log}.
// Chatting always writes the current chat, so conversations accumulate instead of being
// overwritten. The old single-file history is imported once as the first chat.

/// Summary of a saved chat, for the picker.
#[derive(Clone)]
pub struct ChatMeta {
    pub id: String,
    pub title: String,
    pub updated: u64,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn chats_dir() -> Option<PathBuf> {
    crate::settings::config_path().map(|p| p.with_file_name("clippy_chats"))
}

fn chat_file(id: &str) -> Option<PathBuf> {
    // id is our own millisecond timestamp (digits only); never a path.
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    chats_dir().map(|d| d.join(format!("{id}.json")))
}

/// A fresh chat id (millisecond timestamp).
pub fn new_chat_id() -> String {
    now_ms().to_string()
}

/// A chat's title: its first user line, trimmed, else "New chat".
fn title_of(log: &[(bool, String)]) -> String {
    log.iter()
        .find(|(u, _)| *u)
        .map(|(_, t)| t.lines().next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| if s.chars().count() > 44 { format!("{}...", s.chars().take(44).collect::<String>()) } else { s })
        .unwrap_or_else(|| "New chat".into())
}

/// Write one chat. An empty log deletes the file instead (no blank chats pile up).
pub fn save_chat(id: &str, log: &[(bool, String)]) {
    save_chat_as(id, &title_of(log), log);
}

/// Write one chat with an explicit title (used by the importer to keep each app's own title).
pub fn save_chat_as(id: &str, title: &str, log: &[(bool, String)]) {
    let Some(path) = chat_file(id) else { return };
    if log.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let title = if title.trim().is_empty() { title_of(log) } else { title.to_string() };
    let v = serde_json::json!({"id": id, "title": title, "updated": now_ms(), "log": log});
    let _ = std::fs::write(path, v.to_string());
}

/// Load one chat's messages.
pub fn load_chat(id: &str) -> Vec<(bool, String)> {
    chat_file(id)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| serde_json::from_value(v["log"].clone()).ok())
        .unwrap_or_default()
}

/// Every saved chat, newest first.
pub fn list_chats() -> Vec<ChatMeta> {
    let Some(dir) = chats_dir() else { return Vec::new() };
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if let Some(v) = std::fs::read_to_string(e.path()).ok().and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) {
                if let Some(id) = v["id"].as_str() {
                    out.push(ChatMeta { id: id.to_string(), title: v["title"].as_str().unwrap_or("Chat").to_string(), updated: v["updated"].as_u64().unwrap_or(0) });
                }
            }
        }
    }
    out.sort_by(|a, b| b.updated.cmp(&a.updated));
    out
}

/// Delete one saved chat.
pub fn delete_chat(id: &str) {
    if let Some(p) = chat_file(id) {
        let _ = std::fs::remove_file(p);
    }
}

/// Pick the chat to open at startup, migrating the old single history the first time.
/// Returns (chat id, its messages).
pub fn open_latest_chat() -> (String, Vec<(bool, String)>) {
    if let Some(latest) = list_chats().into_iter().next() {
        let log = load_chat(&latest.id);
        return (latest.id, log);
    }
    // No chats yet: migrate the legacy single-file history, if any.
    let legacy = load_history();
    let id = new_chat_id();
    if !legacy.is_empty() {
        save_chat(&id, &legacy);
        forget_history(); // moved into the chats store
    }
    (id, legacy)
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
    fn chat_titles_and_ids() {
        // Title is the first user line, truncated; empty log -> "New chat".
        assert_eq!(title_of(&[(false, "hi".into()), (true, "What is a JWT?".into())]), "What is a JWT?");
        assert_eq!(title_of(&[]), "New chat");
        assert!(title_of(&[(true, "x".repeat(60))]).ends_with("..."));
        // A fresh id is all digits; chat_file rejects a non-numeric id (path-safety).
        let id = new_chat_id();
        assert!(id.bytes().all(|b| b.is_ascii_digit()));
        assert!(chat_file("../evil").is_none());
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

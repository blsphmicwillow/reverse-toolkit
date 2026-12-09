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
    }
}

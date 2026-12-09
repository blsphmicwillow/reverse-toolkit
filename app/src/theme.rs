//! Colour themes. Every colour the UI draws comes from a `Theme` role, so swapping
//! the theme repaints the whole app. Free render helpers read the current theme from
//! a thread-local (the UI is single-threaded), so they need no `&Theme` plumbing.

use std::cell::Cell;

#[derive(Clone, Copy, PartialEq)]
pub struct Theme {
    pub bg0: u32,       // app background
    pub bg1: u32,       // sidebar
    pub panel: u32,     // panels / mono blocks
    pub nav: u32,       // engine nav buttons
    pub surface: u32,   // buttons
    pub surface_hi: u32,// button hover / active
    pub hover: u32,     // row hover
    pub border: u32,
    pub text: u32,
    pub text_hi: u32,
    pub muted: u32,
    pub dim: u32,
    pub accent: u32,    // headings, highlights
    pub good: u32,
    pub good_bg: u32,
    pub warn: u32,
    pub warn_bg: u32,
    pub error: u32,
}

pub const DEFAULT: Theme = Theme {
    bg0: 0x101216, bg1: 0x14161b, panel: 0x1b1e25, nav: 0x1f2530,
    surface: 0x2b3140, surface_hi: 0x3a4256, hover: 0x232833, border: 0x262a33,
    text: 0xe5e7eb, text_hi: 0xffffff, muted: 0xa8adb8, dim: 0x7f8796,
    accent: 0x7aa2f7, good: 0x9ece6a, good_bg: 0x24402f,
    warn: 0xe0af68, warn_bg: 0x2a2414, error: 0xf7768e,
};

/// Pure monochrome: black background, white text, one shade of grey for surfaces.
pub const BLACK_WHITE: Theme = Theme {
    bg0: 0x000000, bg1: 0x000000, panel: 0x0b0b0b, nav: 0x161616,
    surface: 0x1c1c1c, surface_hi: 0x2f2f2f, hover: 0x242424, border: 0x333333,
    text: 0xf0f0f0, text_hi: 0xffffff, muted: 0xb0b0b0, dim: 0x808080,
    accent: 0xffffff, good: 0xffffff, good_bg: 0x262626,
    warn: 0xd0d0d0, warn_bg: 0x1a1a1a, error: 0xffffff,
};

/// Neutral greys throughout, including the status colours.
pub const GRAYSCALE: Theme = Theme {
    bg0: 0x121212, bg1: 0x171717, panel: 0x1e1e1e, nav: 0x242424,
    surface: 0x2c2c2c, surface_hi: 0x3a3a3a, hover: 0x262626, border: 0x333333,
    text: 0xdcdcdc, text_hi: 0xffffff, muted: 0x9a9a9a, dim: 0x6e6e6e,
    accent: 0xbdbdbd, good: 0xcacaca, good_bg: 0x2a2a2a,
    warn: 0xa8a8a8, warn_bg: 0x242424, error: 0xe0e0e0,
};

pub const DEFAULT_ID: u8 = 0;
pub const BW_ID: u8 = 1;
pub const GRAY_ID: u8 = 2;

pub const THEMES: &[(u8, &str)] = &[(DEFAULT_ID, "Default"), (BW_ID, "Black & White"), (GRAY_ID, "Grayscale")];

/// Accent swatches ("other colors"); the accent applies to the Default theme only
/// (Black & White and Grayscale stay monochrome by design).
pub const ACCENTS: &[(u32, &str)] = &[
    (0x7aa2f7, "Blue"),
    (0xd94a3d, "Kultura Red"),
    (0x9ece6a, "Green"),
    (0xbb9af7, "Purple"),
    (0xe0af68, "Orange"),
    (0x2ac3de, "Cyan"),
    (0xf7768e, "Pink"),
];

/// The theme for a saved (theme id, accent) pair.
pub fn palette(id: u8, accent: u32) -> Theme {
    match id {
        BW_ID => BLACK_WHITE,
        GRAY_ID => GRAYSCALE,
        _ => Theme { accent, ..DEFAULT },
    }
}

thread_local! {
    static CURRENT: Cell<Theme> = const { Cell::new(DEFAULT) };
}

/// Current theme, for the free render helpers.
pub fn th() -> Theme {
    CURRENT.with(|c| c.get())
}

/// Set the theme the whole UI draws with (called once at the top of render).
pub fn set(t: Theme) {
    CURRENT.with(|c| c.set(t));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accent_applies_to_default_only() {
        assert_eq!(palette(DEFAULT_ID, 0xff0000).accent, 0xff0000);
        // Monochrome themes ignore the accent.
        assert_eq!(palette(BW_ID, 0xff0000).accent, BLACK_WHITE.accent);
        assert_eq!(palette(GRAY_ID, 0xff0000).accent, GRAYSCALE.accent);
    }

    #[test]
    fn thread_local_roundtrips() {
        set(BLACK_WHITE);
        assert_eq!(th().bg0, 0x000000);
        set(DEFAULT);
        assert_eq!(th().bg0, DEFAULT.bg0);
    }
}

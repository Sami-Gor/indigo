//! Fixed colour palette for the minimal UI. Pixels are 32-bit BGRA8888,
//! matching VioletOS's `/dev/violet/screen` surface format on little-endian
//! ARM64 (`0xAARRGGBB` as a `u32` value, memory bytes B,G,R,A).

/// Pack an opaque RGB colour into a BGRA8888 `u32` pixel.
pub const fn bgra(r: u8, g: u8, b: u8) -> u32 {
    0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub background: u32,
    pub surface: u32,
    pub surface_alt: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub incoming: u32,
    pub outgoing: u32,
    pub system: u32,
    pub cursor: u32,
    pub divider: u32,
    pub key: u32,
    pub key_text: u32,
    pub input_bg: u32,
}

impl Theme {
    /// Deterministic dark palette.
    pub const fn dark() -> Self {
        Theme {
            background: bgra(18, 20, 26),
            surface: bgra(28, 31, 40),
            surface_alt: bgra(36, 40, 52),
            text: bgra(236, 238, 244),
            muted: bgra(150, 156, 170),
            accent: bgra(140, 120, 220),
            incoming: bgra(222, 226, 238),
            outgoing: bgra(150, 200, 255),
            system: bgra(160, 166, 180),
            cursor: bgra(255, 255, 255),
            divider: bgra(60, 64, 78),
            key: bgra(48, 52, 66),
            key_text: bgra(232, 236, 244),
            input_bg: bgra(30, 33, 43),
        }
    }
}

impl Default for Theme {
    fn default() -> Self {
        Theme::dark()
    }
}

//! Pure, deterministic framebuffer renderer for the minimal Indigo view.
//!
//! Surface: 720 x 1600 BGRA8888. Rows `0..32` are reserved for the Violet
//! System band and are never written: every write goes through
//! [`Frame::set_pixel`] / [`Frame::fill`], which clip (and `set_pixel` refuses)
//! anything above row 32, and [`render`] asserts the band is still zero.
//!
//! Layout regions:
//! ```text
//!   y    0..32   reserved Violet System band (never written)
//!   y   32..120  status bar (status left, banner right)
//!   y  120..130  hairline divider
//!   y  130..1180 transcript (wrapped lines, newest pinned to bottom)
//!   y 1180..1420 input area (draft text + caret, 2-line grow max, SEND)
//!   y 1420..1600 on-screen keypad
//! ```

use crate::font::{self, FONT_SCALE, GLYPH_COLS, GLYPH_ROWS};
use crate::text::{cluster_advance, clusters, is_invisible_cluster, wrap_text};
use crate::theme::Theme;
use crate::view::{LineKind, Status, ViewModel};

pub const WIDTH: u32 = 720;
pub const HEIGHT: u32 = 1600;
/// Rows reserved for the Violet System band: Indigo never draws here.
pub const BAND_ROWS: u32 = 32;
pub const MARGIN: u32 = 24;
pub const STATUS_Y0: u32 = 32;
pub const STATUS_Y1: u32 = 120;
pub const DIVIDER_Y0: u32 = 120;
pub const DIVIDER_Y1: u32 = 130;
pub const TRANSCRIPT_Y0: u32 = 130;
pub const TRANSCRIPT_Y1: u32 = 1180;
pub const INPUT_Y0: u32 = 1180;
pub const INPUT_Y1: u32 = 1420;
pub const KEYBOARD_Y0: u32 = 1420;
pub const KEYBOARD_Y1: u32 = 1600;
pub const LINE_HEIGHT: u32 = 20;
/// Content width inside the side margins: 720 - 2 * 24 = 672 px.
pub const TEXT_WIDTH: u32 = WIDTH - 2 * MARGIN;
/// 5x7 glyphs at scale 2.
pub const GLYPH_W_PX: u32 = GLYPH_COLS * FONT_SCALE;
pub const GLYPH_H_PX: u32 = GLYPH_ROWS * FONT_SCALE;
pub const TRANSCRIPT_MAX_LINES: u32 = (TRANSCRIPT_Y1 - TRANSCRIPT_Y0) / LINE_HEIGHT;
/// The input area grows to at most two wrapped lines.
pub const INPUT_MAX_LINES: u32 = 2;

pub const KEY_COLS: u32 = 8;
pub const KEY_ROWS: u32 = 4;
pub const KEY_W: u32 = 84;
pub const KEY_H: u32 = 40;
pub const KEY_GAP: u32 = 4;
pub const KEY_PAD_X: u32 = 10;
pub const KEY_PAD_Y: u32 = 4;

/// A screen-space rectangle in output pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Rect { x, y, w, h }
    }

    pub fn contains(&self, x: i32, y: i32) -> bool {
        if x < 0 || y < 0 {
            return false;
        }
        let (x, y) = (x as u32, y as u32);
        x >= self.x && x < self.x + self.w && y >= self.y && y < self.y + self.h
    }

    pub fn center(&self) -> (i32, i32) {
        ((self.x + self.w / 2) as i32, (self.y + self.h / 2) as i32)
    }
}

/// The input-area SEND button. Tapping it sends the current draft.
pub fn send_button_rect() -> Rect {
    Rect::new(600, 1320, 96, 72)
}

/// One on-screen keypad key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Space,
    Backspace,
}

/// Key assigned to keypad cell (row, col), if any.
pub fn key_at_position(row: u32, col: u32) -> Option<Key> {
    match (row, col) {
        (0, c) if c < 8 => Some(Key::Char((b'A' + c as u8) as char)),
        (1, c) if c < 8 => Some(Key::Char((b'I' + c as u8) as char)),
        (2, c) if c < 8 => Some(Key::Char((b'Q' + c as u8) as char)),
        (3, 0) => Some(Key::Char('Y')),
        (3, 1) => Some(Key::Char('Z')),
        (3, 2) => Some(Key::Space),
        (3, 3) => Some(Key::Backspace),
        _ => None,
    }
}

/// Screen rect of keypad cell (row, col).
pub fn key_rect(row: u32, col: u32) -> Rect {
    let x = KEY_PAD_X + col * (KEY_W + KEY_GAP);
    let y = KEYBOARD_Y0 + KEY_PAD_Y + row * (KEY_H + KEY_GAP);
    Rect::new(x, y, KEY_W, KEY_H)
}

/// Key under a screen coordinate, if any.
pub fn key_at(x: u32, y: u32) -> Option<Key> {
    if !(KEYBOARD_Y0..KEYBOARD_Y1).contains(&y) {
        return None;
    }
    for row in 0..KEY_ROWS {
        for col in 0..KEY_COLS {
            if key_rect(row, col).contains(x as i32, y as i32) {
                return key_at_position(row, col);
            }
        }
    }
    None
}

/// A rendered frame: 720 x 1600 BGRA8888 pixels in row-major order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Frame {
    pub fn new() -> Self {
        Frame {
            width: WIDTH,
            height: HEIGHT,
            pixels: vec![0u32; (WIDTH as usize) * (HEIGHT as usize)],
        }
    }

    pub fn pixel(&self, x: u32, y: u32) -> u32 {
        if x < self.width && y < self.height {
            self.pixels[(y * self.width + x) as usize]
        } else {
            0
        }
    }

    /// Write one pixel. Rows `0..BAND_ROWS` are the Violet System band and are
    /// never written: writes there are ignored (hard invariant).
    pub fn set_pixel(&mut self, x: u32, y: u32, color: u32) {
        if x >= self.width || y >= self.height || y < BAND_ROWS {
            return;
        }
        self.pixels[(y * self.width + x) as usize] = color;
    }

    /// Fill `[x0, x1) x [y0, y1)`, clipped to the surface and to `y >= 32`.
    pub fn fill(&mut self, x0: u32, y0: u32, x1: u32, y1: u32, color: u32) {
        let x0 = x0.min(self.width);
        let x1 = x1.min(self.width);
        let y0 = y0.max(BAND_ROWS).min(self.height);
        let y1 = y1.min(self.height);
        for y in y0..y1 {
            let row = (y * self.width) as usize;
            for x in x0..x1 {
                self.pixels[row + x as usize] = color;
            }
        }
    }

    /// True when every pixel in the reserved top band (rows 0..32) is zero.
    pub fn band_is_zero(&self) -> bool {
        let band = (BAND_ROWS.min(self.height) * self.width) as usize;
        self.pixels[..band].iter().all(|&p| p == 0)
    }
}

impl Default for Frame {
    fn default() -> Self {
        Frame::new()
    }
}

/// Deterministic 64-bit FNV-1a hash over the frame dimensions and pixels.
pub fn frame_hash(frame: &Frame) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = OFFSET;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(PRIME);
        }
    };
    mix(&frame.width.to_le_bytes());
    mix(&frame.height.to_le_bytes());
    for p in &frame.pixels {
        mix(&p.to_le_bytes());
    }
    h
}

fn draw_glyph_rows(frame: &mut Frame, x: u32, y: u32, rows: [u8; 7], color: u32) {
    for (r, bits) in rows.iter().enumerate() {
        for c in 0..GLYPH_COLS {
            // Glyph rows are MSB-first: bit (GLYPH_COLS - 1) is the leftmost
            // column (e.g. 'L' = 0x10 at the top-left), so map it to c = 0.
            if bits & (1 << (GLYPH_COLS - 1 - c)) != 0 {
                let gx = x + c * FONT_SCALE;
                let gy = y + (r as u32) * FONT_SCALE;
                frame.fill(gx, gy, gx + FONT_SCALE, gy + FONT_SCALE, color);
            }
        }
    }
}

fn draw_cluster(frame: &mut Frame, x: u32, y: u32, cluster: &str, color: u32) -> u32 {
    let Some(first) = cluster.chars().next() else {
        return 0;
    };
    if is_invisible_cluster(cluster) {
        return 0;
    }
    let rows = font::glyph_rows(first).unwrap_or(font::FALLBACK);
    draw_glyph_rows(frame, x, y, rows, color);
    cluster_advance(cluster)
}

/// Draw text left-to-right starting at `(x, y)` and never crossing `max_x`.
/// Returns the x position after the last drawn cluster.
pub fn draw_text(frame: &mut Frame, x: u32, y: u32, text: &str, color: u32, max_x: u32) -> u32 {
    let mut cx = x;
    for cl in clusters(text) {
        let w = cluster_advance(cl);
        if cx.saturating_add(w) > max_x {
            break;
        }
        cx = cx.saturating_add(draw_cluster(frame, cx, y, cl, color));
    }
    cx
}

/// Rendered width of `text` in pixels.
pub fn text_width(text: &str) -> u32 {
    clusters(text).into_iter().map(cluster_advance).sum()
}

/// Wrapped input-area state: all wrapped draft lines, the visible 2-line
/// window, and where the caret is drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputLayout {
    pub lines: Vec<String>,
    pub visible_start: usize,
    pub visible: Vec<String>,
    pub caret_line: usize,
    pub caret_x: u32,
    pub caret_y: u32,
}

/// Lay out the draft in the input area (at most [`INPUT_MAX_LINES`] visible
/// lines; the window scrolls so the caret line stays visible above
/// [`KEYBOARD_Y0`] = 1420).
pub fn layout_input(vm: &ViewModel, max_width: u32) -> InputLayout {
    let cursor = vm.clamped_cursor();
    let mut lines: Vec<String> = vec![String::new()];
    let mut line_idx: usize = 0;
    let mut x: u32 = 0;
    let mut char_idx: usize = 0;
    let mut caret: Option<(usize, u32)> = None;

    for cl in clusters(&vm.draft) {
        let cl_chars = cl.chars().count();
        if cl == "\n" {
            if caret.is_none() && char_idx >= cursor {
                caret = Some((line_idx, MARGIN));
            }
            lines.push(String::new());
            line_idx += 1;
            x = 0;
            char_idx += cl_chars;
            continue;
        }
        let w = cluster_advance(cl);
        if x > 0 && x.saturating_add(w) > max_width {
            if caret.is_none() && char_idx >= cursor {
                caret = Some((line_idx, MARGIN));
            }
            lines.push(String::new());
            line_idx += 1;
            x = 0;
        }
        if caret.is_none() && char_idx >= cursor {
            caret = Some((line_idx, MARGIN + x));
        }
        lines[line_idx].push_str(cl);
        x = x.saturating_add(w);
        char_idx += cl_chars;
    }
    let (caret_line, caret_x) = caret.unwrap_or((line_idx, MARGIN + x));

    let max_lines = INPUT_MAX_LINES as usize;
    let visible_start = if lines.len() <= max_lines {
        0
    } else {
        caret_line.min(lines.len() - max_lines)
    };
    let visible_end = (visible_start + max_lines).min(lines.len());
    let visible = lines[visible_start..visible_end].to_vec();
    let visible_count = visible.len() as u32;
    // Bottom-aligned inside the input area, above the keyboard top (1420).
    let first_y = INPUT_Y1 - 12 - visible_count * LINE_HEIGHT;
    let caret_rel = caret_line.saturating_sub(visible_start) as u32;
    let caret_y = first_y + caret_rel * LINE_HEIGHT;

    InputLayout { lines, visible_start, visible, caret_line, caret_x, caret_y }
}

/// Screen-space caret rectangle for `vm` (2 px wide, one glyph line tall).
/// Always lies inside the input area, above the keyboard (`y < 1420`).
pub fn caret_rect(vm: &ViewModel) -> Rect {
    let l = layout_input(vm, TEXT_WIDTH);
    Rect::new(l.caret_x, l.caret_y, 2, GLYPH_H_PX)
}

fn draw_status_bar(frame: &mut Frame, vm: &ViewModel, theme: &Theme) {
    frame.fill(0, STATUS_Y0, WIDTH, STATUS_Y1, theme.surface);
    // Lower part of the status bar: fully inside 32..120 here, and clear of
    // VioletOS Display's band (BAND_H = 72 on the current pin, which covers
    // rows 0..71 of the 32..120 region).
    let ty = STATUS_Y1 - GLYPH_H_PX - 18;
    let color = match vm.status {
        Status::Error => theme.accent,
        _ => theme.text,
    };
    let _ = draw_text(frame, MARGIN, ty, vm.status.label(), color, WIDTH - MARGIN);
    if let Some(banner) = &vm.banner {
        let w = text_width(banner).min(WIDTH / 2);
        let x = (WIDTH - MARGIN - w).max(WIDTH / 2);
        let _ = draw_text(frame, x, ty, banner, theme.muted, WIDTH - MARGIN);
    }
}

fn draw_transcript(frame: &mut Frame, vm: &ViewModel, theme: &Theme) {
    let mut rendered: Vec<(String, LineKind)> = Vec::new();
    for line in &vm.transcript {
        for wrapped in wrap_text(&line.text, TEXT_WIDTH) {
            rendered.push((wrapped, line.kind));
        }
    }
    if rendered.is_empty() {
        return;
    }
    let visible = rendered.len().min(TRANSCRIPT_MAX_LINES as usize);
    let start = rendered.len() - visible;
    let y_start = TRANSCRIPT_Y1 - visible as u32 * LINE_HEIGHT;
    for (i, (text, kind)) in rendered[start..].iter().enumerate() {
        let y = y_start + i as u32 * LINE_HEIGHT;
        let color = match kind {
            LineKind::Incoming => theme.incoming,
            LineKind::Outgoing => theme.outgoing,
            LineKind::System => theme.system,
        };
        let _ = draw_text(frame, MARGIN, y, text, color, MARGIN + TEXT_WIDTH);
    }
}

fn draw_input(frame: &mut Frame, vm: &ViewModel, theme: &Theme) {
    frame.fill(0, INPUT_Y0, WIDTH, INPUT_Y1, theme.input_bg);
    let l = layout_input(vm, TEXT_WIDTH);
    let visible_count = l.visible.len() as u32;
    let first_y = INPUT_Y1 - 12 - visible_count * LINE_HEIGHT;
    for (i, text) in l.visible.iter().enumerate() {
        let y = first_y + i as u32 * LINE_HEIGHT;
        let _ = draw_text(frame, MARGIN, y, text, theme.text, MARGIN + TEXT_WIDTH);
    }
    frame.fill(l.caret_x, l.caret_y, l.caret_x + 2, l.caret_y + GLYPH_H_PX, theme.cursor);

    let sb = send_button_rect();
    frame.fill(sb.x, sb.y, sb.x + sb.w, sb.y + sb.h, theme.accent);
    let label = "SEND";
    let tw = text_width(label);
    let tx = sb.x + (sb.w.saturating_sub(tw)) / 2;
    let ty = sb.y + (sb.h.saturating_sub(GLYPH_H_PX)) / 2;
    let _ = draw_text(frame, tx, ty, label, theme.key_text, sb.x + sb.w);
}

fn draw_keyboard(frame: &mut Frame, theme: &Theme) {
    frame.fill(0, KEYBOARD_Y0, WIDTH, KEYBOARD_Y1, theme.background);
    for row in 0..KEY_ROWS {
        for col in 0..KEY_COLS {
            let Some(key) = key_at_position(row, col) else {
                continue;
            };
            let r = key_rect(row, col);
            frame.fill(r.x, r.y, r.x + r.w, r.y + r.h, theme.key);
            let label: String = match key {
                Key::Char(c) => c.to_string(),
                Key::Space => "SPACE".to_string(),
                Key::Backspace => "DEL".to_string(),
            };
            let tw = text_width(&label);
            let tx = r.x + (r.w.saturating_sub(tw)) / 2;
            let ty = r.y + (r.h.saturating_sub(GLYPH_H_PX)) / 2;
            let _ = draw_text(frame, tx, ty, &label, theme.key_text, r.x + r.w);
        }
    }
}

/// Render a [`ViewModel`] into a deterministic 720 x 1600 frame. Same view
/// model and theme always give the same pixels and [`frame_hash`].
pub fn render(vm: &ViewModel, theme: &Theme) -> Frame {
    let mut f = Frame::new();
    f.fill(0, BAND_ROWS, WIDTH, HEIGHT, theme.background);
    draw_status_bar(&mut f, vm, theme);
    f.fill(0, DIVIDER_Y0, WIDTH, DIVIDER_Y0 + 2, theme.divider);
    draw_transcript(&mut f, vm, theme);
    draw_input(&mut f, vm, theme);
    draw_keyboard(&mut f, theme);
    debug_assert!(f.band_is_zero(), "renderer wrote into the reserved top band");
    f
}

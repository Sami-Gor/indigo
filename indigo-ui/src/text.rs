//! Grapheme-cluster segmentation and deterministic wrapping for the bundled
//! bitmap font.
//!
//! The cluster split is a practical subset of extended grapheme clusters:
//! combining marks, variation selectors, emoji skin-tone modifiers, ZWJ
//! sequences and regional-indicator pairs stay with their base. Arabic/CJK
//! characters are single clusters (rendered as fallback glyphs by the
//! renderer); no shaping or bidi reordering is performed — only layout bounds,
//! determinism and crash-freedom are promised.

use crate::font::{ASCII_ADVANCE, WIDE_ADVANCE};

fn is_extend(c: char) -> bool {
    let u = c as u32;
    (0x0300..=0x036F).contains(&u)      // combining diacritical marks
        || (0x1AB0..=0x1AFF).contains(&u)
        || (0x1DC0..=0x1DFF).contains(&u)
        || (0x20D0..=0x20FF).contains(&u)
        || (0xFE20..=0xFE2F).contains(&u)
        || (0xFE00..=0xFE0F).contains(&u) // variation selectors
        || (0xE0100..=0xE01EF).contains(&u)
        || (0x1F3FB..=0x1F3FF).contains(&u) // emoji skin tones
        || (0xE0020..=0xE007F).contains(&u) // emoji tag sequences
        || u == 0x20E3 // combining enclosing keycap
}

fn is_regional_indicator(c: char) -> bool {
    (0x1F1E6..=0x1F1FF).contains(&(c as u32))
}

fn is_zero_width_char(c: char) -> bool {
    let u = c as u32;
    is_extend(c)
        || u == 0x200D // ZWJ
        || (0x200B..=0x200F).contains(&u) // ZWSP, ZWNJ, LRM, RLM
        || (0x202A..=0x202E).contains(&u) // bidi controls
        || (0x2060..=0x206F).contains(&u)
        || u == 0xFEFF // BOM
}

/// Split `s` into grapheme clusters (byte slices of `s`, in order).
pub fn clusters(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut prev_zwj = false;
    let mut ri_pending = false;
    for (i, c) in s.char_indices() {
        let join = match start {
            None => false,
            Some(_) => {
                is_extend(c)
                    || c == '\u{200D}'
                    || prev_zwj
                    || (ri_pending && is_regional_indicator(c))
            }
        };
        if !join {
            if let Some(st) = start {
                out.push(&s[st..i]);
            }
            start = Some(i);
            ri_pending = is_regional_indicator(c);
        } else if ri_pending && is_regional_indicator(c) {
            ri_pending = false;
        } else if is_regional_indicator(c) {
            ri_pending = true;
        }
        prev_zwj = c == '\u{200D}';
    }
    if let Some(st) = start {
        out.push(&s[st..]);
    }
    out
}

/// Horizontal advance in pixels for one cluster.
pub fn cluster_advance(cluster: &str) -> u32 {
    let mut chars = cluster.chars();
    let Some(first) = chars.next() else {
        return 0;
    };
    if is_zero_width_char(first) {
        return 0;
    }
    if first.is_ascii() {
        return ASCII_ADVANCE;
    }
    WIDE_ADVANCE
}

/// True when the cluster has no visible glyph advance (combining-only, bidi
/// control or zero-width joiner).
pub fn is_invisible_cluster(cluster: &str) -> bool {
    cluster.chars().next().map(is_zero_width_char).unwrap_or(true)
}

/// Greedy grapheme-aware wrap at `max_width` pixels. Newlines split
/// paragraphs; every returned line's rendered width is <= `max_width` (unless
/// a single cluster is wider, which cannot happen with the bundled metrics).
/// An empty input yields one empty line.
pub fn wrap_text(text: &str, max_width: u32) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut width: u32 = 0;

    for paragraph in text.split('\n') {
        if !current.is_empty() {
            lines.push(std::mem::take(&mut current));
            width = 0;
        }
        if paragraph.is_empty() {
            lines.push(String::new());
            continue;
        }
        for cl in clusters(paragraph) {
            let w = cluster_advance(cl);
            if width > 0 && width.saturating_add(w) > max_width {
                lines.push(std::mem::take(&mut current));
                width = 0;
            }
            current.push_str(cl);
            width = width.saturating_add(w);
        }
        if !current.is_empty() {
            lines.push(std::mem::take(&mut current));
            width = 0;
        }
    }

    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Rendered width of a single line (sum of cluster advances).
pub fn line_width(line: &str) -> u32 {
    clusters(line).into_iter().map(cluster_advance).sum()
}

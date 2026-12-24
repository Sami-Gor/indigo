//! M1 renderer tests: reserved band invariant, determinism, empty transcript,
//! 10k-character wrapping and mixed-script crash-freedom (Gate 3C hooks).

use indigo_ui::render::{
    frame_hash, render, Frame, BAND_ROWS, HEIGHT, INPUT_Y0, INPUT_Y1, KEYBOARD_Y0, MARGIN,
    STATUS_Y0, STATUS_Y1, TEXT_WIDTH, TRANSCRIPT_Y0, TRANSCRIPT_Y1, WIDTH,
};
use indigo_ui::text::{line_width, wrap_text};
use indigo_ui::theme::Theme;
use indigo_ui::view::{LineKind, Status, ViewModel};

fn seeded_view_model(seed: u64) -> ViewModel {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let statuses = [Status::Offline, Status::Connecting, Status::Online, Status::Error];
    let status = statuses[(next() % statuses.len() as u64) as usize];
    let mut vm = ViewModel::new(status);
    let line_count = (next() % 12) as usize;
    for i in 0..line_count {
        let len = (next() % 120) as usize;
        let kinds = [LineKind::Incoming, LineKind::Outgoing, LineKind::System];
        let kind = kinds[(next() % 3) as usize];
        let alphabet = b"ABCxyz 0123.,!_-";
        let extras = ['\u{0645}', '\u{4f60}', '\u{1F600}', '\u{0301}', '\u{200D}'];
        let text: String = (0..len)
            .map(|j| {
                if (next() % 17) == 0 {
                    extras[((next() + j as u64) % 5) as usize]
                } else {
                    alphabet[(next() as usize) % alphabet.len()] as char
                }
            })
            .collect();
        vm.push_line(text, kind);
        if i % 4 == 0 {
            vm.push_line(String::new(), LineKind::System);
        }
    }
    let draft_len = (next() % 80) as usize;
    vm.draft = (0..draft_len)
        .map(|_| match next() % 6 {
            0 => ' ',
            1 => '\u{645}',
            2 => '\u{4f60}',
            3 => '\u{1F600}',
            4 => '\u{200D}',
            _ => (b'A' + (next() % 26) as u8) as char,
        })
        .collect();
    vm.cursor = if next() % 3 == 0 { 0 } else { vm.draft.chars().count() };
    vm.banner = if next() % 2 == 0 { Some(format!("banner {}", next() % 100)) } else { None };
    vm
}

fn assert_band_zero(frame: &Frame, what: &str) {
    let band_end = (BAND_ROWS as usize) * (WIDTH as usize);
    if !frame.pixels[..band_end].iter().all(|&p| p == 0) {
        panic!("{what}: reserved top band (y < {BAND_ROWS}) was written");
    }
    // Also check via the indexed accessor over every reserved row.
    for y in 0..BAND_ROWS {
        for x in 0..WIDTH {
            assert_eq!(frame.pixel(x, y), 0, "{what}: pixel ({x},{y}) in reserved band");
        }
    }
    assert!(frame.band_is_zero(), "{what}: band_is_zero");
}

#[test]
fn test_top_band_never_written() {
    let theme = Theme::dark();
    for seed in 1..=20u64 {
        let vm = seeded_view_model(seed);
        let frame = render(&vm, &theme);
        assert_band_zero(&frame, &format!("seed {seed}"));

        // The first drawable row is exactly row 32 (status bar background).
        let first = frame.pixel(WIDTH - 1, BAND_ROWS);
        assert_ne!(first, 0, "seed {seed}: row 32 should be drawn by the status bar");
        assert_eq!(first, theme.surface, "seed {seed}: row 32 status surface");
    }
}

#[test]
fn test_frame_is_deterministic() {
    let theme = Theme::dark();
    let vm = seeded_view_model(42);
    let a = render(&vm, &theme);
    let b = render(&vm, &theme);
    assert_eq!(frame_hash(&a), frame_hash(&b), "same view model must hash identically");
    assert_eq!(a, b, "same view model must produce identical pixels");

    let mut other = vm.clone();
    other.draft.push('Z');
    other.cursor = other.draft.chars().count();
    let c = render(&other, &theme);
    assert_ne!(frame_hash(&a), frame_hash(&c), "a changed view model must change the frame");
}

#[test]
fn test_empty_transcript_renders() {
    let theme = Theme::dark();
    let vm = ViewModel::new(Status::Offline);
    let frame = render(&vm, &theme);
    assert_band_zero(&frame, "empty transcript");
    assert_eq!(frame.width, WIDTH);
    assert_eq!(frame.height, HEIGHT);

    // Status bar text is drawn inside y 32..120; the bar background is surface.
    assert_eq!(frame.pixel(WIDTH - 1, STATUS_Y0), theme.surface);
    assert_eq!(frame.pixel(WIDTH - 1, STATUS_Y1 - 1), theme.surface);
    let status_has_text = (STATUS_Y0..STATUS_Y1)
        .any(|y| (MARGIN..WIDTH - MARGIN).any(|x| frame.pixel(x, y) == theme.text));
    assert!(status_has_text, "status text should be visible in the status bar");

    // Empty input area: input background + SEND button + caret at the left margin.
    let input_bg_visible = (INPUT_Y0..INPUT_Y1)
        .any(|y| (MARGIN..WIDTH - MARGIN).any(|x| frame.pixel(x, y) == theme.input_bg));
    assert!(input_bg_visible, "empty input area should be visible");
    let send = indigo_ui::render::send_button_rect();
    assert_eq!(frame.pixel(send.x + 4, send.y + 4), theme.accent);
    let caret = indigo_ui::render::caret_rect(&vm);
    assert!(caret.y >= INPUT_Y0 && caret.y < KEYBOARD_Y0);
    assert_eq!(frame.pixel(caret.x, caret.y), theme.cursor, "caret should be drawn");

    // Bundled glyphs are MSB-first: 'L' has its vertical stroke on the left
    // (bit 4 -> column 0), never a mirrored glyph.
    let mut probe = Frame::new();
    let end = indigo_ui::render::draw_text(&mut probe, 100, 200, "L", theme.text, 500);
    assert_eq!(probe.pixel(100, 200), theme.text, "'L' top-left column drawn");
    assert_eq!(probe.pixel(100 + 4 * 2, 200), 0, "'L' top-right column empty");
    assert_eq!(end, 100 + indigo_ui::font::ASCII_ADVANCE);
}

#[test]
fn test_10k_char_message_wraps() {
    let theme = Theme::dark();
    let long = "W".repeat(10_000);
    let mut vm = ViewModel::new(Status::Online);
    vm.push_line(long.clone(), LineKind::Incoming);

    // Wrapping at the content width: every line fits and no line is empty.
    let lines = wrap_text(&long, TEXT_WIDTH);
    assert!(lines.len() > 1, "10k chars must wrap");
    for line in &lines {
        assert!(!line.is_empty(), "wrapped line must not be empty");
        assert!(
            line_width(line) <= TEXT_WIDTH,
            "wrapped line width {} exceeds content width {TEXT_WIDTH}",
            line_width(line)
        );
    }
    assert!(lines.iter().map(|l| l.chars().count()).sum::<usize>() == 10_000);

    let frame = render(&vm, &theme);
    assert_band_zero(&frame, "10k char message");
    // Transcript glyphs never cross the side margins: the transcript area is
    // background outside [MARGIN, WIDTH - MARGIN).
    for y in TRANSCRIPT_Y0..TRANSCRIPT_Y1 {
        for x in 0..MARGIN {
            assert_eq!(frame.pixel(x, y), theme.background, "glyph left of margin at ({x},{y})");
        }
        for x in (WIDTH - MARGIN)..WIDTH {
            assert_eq!(frame.pixel(x, y), theme.background, "glyph right of margin at ({x},{y})");
        }
    }
    // The newest lines are pinned to the bottom of the transcript.
    let bottom_has_glyph = (TRANSCRIPT_Y1 - 20..TRANSCRIPT_Y1)
        .any(|y| (MARGIN..WIDTH - MARGIN).any(|x| frame.pixel(x, y) != theme.background));
    assert!(bottom_has_glyph, "newest wrapped line should be pinned to the transcript bottom");
}

#[test]
fn test_emoji_cjk_rtl_no_crash() {
    let theme = Theme::dark();
    let mut vm = ViewModel::new(Status::Online);
    vm.push_line("مرحبا بالعالم — RTL Arabic", LineKind::Incoming);
    vm.push_line("你好世界，这是一个测试。", LineKind::Incoming);
    vm.push_line("😀 👨‍👩‍👧‍👦 👍🏽 🇬🇧 e\u{0301} \u{200D} \u{202E}rtl\u{202C}", LineKind::Outgoing);
    vm.push_line("", LineKind::System);
    vm.draft = "مرحبا 你好 😀👍🏽".to_string();
    vm.cursor = vm.draft.chars().count();
    vm.banner = Some("mixed scripts".to_string());

    let frame = render(&vm, &theme);
    assert_band_zero(&frame, "emoji/cjk/rtl");

    // Cursor is placed inside the input area and above the keyboard.
    let caret = indigo_ui::render::caret_rect(&vm);
    assert!(caret.x >= MARGIN && caret.x < WIDTH - MARGIN, "caret x in content area");
    assert!(caret.y >= INPUT_Y0 && caret.y + 14 <= KEYBOARD_Y0, "caret above keyboard");
    assert_eq!(frame.pixel(caret.x, caret.y), theme.cursor, "caret drawn at computed position");

    // Deterministic still.
    let again = render(&vm, &theme);
    assert_eq!(frame_hash(&frame), frame_hash(&again));
}

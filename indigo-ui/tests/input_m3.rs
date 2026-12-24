//! M3 input tests: rapid double-tap sends once, band touches are ignored,
//! keyboard occlusion keeps the caret above y 1420, and lock/resume preserves
//! the draft (Gate 3C hooks).

use indigo_ui::input::{
    fixture_view_model, UiEvent, UiState, FOCUS_GAINED, FOCUS_LOST, LIFECYCLE_QUIT,
};
use indigo_ui::render::{
    caret_rect, frame_hash, key_rect, layout_input, render, send_button_rect, GLYPH_H_PX,
    INPUT_Y0, INPUT_Y1, KEYBOARD_Y0, TEXT_WIDTH,
};
use indigo_ui::theme::Theme;
use indigo_ui::view::{LineKind, Status, ViewModel};

fn vm_with_draft(draft: &str) -> ViewModel {
    let mut vm = ViewModel::new(Status::Online);
    vm.push_line("system ready", LineKind::System);
    vm.draft = draft.to_string();
    vm.cursor = draft.chars().count();
    vm
}

#[test]
fn test_double_tap_sends_once() {
    let mut state = UiState::new(vm_with_draft("hello"));
    let send = send_button_rect();
    let (cx, cy) = send.center();

    let first = state.handle_touch_down(cx, cy, 1_000_000);
    assert_eq!(first, vec![UiEvent::Send("hello".to_string())], "first tap sends");
    assert_eq!(state.sent_count, 1);

    // Second tap 20 ms later on the same point is coalesced (40 ms debounce /
    // 8 px ghost radius): no second send event.
    let second = state.handle_touch_down(cx, cy, 1_020_000);
    assert!(second.is_empty(), "double tap must not send twice");
    assert_eq!(state.sent_count, 1, "exactly one send event");
    assert_eq!(
        state.vm.transcript.iter().filter(|l| l.kind == LineKind::Outgoing).count(),
        1,
        "exactly one outgoing line"
    );
    assert!(state.vm.draft.is_empty(), "draft moved to transcript");

    // A later tap (after the debounce window) is a fresh tap, not a ghost.
    state.vm.draft = "again".to_string();
    state.vm.cursor = 5;
    let third = state.handle_touch_down(cx, cy, 1_100_000);
    assert_eq!(third, vec![UiEvent::Send("again".to_string())]);
    assert_eq!(state.sent_count, 2);
}

#[test]
fn test_band_touch_ignored() {
    let mut state = UiState::new(vm_with_draft("keep me"));
    let before_draft = state.vm.draft.clone();
    let before_cursor = state.vm.cursor;
    let before_lines = state.vm.transcript.len();
    let before_hash = frame_hash(&render(&state.vm, &Theme::dark()));

    // Touches anywhere in the reserved 0..32 Violet System band do nothing.
    for x in [0, 1, 100, 359, 719, 1000] {
        for y in [-1, 0, 10, 31] {
            let events = state.handle_touch_down(x, y, 2_000_000);
            assert!(events.is_empty(), "band touch ({x},{y}) must be inert");
        }
    }
    assert_eq!(state.vm.draft, before_draft);
    assert_eq!(state.vm.cursor, before_cursor);
    assert_eq!(state.vm.transcript.len(), before_lines);
    assert_eq!(state.sent_count, 0);
    assert!(!state.focused);
    assert_eq!(frame_hash(&render(&state.vm, &Theme::dark())), before_hash);

    // A touch just below the band (status bar) is handled as the status tap hook.
    let events = state.handle_touch_down(360, 60, 2_100_000);
    assert_eq!(events, vec![UiEvent::StatusTap]);
}

#[test]
fn test_keyboard_occlusion() {
    let theme = Theme::dark();
    let long_draft = "D".repeat(120);
    let mut state = UiState::new(vm_with_draft(&long_draft));
    state.vm.cursor = 0;

    // Focus the input area (above the keypad, below the transcript).
    let tap_y = (INPUT_Y0 + INPUT_Y1) / 2;
    let events = state.handle_touch_down(100, tap_y as i32, 3_000_000);
    assert_eq!(events, vec![UiEvent::Focus(true)]);
    assert!(state.focused);
    assert_eq!(state.vm.cursor, 120, "focus puts the cursor at the end of the draft");

    let layout = layout_input(&state.vm, TEXT_WIDTH);
    assert!(layout.lines.len() > 2, "long draft needs more than the two visible lines");
    assert!(layout.visible.len() <= 2, "visible window is at most two lines");
    assert!(
        layout.caret_line >= layout.visible_start
            && layout.caret_line < layout.visible_start + layout.visible.len(),
        "caret line must be inside the visible window"
    );

    let caret = caret_rect(&state.vm);
    assert!(
        caret.y < KEYBOARD_Y0,
        "caret top {} must stay above the keyboard top {KEYBOARD_Y0}",
        caret.y
    );
    assert!(
        caret.y + GLYPH_H_PX <= KEYBOARD_Y0,
        "caret bottom {} must stay above the keyboard top {KEYBOARD_Y0}",
        caret.y + GLYPH_H_PX
    );
    assert!(caret.y >= INPUT_Y0, "caret stays inside the input area");

    // Typing on the keypad keeps the caret above the keyboard as the draft grows.
    let key = key_rect(0, 0); // key 'A'
    let (kx, ky) = key.center();
    let mut t = 3_100_000u64;
    for _ in 0..4 {
        let ev = state.handle_touch_down(kx, ky, t);
        assert_eq!(ev, vec![UiEvent::Edit]);
        t += 100_000;
    }
    assert_eq!(state.vm.draft.chars().count(), 124);
    let caret_after = caret_rect(&state.vm);
    assert!(caret_after.y + GLYPH_H_PX <= KEYBOARD_Y0);
    let frame = render(&state.vm, &theme);
    assert!(frame.band_is_zero());
    assert_eq!(frame.pixel(caret_after.x, caret_after.y), theme.cursor);
}

#[test]
fn test_lock_resume_state() {
    let theme = Theme::dark();
    let mut state = UiState::new(vm_with_draft("half typed message"));
    // Type one more character through the keypad and focus the input.
    let (kx, ky) = key_rect(0, 0).center();
    let ev = state.handle_touch_down(kx, ky, 4_000_000);
    assert_eq!(ev, vec![UiEvent::Edit]);
    let draft_before = state.vm.draft.clone();
    let cursor_before = state.vm.cursor;
    let transcript_before = state.vm.transcript.clone();
    let hash_before = frame_hash(&render(&state.vm, &theme));

    // Screen lock: FOCUS_LOST preserves the draft and cursor intact.
    assert!(state.on_lifecycle(FOCUS_LOST));
    assert!(!state.focused);
    assert_eq!(state.vm.draft, draft_before, "draft preserved across lock");
    assert_eq!(state.vm.cursor, cursor_before, "cursor preserved across lock");
    assert_eq!(state.vm.transcript, transcript_before);
    assert_eq!(frame_hash(&render(&state.vm, &theme)), hash_before, "no corruption at lock");

    // Unlock/resume: state is identical and the UI still works (send once).
    assert!(state.on_lifecycle(FOCUS_GAINED));
    assert_eq!(state.vm.draft, draft_before, "draft intact after unlock");
    assert_eq!(state.vm.cursor, cursor_before);
    assert_eq!(frame_hash(&render(&state.vm, &theme)), hash_before, "no corruption after unlock");

    let (sx, sy) = send_button_rect().center();
    let sent = state.handle_touch_down(sx, sy, 4_500_000);
    assert_eq!(sent, vec![UiEvent::Send(draft_before)]);
    assert!(state.vm.draft.is_empty());
    assert!(!state.on_lifecycle(LIFECYCLE_QUIT));
}

#[test]
fn test_fixtures_render_and_cycle() {
    // Every deterministic 3C fixture renders deterministically and clean.
    let theme = Theme::dark();
    for i in 0..indigo_ui::input::FIXTURE_COUNT {
        let vm = fixture_view_model(i);
        let a = render(&vm, &theme);
        let b = render(&vm, &theme);
        assert!(a.band_is_zero(), "fixture {i} band");
        assert_eq!(frame_hash(&a), frame_hash(&b), "fixture {i} deterministic");
        assert!(!vm.transcript.is_empty());
    }
    let mut state = UiState::new(fixture_view_model(0));
    let ev = state.handle_touch_down(360, 70, 5_000_000);
    assert_eq!(ev, vec![UiEvent::StatusTap]);
}

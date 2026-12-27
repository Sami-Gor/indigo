//! Input handling, hit-testing and Gate 3C test hooks for the minimal UI.
//!
//! - Touches with `y < 32` (the Violet System band) are rejected before any
//!   hit-test: the band stays inert (holding it returns Home in Display).
//! - Debounce: a tap within 40 ms of the previous tap and within 8 px of it is
//!   coalesced (ghost-tap suppression), so a rapid double-tap sends once.
//! - Keyboard: the on-screen keypad occupies y 1420..1600; the input layout
//!   keeps the caret above y 1420 even for long drafts.
//! - Lock/resume (lifecycle focus loss/gain): the draft and cursor are
//!   preserved; no state is corrupted.

use crate::render::{
    self, key_at, send_button_rect, Key, BAND_ROWS, INPUT_Y0, INPUT_Y1, STATUS_Y0, STATUS_Y1,
};
use crate::view::{Line, LineKind, Status, ViewModel};

pub const TOUCH_DOWN: u16 = 1;
pub const TOUCH_MOVE: u16 = 2;
pub const TOUCH_UP: u16 = 3;
pub const KEY_DOWN: u16 = 4;
pub const KEY_UP: u16 = 5;
pub const LIFECYCLE: u16 = 7;
pub const TEXT: u16 = 8;

pub const FOCUS_GAINED: i32 = 1;
pub const FOCUS_LOST: i32 = 2;
pub const LIFECYCLE_QUIT: i32 = 3;

/// Coalesce taps closer together than 40 ms.
pub const TAP_DEBOUNCE_US: u64 = 40_000;
/// Ignore touches within 8 px of the previous tap (ghost-tap suppression).
pub const GHOST_RADIUS_PX: i32 = 8;

/// Typed effects produced by input, for the app loop / core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiEvent {
    /// SEND confirmed: the draft text was moved to an outgoing line.
    Send(String),
    /// Input area focus changed.
    Focus(bool),
    /// A keypad key / text edit changed the draft.
    Edit,
    /// Status-bar tap: test hook to cycle the 3C fixture view model.
    StatusTap,
}

/// Small UI state machine: owns the view model plus transient input state.
#[derive(Debug, Clone)]
pub struct UiState {
    pub vm: ViewModel,
    pub focused: bool,
    pub last_tap_us: Option<u64>,
    pub last_tap_pos: Option<(i32, i32)>,
    pub sent_count: u32,
}

impl UiState {
    pub fn new(vm: ViewModel) -> Self {
        UiState {
            vm,
            focused: false,
            last_tap_us: None,
            last_tap_pos: None,
            sent_count: 0,
        }
    }

    /// Process a touch-down at screen coordinates `(x, y)` at monotonic time
    /// `t_us`. Returns the typed effects caused by this touch.
    pub fn handle_touch_down(&mut self, x: i32, y: i32, t_us: u64) -> Vec<UiEvent> {
        // 1) The top 32-row Violet System band is inert for the app.
        if y < BAND_ROWS as i32 {
            return Vec::new();
        }
        // 2) Debounce / ghost-tap suppression.
        if let (Some(prev_t), Some((px, py))) = (self.last_tap_us, self.last_tap_pos) {
            let dt = t_us.saturating_sub(prev_t);
            if dt < TAP_DEBOUNCE_US
                && x.abs_diff(px) <= GHOST_RADIUS_PX as u32
                && y.abs_diff(py) <= GHOST_RADIUS_PX as u32
            {
                return Vec::new();
            }
        }
        self.last_tap_us = Some(t_us);
        self.last_tap_pos = Some((x, y));
        if x < 0 {
            return Vec::new();
        }

        // 3) Status bar: test hook (cycles the 3C fixture view model).
        if y >= STATUS_Y0 as i32 && y < STATUS_Y1 as i32 {
            return vec![UiEvent::StatusTap];
        }
        // 4) SEND button.
        if send_button_rect().contains(x, y) {
            return match self.send() {
                Some(text) => vec![UiEvent::Send(text)],
                None => Vec::new(),
            };
        }
        // 5) Keypad.
        if y >= render::KEYBOARD_Y0 as i32 {
            if let Some(key) = key_at(x as u32, y as u32) {
                match key {
                    Key::Char(c) => self.insert(c),
                    Key::Space => self.insert(' '),
                    Key::Backspace => self.backspace(),
                }
                return vec![UiEvent::Edit];
            }
            return Vec::new();
        }
        // 6) Input area: focus and place the cursor at the end of the draft.
        if y >= INPUT_Y0 as i32 && y < INPUT_Y1 as i32 {
            self.focused = true;
            self.vm.cursor = self.vm.draft.chars().count();
            return vec![UiEvent::Focus(true)];
        }
        Vec::new()
    }

    /// Insert a character at the cursor (cursor is a char index).
    pub fn insert(&mut self, ch: char) {
        let cursor = self.vm.clamped_cursor();
        let byte = self
            .vm
            .draft
            .char_indices()
            .nth(cursor)
            .map(|(i, _)| i)
            .unwrap_or(self.vm.draft.len());
        self.vm.draft.insert(byte, ch);
        self.vm.cursor = cursor + 1;
    }

    /// Delete the character before the cursor.
    pub fn backspace(&mut self) {
        let cursor = self.vm.clamped_cursor();
        if cursor == 0 {
            return;
        }
        let byte = self
            .vm
            .draft
            .char_indices()
            .nth(cursor - 1)
            .map(|(i, _)| i)
            .unwrap_or(0);
        self.vm.draft.remove(byte);
        self.vm.cursor = cursor - 1;
    }

    /// Move the draft to the transcript as an outgoing line. Empty drafts do
    /// not send (no event, no state change). This is an optimistic UI update:
    /// a successful core result confirms it via [`confirm_send`](Self::confirm_send),
    /// while a failure rolls it back via [`fail_send`](Self::fail_send).
    pub fn send(&mut self) -> Option<String> {
        if self.vm.draft.is_empty() {
            return None;
        }
        let text = std::mem::take(&mut self.vm.draft);
        self.vm.cursor = 0;
        self.vm
            .transcript
            .push(Line::new(text.clone(), LineKind::Outgoing));
        self.sent_count += 1;
        Some(text)
    }

    /// Confirm that the optimistic send succeeded. Success is only reported
    /// after the core accepts/sends the message.
    pub fn confirm_send(&mut self) {
        self.vm.status = Status::Online;
        self.vm.banner = None;
    }

    /// Roll back the most recent optimistic send after the core reports a
    /// failure. Removes the outgoing transcript line, restores the draft when
    /// empty, decrements `sent_count`, and surfaces the static error code in
    /// the status/banner instead of reporting success.
    pub fn fail_send(&mut self, code: &'static str) {
        let code = if !code.is_empty()
            && code.len() <= 48
            && code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            code
        } else {
            "E_SEND"
        };
        if let Some(pos) = self
            .vm
            .transcript
            .iter()
            .rposition(|line| line.kind == LineKind::Outgoing)
        {
            let text = self.vm.transcript.remove(pos).text;
            if self.vm.draft.is_empty() {
                self.vm.draft = text;
                self.vm.cursor = self.vm.draft.chars().count();
            }
            self.sent_count = self.sent_count.saturating_sub(1);
        }
        self.vm.status = Status::Error;
        self.vm.banner = Some(format!("Send failed: {code}"));
    }

    /// Screen lock / focus loss: the draft and cursor stay in memory intact.
    pub fn lock(&mut self) {
        self.focused = false;
    }

    /// Screen unlock / focus gain: resume with the preserved state.
    pub fn unlock(&mut self) {}

    /// Apply a VioletOS lifecycle value (focus lost/gained; quit is handled by
    /// the app loop).
    pub fn on_lifecycle(&mut self, value: i32) -> bool {
        match value {
            FOCUS_LOST => {
                self.lock();
                true
            }
            FOCUS_GAINED => {
                self.unlock();
                true
            }
            LIFECYCLE_QUIT => false,
            _ => false,
        }
    }
}

/// Number of deterministic 3C fixture view models.
pub const FIXTURE_COUNT: usize = 3;

/// Deterministic fixture view models for the Gate 3C test hooks:
/// 0 = normal, 1 = extreme strings (10k chars + long wrapped draft),
/// 2 = mixed scripts (Arabic/CJK/emoji/ZWJ/skin tones).
pub fn fixture_view_model(index: usize) -> ViewModel {
    match index % FIXTURE_COUNT {
        0 => ViewModel {
            status: Status::Online,
            transcript: vec![
                Line::new("Indigo minimal view - Gate 3C", LineKind::System),
                Line::new("Hello from Indigo core.", LineKind::Incoming),
                Line::new("Ready.", LineKind::Outgoing),
                Line::new("CJK RTL emoji: 你好 مرحبا 😀", LineKind::System),
            ],
            draft: String::new(),
            cursor: 0,
            banner: Some("3C layout/input".to_string()),
        },
        1 => {
            let long = "A".repeat(10_000);
            let draft = "D".repeat(120);
            let cursor = draft.chars().count();
            ViewModel {
                status: Status::Online,
                transcript: vec![
                    Line::new(long, LineKind::Incoming),
                    Line::new("Mixed: مرحبا 你好 😀👨‍👩‍👧‍👦", LineKind::System),
                ],
                draft,
                cursor,
                banner: Some("3C-04 10k + 3C-05 wrap".to_string()),
            }
        }
        _ => ViewModel {
            status: Status::Online,
            transcript: vec![
                Line::new("مرحبا بالعالم", LineKind::Incoming),
                Line::new("你好世界，这是一个测试。", LineKind::Incoming),
                Line::new("😀 👨‍👩‍👧‍👦 👍🏽 🇬🇧 e\u{0301}", LineKind::Outgoing),
                Line::new("System notice: mixed scripts", LineKind::System),
            ],
            draft: "مرحبا 你好 😀👍🏽".to_string(),
            cursor: "مرحبا 你好 😀👍🏽".chars().count(),
            banner: Some("3C-04 emoji/CJK/RTL".to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_last_tap(px: i32, py: i32, t_us: u64) -> UiState {
        let mut state = UiState::new(fixture_view_model(0));
        state.last_tap_us = Some(t_us);
        state.last_tap_pos = Some((px, py));
        state
    }

    #[test]
    fn touch_debounce_extreme_coordinates_do_not_overflow() {
        let mut state = state_with_last_tap(i32::MIN, i32::MIN, 0);
        let _ = state.handle_touch_down(i32::MAX, i32::MAX, 1);
        assert_eq!(
            state.last_tap_us,
            Some(1),
            "far extreme tap is not debounced"
        );

        let mut state = state_with_last_tap(100, i32::MIN, 0);
        let _ = state.handle_touch_down(100, i32::MAX, 1);
        assert_eq!(
            state.last_tap_us,
            Some(1),
            "y-axis extreme tap is not debounced"
        );

        let mut state = state_with_last_tap(i32::MIN, 100, 0);
        let _ = state.handle_touch_down(i32::MAX, 100, 1);
        assert_eq!(
            state.last_tap_us,
            Some(1),
            "x-axis extreme tap is not debounced"
        );
    }

    #[test]
    fn touch_debounce_nearby_tap_still_coalesces() {
        let mut state = state_with_last_tap(100, 200, 1_000);
        assert!(state.handle_touch_down(108, 192, 1_001).is_empty());
        assert_eq!(
            state.last_tap_us,
            Some(1_000),
            "within radius/time is coalesced"
        );
        let _ = state.handle_touch_down(109, 200, 1_001);
        assert_eq!(
            state.last_tap_us,
            Some(1_001),
            "outside ghost radius is a new tap"
        );
    }

    #[test]
    fn failed_send_rolls_back_optimistic_line_and_surfaces_error_code() {
        let mut state = UiState::new(ViewModel::new(Status::Online));
        state.vm.draft = "hello".to_string();
        state.vm.cursor = 5;
        let text = state.send().unwrap();
        assert_eq!(text, "hello");
        assert_eq!(state.sent_count, 1);
        assert_eq!(
            state
                .vm
                .transcript
                .iter()
                .filter(|l| l.kind == LineKind::Outgoing)
                .count(),
            1
        );
        state.fail_send("E_SEND_ENCRYPT");
        assert_eq!(state.sent_count, 0, "failed send is not counted as sent");
        assert_eq!(
            state
                .vm
                .transcript
                .iter()
                .filter(|l| l.kind == LineKind::Outgoing)
                .count(),
            0,
            "failed outgoing line is removed"
        );
        assert_eq!(state.vm.draft, "hello");
        assert_eq!(state.vm.cursor, 5);
        assert_eq!(state.vm.status, Status::Error);
        assert!(state
            .vm
            .banner
            .as_deref()
            .unwrap_or("")
            .contains("E_SEND_ENCRYPT"));
    }

    #[test]
    fn confirmed_successful_send_keeps_outgoing_line_and_clears_banner() {
        let mut state = UiState::new(ViewModel::new(Status::Online));
        state.vm.draft = "sent".to_string();
        state.vm.cursor = 4;
        assert_eq!(state.send().as_deref(), Some("sent"));
        state.confirm_send();
        assert_eq!(state.sent_count, 1);
        assert_eq!(
            state
                .vm
                .transcript
                .iter()
                .filter(|l| l.kind == LineKind::Outgoing)
                .count(),
            1
        );
        assert_eq!(state.vm.status, Status::Online);
        assert_eq!(state.vm.banner, None);
        assert!(state.vm.draft.is_empty());
    }
}

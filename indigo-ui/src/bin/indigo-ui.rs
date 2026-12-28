//! Minimal framebuffer UI app for VioletOS AArch64.
//!
//! Maps `/dev/violet/screen` and `/dev/violet/events`, renders the deterministic
//! minimal view below the 32-row Violet System band, and drives the Gate 3C
//! layout/input hooks. It never opens a socket, holds keys or reads
//! `/data/indigo-core`: all display data comes from the sanitized view model.
//! This binary's emulator harness uses deterministic fixtures; the matching
//! live IPC client/renderer path is implemented in `indigo_ui::ipc` over the
//! unchanged protocol v3 framing (host-tested; separate-app emulator run and
//! hardware validation pending).
//!
//! Test hooks:
//! - tap the status bar (`y 32..120`): cycle the deterministic 3C fixtures
//!   (normal -> 10k/overflow draft -> mixed Arabic/CJK/emoji/ZWJ);
//! - tap the keypad (`y 1420..1600`): insert keys / backspace;
//! - tap SEND (`600,1320,96,72`): send once (debounced);
//! - screen lock/unlock (`FOCUS_LOST`/`FOCUS_GAINED`): draft preserved;
//! - `--print-fixture-hashes`: print deterministic frame hashes and exit
//!   (host-runnable; used to cross-check the emulator frame hashes).

use std::io::ErrorKind;

use indigo_ui::fb::{self, RawEvent, Screen};
use indigo_ui::input::{
    fixture_view_model, UiEvent, UiState, FIXTURE_COUNT, FOCUS_GAINED, FOCUS_LOST, GHOST_RADIUS_PX,
    KEY_DOWN, LIFECYCLE, LIFECYCLE_QUIT, TAP_DEBOUNCE_US, TEXT, TOUCH_DOWN,
};
use indigo_ui::render::{self, caret_rect, frame_hash, render, BAND_ROWS, HEIGHT, WIDTH};
use indigo_ui::theme::Theme;

/// Idle wait budget: 33 ms -> the loop wakes at least ~30 times a second
/// without spinning (every event is handled immediately; wait is blocking).
const POLL_TIMEOUT_MS: i32 = 33;

fn print_fixture_hashes() {
    let theme = Theme::dark();
    println!("indigo-ui: print-fixture-hashes");
    for i in 0..FIXTURE_COUNT {
        let frame = render(&fixture_view_model(i), &theme);
        println!(
            "indigo-ui: fixture={i} frame_hash={:016x} band_zero={}",
            frame_hash(&frame),
            frame.band_is_zero()
        );
    }
}

fn log_frame(state: &UiState, fixture: usize, hash: u64, frame: &render::Frame) {
    let caret = caret_rect(&state.vm);
    println!(
        "indigo-ui: frame fixture={fixture} frame_hash={hash:016x} band_zero={} draft_len={} cursor={} caret_x={} caret_y={} sent={}",
        frame.band_is_zero(),
        state.vm.draft.chars().count(),
        state.vm.clamped_cursor(),
        caret.x,
        caret.y,
        state.sent_count,
    );
}

fn draw_and_present(
    screen: &mut Screen,
    state: &UiState,
    fixture: usize,
    theme: &Theme,
) -> Option<u64> {
    let frame = render(&state.vm, theme);
    let hash = frame_hash(&frame);
    if let Err(e) = screen.present(&frame) {
        println!("indigo-ui: present_failed err={e}");
        return None;
    }
    log_frame(state, fixture, hash, &frame);
    Some(hash)
}

fn is_debounced(state: &UiState, x: i32, y: i32, t_us: u64) -> bool {
    if let (Some(prev_t), Some((px, py))) = (state.last_tap_us, state.last_tap_pos) {
        let dt = t_us.saturating_sub(prev_t);
        dt < TAP_DEBOUNCE_US
            && x.abs_diff(px) <= GHOST_RADIUS_PX as u32
            && y.abs_diff(py) <= GHOST_RADIUS_PX as u32
    } else {
        false
    }
}

/// Apply one raw VioletOS event. Returns true when the loop should exit.
fn handle_event(state: &mut UiState, fixture: &mut usize, ev: RawEvent, dirty: &mut bool) -> bool {
    match ev.kind {
        TOUCH_DOWN => {
            println!("indigo-ui: touch x={} y={} t_us={}", ev.x, ev.y, ev.t_us);
            if ev.y < BAND_ROWS as i32 {
                // Display filters the band before events reach the app; if this
                // ever arrives anyway it is rejected by UiState and never acts.
                println!(
                    "indigo-ui: band_touch_ignored x={} y={} t_us={}",
                    ev.x, ev.y, ev.t_us
                );
            } else if is_debounced(state, ev.x, ev.y, ev.t_us) {
                let dt = state
                    .last_tap_us
                    .map(|t| ev.t_us.saturating_sub(t))
                    .unwrap_or_default();
                println!(
                    "indigo-ui: debounce_ignored x={} y={} dt_us={dt} t_us={}",
                    ev.x, ev.y, ev.t_us
                );
            }
            let events = state.handle_touch_down(ev.x, ev.y, ev.t_us);
            for out in events {
                match out {
                    UiEvent::Send(text) => {
                        println!(
                            "indigo-ui: send count={} text_len={} t_us={}",
                            state.sent_count,
                            text.chars().count(),
                            ev.t_us
                        );
                        *dirty = true;
                    }
                    UiEvent::Edit => {
                        println!(
                            "indigo-ui: edit draft_len={} cursor={} t_us={}",
                            state.vm.draft.chars().count(),
                            state.vm.clamped_cursor(),
                            ev.t_us
                        );
                        *dirty = true;
                    }
                    UiEvent::Focus(focused) => {
                        println!("indigo-ui: focus={focused} t_us={}", ev.t_us);
                        *dirty = true;
                    }
                    UiEvent::StatusTap => {
                        *fixture = (*fixture + 1) % FIXTURE_COUNT;
                        state.vm = fixture_view_model(*fixture);
                        state.focused = false;
                        println!("indigo-ui: fixture={} status_tap=true", *fixture);
                        *dirty = true;
                    }
                }
            }
        }
        LIFECYCLE => {
            let draft_len = state.vm.draft.chars().count();
            let cursor = state.vm.clamped_cursor();
            if ev.value == LIFECYCLE_QUIT {
                println!("indigo-ui: exit reason=quit");
                return true;
            }
            if state.on_lifecycle(ev.value) {
                if ev.value == FOCUS_LOST {
                    println!(
                        "indigo-ui: lifecycle=focus_lost t_us={} draft_len={draft_len} cursor={cursor} draft_intact={}",
                        ev.t_us,
                        state.vm.draft.chars().count() == draft_len
                    );
                } else if ev.value == FOCUS_GAINED {
                    println!(
                        "indigo-ui: lifecycle=focus_gained t_us={} draft_len={} cursor={} draft_intact={}",
                        ev.t_us,
                        state.vm.draft.chars().count(),
                        state.vm.clamped_cursor(),
                        state.vm.draft.chars().count() == draft_len
                    );
                    *dirty = true;
                }
            } else {
                println!("indigo-ui: lifecycle value={}", ev.value);
            }
        }
        TEXT => {
            if let Some(ch) = char::from_u32(ev.value as u32) {
                state.insert(ch);
                println!(
                    "indigo-ui: text draft_len={} cursor={}",
                    state.vm.draft.chars().count(),
                    state.vm.clamped_cursor()
                );
                *dirty = true;
            }
        }
        KEY_DOWN => {
            // Only text / touch matter for the 3C hooks; log keys for evidence.
            println!("indigo-ui: key code={} value={}", ev.code, ev.value);
        }
        _ => {}
    }
    false
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--print-fixture-hashes") {
        print_fixture_hashes();
        return;
    }

    let mut fixture: usize = 0;
    if let Some(pos) = args.iter().position(|a| a == "--fixture") {
        if let Some(value) = args.get(pos + 1).and_then(|v| v.parse::<usize>().ok()) {
            fixture = value % FIXTURE_COUNT;
        }
    }
    let theme = Theme::dark();
    let mut state = UiState::new(fixture_view_model(fixture));

    println!(
        "indigo-ui: start fixture={fixture} width={WIDTH} height={HEIGHT} band_rows={BAND_ROWS} poll_timeout_ms={POLL_TIMEOUT_MS} target_fps=30 busy_spin=false"
    );

    let mut screen = match Screen::open() {
        Ok(screen) => screen,
        Err(e) => {
            println!("indigo-ui: display_open_failed err={e}");
            std::process::exit(1);
        }
    };
    let mut events = match fb::open_events() {
        Ok(events) => events,
        Err(e) => {
            println!("indigo-ui: events_open_failed err={e}");
            std::process::exit(1);
        }
    };

    if draw_and_present(&mut screen, &state, fixture, &theme).is_none() {
        std::process::exit(1);
    }
    println!("indigo-ui: ready fixture={fixture}");

    loop {
        let readable = match fb::wait_readable(&events, POLL_TIMEOUT_MS) {
            Ok(readable) => readable,
            Err(e) => {
                println!("indigo-ui: exit reason=poll_error err={e}");
                break;
            }
        };
        let mut dirty = false;
        let mut quit = false;
        if readable {
            // Drain everything queued, then present at most one frame.
            loop {
                match fb::read_event(&mut events) {
                    Ok(ev) => {
                        if handle_event(&mut state, &mut fixture, ev, &mut dirty) {
                            quit = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        println!("indigo-ui: exit reason=eof");
                        quit = true;
                        break;
                    }
                    Err(e) => {
                        println!("indigo-ui: exit reason=read_error err={e}");
                        quit = true;
                        break;
                    }
                }
                match fb::wait_readable(&events, 0) {
                    Ok(true) => continue,
                    _ => break,
                }
            }
        }
        if quit {
            break;
        }
        if dirty && draw_and_present(&mut screen, &state, fixture, &theme).is_none() {
            break;
        }
    }
    println!("indigo-ui: exit reason=clean");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_tap(px: i32, py: i32, t_us: u64) -> UiState {
        let mut state = UiState::new(fixture_view_model(0));
        state.last_tap_us = Some(t_us);
        state.last_tap_pos = Some((px, py));
        state
    }

    #[test]
    fn is_debounced_extreme_coordinates_do_not_overflow() {
        let state = state_with_tap(i32::MIN, i32::MIN, 0);
        assert!(!is_debounced(&state, i32::MAX, i32::MAX, 1));
        assert!(!is_debounced(&state, i32::MAX, i32::MIN, 1));
        assert!(!is_debounced(&state, i32::MIN, i32::MAX, 1));
    }

    #[test]
    fn is_debounced_preserves_radius_and_time_window() {
        let state = state_with_tap(100, 200, 1_000);
        assert!(is_debounced(&state, 108, 208, 1_001));
        assert!(!is_debounced(&state, 109, 200, 1_001));
        assert!(!is_debounced(&state, 100, 200, 1_000 + TAP_DEBOUNCE_US));
    }
}

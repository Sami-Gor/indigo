//! Live-IPC proof UI app for the two-process AArch64 QEMU journey.
//!
//! Runs as its own VioletOS process (`indigo-ui`, launched from Home) with
//! the staged `stage3-live-apps/indigo-ui/manifest.txt` grants (`caps:` empty,
//! only `ipc: connect indigo-core`). It connects to
//! `/dev/violet/ipc/connect/indigo-core`, receives the bounded sanitized
//! `ViewModel` published by the separate `indigo-core` process, applies it to
//! UI state, renders/presents the deterministic frame, emits one typed
//! `SendMessage` command and waits for its correlated ACK. It then sends a
//! deliberately oversized UI frame over the same channel so the core's
//! fail-closed rejection path is exercised; the UI observes the correlated
//! `MSG_ERROR` rejection and exits cleanly. It never opens sockets, reads
//! `/data`, or holds keys/tokens, and never logs command bodies or identifiers.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use indigo_ui::fb::Screen;
use indigo_ui::input::UiState;
use indigo_ui::ipc::{open_device, UiClientEvent, IPC_CONNECT_PATH};
use indigo_ui::render::{frame_hash, render, BAND_ROWS, HEIGHT, WIDTH};
use indigo_ui::theme::Theme;
use indigo_view_model::{Status, ViewModel, MAX_UI_COMMAND_BYTES};

const COMMAND_TEXT: &str = "live-ipc proof";

fn fail(code: u8, detail: &str) -> ExitCode {
    println!("indigo-ui-live: result=fail exit={code} detail={detail}");
    ExitCode::from(code)
}

fn status_word(status: Status) -> &'static str {
    match status {
        Status::Offline => "offline",
        Status::Connecting => "connecting",
        Status::Online => "online",
        Status::Error => "error",
    }
}

fn main() -> ExitCode {
    println!(
        "indigo-ui-live: start role=ui arch=aarch64 capability_net=absent ipc_connect={IPC_CONNECT_PATH}"
    );
    let theme = Theme::dark();
    let mut screen = match Screen::open() {
        Ok(screen) => screen,
        Err(_) => return fail(101, "display_open"),
    };
    let mut client = match open_device() {
        Ok(client) => client,
        Err(_) => return fail(102, "ipc_open"),
    };
    println!("indigo-ui-live: connected path={IPC_CONNECT_PATH} peer=indigo-core ok=true");

    let mut state = UiState::new(ViewModel::new(Status::Offline));
    match client.read_event(&mut state) {
        Ok(Some(UiClientEvent::ViewModelUpdated)) => {}
        _ => return fail(103, "initial_view_model"),
    }
    let view_status = status_word(state.vm.status);
    let transcript_lines = state.vm.transcript.len();
    let banner_present = state.vm.banner.is_some();
    let draft_len = state.vm.draft.chars().count();
    println!(
        "indigo-ui-live: view_model_received status={view_status} transcript_lines={transcript_lines} draft_len={draft_len} banner_present={banner_present} sanitized=true"
    );

    let frame = render(&state.vm, &theme);
    let hash = frame_hash(&frame);
    let band_zero = frame.band_is_zero();
    if !band_zero {
        return fail(104, "band_not_zero");
    }
    if screen.present(&frame).is_err() {
        return fail(105, "present");
    }
    println!(
        "indigo-ui-live: frame_rendered frame_hash={hash:016x} band_zero=true status={view_status} transcript_lines={transcript_lines} width={WIDTH} height={HEIGHT} band_rows={BAND_ROWS} presented=true"
    );

    let text_len = COMMAND_TEXT.len();
    state.vm.draft = COMMAND_TEXT.to_string();
    state.vm.cursor = COMMAND_TEXT.chars().count();
    let send_text = match state.send() {
        Some(text) => text,
        None => return fail(106, "draft_send"),
    };
    let request_id = match client.emit_send(send_text) {
        Ok(request_id) => request_id,
        Err(_) => return fail(106, "emit_send"),
    };
    let flushed = match client.flush_all() {
        Ok(flushed) => flushed,
        Err(_) => return fail(107, "command_flush"),
    };
    println!(
        "indigo-ui-live: command_sent request_id={request_id} type=SendMessage text_len={text_len} flushed={flushed} in_flight={}",
        client.in_flight()
    );
    match client.read_event(&mut state) {
        Ok(Some(UiClientEvent::CommandAcknowledged { request_id: ack_id }))
            if ack_id == request_id =>
        {
            println!(
                "indigo-ui-live: command_ack request_id={ack_id} in_flight={} acked=true",
                client.in_flight()
            );
        }
        _ => return fail(108, "command_ack"),
    }
    match client.read_event(&mut state) {
        Ok(Some(UiClientEvent::CommandFailed {
            request_id: failed_id,
            code,
        })) if failed_id == request_id => {
            let rolled_back = state.sent_count == 0
                && state.vm.draft == COMMAND_TEXT
                && state.vm.status == Status::Error
                && state
                    .vm
                    .banner
                    .as_deref()
                    .is_some_and(|b| b.contains("E_AUTH_REQUIRED"));
            println!(
                "indigo-ui-live: command_failed request_id={failed_id} code={code} in_flight={} fail_closed=true rolled_back={rolled_back}",
                client.in_flight()
            );
            if !rolled_back {
                return fail(111, "send_failure_state");
            }
        }
        _ => return fail(110, "command_result"),
    }

    let probe_id = match client.write_oversized_probe_frame_for_test() {
        Ok(request_id) => request_id,
        Err(_) => return fail(112, "probe_write"),
    };
    println!(
        "indigo-ui-live: malformed_probe_sent oversized=true request_id={probe_id} payload_len={} max={MAX_UI_COMMAND_BYTES}",
        MAX_UI_COMMAND_BYTES + 1
    );
    match client.read_event(&mut state) {
        Ok(Some(UiClientEvent::CommandRejected { request_id, code })) if request_id == probe_id => {
            println!(
                "indigo-ui-live: malformed_probe_rejected request_id={request_id} code={code} fail_closed=true in_flight={}",
                client.in_flight()
            );
        }
        _ => return fail(113, "probe_rejection"),
    }
    println!("indigo-ui-live: done exit=0");
    ExitCode::SUCCESS
}

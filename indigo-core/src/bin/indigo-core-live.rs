//! Live-IPC proof core app for the two-process AArch64 QEMU journey.
//!
//! Runs as its own VioletOS process (`indigo-core`, launched from Home) with
//! the staged `stage3-live-apps/indigo-core/manifest.txt` grants: it accepts
//! the capability-scoped UI channel at `/dev/violet/ipc/listen/indigo-core`
//! and publishes one sanitized `ViewModel` snapshot built through the single
//! read-only `indigo_core::view::view_model` accessor. A separate `indigo-ui`
//! process connects, receives and renders the snapshot, emits one typed
//! `SendMessage` command (acknowledged over the unchanged protocol v3
//! framing), then sends a deliberately oversized UI frame. The core must
//! reject that frame fail-closed (no state change, stream closed) before
//! exiting cleanly. No message bodies, identifiers or keys are logged.
#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::process::ExitCode;

use indigo_core::machine::CoreMachine;
use indigo_core::protocol;
use indigo_core::ui_ipc::{UiIpcError, UiServer, UiServerEvent, IPC_LISTEN_PATH};
use indigo_core::view::view_model;
use indigo_view_model::{Status, UiCodecError, UiCommand};
use ruma::{OwnedDeviceId, UserId};
use rustix::net::{accept_with, SocketFlags};

const HOME_SYS_PATH: &str = "/dev/violet/sys";
const LIVE_USER_ID: &str = "@live-ui-proof:indigo.invalid";
const LIVE_DEVICE_ID: &str = "LIVEPROOF";

#[cfg(any(target_os = "linux", target_os = "android"))]
const ACCEPT_FLAGS: SocketFlags = SocketFlags::CLOEXEC;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ACCEPT_FLAGS: SocketFlags = SocketFlags::empty();

fn fail(code: u8, detail: &str) -> ExitCode {
    println!("indigo-core-live: result=fail exit={code} detail={detail}");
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

fn rejection_fields(err: &UiIpcError) -> (&'static str, bool, usize, usize) {
    match err {
        UiIpcError::Codec(UiCodecError::Oversized { len, max }) => {
            ("oversized_ui_payload", true, *len, *max)
        }
        UiIpcError::Codec(UiCodecError::Malformed(_)) => ("malformed_ui_payload", false, 0, 0),
        UiIpcError::Codec(UiCodecError::Invalid(_)) => ("invalid_ui_payload", false, 0, 0),
        UiIpcError::Protocol => ("protocol_frame", false, 0, 0),
        UiIpcError::UnexpectedMessage => ("unexpected_message", false, 0, 0),
        UiIpcError::UnknownKind(_) => ("unknown_ui_kind", false, 0, 0),
        UiIpcError::RequestIdMismatch => ("request_id_mismatch", false, 0, 0),
        UiIpcError::Replay => ("replay", false, 0, 0),
        UiIpcError::Backpressure => ("backpressure", false, 0, 0),
        UiIpcError::SequenceOverflow => ("sequence_overflow", false, 0, 0),
        UiIpcError::PeerRejected => ("peer_rejected", false, 0, 0),
        UiIpcError::Closed => ("closed", false, 0, 0),
    }
}

fn command_shape(command: &UiCommand) -> (&'static str, usize) {
    match command {
        UiCommand::SendMessage { text } => ("SendMessage", text.len()),
        UiCommand::VerifyDevice { user_id, device_id } => (
            "VerifyDevice",
            user_id.len().saturating_add(device_id.len()),
        ),
        UiCommand::Redact { event_id, reason } => (
            "Redact",
            event_id
                .len()
                .saturating_add(reason.as_deref().map_or(0, str::len)),
        ),
    }
}

fn request_home() -> bool {
    let Ok(mut sys) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(HOME_SYS_PATH)
    else {
        return false;
    };
    sys.write_all(b"home\n").is_ok()
}

fn main() -> ExitCode {
    println!("indigo-core-live: start role=core arch=aarch64 capability_net=absent protocol=3");

    let listener = match OpenOptions::new()
        .read(true)
        .write(true)
        .open(IPC_LISTEN_PATH)
    {
        Ok(file) => file,
        Err(_) => return fail(101, "listener_open"),
    };
    println!("indigo-core-live: listening path={IPC_LISTEN_PATH} service=indigo-core");

    // Build one sanitized snapshot through the single read-only accessor. The
    // in-memory OlmMachine gives deterministic identity-presence booleans; no
    // key bytes, identifiers or message bodies enter the ViewModel or logs.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return fail(102, "tokio_runtime"),
    };
    let user_id = match UserId::parse(LIVE_USER_ID) {
        Ok(user_id) => user_id,
        Err(_) => return fail(103, "user_id"),
    };
    let device_id: OwnedDeviceId = LIVE_DEVICE_ID.into();
    let machine = match runtime.block_on(CoreMachine::new_in_memory(&user_id, &device_id)) {
        Ok(machine) => machine,
        Err(_) => return fail(104, "in_memory_machine"),
    };
    let initial = view_model(Some(&machine), None, None);
    let initial_status = status_word(initial.status);
    let initial_lines = initial.transcript.len();
    if initial.validate_bounds().is_err() {
        return fail(105, "view_model_bounds");
    }

    // Return to Home so the harness can launch the separate indigo-ui process;
    // this process stays alive in the background blocked on accept.
    if request_home() {
        println!("indigo-core-live: home_requested=true");
    } else {
        println!("indigo-core-live: home_requested=false");
    }

    let accepted = match accept_with(&listener, ACCEPT_FLAGS) {
        Ok(fd) => File::from(fd),
        Err(_) => return fail(106, "accept"),
    };
    let reader = match accepted.try_clone() {
        Ok(reader) => reader,
        Err(_) => return fail(107, "stream_clone"),
    };
    let mut server = UiServer::new(reader, accepted);
    if server.accept_peer().is_err() {
        println!("indigo-core-live: peer_rejected fail_closed=true");
        return fail(108, "peer_identity");
    }
    println!("indigo-core-live: peer_accepted identity=indigo-ui ok=true");

    if server.publish(initial).is_err() {
        return fail(109, "view_model_publish");
    }
    let updates = match server.flush_all_updates() {
        Ok(updates) => updates,
        Err(_) => return fail(110, "view_model_flush"),
    };
    println!(
        "indigo-core-live: initial_view_model_published seq=1 updates={updates} status={initial_status} transcript_lines={initial_lines} sanitized=true"
    );

    let event = match server.poll_command() {
        Ok(event) => event,
        Err(_) => return fail(111, "command_read"),
    };
    let request_id = match event {
        UiServerEvent::CommandAccepted { request_id } => request_id,
        UiServerEvent::CommandRejected { request_id, code } => {
            println!(
                "indigo-core-live: command_rejected request_id={request_id} code={code} fail_closed=true"
            );
            return fail(112, "command_rejected");
        }
    };
    let Some(pending) = server.handler_mut().next_command() else {
        return fail(113, "command_missing");
    };
    let (command_type, payload_len) = command_shape(pending.command());
    drop(pending);
    println!(
        "indigo-core-live: command_received request_id={request_id} type={command_type} text_len={payload_len} queued=true ack_sent=true handler_pending={}",
        server.handler().pending()
    );

    // This proof core has no session/network: report an explicit static send
    // failure result to the UI instead of letting the acceptance ACK look
    // like send success. The UI must roll back the optimistic outgoing line.
    if server
        .write_command_result(request_id, protocol::E_AUTH_REQUIRED)
        .is_err()
    {
        return fail(116, "command_result");
    }
    println!(
        "indigo-core-live: command_result request_id={request_id} code={} fail_closed=true",
        protocol::E_AUTH_REQUIRED
    );

    // The separate UI process now sends a deliberately oversized UI command
    // frame on the same channel. UiServer's fail-closed path must reject it
    // without touching core state and mark the server closed.
    let rejection = match server.poll_command() {
        Err(err) => err,
        Ok(_) => {
            println!(
                "indigo-core-live: malformed_frame_rejected fail_closed=false reason=unexpected_valid_message"
            );
            return fail(114, "hostile_frame_accepted");
        }
    };
    let (reason, oversized, payload_len, max) = rejection_fields(&rejection);
    let closed = server.is_closed();
    let pending = server.handler().pending();
    if !closed || pending != 0 {
        println!(
            "indigo-core-live: malformed_frame_rejected fail_closed=false reason={reason} server_closed={closed} handler_pending={pending}"
        );
        return fail(115, "fail_closed_state");
    }
    println!(
        "indigo-core-live: malformed_frame_rejected fail_closed=true oversized={oversized} reason={reason} payload_len={payload_len} max={max} server_closed=true handler_pending=0 state_unchanged=true"
    );
    println!("indigo-core-live: done exit=0");
    ExitCode::SUCCESS
}

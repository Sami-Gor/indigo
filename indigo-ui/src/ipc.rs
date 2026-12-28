//! Live IPC client for `indigo-ui` over the unchanged protocol v3 transport.
//!
//! The UI connects to the core-owned service stream through VioletOS's
//! capability-scoped IPC (`/dev/violet/ipc/connect/indigo-core`). Core
//! publishes bounded sanitized [`ViewModel`] updates; the UI emits typed
//! [`UiCommand`] messages (`SendMessage`, `VerifyDevice`, `Redact`) and keeps
//! a bounded outbound queue with explicit backpressure. Wire encoding reuses
//! the byte-identical protocol v3 module from `indigo-core/src/protocol.rs`
//! directly (compiled into this crate with no dependency on core's crypto,
//! store or network code), so framing and validation are not duplicated or
//! changed; the UI payload travels in the existing bounded `MSG_SYNC_BATCH`
//! message with a 10-byte UI envelope (`seq u64 BE || kind u16 BE`).
//!
//! Acceptance ACKs are not send success; the client waits for the final
//! command result (or a rejection/timeout) and rolls back the optimistic UI
//! send on failure with a static error code. Malformed, oversized, replayed,
//! unknown or wrong-direction messages fail closed: the client is marked
//! closed, state is not updated and no command is acknowledged. Serialized
//! command/envelope buffers and wire frames are held in `Zeroizing` buffers;
//! no message body, token, key or identifier is ever logged.
#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use indigo_view_model::{
    encode_ui_envelope_into, parse_ui_envelope, validate_ui_payload, UiCodecError, UiCommand,
    ViewModel, MAX_UI_COMMAND_BYTES, UI_ENVELOPE_LEN, UI_KIND_COMMAND, UI_KIND_COMMAND_ACK,
    UI_KIND_COMMAND_RESULT, UI_KIND_VIEW_MODEL, UI_RESULT_OK,
};

use crate::input::{UiEvent, UiState};

#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../../indigo-core/src/protocol.rs"]
mod protocol;

/// VioletOS IPC connect path for the core-owned UI service stream.
pub const IPC_CONNECT_PATH: &str = "/dev/violet/ipc/connect/indigo-core";

/// Maximum queued outbound commands before `emit` returns backpressure.
pub const MAX_QUEUED_COMMANDS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiIpcError {
    Backpressure,
    Codec(UiCodecError),
    Protocol,
    UnexpectedMessage,
    UnknownKind(u16),
    RequestIdMismatch,
    Replay,
    SequenceOverflow,
    Closed,
    Io,
}

impl fmt::Display for UiIpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UiIpcError::Backpressure => write!(f, "ui ipc: command queue full"),
            UiIpcError::Codec(e) => write!(f, "ui ipc: {e}"),
            UiIpcError::Protocol => write!(f, "ui ipc: protocol error"),
            UiIpcError::UnexpectedMessage => write!(f, "ui ipc: unexpected message"),
            UiIpcError::UnknownKind(kind) => write!(f, "ui ipc: unknown message kind {kind}"),
            UiIpcError::RequestIdMismatch => write!(f, "ui ipc: request id mismatch"),
            UiIpcError::Replay => write!(f, "ui ipc: replayed ui envelope"),
            UiIpcError::SequenceOverflow => write!(f, "ui ipc: sequence overflow"),
            UiIpcError::Closed => write!(f, "ui ipc: stream closed"),
            UiIpcError::Io => write!(f, "ui ipc: io error"),
        }
    }
}

impl std::error::Error for UiIpcError {}

impl From<UiCodecError> for UiIpcError {
    fn from(value: UiCodecError) -> Self {
        UiIpcError::Codec(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiClientEvent {
    ViewModelUpdated,
    /// Command accepted by core and queued for execution (not yet success).
    CommandAcknowledged {
        request_id: u32,
    },
    CommandRejected {
        request_id: u32,
        code: u16,
    },
    /// Final command outcome: success was confirmed by core.
    CommandSucceeded {
        request_id: u32,
    },
    /// Final command outcome: failure with a static error code.
    CommandFailed {
        request_id: u32,
        code: u16,
    },
}

fn command_result_code_str(code: u16) -> &'static str {
    match code {
        protocol::E_PROTOCOL => "E_PROTOCOL",
        protocol::E_FRAME_TOO_LARGE => "E_FRAME_TOO_LARGE",
        protocol::E_PATH_NOT_ALLOWED => "E_PATH_NOT_ALLOWED",
        protocol::E_EGRESS_BLOCKED => "E_EGRESS_BLOCKED",
        protocol::E_DNS => "E_DNS",
        protocol::E_CONNECT => "E_CONNECT",
        protocol::E_TLS => "E_TLS",
        protocol::E_HTTP => "E_HTTP",
        protocol::E_REDIRECT => "E_REDIRECT",
        protocol::E_RESPONSE_TOO_LARGE => "E_RESPONSE_TOO_LARGE",
        protocol::E_QUEUE_FULL => "E_QUEUE_FULL",
        protocol::E_BUSY => "E_BUSY",
        protocol::E_SYNC_STATE => "E_SYNC_STATE",
        protocol::E_AUTH_REQUIRED => "E_AUTH_REQUIRED",
        protocol::E_TIMEOUT => "E_TIMEOUT",
        _ => "E_COMMAND_FAILED",
    }
}

fn wipe_command(command: &mut UiCommand) {
    match command {
        UiCommand::SendMessage { text } => text.zeroize(),
        UiCommand::VerifyDevice { user_id, device_id } => {
            user_id.zeroize();
            device_id.zeroize();
        }
        UiCommand::Redact { event_id, reason } => {
            event_id.zeroize();
            if let Some(reason) = reason {
                reason.zeroize();
            }
        }
    }
}

struct QueuedCommand {
    request_id: u32,
    payload: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for QueuedCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedCommand")
            .field("request_id", &self.request_id)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Apply a ViewModel update from core to UI state. Core owns status,
/// transcript and banner; the UI's local draft and cursor are preserved and
/// the cursor is clamped to the draft's character count.
pub fn apply_view_model(state: &mut UiState, update: ViewModel) -> Result<(), UiIpcError> {
    update.validate_bounds()?;
    let draft = std::mem::take(&mut state.vm.draft);
    let cursor = state.vm.cursor;
    state.vm = update;
    state.vm.draft = draft;
    state.vm.cursor = cursor.min(state.vm.draft.chars().count());
    Ok(())
}

/// Bounded UI IPC client. `reader` receives core updates/acks and `writer`
/// carries typed commands; both are usually clones of one VioletOS IPC stream.
pub struct UiClient<R: Read, W: Write> {
    reader: R,
    writer: W,
    reasm: protocol::Reassembler,
    seq: protocol::SendSeq,
    next_request_id: u32,
    next_command_seq: u64,
    last_server_seq: u64,
    outbound: VecDeque<QueuedCommand>,
    in_flight: BTreeSet<u32>,
    accepted: BTreeSet<u32>,
    send_requests: BTreeSet<u32>,
    max_queue: usize,
    closed: bool,
}

impl<R: Read, W: Write> UiClient<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self::with_queue_limit(reader, writer, MAX_QUEUED_COMMANDS)
    }

    pub fn with_queue_limit(reader: R, writer: W, max_queue: usize) -> Self {
        UiClient {
            reader,
            writer,
            reasm: protocol::Reassembler::new(),
            seq: protocol::SendSeq::new(),
            next_request_id: 1,
            next_command_seq: 0,
            last_server_seq: 0,
            outbound: VecDeque::new(),
            in_flight: BTreeSet::new(),
            accepted: BTreeSet::new(),
            send_requests: BTreeSet::new(),
            max_queue: max_queue.max(1),
            closed: false,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn queued_commands(&self) -> usize {
        self.outbound.len()
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    /// Validate and enqueue one typed command. Returns the correlation request
    /// id; the command is only put on the wire by [`flush_one`](Self::flush_one)
    /// or [`flush_all`](Self::flush_all). A full queue returns `Backpressure`.
    pub fn emit(&mut self, mut command: UiCommand) -> Result<u32, UiIpcError> {
        let is_send = matches!(command, UiCommand::SendMessage { .. });
        if self.closed {
            wipe_command(&mut command);
            return Err(UiIpcError::Closed);
        }
        if self.outbound.len() >= self.max_queue {
            wipe_command(&mut command);
            return Err(UiIpcError::Backpressure);
        }
        let payload = match command.to_json_bytes() {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(err) => {
                wipe_command(&mut command);
                return Err(UiIpcError::Codec(err));
            }
        };
        wipe_command(&mut command);
        if payload.len() > MAX_UI_COMMAND_BYTES {
            return Err(UiIpcError::Codec(UiCodecError::Oversized {
                len: payload.len(),
                max: MAX_UI_COMMAND_BYTES,
            }));
        }
        let request_id = self.next_request_id;
        if request_id == 0 {
            return Err(UiIpcError::SequenceOverflow);
        }
        self.next_request_id = request_id
            .checked_add(1)
            .ok_or(UiIpcError::SequenceOverflow)?;
        self.outbound.push_back(QueuedCommand {
            request_id,
            payload,
        });
        if is_send {
            self.send_requests.insert(request_id);
        }
        Ok(request_id)
    }

    pub fn emit_send(&mut self, text: String) -> Result<u32, UiIpcError> {
        self.emit(UiCommand::SendMessage { text })
    }

    pub fn emit_verify_device(
        &mut self,
        user_id: String,
        device_id: String,
    ) -> Result<u32, UiIpcError> {
        self.emit(UiCommand::VerifyDevice { user_id, device_id })
    }

    pub fn emit_redact(
        &mut self,
        event_id: String,
        reason: Option<String>,
    ) -> Result<u32, UiIpcError> {
        self.emit(UiCommand::Redact { event_id, reason })
    }

    /// Translate a typed UI input event into a core command. Only `Send`
    /// emits a command; other input events are local UI state.
    pub fn emit_event(&mut self, event: UiEvent) -> Result<Option<u32>, UiIpcError> {
        match event {
            UiEvent::Send(text) => self.emit_send(text).map(Some),
            UiEvent::Focus(_) | UiEvent::Edit | UiEvent::StatusTap => Ok(None),
        }
    }

    /// Put the oldest queued command on the wire. Returns `Ok(false)` when the
    /// queue is empty.
    pub fn flush_one(&mut self) -> Result<bool, UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        let Some(command) = self.outbound.pop_front() else {
            return Ok(false);
        };
        let seq = self
            .next_command_seq
            .checked_add(1)
            .ok_or(UiIpcError::SequenceOverflow)?;
        let mut envelope =
            Zeroizing::new(Vec::with_capacity(UI_ENVELOPE_LEN + command.payload.len()));
        encode_ui_envelope_into(UI_KIND_COMMAND, seq, &command.payload, &mut envelope);
        if protocol::write_message(
            &mut self.writer,
            &mut self.seq,
            protocol::MSG_SYNC_BATCH,
            command.request_id,
            &envelope,
        )
        .is_err()
        {
            self.closed = true;
            self.outbound.clear();
            return Err(UiIpcError::Protocol);
        }
        self.next_command_seq = seq;
        self.in_flight.insert(command.request_id);
        Ok(true)
    }

    /// Flush all queued commands (bounded by the queue cap).
    pub fn flush_all(&mut self) -> Result<usize, UiIpcError> {
        let mut sent = 0usize;
        while self.flush_one()? {
            sent += 1;
        }
        Ok(sent)
    }

    /// Fail a pending command after a local timeout/deadline. For a
    /// `SendMessage` this rolls back the optimistic UI line and surfaces the
    /// static `E_TIMEOUT` failure code instead of success.
    pub fn timeout_request(
        &mut self,
        state: &mut UiState,
        request_id: u32,
    ) -> Result<UiClientEvent, UiIpcError> {
        let known = self.in_flight.remove(&request_id) || self.accepted.remove(&request_id);
        if !known {
            self.closed = true;
            return Err(UiIpcError::RequestIdMismatch);
        }
        if self.send_requests.remove(&request_id) {
            state.fail_send("E_TIMEOUT");
        }
        Ok(UiClientEvent::CommandFailed {
            request_id,
            code: protocol::E_TIMEOUT,
        })
    }

    /// Read one server message, apply a ViewModel update to `state`, or
    /// surface a command ack/rejection/result. Any protocol, envelope,
    /// payload or correlation violation fails closed.
    pub fn read_event(&mut self, state: &mut UiState) -> Result<Option<UiClientEvent>, UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        let message = match protocol::read_message(&mut self.reader, &mut self.reasm) {
            Ok(message) => message,
            Err(_) => {
                self.closed = true;
                return Err(UiIpcError::Protocol);
            }
        };
        match message.msg_type {
            protocol::MSG_SYNC_BATCH => {
                let (envelope_seq, kind, payload) = match parse_ui_envelope(&message.body) {
                    Ok(parts) => parts,
                    Err(err) => {
                        self.closed = true;
                        return Err(UiIpcError::Codec(err));
                    }
                };
                if envelope_seq == 0 || envelope_seq <= self.last_server_seq {
                    self.closed = true;
                    return Err(UiIpcError::Replay);
                }
                match kind {
                    UI_KIND_VIEW_MODEL => {
                        if message.request_id != 0 {
                            self.closed = true;
                            return Err(UiIpcError::RequestIdMismatch);
                        }
                        if let Err(err) = validate_ui_payload(kind, payload.len()) {
                            self.closed = true;
                            return Err(UiIpcError::Codec(err));
                        }
                        let update = match ViewModel::from_bounded_json_bytes(payload) {
                            Ok(update) => update,
                            Err(err) => {
                                self.closed = true;
                                return Err(UiIpcError::Codec(err));
                            }
                        };
                        if let Err(err) = apply_view_model(state, update) {
                            self.closed = true;
                            return Err(err);
                        }
                        self.last_server_seq = envelope_seq;
                        Ok(Some(UiClientEvent::ViewModelUpdated))
                    }
                    UI_KIND_COMMAND_ACK => {
                        if let Err(err) = validate_ui_payload(kind, payload.len()) {
                            self.closed = true;
                            return Err(UiIpcError::Codec(err));
                        }
                        if !self.in_flight.remove(&message.request_id) {
                            self.closed = true;
                            return Err(UiIpcError::RequestIdMismatch);
                        }
                        self.accepted.insert(message.request_id);
                        self.last_server_seq = envelope_seq;
                        Ok(Some(UiClientEvent::CommandAcknowledged {
                            request_id: message.request_id,
                        }))
                    }
                    UI_KIND_COMMAND_RESULT => {
                        if let Err(err) = validate_ui_payload(kind, payload.len()) {
                            self.closed = true;
                            return Err(UiIpcError::Codec(err));
                        }
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        let known = self.accepted.remove(&message.request_id)
                            || self.in_flight.remove(&message.request_id);
                        if !known {
                            self.closed = true;
                            return Err(UiIpcError::RequestIdMismatch);
                        }
                        let was_send = self.send_requests.remove(&message.request_id);
                        if code == UI_RESULT_OK {
                            if was_send {
                                state.confirm_send();
                            }
                            self.last_server_seq = envelope_seq;
                            Ok(Some(UiClientEvent::CommandSucceeded {
                                request_id: message.request_id,
                            }))
                        } else {
                            if was_send {
                                state.fail_send(command_result_code_str(code));
                            }
                            self.last_server_seq = envelope_seq;
                            Ok(Some(UiClientEvent::CommandFailed {
                                request_id: message.request_id,
                                code,
                            }))
                        }
                    }
                    UI_KIND_COMMAND => {
                        self.closed = true;
                        Err(UiIpcError::UnexpectedMessage)
                    }
                    other => {
                        self.closed = true;
                        Err(UiIpcError::UnknownKind(other))
                    }
                }
            }
            protocol::MSG_ERROR => {
                if message.body.len() != 2 {
                    self.closed = true;
                    return Err(UiIpcError::Protocol);
                }
                let code = u16::from_be_bytes([message.body[0], message.body[1]]);
                if !self.in_flight.remove(&message.request_id) {
                    self.closed = true;
                    return Err(UiIpcError::RequestIdMismatch);
                }
                if self.send_requests.remove(&message.request_id) {
                    state.fail_send(command_result_code_str(code));
                }
                Ok(Some(UiClientEvent::CommandRejected {
                    request_id: message.request_id,
                    code,
                }))
            }
            _ => {
                self.closed = true;
                Err(UiIpcError::UnexpectedMessage)
            }
        }
    }

    /// Test-only hostile-frame probe for the two-process QEMU journey: emit a
    /// valid protocol v3 `MSG_SYNC_BATCH` message whose UI command payload is
    /// one byte over `MAX_UI_COMMAND_BYTES`, so the core process must reject
    /// it fail-closed (`E_FRAME_TOO_LARGE`, stream closed, no state change).
    /// Built only with the `live-ui-proof` feature; never part of the default
    /// or release `indigo-ui` client surface.
    #[cfg(feature = "live-ui-proof")]
    pub fn write_oversized_probe_frame_for_test(&mut self) -> Result<u32, UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        let request_id = self.next_request_id;
        if request_id == 0 {
            return Err(UiIpcError::SequenceOverflow);
        }
        let next_request_id = request_id
            .checked_add(1)
            .ok_or(UiIpcError::SequenceOverflow)?;
        let seq = self
            .next_command_seq
            .checked_add(1)
            .ok_or(UiIpcError::SequenceOverflow)?;
        let payload = Zeroizing::new(vec![b' '; MAX_UI_COMMAND_BYTES + 1]);
        let mut envelope = Zeroizing::new(Vec::with_capacity(UI_ENVELOPE_LEN + payload.len()));
        encode_ui_envelope_into(UI_KIND_COMMAND, seq, &payload, &mut envelope);
        if protocol::write_message(
            &mut self.writer,
            &mut self.seq,
            protocol::MSG_SYNC_BATCH,
            request_id,
            &envelope,
        )
        .is_err()
        {
            self.closed = true;
            return Err(UiIpcError::Protocol);
        }
        self.next_command_seq = seq;
        self.next_request_id = next_request_id;
        self.in_flight.insert(request_id);
        Ok(request_id)
    }
}

/// Open the core UI IPC device stream with a bounded startup retry.
pub fn open_device() -> Result<UiClient<File, File>, UiIpcError> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .open(IPC_CONNECT_PATH)
        {
            Ok(file) => {
                let reader = file.try_clone().map_err(|_| UiIpcError::Io)?;
                return Ok(UiClient::new(reader, file));
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => return Err(UiIpcError::Io),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::UiState;
    use crate::view::{LineKind, Status, ViewModel};
    use indigo_view_model::MAX_VIEW_MODEL_BYTES;

    fn encode_server_frame(
        send: &mut protocol::SendSeq,
        request_id: u32,
        envelope_seq: u64,
        kind: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut envelope = Vec::new();
        encode_ui_envelope_into(kind, envelope_seq, payload, &mut envelope);
        let mut out = Vec::new();
        protocol::write_message(
            &mut out,
            send,
            protocol::MSG_SYNC_BATCH,
            request_id,
            &envelope,
        )
        .unwrap();
        out
    }

    fn state_with_draft() -> UiState {
        let mut state = UiState::new(ViewModel::new(Status::Connecting));
        state.vm.draft = "draft-in-progress".to_string();
        state.vm.cursor = 5;
        state.focused = true;
        state
    }

    #[test]
    fn view_model_update_roundtrip_and_state_apply_preserves_draft() {
        let mut update = ViewModel::new(Status::Online);
        update.push_line("live core line", LineKind::Incoming);
        update.banner = Some("synced".to_string());
        let payload = update.to_bounded_json_bytes().unwrap();
        let mut send = protocol::SendSeq::new();
        let bytes = encode_server_frame(&mut send, 0, 1, UI_KIND_VIEW_MODEL, &payload);
        let mut state = state_with_draft();
        let mut client = UiClient::new(bytes.as_slice(), Vec::<u8>::new());
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::ViewModelUpdated)
        );
        assert!(!client.is_closed());
        assert_eq!(state.vm.status, Status::Online);
        assert_eq!(state.vm.transcript.len(), 1);
        assert_eq!(state.vm.transcript[0].text, "live core line");
        assert_eq!(state.vm.banner.as_deref(), Some("synced"));
        // Local draft/cursor ownership is preserved across core updates.
        assert_eq!(state.vm.draft, "draft-in-progress");
        assert_eq!(state.vm.cursor, 5);
        assert!(state.focused);
    }

    #[test]
    fn typed_commands_roundtrip_emit_and_ack() {
        // Preload an ack for request id 1.
        let mut send = protocol::SendSeq::new();
        let ack = encode_server_frame(&mut send, 1, 1, UI_KIND_COMMAND_ACK, &[]);
        let mut writer = Vec::new();
        let mut state = UiState::new(ViewModel::new(Status::Online));
        let mut client = UiClient::new(ack.as_slice(), &mut writer);
        assert_eq!(client.emit_send("hello core".to_string()).unwrap(), 1);
        assert_eq!(client.queued_commands(), 1);
        assert_eq!(client.emit_event(UiEvent::Edit).unwrap(), None);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(client.queued_commands(), 0);
        assert_eq!(client.in_flight(), 1);
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandAcknowledged { request_id: 1 })
        );
        assert_eq!(client.in_flight(), 0);
        drop(client);

        let mut reader: &[u8] = &writer;
        let mut reasm = protocol::Reassembler::new();
        let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
        assert_eq!(message.msg_type, protocol::MSG_SYNC_BATCH);
        assert_eq!(message.request_id, 1);
        let (seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(kind, UI_KIND_COMMAND);
        assert_eq!(
            UiCommand::from_json_bytes(payload).unwrap(),
            UiCommand::SendMessage {
                text: "hello core".to_string()
            }
        );

        // All three typed commands emit and encode in order.
        let mut writer = Vec::new();
        let ack_bytes = Vec::new();
        let mut client = UiClient::new(ack_bytes.as_slice(), &mut writer);
        let id1 = client
            .emit_verify_device("@alice:example.test".to_string(), "DEVICE1".to_string())
            .unwrap();
        let id2 = client
            .emit_redact("$event-1".to_string(), Some("duplicate".to_string()))
            .unwrap();
        assert_eq!((id1, id2), (1, 2));
        assert_eq!(client.flush_all().unwrap(), 2);
        drop(client);
        let mut reader: &[u8] = &writer;
        let mut reasm = protocol::Reassembler::new();
        let first = protocol::read_message(&mut reader, &mut reasm).unwrap();
        let (_, kind, payload) = parse_ui_envelope(&first.body).unwrap();
        assert_eq!(kind, UI_KIND_COMMAND);
        assert_eq!(
            UiCommand::from_json_bytes(payload).unwrap(),
            UiCommand::VerifyDevice {
                user_id: "@alice:example.test".to_string(),
                device_id: "DEVICE1".to_string()
            }
        );
        let second = protocol::read_message(&mut reader, &mut reasm).unwrap();
        let (_, kind, payload) = parse_ui_envelope(&second.body).unwrap();
        assert_eq!(kind, UI_KIND_COMMAND);
        assert_eq!(
            UiCommand::from_json_bytes(payload).unwrap(),
            UiCommand::Redact {
                event_id: "$event-1".to_string(),
                reason: Some("duplicate".to_string())
            }
        );
    }

    #[test]
    fn reject_and_malformed_oversized_unknown_fail_closed() {
        // Malformed JSON view model.
        let mut send = protocol::SendSeq::new();
        let bad_json = encode_server_frame(&mut send, 0, 1, UI_KIND_VIEW_MODEL, b"{bad");
        let mut state = state_with_draft();
        let draft_before = state.vm.draft.clone();
        let mut client = UiClient::new(bad_json.as_slice(), Vec::<u8>::new());
        assert!(matches!(
            client.read_event(&mut state),
            Err(UiIpcError::Codec(UiCodecError::Malformed(_)))
        ));
        assert!(client.is_closed());
        assert_eq!(state.vm.draft, draft_before);
        assert_eq!(state.vm.status, Status::Connecting);

        // Oversized view model payload (within protocol SYNC_BATCH cap).
        let big = vec![b' '; MAX_VIEW_MODEL_BYTES + 1];
        let mut send = protocol::SendSeq::new();
        let oversized = encode_server_frame(&mut send, 0, 1, UI_KIND_VIEW_MODEL, &big);
        let mut client = UiClient::new(oversized.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert!(matches!(
            client.read_event(&mut state),
            Err(UiIpcError::Codec(UiCodecError::Oversized { .. }))
        ));
        assert!(client.is_closed());

        // Unknown UI message kind.
        let mut send = protocol::SendSeq::new();
        let unknown = encode_server_frame(&mut send, 0, 1, 0x8888, b"{}");
        let mut client = UiClient::new(unknown.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert_eq!(
            client.read_event(&mut state),
            Err(UiIpcError::UnknownKind(0x8888))
        );
        assert!(client.is_closed());

        // Wrong-direction / unexpected protocol message type.
        let mut ping = Vec::new();
        protocol::write_message(
            &mut ping,
            &mut protocol::SendSeq::new(),
            protocol::MSG_PING,
            9,
            &[],
        )
        .unwrap();
        let mut client = UiClient::new(ping.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert_eq!(
            client.read_event(&mut state),
            Err(UiIpcError::UnexpectedMessage)
        );
        assert!(client.is_closed());

        // Unknown protocol message type.
        let header = protocol::FrameHeader {
            version: protocol::PROTOCOL_VERSION,
            msg_type: 0x7e,
            flags: protocol::FLAG_FIN,
            request_id: 1,
            seq: 0,
            total_len: 0,
            session_seq: 1,
        }
        .encode();
        let mut raw = Vec::new();
        raw.extend_from_slice(&(protocol::HEADER_LEN as u32).to_be_bytes());
        raw.extend_from_slice(&header);
        let mut client = UiClient::new(raw.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert_eq!(client.read_event(&mut state), Err(UiIpcError::Protocol));
        assert!(client.is_closed());

        // Oversized protocol frame announced length rejected before allocation.
        let mut raw = Vec::new();
        raw.extend_from_slice(&(protocol::MAX_FRAME_PAYLOAD as u32 + 1).to_be_bytes());
        let mut client = UiClient::new(raw.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert_eq!(client.read_event(&mut state), Err(UiIpcError::Protocol));
        assert!(client.is_closed());
    }

    #[test]
    fn replayed_or_uncorrelated_server_messages_fail_closed() {
        let mut update = ViewModel::new(Status::Online);
        update.push_line("one", LineKind::System);
        let payload = update.to_bounded_json_bytes().unwrap();
        let mut send = protocol::SendSeq::new();
        let mut input = Vec::new();
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            0,
            5,
            UI_KIND_VIEW_MODEL,
            &payload,
        ));
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            0,
            5,
            UI_KIND_VIEW_MODEL,
            &payload,
        ));
        let mut state = state_with_draft();
        let mut client = UiClient::new(input.as_slice(), Vec::<u8>::new());
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::ViewModelUpdated)
        );
        assert_eq!(client.read_event(&mut state), Err(UiIpcError::Replay));
        assert!(client.is_closed());

        // Ack for a request id that was never flushed/emitted.
        let mut send = protocol::SendSeq::new();
        let ack = encode_server_frame(&mut send, 99, 1, UI_KIND_COMMAND_ACK, &[]);
        let mut client = UiClient::new(ack.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert_eq!(
            client.read_event(&mut state),
            Err(UiIpcError::RequestIdMismatch)
        );
        assert!(client.is_closed());

        // MSG_ERROR with a malformed body (protocol minimum enforces two
        // bytes) is rejected by protocol v3 validation and closes the client.
        let header = protocol::FrameHeader {
            version: protocol::PROTOCOL_VERSION,
            msg_type: protocol::MSG_ERROR,
            flags: protocol::FLAG_FIN,
            request_id: 1,
            seq: 0,
            total_len: 1,
            session_seq: 1,
        }
        .encode();
        let mut raw = Vec::new();
        raw.extend_from_slice(&(protocol::HEADER_LEN as u32 + 1).to_be_bytes());
        raw.extend_from_slice(&header);
        raw.push(0);
        let mut client = UiClient::new(raw.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert_eq!(client.read_event(&mut state), Err(UiIpcError::Protocol));
        assert!(client.is_closed());

        // Unknown kind on a valid protocol frame fails closed.
        let mut send = protocol::SendSeq::new();
        let command_from_server = encode_server_frame(&mut send, 0, 1, UI_KIND_COMMAND, b"{}");
        let mut client = UiClient::new(command_from_server.as_slice(), Vec::<u8>::new());
        let mut state = state_with_draft();
        assert_eq!(
            client.read_event(&mut state),
            Err(UiIpcError::UnexpectedMessage)
        );
        assert!(client.is_closed());
    }

    #[test]
    fn command_rejection_is_correlated_and_clears_in_flight() {
        let mut error_frame = Vec::new();
        protocol::write_message(
            &mut error_frame,
            &mut protocol::SendSeq::new(),
            protocol::MSG_ERROR,
            1,
            &protocol::E_QUEUE_FULL.to_be_bytes(),
        )
        .unwrap();
        let mut writer = Vec::new();
        let mut state = UiState::new(ViewModel::new(Status::Online));
        let mut client = UiClient::new(error_frame.as_slice(), &mut writer);
        assert_eq!(client.emit_send("queued".to_string()).unwrap(), 1);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandRejected {
                request_id: 1,
                code: protocol::E_QUEUE_FULL
            })
        );
        assert_eq!(client.in_flight(), 0);
        assert!(!client.is_closed());
    }

    #[test]
    fn command_queue_is_bounded_and_reports_backpressure() {
        let mut client = UiClient::with_queue_limit(std::io::empty(), Vec::<u8>::new(), 2);
        assert_eq!(client.emit_send("one".to_string()).unwrap(), 1);
        assert_eq!(client.emit_send("two".to_string()).unwrap(), 2);
        assert_eq!(
            client.emit_send("three".to_string()),
            Err(UiIpcError::Backpressure)
        );
        assert_eq!(client.queued_commands(), 2);
        assert!(client.flush_one().unwrap());
        assert_eq!(client.queued_commands(), 1);
        // A slot freed by flushing can be reused.
        assert_eq!(client.emit_send("three".to_string()).unwrap(), 3);
        assert_eq!(client.queued_commands(), 2);
        assert_eq!(client.flush_all().unwrap(), 2);
        assert_eq!(client.queued_commands(), 0);
        assert_eq!(client.in_flight(), 3);

        // Invalid/oversized command is rejected before queueing or using an id.
        let mut client = UiClient::with_queue_limit(std::io::empty(), Vec::<u8>::new(), 2);
        assert!(matches!(
            client.emit_send("x".repeat(indigo_view_model::MAX_COMMAND_TEXT_BYTES + 1)),
            Err(UiIpcError::Codec(UiCodecError::Invalid(_)))
        ));
        assert_eq!(client.queued_commands(), 0);
        assert_eq!(client.emit_send("ok".to_string()).unwrap(), 1);
    }

    #[test]
    fn rejected_send_surfaces_failure_and_rolls_back_ui_success() {
        let mut state = UiState::new(ViewModel::new(Status::Online));
        state.vm.draft = "queued".to_string();
        state.vm.cursor = 6;
        let text = state.send().unwrap();
        assert_eq!(state.sent_count, 1);
        let mut error_frame = Vec::new();
        protocol::write_message(
            &mut error_frame,
            &mut protocol::SendSeq::new(),
            protocol::MSG_ERROR,
            1,
            &protocol::E_QUEUE_FULL.to_be_bytes(),
        )
        .unwrap();
        let mut writer = Vec::new();
        let mut client = UiClient::new(error_frame.as_slice(), &mut writer);
        assert_eq!(client.emit_send(text).unwrap(), 1);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandRejected {
                request_id: 1,
                code: protocol::E_QUEUE_FULL,
            })
        );
        assert_eq!(state.sent_count, 0);
        assert_eq!(
            state
                .vm
                .transcript
                .iter()
                .filter(|l| l.kind == LineKind::Outgoing)
                .count(),
            0
        );
        assert_eq!(state.vm.draft, "queued");
        assert_eq!(state.vm.status, Status::Error);
        assert!(state
            .vm
            .banner
            .as_deref()
            .unwrap_or("")
            .contains("E_QUEUE_FULL"));
        assert_eq!(client.in_flight(), 0);
        assert!(!client.is_closed());
    }

    #[test]
    fn command_result_success_and_failure_surface_to_ui() {
        // Failure result after acceptance ACK rolls back and reports error.
        let mut send = protocol::SendSeq::new();
        let mut input = Vec::new();
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            1,
            1,
            UI_KIND_COMMAND_ACK,
            &[],
        ));
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            1,
            2,
            UI_KIND_COMMAND_RESULT,
            &protocol::E_TIMEOUT.to_be_bytes(),
        ));
        let mut state = UiState::new(ViewModel::new(Status::Online));
        state.vm.draft = "will-fail".to_string();
        state.vm.cursor = 9;
        let text = state.send().unwrap();
        let mut client = UiClient::new(input.as_slice(), Vec::<u8>::new());
        assert_eq!(client.emit_send(text).unwrap(), 1);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandAcknowledged { request_id: 1 })
        );
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandFailed {
                request_id: 1,
                code: protocol::E_TIMEOUT,
            })
        );
        assert_eq!(state.sent_count, 0);
        assert_eq!(state.vm.status, Status::Error);
        assert!(state
            .vm
            .banner
            .as_deref()
            .unwrap_or("")
            .contains("E_TIMEOUT"));

        // Success result confirms the optimistic outgoing line.
        let mut send = protocol::SendSeq::new();
        let mut input = Vec::new();
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            1,
            1,
            UI_KIND_COMMAND_ACK,
            &[],
        ));
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            1,
            2,
            UI_KIND_COMMAND_RESULT,
            &UI_RESULT_OK.to_be_bytes(),
        ));
        let mut state = UiState::new(ViewModel::new(Status::Connecting));
        state.vm.draft = "will-succeed".to_string();
        state.vm.cursor = 12;
        let text = state.send().unwrap();
        let mut client = UiClient::new(input.as_slice(), Vec::<u8>::new());
        assert_eq!(client.emit_send(text).unwrap(), 1);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandAcknowledged { request_id: 1 })
        );
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandSucceeded { request_id: 1 })
        );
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

    #[test]
    fn timeout_request_surfaces_e_timeout_failure_for_send() {
        let mut state = UiState::new(ViewModel::new(Status::Online));
        state.vm.draft = "timed-out".to_string();
        state.vm.cursor = 9;
        let text = state.send().unwrap();
        let mut writer = Vec::new();
        let mut client = UiClient::new(std::io::empty(), &mut writer);
        assert_eq!(client.emit_send(text).unwrap(), 1);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(client.in_flight(), 1);
        assert_eq!(
            client.timeout_request(&mut state, 1).unwrap(),
            UiClientEvent::CommandFailed {
                request_id: 1,
                code: protocol::E_TIMEOUT,
            }
        );
        assert_eq!(client.in_flight(), 0);
        assert_eq!(state.sent_count, 0);
        assert_eq!(state.vm.draft, "timed-out");
        assert_eq!(state.vm.status, Status::Error);
        assert!(state
            .vm
            .banner
            .as_deref()
            .unwrap_or("")
            .contains("E_TIMEOUT"));
        assert!(client.timeout_request(&mut state, 1).is_err());
    }

    #[test]
    fn out_of_order_and_duplicate_correlation_ids_do_not_corrupt_ui_state() {
        // A completed send stays confirmed when a duplicate/reordered result
        // arrives for the same correlation id.
        let mut send = protocol::SendSeq::new();
        let mut input = Vec::new();
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            1,
            1,
            UI_KIND_COMMAND_ACK,
            &[],
        ));
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            1,
            2,
            UI_KIND_COMMAND_RESULT,
            &UI_RESULT_OK.to_be_bytes(),
        ));
        input.extend_from_slice(&encode_server_frame(
            &mut send,
            1,
            3,
            UI_KIND_COMMAND_RESULT,
            &UI_RESULT_OK.to_be_bytes(),
        ));
        let mut state = UiState::new(ViewModel::new(Status::Connecting));
        state.vm.draft = "hello".to_string();
        state.vm.cursor = 5;
        let text = state.send().unwrap();
        let mut client = UiClient::new(input.as_slice(), Vec::<u8>::new());
        assert_eq!(client.emit_send(text).unwrap(), 1);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandAcknowledged { request_id: 1 })
        );
        assert_eq!(
            client.read_event(&mut state).unwrap(),
            Some(UiClientEvent::CommandSucceeded { request_id: 1 })
        );
        assert_eq!(state.sent_count, 1);
        assert_eq!(state.vm.transcript.len(), 1);
        assert_eq!(state.vm.status, Status::Online);
        assert_eq!(state.vm.banner, None);
        assert!(state.vm.draft.is_empty());

        assert_eq!(
            client.read_event(&mut state),
            Err(UiIpcError::RequestIdMismatch)
        );
        assert!(client.is_closed());
        assert_eq!(state.sent_count, 1);
        assert_eq!(state.vm.transcript.len(), 1);
        assert_eq!(state.vm.status, Status::Online);
        assert_eq!(state.vm.banner, None);
        assert!(state.vm.draft.is_empty());

        // A result for a different correlation id while request 1 is in
        // flight is rejected without confirming or rolling back the draft.
        let mut send = protocol::SendSeq::new();
        let forged = encode_server_frame(
            &mut send,
            2,
            1,
            UI_KIND_COMMAND_RESULT,
            &UI_RESULT_OK.to_be_bytes(),
        );
        let mut state = UiState::new(ViewModel::new(Status::Online));
        state.vm.draft = "pending".to_string();
        state.vm.cursor = 7;
        let text = state.send().unwrap();
        assert_eq!(text, "pending");
        let mut client = UiClient::new(forged.as_slice(), Vec::<u8>::new());
        assert_eq!(client.emit_send(text).unwrap(), 1);
        assert_eq!(client.flush_all().unwrap(), 1);
        assert_eq!(
            client.read_event(&mut state),
            Err(UiIpcError::RequestIdMismatch)
        );
        assert!(client.is_closed());
        assert_eq!(client.in_flight(), 1);
        assert_eq!(state.sent_count, 1);
        assert!(state.vm.draft.is_empty());
        assert_eq!(state.vm.transcript.len(), 1);
        assert_eq!(state.vm.transcript[0].text, "pending");
        assert_eq!(state.vm.status, Status::Online);
        assert_eq!(state.vm.banner, None);
    }

    #[test]
    fn malformed_command_result_payload_fails_closed_without_state_change() {
        for payload_len in [0usize, 1, 3, 4] {
            let mut send = protocol::SendSeq::new();
            let frame = encode_server_frame(
                &mut send,
                1,
                1,
                UI_KIND_COMMAND_RESULT,
                &vec![0u8; payload_len],
            );
            let mut state = UiState::new(ViewModel::new(Status::Online));
            state.vm.draft = "draft".to_string();
            state.vm.cursor = 5;
            let text = state.send().unwrap();
            assert_eq!(text, "draft");
            let mut writer = Vec::new();
            let mut client = UiClient::new(frame.as_slice(), &mut writer);
            assert_eq!(client.emit_send(text).unwrap(), 1);
            assert_eq!(client.flush_all().unwrap(), 1);
            assert_eq!(
                client.read_event(&mut state),
                Err(UiIpcError::Codec(UiCodecError::Malformed(
                    "command result payload"
                )))
            );
            assert!(client.is_closed());
            assert_eq!(client.in_flight(), 1);
            assert_eq!(state.sent_count, 1);
            assert!(state.vm.draft.is_empty());
            assert_eq!(state.vm.transcript.len(), 1);
            assert_eq!(state.vm.transcript[0].text, "draft");
            assert_eq!(state.vm.status, Status::Online);
            assert_eq!(state.vm.banner, None);
        }
    }

    #[test]
    fn rapid_command_burst_over_cap_is_bounded_and_deterministic() {
        let mut writer = Vec::new();
        let mut client = UiClient::with_queue_limit(std::io::empty(), &mut writer, 4);
        for i in 0..4u32 {
            assert_eq!(client.emit_send(format!("burst-{i}")).unwrap(), i + 1);
        }
        for _ in 0..64 {
            assert_eq!(
                client.emit_send("overflow".to_string()),
                Err(UiIpcError::Backpressure)
            );
        }
        assert_eq!(client.queued_commands(), 4);
        assert_eq!(client.in_flight(), 0);
        assert_eq!(client.flush_all().unwrap(), 4);
        assert_eq!(client.queued_commands(), 0);
        assert_eq!(client.in_flight(), 4);
        // Rejected burst attempts did not consume request ids.
        assert_eq!(client.emit_send("after".to_string()).unwrap(), 5);
        assert!(client.flush_one().unwrap());
        assert_eq!(client.in_flight(), 5);
        drop(client);

        let mut reader: &[u8] = &writer;
        let mut reasm = protocol::Reassembler::new();
        for expected in 1..=5u32 {
            let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
            assert_eq!(message.msg_type, protocol::MSG_SYNC_BATCH);
            assert_eq!(message.request_id, expected);
            let (envelope_seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
            assert_eq!(envelope_seq, u64::from(expected));
            assert_eq!(kind, UI_KIND_COMMAND);
            let command = UiCommand::from_json_bytes(payload).unwrap();
            let expected_text = if expected == 5 {
                "after".to_string()
            } else {
                format!("burst-{}", expected - 1)
            };
            assert_eq!(
                command,
                UiCommand::SendMessage {
                    text: expected_text
                }
            );
        }
        assert!(protocol::read_message(&mut reader, &mut reasm).is_err());
    }

    #[test]
    fn peer_disconnect_mid_message_fails_closed_without_state_change() {
        let mut update = ViewModel::new(Status::Online);
        update.push_line("should-not-apply", LineKind::Incoming);
        let payload = update.to_bounded_json_bytes().unwrap();
        let mut send = protocol::SendSeq::new();
        let full = encode_server_frame(&mut send, 0, 1, UI_KIND_VIEW_MODEL, &payload);
        let truncated = &full[..4 + protocol::HEADER_LEN + 3];
        let mut state = state_with_draft();
        let draft_before = state.vm.draft.clone();
        assert_eq!(state.vm.status, Status::Connecting);
        assert!(state.vm.transcript.is_empty());
        let mut client = UiClient::new(truncated, Vec::<u8>::new());
        assert_eq!(client.read_event(&mut state), Err(UiIpcError::Protocol));
        assert!(client.is_closed());
        assert_eq!(state.vm.status, Status::Connecting);
        assert!(state.vm.transcript.is_empty());
        assert_eq!(state.vm.draft, draft_before);
        assert_eq!(state.vm.cursor, 5);
    }

    #[cfg(feature = "live-ui-proof")]
    #[test]
    fn oversized_probe_frame_is_valid_protocol_and_oversized_ui_payload() {
        let mut writer = Vec::new();
        let mut client = UiClient::new(std::io::empty(), &mut writer);
        let request_id = client.write_oversized_probe_frame_for_test().unwrap();
        assert_eq!(request_id, 1);
        assert_eq!(client.in_flight(), 1);
        drop(client);

        let mut reader: &[u8] = &writer;
        let mut reasm = protocol::Reassembler::new();
        let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
        assert_eq!(message.msg_type, protocol::MSG_SYNC_BATCH);
        assert_eq!(message.request_id, 1);
        let (seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(kind, UI_KIND_COMMAND);
        assert_eq!(payload.len(), MAX_UI_COMMAND_BYTES + 1);
        assert!(validate_ui_payload(kind, payload.len()).is_err());
    }
}

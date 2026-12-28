//! Live UI IPC server side over the unchanged protocol v3 transport.
//!
//! `indigo-ui` connects to the core-owned service stream over VioletOS
//! capability-scoped IPC; `indigo-core` publishes bounded sanitized
//! [`ViewModel`] updates and receives typed [`UiCommand`] messages. This
//! module does not change protocol v3 framing or validation: each UI message
//! travels inside the existing bounded `MSG_SYNC_BATCH` message type as a
//! 10-byte UI envelope (`seq u64 BE || kind u16 BE`) followed by a bounded
//! JSON payload. An acceptance ACK only means the command was queued; the
//! final outcome is sent as a 2-byte static status/error result envelope
//! (`UI_KIND_COMMAND_RESULT`). Command rejections use the existing two-byte
//! `MSG_ERROR` message with the request id preserved. All malformed,
//! oversized, replayed or unknown messages fail closed (the server is marked
//! closed and no state changes).
//!
//! No key material, tokens, session data or raw message metadata is ever
//! placed in a [`ViewModel`]: snapshots are built only through
//! [`crate::view::view_model`]. Serialized payloads and envelopes are held in
//! `Zeroizing` buffers and never logged.
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::{Zeroize, Zeroizing};

use indigo_view_model::{
    encode_ui_envelope_into, parse_ui_envelope, UiCodecError, UiCommand, ViewModel,
    MAX_UI_COMMAND_BYTES, UI_ENVELOPE_LEN, UI_KIND_COMMAND, UI_KIND_COMMAND_ACK,
    UI_KIND_COMMAND_RESULT, UI_KIND_VIEW_MODEL,
};

use crate::backoff::BackoffState;
use crate::machine::CoreMachine;
use crate::outbox::OutboundQueue;
use crate::protocol::{
    self, Reassembler, SendSeq, E_FRAME_TOO_LARGE, E_PROTOCOL, E_QUEUE_FULL, MSG_ERROR,
    MSG_SYNC_BATCH,
};

/// VioletOS IPC listener path for the core-owned UI service stream.
pub const IPC_LISTEN_PATH: &str = "/dev/violet/ipc/listen/indigo-core";

/// Runtime-injected peer identity line for the `indigo-ui` app.
pub const UI_PEER_IDENTITY_LINE: &[u8] = b"violet-ipc 1 indigo-ui\n";
const MAX_PEER_IDENTITY_LINE: usize = 128;

/// Maximum queued ViewModel snapshots before `publish` reports backpressure.
pub const MAX_PENDING_VIEW_MODELS: usize = 4;
/// Maximum queued typed commands before the handler reports backpressure.
pub const MAX_PENDING_COMMANDS: usize = 8;

/// Lightweight, additive reject-reason counters for the UI IPC path. They
/// observe existing fail-closed rejection points without changing acceptance,
/// error types or queue state.
#[derive(Debug, Default)]
pub struct RejectCounters {
    oversized: AtomicU64,
    truncated: AtomicU64,
    unknown_kind: AtomicU64,
    replayed_seq: AtomicU64,
    queue_full: AtomicU64,
}

/// Point-in-time snapshot of [`RejectCounters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RejectCounts {
    pub oversized: u64,
    pub truncated: u64,
    pub unknown_kind: u64,
    pub replayed_seq: u64,
    pub queue_full: u64,
}

impl RejectCounters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn oversized(&self) {
        Self::bump(&self.oversized);
    }

    fn truncated(&self) {
        Self::bump(&self.truncated);
    }

    fn unknown_kind(&self) {
        Self::bump(&self.unknown_kind);
    }

    fn replayed_seq(&self) {
        Self::bump(&self.replayed_seq);
    }

    fn queue_full(&self) {
        Self::bump(&self.queue_full);
    }

    fn record_protocol_error(&self, err: &protocol::ProtocolError) {
        match err {
            protocol::ProtocolError::FrameTooLarge { .. }
            | protocol::ProtocolError::TotalLenTooLarge { .. } => self.oversized(),
            protocol::ProtocolError::Replay { .. } => self.replayed_seq(),
            protocol::ProtocolError::UnknownMsgType(_) => self.unknown_kind(),
            protocol::ProtocolError::Io(_) => self.truncated(),
            _ => {}
        }
    }

    fn record_codec_error(&self, err: &UiCodecError) {
        match err {
            UiCodecError::Oversized { .. } => self.oversized(),
            UiCodecError::Malformed("short ui envelope") => self.truncated(),
            _ => {}
        }
    }

    pub fn snapshot(&self) -> RejectCounts {
        RejectCounts {
            oversized: self.oversized.load(Ordering::Relaxed),
            truncated: self.truncated.load(Ordering::Relaxed),
            unknown_kind: self.unknown_kind.load(Ordering::Relaxed),
            replayed_seq: self.replayed_seq.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
        }
    }
}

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
    PeerRejected,
    Closed,
}

impl fmt::Display for UiIpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UiIpcError::Backpressure => write!(f, "ui ipc: queue full"),
            UiIpcError::Codec(e) => write!(f, "ui ipc: {e}"),
            UiIpcError::Protocol => write!(f, "ui ipc: protocol error"),
            UiIpcError::UnexpectedMessage => write!(f, "ui ipc: unexpected message"),
            UiIpcError::UnknownKind(kind) => write!(f, "ui ipc: unknown message kind {kind}"),
            UiIpcError::RequestIdMismatch => write!(f, "ui ipc: request id mismatch"),
            UiIpcError::Replay => write!(f, "ui ipc: replayed ui envelope"),
            UiIpcError::SequenceOverflow => write!(f, "ui ipc: sequence overflow"),
            UiIpcError::PeerRejected => write!(f, "ui ipc: peer rejected"),
            UiIpcError::Closed => write!(f, "ui ipc: stream closed"),
        }
    }
}

impl std::error::Error for UiIpcError {}

impl From<UiCodecError> for UiIpcError {
    fn from(value: UiCodecError) -> Self {
        UiIpcError::Codec(value)
    }
}

/// Read and validate the runtime-injected peer identity line before any
/// protocol frame. Only the `indigo-ui` app is accepted.
pub fn read_peer_identity<R: Read>(reader: &mut R) -> Result<(), UiIpcError> {
    let mut line = [0u8; MAX_PEER_IDENTITY_LINE];
    let mut len = 0usize;
    loop {
        if len >= line.len() {
            return Err(UiIpcError::PeerRejected);
        }
        let mut byte = [0u8; 1];
        reader
            .read_exact(&mut byte)
            .map_err(|_| UiIpcError::PeerRejected)?;
        line[len] = byte[0];
        len += 1;
        if byte[0] == b'\n' {
            break;
        }
    }
    if &line[..len] == UI_PEER_IDENTITY_LINE {
        Ok(())
    } else {
        Err(UiIpcError::PeerRejected)
    }
}

/// Bounded, fail-closed publisher of sanitized ViewModel snapshots.
pub struct ViewModelPublisher {
    queue: VecDeque<ViewModel>,
    cap: usize,
}

impl ViewModelPublisher {
    pub fn new() -> Self {
        Self::with_capacity(MAX_PENDING_VIEW_MODELS)
    }

    pub fn with_capacity(cap: usize) -> Self {
        ViewModelPublisher {
            queue: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    pub fn is_full(&self) -> bool {
        self.queue.len() >= self.cap
    }

    /// Enqueue one bounded ViewModel snapshot; returns `Backpressure` when
    /// the queue is full instead of evicting or growing without bound.
    pub fn publish(&mut self, vm: ViewModel) -> Result<(), UiIpcError> {
        vm.validate_bounds()?;
        if self.queue.len() >= self.cap {
            return Err(UiIpcError::Backpressure);
        }
        self.queue.push_back(vm);
        Ok(())
    }

    /// Build a sanitized snapshot from core state through the single
    /// read-only accessor and enqueue it.
    pub fn publish_from_state(
        &mut self,
        machine: Option<&CoreMachine>,
        queue: Option<&OutboundQueue>,
        backoff: Option<&BackoffState>,
    ) -> Result<(), UiIpcError> {
        self.publish(crate::view::view_model(machine, queue, backoff))
    }

    fn pop(&mut self) -> Option<ViewModel> {
        self.queue.pop_front()
    }
}

impl Default for ViewModelPublisher {
    fn default() -> Self {
        Self::new()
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

/// A queued typed command. Dropping it wipes the command's text/identifiers.
pub struct PendingUiCommand(UiCommand);

impl PendingUiCommand {
    pub fn command(&self) -> &UiCommand {
        &self.0
    }
}

impl Drop for PendingUiCommand {
    fn drop(&mut self) {
        wipe_command(&mut self.0);
    }
}

impl fmt::Debug for PendingUiCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PendingUiCommand").field(&self.0).finish()
    }
}

/// Bounded typed command handler. Commands are validated and queued for the
/// core app loop; full queues return typed backpressure (`E_QUEUE_FULL`).
pub struct CommandHandler {
    queue: VecDeque<PendingUiCommand>,
    cap: usize,
}

impl CommandHandler {
    pub fn new() -> Self {
        Self::with_capacity(MAX_PENDING_COMMANDS)
    }

    pub fn with_capacity(cap: usize) -> Self {
        CommandHandler {
            queue: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    pub fn handle(&mut self, mut command: UiCommand) -> Result<(), UiIpcError> {
        if let Err(err) = command.validate() {
            wipe_command(&mut command);
            return Err(err.into());
        }
        if self.queue.len() >= self.cap {
            wipe_command(&mut command);
            return Err(UiIpcError::Backpressure);
        }
        self.queue.push_back(PendingUiCommand(command));
        Ok(())
    }

    pub fn next_command(&mut self) -> Option<PendingUiCommand> {
        self.queue.pop_front()
    }
}

impl Default for CommandHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiServerEvent {
    CommandAccepted { request_id: u32 },
    CommandRejected { request_id: u32, code: u16 },
}

/// Core-side UI IPC server over one protocol v3 stream. The generic
/// `Read + Write` transport keeps host tests free of VioletOS devices; the
/// core app hands it the accepted `/dev/violet/ipc/listen/indigo-core` stream.
pub struct UiServer<R: Read, W: Write> {
    reader: R,
    writer: W,
    reasm: Reassembler,
    seq: SendSeq,
    publisher: ViewModelPublisher,
    handler: CommandHandler,
    next_out_seq: u64,
    last_command_seq: u64,
    closed: bool,
    rejects: RejectCounters,
}

impl<R: Read, W: Write> UiServer<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self::with_capabilities(
            reader,
            writer,
            MAX_PENDING_VIEW_MODELS,
            MAX_PENDING_COMMANDS,
        )
    }

    pub fn with_capabilities(
        reader: R,
        writer: W,
        view_model_cap: usize,
        command_cap: usize,
    ) -> Self {
        UiServer {
            reader,
            writer,
            reasm: Reassembler::new(),
            seq: SendSeq::new(),
            publisher: ViewModelPublisher::with_capacity(view_model_cap),
            handler: CommandHandler::with_capacity(command_cap),
            next_out_seq: 0,
            last_command_seq: 0,
            closed: false,
            rejects: RejectCounters::default(),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Snapshot of the additive reject-reason counters for this server.
    pub fn reject_counts(&self) -> RejectCounts {
        self.rejects.snapshot()
    }

    pub fn publisher(&self) -> &ViewModelPublisher {
        &self.publisher
    }

    pub fn publisher_mut(&mut self) -> &mut ViewModelPublisher {
        &mut self.publisher
    }

    pub fn handler(&self) -> &CommandHandler {
        &self.handler
    }

    pub fn handler_mut(&mut self) -> &mut CommandHandler {
        &mut self.handler
    }

    /// Validate the runtime peer identity line before serving protocol
    /// frames. Fails closed on any mismatch or malformed line.
    pub fn accept_peer(&mut self) -> Result<(), UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        match read_peer_identity(&mut self.reader) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.closed = true;
                Err(err)
            }
        }
    }

    /// Enqueue a ViewModel snapshot for publication.
    pub fn publish(&mut self, vm: ViewModel) -> Result<(), UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        let result = self.publisher.publish(vm);
        if matches!(result, Err(UiIpcError::Backpressure)) {
            self.rejects.queue_full();
        }
        result
    }

    /// Build and enqueue a sanitized snapshot from core state.
    pub fn publish_snapshot(
        &mut self,
        machine: Option<&CoreMachine>,
        queue: Option<&OutboundQueue>,
        backoff: Option<&BackoffState>,
    ) -> Result<(), UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        let result = self.publisher.publish_from_state(machine, queue, backoff);
        if matches!(result, Err(UiIpcError::Backpressure)) {
            self.rejects.queue_full();
        }
        result
    }

    /// Publish one queued ViewModel update as a protocol v3 frame. Returns
    /// `Ok(false)` when the publisher queue is empty.
    pub fn flush_update(&mut self) -> Result<bool, UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        let Some(vm) = self.publisher.pop() else {
            return Ok(false);
        };
        let json = Zeroizing::new(vm.to_bounded_json_bytes()?);
        let seq = self
            .next_out_seq
            .checked_add(1)
            .ok_or(UiIpcError::SequenceOverflow)?;
        let mut envelope = Zeroizing::new(Vec::with_capacity(UI_ENVELOPE_LEN + json.len()));
        encode_ui_envelope_into(UI_KIND_VIEW_MODEL, seq, &json, &mut envelope);
        if protocol::write_message(
            &mut self.writer,
            &mut self.seq,
            MSG_SYNC_BATCH,
            0,
            &envelope,
        )
        .is_err()
        {
            self.closed = true;
            return Err(UiIpcError::Protocol);
        }
        self.next_out_seq = seq;
        Ok(true)
    }

    /// Drain all queued ViewModel updates, bounded by the publisher cap.
    pub fn flush_all_updates(&mut self) -> Result<usize, UiIpcError> {
        let mut sent = 0usize;
        while self.flush_update()? {
            sent += 1;
        }
        Ok(sent)
    }

    fn write_ack(&mut self, request_id: u32) -> Result<(), UiIpcError> {
        let seq = self
            .next_out_seq
            .checked_add(1)
            .ok_or(UiIpcError::SequenceOverflow)?;
        let mut envelope = Zeroizing::new(Vec::with_capacity(UI_ENVELOPE_LEN));
        encode_ui_envelope_into(UI_KIND_COMMAND_ACK, seq, &[], &mut envelope);
        if protocol::write_message(
            &mut self.writer,
            &mut self.seq,
            MSG_SYNC_BATCH,
            request_id,
            &envelope,
        )
        .is_err()
        {
            self.closed = true;
            return Err(UiIpcError::Protocol);
        }
        self.next_out_seq = seq;
        Ok(())
    }

    /// Send the final outcome of an accepted command as a bounded protocol v3
    /// `MSG_SYNC_BATCH` frame with a 2-byte static status/error code
    /// (`UI_RESULT_OK` = 0 for success). The UI must not report a send as
    /// successful until it receives this result or an error.
    pub fn write_command_result(&mut self, request_id: u32, code: u16) -> Result<(), UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        if request_id == 0 {
            return Err(UiIpcError::RequestIdMismatch);
        }
        let seq = self
            .next_out_seq
            .checked_add(1)
            .ok_or(UiIpcError::SequenceOverflow)?;
        let mut envelope = Zeroizing::new(Vec::with_capacity(UI_ENVELOPE_LEN + 2));
        encode_ui_envelope_into(
            UI_KIND_COMMAND_RESULT,
            seq,
            &code.to_be_bytes(),
            &mut envelope,
        );
        if protocol::write_message(
            &mut self.writer,
            &mut self.seq,
            MSG_SYNC_BATCH,
            request_id,
            &envelope,
        )
        .is_err()
        {
            self.closed = true;
            return Err(UiIpcError::Protocol);
        }
        self.next_out_seq = seq;
        Ok(())
    }

    fn write_error(&mut self, request_id: u32, code: u16) -> Result<(), UiIpcError> {
        let body = code.to_be_bytes();
        if protocol::write_message(
            &mut self.writer,
            &mut self.seq,
            MSG_ERROR,
            request_id,
            &body,
        )
        .is_err()
        {
            self.closed = true;
            return Err(UiIpcError::Protocol);
        }
        Ok(())
    }

    /// Read and handle one UI command message from the stream. Protocol or
    /// envelope violations mark the server closed and return `Err`; valid
    /// commands are queued with an ack, and queue saturation produces a
    /// bounded `MSG_ERROR(E_QUEUE_FULL)` rejection.
    pub fn poll_command(&mut self) -> Result<UiServerEvent, UiIpcError> {
        if self.closed {
            return Err(UiIpcError::Closed);
        }
        let message = match protocol::read_message(&mut self.reader, &mut self.reasm) {
            Ok(message) => message,
            Err(err) => {
                self.rejects.record_protocol_error(&err);
                self.closed = true;
                return Err(UiIpcError::Protocol);
            }
        };
        if message.msg_type != MSG_SYNC_BATCH {
            self.closed = true;
            return Err(UiIpcError::UnexpectedMessage);
        }
        let (envelope_seq, kind, payload) = match parse_ui_envelope(&message.body) {
            Ok(parts) => parts,
            Err(err) => {
                self.rejects.record_codec_error(&err);
                self.closed = true;
                return Err(UiIpcError::Codec(err));
            }
        };
        if kind != UI_KIND_COMMAND {
            self.closed = true;
            return Err(match kind {
                UI_KIND_VIEW_MODEL | UI_KIND_COMMAND_ACK => UiIpcError::UnexpectedMessage,
                other => {
                    self.rejects.unknown_kind();
                    UiIpcError::UnknownKind(other)
                }
            });
        }
        if envelope_seq <= self.last_command_seq {
            self.rejects.replayed_seq();
            self.closed = true;
            return Err(UiIpcError::Replay);
        }
        if message.request_id == 0 {
            self.closed = true;
            return Err(UiIpcError::RequestIdMismatch);
        }
        if payload.len() > MAX_UI_COMMAND_BYTES {
            self.rejects.oversized();
            let _ = self.write_error(message.request_id, E_FRAME_TOO_LARGE);
            self.closed = true;
            return Err(UiIpcError::Codec(UiCodecError::Oversized {
                len: payload.len(),
                max: MAX_UI_COMMAND_BYTES,
            }));
        }
        let command = match UiCommand::from_json_bytes(payload) {
            Ok(command) => command,
            Err(err) => {
                let _ = self.write_error(message.request_id, E_PROTOCOL);
                self.closed = true;
                return Err(UiIpcError::Codec(err));
            }
        };
        self.last_command_seq = envelope_seq;
        match self.handler.handle(command) {
            Ok(()) => {
                self.write_ack(message.request_id)?;
                Ok(UiServerEvent::CommandAccepted {
                    request_id: message.request_id,
                })
            }
            Err(UiIpcError::Backpressure) => {
                self.rejects.queue_full();
                let _ = self.write_error(message.request_id, E_QUEUE_FULL);
                Ok(UiServerEvent::CommandRejected {
                    request_id: message.request_id,
                    code: E_QUEUE_FULL,
                })
            }
            Err(err) => {
                self.closed = true;
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn encode_command_frame(
        send: &mut SendSeq,
        request_id: u32,
        envelope_seq: u64,
        kind: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut envelope = Vec::new();
        encode_ui_envelope_into(kind, envelope_seq, payload, &mut envelope);
        let mut out = Vec::new();
        protocol::write_message(&mut out, send, MSG_SYNC_BATCH, request_id, &envelope).unwrap();
        out
    }

    fn command_payload(command: &UiCommand) -> Vec<u8> {
        command.to_json_bytes().unwrap()
    }

    #[test]
    fn typed_commands_roundtrip_and_ack_over_protocol_v3() {
        let commands = [
            UiCommand::SendMessage {
                text: "hello core".to_string(),
            },
            UiCommand::VerifyDevice {
                user_id: "@alice:example.test".to_string(),
                device_id: "DEVICE1".to_string(),
            },
            UiCommand::Redact {
                event_id: "$event-1".to_string(),
                reason: Some("duplicate".to_string()),
            },
        ];
        let mut input = Vec::new();
        let mut send = SendSeq::new();
        for (index, command) in commands.iter().enumerate() {
            input.extend_from_slice(&encode_command_frame(
                &mut send,
                index as u32 + 1,
                index as u64 + 1,
                UI_KIND_COMMAND,
                &command_payload(command),
            ));
        }
        let mut output = Vec::new();
        let events;
        let pending;
        {
            let mut server = UiServer::new(input.as_slice(), &mut output);
            events = vec![
                server.poll_command().unwrap(),
                server.poll_command().unwrap(),
                server.poll_command().unwrap(),
            ];
            pending = server.handler().pending();
        }
        for (index, event) in events.iter().enumerate() {
            assert_eq!(
                *event,
                UiServerEvent::CommandAccepted {
                    request_id: index as u32 + 1
                }
            );
        }
        assert_eq!(pending, 3);

        // Three acks came back, one per command, through protocol v3 framing.
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        let mut seq = 0u64;
        for request_id in 1..=3u32 {
            let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
            assert_eq!(message.msg_type, MSG_SYNC_BATCH);
            assert_eq!(message.request_id, request_id);
            let (envelope_seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
            assert_eq!(kind, UI_KIND_COMMAND_ACK);
            assert!(payload.is_empty());
            assert!(envelope_seq > seq);
            seq = envelope_seq;
        }

        // Handler yields the same typed commands in order.
        let mut server = UiServer::new(Cursor::new(Vec::<u8>::new()), Vec::<u8>::new());
        for command in commands {
            server.handler_mut().handle(command).unwrap();
        }
        let got_send = server.handler_mut().next_command().unwrap();
        assert_eq!(
            got_send.command(),
            &UiCommand::SendMessage {
                text: "hello core".to_string()
            }
        );
        let got_verify = server.handler_mut().next_command().unwrap();
        assert_eq!(
            got_verify.command(),
            &UiCommand::VerifyDevice {
                user_id: "@alice:example.test".to_string(),
                device_id: "DEVICE1".to_string()
            }
        );
        let got_redact = server.handler_mut().next_command().unwrap();
        assert_eq!(
            got_redact.command(),
            &UiCommand::Redact {
                event_id: "$event-1".to_string(),
                reason: Some("duplicate".to_string())
            }
        );
        assert!(server.handler_mut().next_command().is_none());
    }

    #[test]
    fn malformed_oversized_and_unknown_messages_fail_closed() {
        // Oversized app payload (still within protocol SYNC_BATCH validation).
        let big = vec![b'A'; MAX_UI_COMMAND_BYTES + 1];
        let mut output = Vec::new();
        let frame = encode_command_frame(&mut SendSeq::new(), 1, 1, UI_KIND_COMMAND, &big);
        let mut server = UiServer::new(frame.as_slice(), &mut output);
        assert!(matches!(
            server.poll_command(),
            Err(UiIpcError::Codec(UiCodecError::Oversized { .. }))
        ));
        assert!(server.is_closed());
        assert_eq!(server.handler().pending(), 0);
        let mut reader: &[u8] = &output;
        let msg = protocol::read_message(&mut reader, &mut Reassembler::new()).unwrap();
        assert_eq!(msg.msg_type, MSG_ERROR);
        assert_eq!(msg.request_id, 1);
        assert_eq!(
            u16::from_be_bytes([msg.body[0], msg.body[1]]),
            E_FRAME_TOO_LARGE
        );

        // Malformed JSON.
        let mut output = Vec::new();
        let frame = encode_command_frame(&mut SendSeq::new(), 2, 1, UI_KIND_COMMAND, b"{not json");
        let mut server = UiServer::new(frame.as_slice(), &mut output);
        assert!(matches!(
            server.poll_command(),
            Err(UiIpcError::Codec(UiCodecError::Malformed(_)))
        ));
        assert!(server.is_closed());

        // Unknown command variant.
        let mut output = Vec::new();
        let frame = encode_command_frame(
            &mut SendSeq::new(),
            3,
            1,
            UI_KIND_COMMAND,
            br#"{"DeleteAccount":{}}"#,
        );
        let mut server = UiServer::new(frame.as_slice(), &mut output);
        assert!(matches!(
            server.poll_command(),
            Err(UiIpcError::Codec(UiCodecError::Malformed(_)))
        ));
        assert!(server.is_closed());

        // Unknown UI message kind.
        let mut output = Vec::new();
        let frame = encode_command_frame(&mut SendSeq::new(), 4, 1, 0x7777, b"{}");
        let mut server = UiServer::new(frame.as_slice(), &mut output);
        assert_eq!(server.poll_command(), Err(UiIpcError::UnknownKind(0x7777)));
        assert!(server.is_closed());

        // Unexpected (valid) protocol message type.
        let mut ping_bytes = Vec::new();
        protocol::write_message(
            &mut ping_bytes,
            &mut SendSeq::new(),
            protocol::MSG_PING,
            5,
            &[],
        )
        .unwrap();
        let mut server = UiServer::new(ping_bytes.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::UnexpectedMessage));
        assert!(server.is_closed());

        // Unknown protocol message type is rejected by protocol v3 validation.
        let header = protocol::FrameHeader {
            version: protocol::PROTOCOL_VERSION,
            msg_type: 0x7f,
            flags: protocol::FLAG_FIN,
            request_id: 6,
            seq: 0,
            total_len: 0,
            session_seq: 1,
        }
        .encode();
        let mut raw = Vec::new();
        raw.extend_from_slice(&(protocol::HEADER_LEN as u32).to_be_bytes());
        raw.extend_from_slice(&header);
        let mut server = UiServer::new(raw.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
        assert!(server.is_closed());

        // Oversized protocol frame is rejected before allocation.
        let mut raw = Vec::new();
        raw.extend_from_slice(&(protocol::MAX_FRAME_PAYLOAD as u32 + 1).to_be_bytes());
        let mut server = UiServer::new(raw.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
        assert!(server.is_closed());
    }

    #[test]
    fn replayed_and_malformed_envelopes_are_rejected() {
        let command = command_payload(&UiCommand::SendMessage {
            text: "replay".to_string(),
        });
        let mut input = Vec::new();
        let mut send = SendSeq::new();
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            1,
            9,
            UI_KIND_COMMAND,
            &command,
        ));
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            2,
            9,
            UI_KIND_COMMAND,
            &command,
        ));
        let mut server = UiServer::new(input.as_slice(), Vec::<u8>::new());
        assert!(matches!(
            server.poll_command(),
            Ok(UiServerEvent::CommandAccepted { request_id: 1 })
        ));
        assert_eq!(server.poll_command(), Err(UiIpcError::Replay));
        assert!(server.is_closed());

        // A SYNC_BATCH shorter than its protocol minimum (and therefore also
        // shorter than a UI envelope) is rejected by protocol v3 validation.
        let header = protocol::FrameHeader {
            version: protocol::PROTOCOL_VERSION,
            msg_type: MSG_SYNC_BATCH,
            flags: protocol::FLAG_FIN,
            request_id: 3,
            seq: 0,
            total_len: 9,
            session_seq: 1,
        }
        .encode();
        let mut raw = Vec::new();
        raw.extend_from_slice(&(protocol::HEADER_LEN as u32 + 9).to_be_bytes());
        raw.extend_from_slice(&header);
        raw.extend_from_slice(&[0u8; 9]);
        let mut server = UiServer::new(raw.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));

        // A command with request_id 0 fails closed.
        let frame = encode_command_frame(&mut SendSeq::new(), 0, 1, UI_KIND_COMMAND, &command);
        let mut server = UiServer::new(frame.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::RequestIdMismatch));
    }

    #[test]
    fn publisher_is_bounded_and_updates_roundtrip() {
        let mut server =
            UiServer::with_capabilities(Cursor::new(Vec::<u8>::new()), Vec::<u8>::new(), 2, 2);
        let mut vm1 = ViewModel::new(indigo_view_model::Status::Online);
        vm1.push_line("core identity ready", indigo_view_model::LineKind::System);
        let mut vm2 = ViewModel::new(indigo_view_model::Status::Connecting);
        vm2.banner = Some("syncing".to_string());
        server.publish(vm1.clone()).unwrap();
        server.publish(vm2.clone()).unwrap();
        assert_eq!(server.publish(vm1.clone()), Err(UiIpcError::Backpressure));
        assert_eq!(server.publisher().pending(), 2);
        let sent = server.flush_all_updates().unwrap();
        assert_eq!(sent, 2);
        assert!(!server.flush_update().unwrap());
        assert_eq!(server.publisher().pending(), 0);
    }

    #[test]
    fn view_model_updates_encode_and_roundtrip_over_protocol_v3() {
        let mut vm = ViewModel::new(indigo_view_model::Status::Online);
        vm.push_line("hello", indigo_view_model::LineKind::Incoming);
        vm.banner = Some("notice".to_string());
        let mut output = Vec::new();
        {
            let mut server = UiServer::new(Cursor::new(Vec::<u8>::new()), &mut output);
            server.publish(vm.clone()).unwrap();
            assert!(server.flush_update().unwrap());
            assert!(!server.flush_update().unwrap());
        }
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
        assert_eq!(message.msg_type, MSG_SYNC_BATCH);
        assert_eq!(message.request_id, 0);
        let (seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(kind, UI_KIND_VIEW_MODEL);
        assert_eq!(ViewModel::from_bounded_json_bytes(payload).unwrap(), vm);
    }

    #[test]
    fn publish_snapshot_without_core_state_is_sanitized_and_roundtrips() {
        let mut output = Vec::new();
        {
            let mut server = UiServer::new(Cursor::new(Vec::<u8>::new()), &mut output);
            server.publish_snapshot(None, None, None).unwrap();
            assert_eq!(server.publisher().pending(), 1);
            assert!(server.flush_update().unwrap());
        }
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
        let (_, kind, payload) = parse_ui_envelope(&message.body).unwrap();
        assert_eq!(kind, UI_KIND_VIEW_MODEL);
        let vm = ViewModel::from_bounded_json_bytes(payload).unwrap();
        assert_eq!(vm.status, indigo_view_model::Status::Offline);
        assert!(vm.transcript.iter().any(|l| l.text == "Core not started."));
        assert!(vm.draft.is_empty());
    }

    #[test]
    fn invalid_view_model_is_never_queued() {
        let mut server = UiServer::new(Cursor::new(Vec::<u8>::new()), Vec::<u8>::new());
        let mut vm = ViewModel::new(indigo_view_model::Status::Online);
        vm.push_line(
            "x".repeat(indigo_view_model::MAX_VIEW_MODEL_LINE_BYTES + 1),
            indigo_view_model::LineKind::System,
        );
        assert!(matches!(
            server.publish(vm),
            Err(UiIpcError::Codec(UiCodecError::Invalid(_)))
        ));
        assert_eq!(server.publisher().pending(), 0);
        assert!(!server.is_closed());
    }

    #[test]
    fn command_handler_backpressure_returns_queue_full_error() {
        let command = command_payload(&UiCommand::SendMessage {
            text: "one".to_string(),
        });
        let mut input = Vec::new();
        let mut send = SendSeq::new();
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            1,
            1,
            UI_KIND_COMMAND,
            &command,
        ));
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            2,
            2,
            UI_KIND_COMMAND,
            &command,
        ));
        let mut output = Vec::new();
        {
            let mut server = UiServer::with_capabilities(input.as_slice(), &mut output, 1, 1);
            assert_eq!(
                server.poll_command().unwrap(),
                UiServerEvent::CommandAccepted { request_id: 1 }
            );
            assert_eq!(
                server.poll_command().unwrap(),
                UiServerEvent::CommandRejected {
                    request_id: 2,
                    code: E_QUEUE_FULL
                }
            );
            assert!(!server.is_closed());
            assert_eq!(server.handler().pending(), 1);
        }
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        let ack = protocol::read_message(&mut reader, &mut reasm).unwrap();
        assert_eq!(ack.msg_type, MSG_SYNC_BATCH);
        assert_eq!(ack.request_id, 1);
        let error = protocol::read_message(&mut reader, &mut reasm).unwrap();
        assert_eq!(error.msg_type, MSG_ERROR);
        assert_eq!(error.request_id, 2);
        assert_eq!(
            u16::from_be_bytes([error.body[0], error.body[1]]),
            E_QUEUE_FULL
        );
    }

    #[test]
    fn peer_identity_line_is_checked_before_serving() {
        let mut reader: &[u8] = b"violet-ipc 1 indigo-ui\nrest";
        assert!(read_peer_identity(&mut reader).is_ok());
        assert_eq!(reader, b"rest");
        let mut wrong: &[u8] = b"violet-ipc 1 ipc-rogue\n";
        assert_eq!(
            read_peer_identity(&mut wrong),
            Err(UiIpcError::PeerRejected)
        );
        let mut truncated: &[u8] = b"violet-ipc 1 indigo-";
        assert_eq!(
            read_peer_identity(&mut truncated),
            Err(UiIpcError::PeerRejected)
        );
        let mut server = UiServer::new(&b"violet-ipc 1 indigo-ui\n"[..], Vec::<u8>::new());
        assert!(server.accept_peer().is_ok());
        let mut server = UiServer::new(&b"violet-ipc 1 other\n"[..], Vec::<u8>::new());
        assert_eq!(server.accept_peer(), Err(UiIpcError::PeerRejected));
        assert!(server.is_closed());
    }

    #[test]
    fn command_result_frame_is_bounded_and_correlated() {
        let mut output = Vec::new();
        {
            let mut server = UiServer::new(Cursor::new(Vec::<u8>::new()), &mut output);
            assert_eq!(
                server.write_command_result(0, 0),
                Err(UiIpcError::RequestIdMismatch)
            );
            server
                .write_command_result(7, indigo_view_model::UI_RESULT_OK)
                .unwrap();
            server
                .write_command_result(8, crate::protocol::E_QUEUE_FULL)
                .unwrap();
        }
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        for (request_id, code) in [(7u32, 0u16), (8, crate::protocol::E_QUEUE_FULL)] {
            let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
            assert_eq!(message.msg_type, MSG_SYNC_BATCH);
            assert_eq!(message.request_id, request_id);
            let (seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
            assert!(seq > 0);
            assert_eq!(kind, UI_KIND_COMMAND_RESULT);
            assert_eq!(payload, &code.to_be_bytes());
            assert!(indigo_view_model::validate_ui_payload(kind, payload.len()).is_ok());
        }
    }

    #[test]
    fn zero_or_decreasing_envelope_sequences_are_rejected() {
        let command = command_payload(&UiCommand::SendMessage {
            text: "sequence-edge".to_string(),
        });

        // Envelope sequence 0 is never a valid command sequence.
        let frame = encode_command_frame(&mut SendSeq::new(), 1, 0, UI_KIND_COMMAND, &command);
        let mut server = UiServer::new(frame.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::Replay));
        assert!(server.is_closed());
        assert_eq!(server.handler().pending(), 0);

        // A lower envelope sequence arriving after an accepted command is a
        // replay/out-of-order violation; the already queued command is kept
        // but no second command is queued.
        let mut input = Vec::new();
        let mut send = SendSeq::new();
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            1,
            5,
            UI_KIND_COMMAND,
            &command,
        ));
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            2,
            4,
            UI_KIND_COMMAND,
            &command,
        ));
        let mut output = Vec::new();
        {
            let mut server = UiServer::new(input.as_slice(), &mut output);
            assert_eq!(
                server.poll_command().unwrap(),
                UiServerEvent::CommandAccepted { request_id: 1 }
            );
            assert_eq!(server.poll_command(), Err(UiIpcError::Replay));
            assert!(server.is_closed());
            assert_eq!(server.handler().pending(), 1);
        }
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        let ack = protocol::read_message(&mut reader, &mut reasm).unwrap();
        assert_eq!(ack.msg_type, MSG_SYNC_BATCH);
        assert_eq!(ack.request_id, 1);
        assert!(protocol::read_message(&mut reader, &mut reasm).is_err());
    }

    #[test]
    fn rapid_command_burst_over_cap_is_bounded_and_deterministic() {
        let command = command_payload(&UiCommand::SendMessage {
            text: "burst".to_string(),
        });
        let mut input = Vec::new();
        let mut send = SendSeq::new();
        for i in 1..=32u32 {
            input.extend_from_slice(&encode_command_frame(
                &mut send,
                i,
                u64::from(i),
                UI_KIND_COMMAND,
                &command,
            ));
        }
        let mut output = Vec::new();
        {
            let mut server = UiServer::with_capabilities(input.as_slice(), &mut output, 1, 4);
            for i in 1..=32u32 {
                let event = server.poll_command().unwrap();
                if i <= 4 {
                    assert_eq!(event, UiServerEvent::CommandAccepted { request_id: i });
                } else {
                    assert_eq!(
                        event,
                        UiServerEvent::CommandRejected {
                            request_id: i,
                            code: E_QUEUE_FULL
                        }
                    );
                }
                assert!(!server.is_closed());
            }
            assert_eq!(server.handler().pending(), 4);
            for _ in 0..4 {
                assert!(server.handler_mut().next_command().is_some());
            }
            assert_eq!(server.handler().pending(), 0);
        }
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        for i in 1..=32u32 {
            let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
            assert_eq!(message.request_id, i);
            if i <= 4 {
                assert_eq!(message.msg_type, MSG_SYNC_BATCH);
                let (_, kind, payload) = parse_ui_envelope(&message.body).unwrap();
                assert_eq!(kind, UI_KIND_COMMAND_ACK);
                assert!(payload.is_empty());
            } else {
                assert_eq!(message.msg_type, MSG_ERROR);
                assert_eq!(message.body.as_slice(), &E_QUEUE_FULL.to_be_bytes());
            }
        }
        assert!(protocol::read_message(&mut reader, &mut reasm).is_err());
    }

    #[test]
    fn view_model_publisher_burst_over_cap_is_bounded_and_flushes_cleanly() {
        let mut output = Vec::new();
        {
            let mut server =
                UiServer::with_capabilities(Cursor::new(Vec::<u8>::new()), &mut output, 3, 1);
            for i in 0..64 {
                let mut vm = ViewModel::new(indigo_view_model::Status::Online);
                vm.push_line(format!("line {i}"), indigo_view_model::LineKind::System);
                if i < 3 {
                    assert_eq!(server.publish(vm), Ok(()));
                } else {
                    assert_eq!(server.publish(vm), Err(UiIpcError::Backpressure));
                }
                assert_eq!(server.publisher().pending(), (i + 1).min(3));
            }
            assert_eq!(server.flush_all_updates().unwrap(), 3);
            assert_eq!(server.publisher().pending(), 0);
            assert!(!server.flush_update().unwrap());
        }
        let mut reader: &[u8] = &output;
        let mut reasm = Reassembler::new();
        for expected_seq in 1..=3u64 {
            let message = protocol::read_message(&mut reader, &mut reasm).unwrap();
            assert_eq!(message.msg_type, MSG_SYNC_BATCH);
            let (seq, kind, payload) = parse_ui_envelope(&message.body).unwrap();
            assert_eq!((seq, kind), (expected_seq, UI_KIND_VIEW_MODEL));
            let vm = ViewModel::from_bounded_json_bytes(payload).unwrap();
            assert_eq!(vm.transcript.len(), 1);
        }
        assert!(protocol::read_message(&mut reader, &mut reasm).is_err());
    }

    #[test]
    fn peer_disconnect_mid_message_fails_closed_without_queued_command() {
        // Truncated payload of a single frame.
        let mut short = 40u32.to_be_bytes().to_vec();
        short.extend_from_slice(&[0u8; protocol::HEADER_LEN]);
        let mut output = Vec::new();
        {
            let mut server = UiServer::new(short.as_slice(), &mut output);
            assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
            assert!(server.is_closed());
            assert_eq!(server.handler().pending(), 0);
        }
        assert!(output.is_empty());

        // Disconnect between chunks of a multi-frame protocol v3 message.
        let mut send = SendSeq::new();
        let frames = protocol::encode_message(
            MSG_SYNC_BATCH,
            1,
            &mut send,
            &vec![0u8; protocol::MAX_CHUNK_DATA + 100],
        )
        .unwrap();
        assert!(frames.len() >= 2);
        let first_only = frames[0].as_slice().to_vec();
        let mut output = Vec::new();
        {
            let mut server = UiServer::new(first_only.as_slice(), &mut output);
            assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
            assert!(server.is_closed());
            assert_eq!(server.handler().pending(), 0);
        }
        assert!(output.is_empty());
    }

    #[test]
    fn reject_counters_increment_for_malformed_and_replayed_inputs() {
        let command = command_payload(&UiCommand::SendMessage {
            text: "counters".to_string(),
        });

        // Oversized UI payload (still within protocol v3 SYNC_BATCH limits).
        let big = vec![b'A'; MAX_UI_COMMAND_BYTES + 1];
        let frame = encode_command_frame(&mut SendSeq::new(), 1, 1, UI_KIND_COMMAND, &big);
        let mut server = UiServer::new(frame.as_slice(), Vec::<u8>::new());
        assert_eq!(server.reject_counts(), RejectCounts::default());
        assert!(matches!(
            server.poll_command(),
            Err(UiIpcError::Codec(UiCodecError::Oversized { .. }))
        ));
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                oversized: 1,
                ..RejectCounts::default()
            }
        );

        // Oversized protocol frame rejected before allocation.
        let raw = (protocol::MAX_FRAME_PAYLOAD as u32 + 1)
            .to_be_bytes()
            .to_vec();
        let mut server = UiServer::new(raw.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                oversized: 1,
                ..RejectCounts::default()
            }
        );

        // Peer disconnect mid-frame is a truncated frame.
        let mut short = 40u32.to_be_bytes().to_vec();
        short.extend_from_slice(&[0u8; protocol::HEADER_LEN]);
        let mut server = UiServer::new(short.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                truncated: 1,
                ..RejectCounts::default()
            }
        );

        // Unknown UI envelope kind.
        let frame = encode_command_frame(&mut SendSeq::new(), 2, 1, 0x7777, b"{}");
        let mut server = UiServer::new(frame.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::UnknownKind(0x7777)));
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                unknown_kind: 1,
                ..RejectCounts::default()
            }
        );

        // Unknown protocol message type.
        let header = protocol::FrameHeader {
            version: protocol::PROTOCOL_VERSION,
            msg_type: 0x7f,
            flags: protocol::FLAG_FIN,
            request_id: 6,
            seq: 0,
            total_len: 0,
            session_seq: 1,
        }
        .encode();
        let mut raw = Vec::new();
        raw.extend_from_slice(&(protocol::HEADER_LEN as u32).to_be_bytes());
        raw.extend_from_slice(&header);
        let mut server = UiServer::new(raw.as_slice(), Vec::<u8>::new());
        assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                unknown_kind: 1,
                ..RejectCounts::default()
            }
        );

        // Replayed UI envelope sequence.
        let mut input = Vec::new();
        let mut send = SendSeq::new();
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            1,
            9,
            UI_KIND_COMMAND,
            &command,
        ));
        input.extend_from_slice(&encode_command_frame(
            &mut send,
            2,
            9,
            UI_KIND_COMMAND,
            &command,
        ));
        let mut output = Vec::new();
        let mut server = UiServer::new(input.as_slice(), &mut output);
        assert_eq!(
            server.poll_command().unwrap(),
            UiServerEvent::CommandAccepted { request_id: 1 }
        );
        assert_eq!(server.reject_counts(), RejectCounts::default());
        assert_eq!(server.poll_command(), Err(UiIpcError::Replay));
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                replayed_seq: 1,
                ..RejectCounts::default()
            }
        );

        // Replayed protocol v3 session_seq (fresh sender reuses session_seq 1).
        let mut input = Vec::new();
        input.extend_from_slice(&encode_command_frame(
            &mut SendSeq::new(),
            1,
            1,
            UI_KIND_COMMAND,
            &command,
        ));
        input.extend_from_slice(&encode_command_frame(
            &mut SendSeq::new(),
            2,
            2,
            UI_KIND_COMMAND,
            &command,
        ));
        let mut output = Vec::new();
        let mut server = UiServer::new(input.as_slice(), &mut output);
        assert_eq!(
            server.poll_command().unwrap(),
            UiServerEvent::CommandAccepted { request_id: 1 }
        );
        assert_eq!(server.poll_command(), Err(UiIpcError::Protocol));
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                replayed_seq: 1,
                ..RejectCounts::default()
            }
        );
    }

    #[test]
    fn reject_counters_increment_for_queue_full_backpressure() {
        let command = command_payload(&UiCommand::SendMessage {
            text: "burst".to_string(),
        });
        let mut input = Vec::new();
        let mut send = SendSeq::new();
        for request_id in 1..=4u32 {
            input.extend_from_slice(&encode_command_frame(
                &mut send,
                request_id,
                u64::from(request_id),
                UI_KIND_COMMAND,
                &command,
            ));
        }
        let mut output = Vec::new();
        let mut server = UiServer::with_capabilities(input.as_slice(), &mut output, 1, 1);
        assert_eq!(
            server.poll_command().unwrap(),
            UiServerEvent::CommandAccepted { request_id: 1 }
        );
        assert_eq!(server.reject_counts(), RejectCounts::default());
        for request_id in 2..=4u32 {
            assert_eq!(
                server.poll_command().unwrap(),
                UiServerEvent::CommandRejected {
                    request_id,
                    code: E_QUEUE_FULL
                }
            );
        }
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                queue_full: 3,
                ..RejectCounts::default()
            }
        );

        // Publisher saturation counts the same queue_full reject reason.
        let mut server =
            UiServer::with_capabilities(Cursor::new(Vec::<u8>::new()), Vec::<u8>::new(), 1, 1);
        server
            .publish(ViewModel::new(indigo_view_model::Status::Online))
            .unwrap();
        assert_eq!(
            server.publish(ViewModel::new(indigo_view_model::Status::Online)),
            Err(UiIpcError::Backpressure)
        );
        assert_eq!(
            server.publish_snapshot(None, None, None),
            Err(UiIpcError::Backpressure)
        );
        assert_eq!(
            server.reject_counts(),
            RejectCounts {
                queue_full: 2,
                ..RejectCounts::default()
            }
        );
    }

    #[test]
    fn errors_never_echo_command_text() {
        let canary = "INDIGO-UI-IPC-CANARY-4f1c9a";
        let command = UiCommand::SendMessage {
            text: canary.to_string(),
        };
        let debug = format!("{command:?}");
        assert!(!debug.contains(canary));
        let command_text = command_payload(&command);
        let bad = format!("{{\"bad\":\"{canary}\"}}");
        let err = UiCommand::from_json_bytes(bad.as_bytes()).unwrap_err();
        let message = format!("{err} {err:?}");
        assert!(!message.contains(canary));
        assert!(!command_text.is_empty());
    }
}

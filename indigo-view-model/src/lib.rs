//! Shared, sanitized view model and typed UI command schema between
//! `indigo-core` (producer/command handler) and `indigo-ui` (client/renderer).
//!
//! Pure display/command data: the view model never carries keys, cipher state,
//! the access token, user/device identifiers or message metadata. `indigo-core`
//! produces a snapshot through its single read-only accessor and serializes it
//! with the bounded helpers; `indigo-ui` emits typed [`UiCommand`] values. The
//! bytes travel in a 10-byte UI envelope inside the unchanged bounded
//! protocol v3 `MSG_SYNC_BATCH` transport message; all payload/queue/envelope
//! caps are defined here and shared by both sides.
//!
//! This is a leaf crate: no network, filesystem, UI-rendering or crypto
//! dependencies; it only carries the shared types, bounds and JSON encoding.
#![forbid(unsafe_code)]

use std::fmt;

use serde::{Deserialize, Serialize};

/// Connection status shown in the status bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Offline,
    Connecting,
    Online,
    Error,
}

impl Status {
    pub const fn label(self) -> &'static str {
        match self {
            Status::Offline => "Offline",
            Status::Connecting => "Connecting",
            Status::Online => "Online",
            Status::Error => "Error",
        }
    }
}

/// Visual class of a transcript line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineKind {
    Incoming,
    Outgoing,
    System,
}

/// One already-wrapped-or-to-be-wrapped transcript line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub text: String,
    pub kind: LineKind,
}

impl Line {
    pub fn new(text: impl Into<String>, kind: LineKind) -> Self {
        Line {
            text: text.into(),
            kind,
        }
    }
}

/// The complete, bounded, redacted UI state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewModel {
    pub status: Status,
    pub transcript: Vec<Line>,
    pub draft: String,
    /// Cursor position in Unicode scalar values (chars) into `draft`.
    pub cursor: usize,
    pub banner: Option<String>,
}

impl ViewModel {
    pub fn new(status: Status) -> Self {
        ViewModel {
            status,
            transcript: Vec::new(),
            draft: String::new(),
            cursor: 0,
            banner: None,
        }
    }

    /// Cursor clamped to the number of characters in the draft.
    pub fn clamped_cursor(&self) -> usize {
        self.cursor.min(self.draft.chars().count())
    }

    pub fn push_line(&mut self, text: impl Into<String>, kind: LineKind) {
        self.transcript.push(Line::new(text, kind));
    }

    /// Serialize for the IPC message (protocol v3 framing carries these bytes
    /// unchanged). Deterministic JSON for tests.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Decode a serialized [`ViewModel`] received over IPC.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    /// Enforce the bounded UI view-model structure used on the live IPC path.
    pub fn validate_bounds(&self) -> Result<(), UiCodecError> {
        if self.transcript.len() > MAX_VIEW_MODEL_LINES {
            return Err(UiCodecError::Invalid("view model transcript lines"));
        }
        let mut approx = 128usize;
        for line in &self.transcript {
            if line.text.len() > MAX_VIEW_MODEL_LINE_BYTES {
                return Err(UiCodecError::Invalid("view model line length"));
            }
            approx = approx.saturating_add(line.text.len()).saturating_add(32);
        }
        if self.draft.len() > MAX_VIEW_MODEL_DRAFT_BYTES {
            return Err(UiCodecError::Invalid("view model draft length"));
        }
        if let Some(banner) = &self.banner {
            if banner.len() > MAX_VIEW_MODEL_BANNER_BYTES {
                return Err(UiCodecError::Invalid("view model banner length"));
            }
        }
        approx = approx
            .saturating_add(self.draft.len())
            .saturating_add(self.banner.as_deref().map_or(0, str::len));
        if approx > MAX_VIEW_MODEL_BYTES {
            return Err(UiCodecError::Oversized {
                len: approx,
                max: MAX_VIEW_MODEL_BYTES,
            });
        }
        Ok(())
    }

    /// Validate bounds and serialize a bounded view-model update payload.
    /// Callers must hold the returned bytes in a `Zeroizing` buffer.
    pub fn to_bounded_json_bytes(&self) -> Result<Vec<u8>, UiCodecError> {
        self.validate_bounds()?;
        let bytes = self
            .to_json_bytes()
            .map_err(|_| UiCodecError::Malformed("view model json"))?;
        if bytes.len() > MAX_VIEW_MODEL_BYTES {
            return Err(UiCodecError::Oversized {
                len: bytes.len(),
                max: MAX_VIEW_MODEL_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decode a bounded view-model update payload, failing closed on oversized
    /// or out-of-bounds data.
    pub fn from_bounded_json_bytes(bytes: &[u8]) -> Result<Self, UiCodecError> {
        if bytes.len() > MAX_VIEW_MODEL_BYTES {
            return Err(UiCodecError::Oversized {
                len: bytes.len(),
                max: MAX_VIEW_MODEL_BYTES,
            });
        }
        let vm: ViewModel = serde_json::from_slice(bytes)
            .map_err(|_| UiCodecError::Malformed("view model json"))?;
        vm.validate_bounds()?;
        Ok(vm)
    }
}

/// UI IPC payload bounds (shared by indigo-core and indigo-ui).
pub const MAX_VIEW_MODEL_BYTES: usize = 65_536;
pub const MAX_VIEW_MODEL_LINES: usize = 64;
pub const MAX_VIEW_MODEL_LINE_BYTES: usize = 32_768;
pub const MAX_VIEW_MODEL_DRAFT_BYTES: usize = 16_384;
pub const MAX_VIEW_MODEL_BANNER_BYTES: usize = 512;
pub const MAX_UI_COMMAND_BYTES: usize = 16_384;
pub const MAX_COMMAND_TEXT_BYTES: usize = 8_192;
pub const MAX_COMMAND_ID_BYTES: usize = 255;
pub const MAX_COMMAND_REASON_BYTES: usize = 512;

/// Bounded UI envelope carried inside the unchanged protocol v3
/// `MSG_SYNC_BATCH` transport message: `seq u64 BE || kind u16 BE || payload`.
pub const UI_ENVELOPE_LEN: usize = 10;
pub const UI_KIND_VIEW_MODEL: u16 = 1;
pub const UI_KIND_COMMAND: u16 = 2;
pub const UI_KIND_COMMAND_ACK: u16 = 3;
/// Final command result: 2-byte big-endian status/error code (`UI_RESULT_OK`
/// for success, a static protocol error code otherwise).
pub const UI_KIND_COMMAND_RESULT: u16 = 4;
pub const UI_RESULT_OK: u16 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiCodecError {
    Oversized { len: usize, max: usize },
    Malformed(&'static str),
    Invalid(&'static str),
}

impl fmt::Display for UiCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UiCodecError::Oversized { len, max } => {
                write!(f, "ui payload length {len} exceeds cap {max}")
            }
            UiCodecError::Malformed(why) => write!(f, "malformed ui payload: {why}"),
            UiCodecError::Invalid(why) => write!(f, "invalid ui payload: {why}"),
        }
    }
}

impl std::error::Error for UiCodecError {}

/// Write the 10-byte UI envelope header followed by `payload` into `out`.
/// Callers keep `out` in a `Zeroizing` buffer.
pub fn encode_ui_envelope_into(kind: u16, seq: u64, payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(payload);
}

/// Parse the 10-byte UI envelope header and return `(seq, kind, payload)`.
pub fn parse_ui_envelope(body: &[u8]) -> Result<(u64, u16, &[u8]), UiCodecError> {
    if body.len() < UI_ENVELOPE_LEN {
        return Err(UiCodecError::Malformed("short ui envelope"));
    }
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&body[..8]);
    let seq = u64::from_be_bytes(seq_bytes);
    let kind = u16::from_be_bytes([body[8], body[9]]);
    Ok((seq, kind, &body[UI_ENVELOPE_LEN..]))
}

/// Validate the application payload length for a UI message kind.
pub fn validate_ui_payload(kind: u16, payload_len: usize) -> Result<(), UiCodecError> {
    match kind {
        UI_KIND_VIEW_MODEL => {
            if payload_len > MAX_VIEW_MODEL_BYTES {
                Err(UiCodecError::Oversized {
                    len: payload_len,
                    max: MAX_VIEW_MODEL_BYTES,
                })
            } else {
                Ok(())
            }
        }
        UI_KIND_COMMAND => {
            if payload_len > MAX_UI_COMMAND_BYTES {
                Err(UiCodecError::Oversized {
                    len: payload_len,
                    max: MAX_UI_COMMAND_BYTES,
                })
            } else {
                Ok(())
            }
        }
        UI_KIND_COMMAND_ACK => {
            if payload_len == 0 {
                Ok(())
            } else {
                Err(UiCodecError::Malformed("command ack payload"))
            }
        }
        UI_KIND_COMMAND_RESULT => {
            if payload_len == 2 {
                Ok(())
            } else {
                Err(UiCodecError::Malformed("command result payload"))
            }
        }
        _ => Err(UiCodecError::Invalid("unknown ui message kind")),
    }
}

/// Typed user commands emitted by `indigo-ui` to `indigo-core` over the UI IPC
/// channel. No keys, tokens or session material; `Debug` never prints bodies
/// or identifiers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum UiCommand {
    SendMessage {
        text: String,
    },
    VerifyDevice {
        user_id: String,
        device_id: String,
    },
    Redact {
        event_id: String,
        reason: Option<String>,
    },
}

impl fmt::Debug for UiCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UiCommand::SendMessage { text } => f
                .debug_struct("SendMessage")
                .field("text_len", &text.len())
                .finish(),
            UiCommand::VerifyDevice { user_id, device_id } => f
                .debug_struct("VerifyDevice")
                .field("user_id_len", &user_id.len())
                .field("device_id_len", &device_id.len())
                .finish(),
            UiCommand::Redact { event_id, reason } => f
                .debug_struct("Redact")
                .field("event_id_len", &event_id.len())
                .field("reason_len", &reason.as_deref().map_or(0, str::len))
                .finish(),
        }
    }
}

fn validate_identifier(label: &'static str, value: &str) -> Result<(), UiCodecError> {
    if value.is_empty()
        || value.len() > MAX_COMMAND_ID_BYTES
        || !value.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(UiCodecError::Invalid(label));
    }
    Ok(())
}

impl UiCommand {
    pub fn validate(&self) -> Result<(), UiCodecError> {
        match self {
            UiCommand::SendMessage { text } => {
                if text.is_empty() || text.len() > MAX_COMMAND_TEXT_BYTES {
                    return Err(UiCodecError::Invalid("send text length"));
                }
                if text.contains('\0') {
                    return Err(UiCodecError::Invalid("send text nul"));
                }
            }
            UiCommand::VerifyDevice { user_id, device_id } => {
                validate_identifier("verify user_id", user_id)?;
                validate_identifier("verify device_id", device_id)?;
            }
            UiCommand::Redact { event_id, reason } => {
                validate_identifier("redact event_id", event_id)?;
                if let Some(reason) = reason {
                    if reason.len() > MAX_COMMAND_REASON_BYTES || reason.contains('\0') {
                        return Err(UiCodecError::Invalid("redact reason length"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate and serialize a typed command payload. Callers must hold the
    /// returned bytes in a `Zeroizing` buffer.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, UiCodecError> {
        self.validate()?;
        let bytes =
            serde_json::to_vec(self).map_err(|_| UiCodecError::Malformed("command json"))?;
        if bytes.len() > MAX_UI_COMMAND_BYTES {
            return Err(UiCodecError::Oversized {
                len: bytes.len(),
                max: MAX_UI_COMMAND_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decode and validate a typed command payload, failing closed on
    /// oversized, malformed or unknown commands.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, UiCodecError> {
        if bytes.len() > MAX_UI_COMMAND_BYTES {
            return Err(UiCodecError::Oversized {
                len: bytes.len(),
                max: MAX_UI_COMMAND_BYTES,
            });
        }
        let command: UiCommand =
            serde_json::from_slice(bytes).map_err(|_| UiCodecError::Malformed("command json"))?;
        command.validate()?;
        Ok(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_model_json_roundtrip_and_cursor_clamp() {
        let mut vm = ViewModel::new(Status::Online);
        vm.push_line("hello", LineKind::Incoming);
        vm.draft = "مرحبا".to_string();
        vm.cursor = 99;
        vm.banner = Some("notice".to_string());
        let bytes = vm.to_json_bytes().unwrap();
        let decoded = ViewModel::from_json_bytes(&bytes).unwrap();
        assert_eq!(decoded, vm);
        assert_eq!(decoded.clamped_cursor(), 5);
        assert_eq!(Status::Offline.label(), "Offline");
        assert_eq!(Status::Error.label(), "Error");
    }

    #[test]
    fn line_constructor_and_empty_view_model() {
        let vm = ViewModel::new(Status::Offline);
        assert!(vm.transcript.is_empty());
        assert_eq!(vm.clamped_cursor(), 0);
        let line = Line::new("text", LineKind::System);
        assert_eq!(line.text, "text");
        assert_eq!(line.kind, LineKind::System);
    }

    #[test]
    fn ui_commands_roundtrip_and_validate_bounds() {
        let commands = [
            UiCommand::SendMessage {
                text: "hello world".to_string(),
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
        for command in commands {
            let bytes = command.to_json_bytes().unwrap();
            assert!(bytes.len() <= MAX_UI_COMMAND_BYTES);
            let decoded = UiCommand::from_json_bytes(&bytes).unwrap();
            assert_eq!(decoded, command);
        }
        assert!(UiCommand::SendMessage {
            text: String::new()
        }
        .validate()
        .is_err());
        assert!(UiCommand::SendMessage {
            text: "x".repeat(MAX_COMMAND_TEXT_BYTES + 1)
        }
        .validate()
        .is_err());
        assert!(UiCommand::VerifyDevice {
            user_id: "bad id".to_string(),
            device_id: "DEVICE1".to_string(),
        }
        .validate()
        .is_err());
        assert!(UiCommand::from_json_bytes(br#"{"DeleteAccount":{}}"#).is_err());
        assert!(UiCommand::from_json_bytes(br#"{"SendMessage":{"text":"hi","extra":1}}"#).is_err());
        assert!(UiCommand::from_json_bytes(&vec![b' '; MAX_UI_COMMAND_BYTES + 1]).is_err());
        let debug = format!(
            "{:?}",
            UiCommand::SendMessage {
                text: "secret-body".to_string()
            }
        );
        assert!(!debug.contains("secret-body"));
        assert!(debug.contains("text_len"));
    }

    #[test]
    fn ui_envelope_roundtrip_and_payload_caps() {
        let mut envelope = Vec::new();
        encode_ui_envelope_into(UI_KIND_VIEW_MODEL, 7, b"payload", &mut envelope);
        assert_eq!(envelope.len(), UI_ENVELOPE_LEN + 7);
        let (seq, kind, payload) = parse_ui_envelope(&envelope).unwrap();
        assert_eq!(
            (seq, kind, payload),
            (7, UI_KIND_VIEW_MODEL, b"payload".as_slice())
        );
        assert!(parse_ui_envelope(&envelope[..UI_ENVELOPE_LEN - 1]).is_err());
        assert!(validate_ui_payload(UI_KIND_COMMAND_ACK, 0).is_ok());
        assert!(validate_ui_payload(UI_KIND_COMMAND_ACK, 1).is_err());
        assert!(validate_ui_payload(UI_KIND_COMMAND_RESULT, 2).is_ok());
        assert!(validate_ui_payload(UI_KIND_COMMAND_RESULT, 0).is_err());
        assert!(validate_ui_payload(UI_KIND_COMMAND_RESULT, 3).is_err());
        assert_eq!(UI_RESULT_OK, 0);
        assert!(validate_ui_payload(UI_KIND_VIEW_MODEL, MAX_VIEW_MODEL_BYTES).is_ok());
        assert!(validate_ui_payload(UI_KIND_VIEW_MODEL, MAX_VIEW_MODEL_BYTES + 1).is_err());
        assert!(validate_ui_payload(UI_KIND_COMMAND, MAX_UI_COMMAND_BYTES + 1).is_err());
        assert!(validate_ui_payload(0x9999, 0).is_err());
    }

    #[test]
    fn bounded_view_model_rejects_oversized_and_out_of_bounds() {
        let mut vm = ViewModel::new(Status::Online);
        vm.push_line("ok", LineKind::System);
        let bytes = vm.to_bounded_json_bytes().unwrap();
        let decoded = ViewModel::from_bounded_json_bytes(&bytes).unwrap();
        assert_eq!(decoded, vm);
        assert!(ViewModel::from_bounded_json_bytes(&vec![b' '; MAX_VIEW_MODEL_BYTES + 1]).is_err());
        let mut too_many = ViewModel::new(Status::Online);
        for i in 0..=MAX_VIEW_MODEL_LINES {
            too_many.push_line(format!("line {i}"), LineKind::System);
        }
        assert!(too_many.to_bounded_json_bytes().is_err());
        let mut too_long = ViewModel::new(Status::Online);
        too_long.push_line("x".repeat(MAX_VIEW_MODEL_LINE_BYTES + 1), LineKind::System);
        assert!(too_long.to_bounded_json_bytes().is_err());
        let mut too_big_draft = ViewModel::new(Status::Online);
        too_big_draft.draft = "d".repeat(MAX_VIEW_MODEL_DRAFT_BYTES + 1);
        assert!(too_big_draft.to_bounded_json_bytes().is_err());
        assert!(ViewModel::from_bounded_json_bytes(b"{not json}").is_err());
    }

    #[test]
    fn ui_envelope_truncation_and_payload_boundaries_are_typed_errors() {
        for len in 0..UI_ENVELOPE_LEN {
            let body = vec![0u8; len];
            assert_eq!(
                parse_ui_envelope(&body),
                Err(UiCodecError::Malformed("short ui envelope"))
            );
        }
        let mut envelope = Vec::new();
        encode_ui_envelope_into(UI_KIND_VIEW_MODEL, u64::MAX, b"", &mut envelope);
        let (seq, kind, payload) = parse_ui_envelope(&envelope).unwrap();
        assert_eq!(
            (seq, kind, payload),
            (u64::MAX, UI_KIND_VIEW_MODEL, b"".as_slice())
        );
        assert!(validate_ui_payload(UI_KIND_VIEW_MODEL, MAX_VIEW_MODEL_BYTES).is_ok());
        assert!(matches!(
            validate_ui_payload(UI_KIND_VIEW_MODEL, MAX_VIEW_MODEL_BYTES + 1),
            Err(UiCodecError::Oversized { len, max })
                if len == MAX_VIEW_MODEL_BYTES + 1 && max == MAX_VIEW_MODEL_BYTES
        ));
        assert!(validate_ui_payload(UI_KIND_COMMAND, MAX_UI_COMMAND_BYTES).is_ok());
        assert!(matches!(
            validate_ui_payload(UI_KIND_COMMAND, MAX_UI_COMMAND_BYTES + 1),
            Err(UiCodecError::Oversized { len, max })
                if len == MAX_UI_COMMAND_BYTES + 1 && max == MAX_UI_COMMAND_BYTES
        ));
        for len in [0usize, 1, 3, usize::MAX] {
            assert_eq!(
                validate_ui_payload(UI_KIND_COMMAND_RESULT, len),
                Err(UiCodecError::Malformed("command result payload"))
            );
        }
        for len in [1usize, 2, 16] {
            assert_eq!(
                validate_ui_payload(UI_KIND_COMMAND_ACK, len),
                Err(UiCodecError::Malformed("command ack payload"))
            );
        }
        for kind in [0u16, 5, u16::MAX] {
            assert_eq!(
                validate_ui_payload(kind, 0),
                Err(UiCodecError::Invalid("unknown ui message kind"))
            );
        }
    }

    #[test]
    fn bounded_decoders_reject_oversize_bytes_before_json_parsing() {
        let oversized_vm = vec![b'{'; MAX_VIEW_MODEL_BYTES + 1];
        assert!(matches!(
            ViewModel::from_bounded_json_bytes(&oversized_vm),
            Err(UiCodecError::Oversized { len, max })
                if len == MAX_VIEW_MODEL_BYTES + 1 && max == MAX_VIEW_MODEL_BYTES
        ));
        let exact_vm_garbage = vec![b'{'; MAX_VIEW_MODEL_BYTES];
        assert_eq!(
            ViewModel::from_bounded_json_bytes(&exact_vm_garbage),
            Err(UiCodecError::Malformed("view model json"))
        );

        let oversized_cmd = vec![b' '; MAX_UI_COMMAND_BYTES + 1];
        assert!(matches!(
            UiCommand::from_json_bytes(&oversized_cmd),
            Err(UiCodecError::Oversized { len, max })
                if len == MAX_UI_COMMAND_BYTES + 1 && max == MAX_UI_COMMAND_BYTES
        ));
        let exact_cmd_garbage = vec![b'{'; MAX_UI_COMMAND_BYTES];
        assert_eq!(
            UiCommand::from_json_bytes(&exact_cmd_garbage),
            Err(UiCodecError::Malformed("command json"))
        );

        let mut vm = ViewModel::new(Status::Online);
        vm.push_line("x".repeat(MAX_VIEW_MODEL_LINE_BYTES + 1), LineKind::System);
        let oversized_line_json = vm.to_json_bytes().unwrap();
        assert_eq!(
            ViewModel::from_bounded_json_bytes(&oversized_line_json),
            Err(UiCodecError::Invalid("view model line length"))
        );
    }
}

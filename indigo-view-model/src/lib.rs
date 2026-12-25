//! Shared, sanitized view model between `indigo-core` (producer) and
//! `indigo-ui` (renderer).
//!
//! Pure display data: it never carries keys, cipher state, the access token,
//! user/device identifiers or message metadata. `indigo-core` produces one
//! through its single read-only accessor and serializes it with
//! [`ViewModel::to_json_bytes`]; the bytes travel opaquely over the unchanged
//! protocol v3 framing.
//!
//! This is a leaf crate: no network, filesystem, UI-rendering or crypto
//! dependencies; it only carries the shared display types and their JSON
//! encoding.
#![forbid(unsafe_code)]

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
}

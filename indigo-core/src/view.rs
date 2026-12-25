//! Read-only, sanitized view-model accessor for the shared
//! `indigo-view-model` types used by `indigo-ui`.
//!
//! This is the single additive boundary between existing `indigo-core` state
//! and the framebuffer UI: one additive view-model type
//! ([`indigo_view_model::ViewModel`]) and one read-only accessor
//! ([`view_model`]). It never exposes keys, cipher state, the access token,
//! user/device identifiers, room IDs or message plaintext — only identity
//! presence, outbound queue counts and sync backoff state, rendered as static
//! system lines.
#![forbid(unsafe_code)]

use indigo_view_model::{Line, LineKind, Status, ViewModel};

use crate::backoff::BackoffState;
use crate::machine::CoreMachine;
use crate::outbox::OutboundQueue;

/// Maximum transcript lines included in a snapshot.
pub const MAX_TRANSCRIPT_LINES: usize = 32;
/// Maximum banner characters included in a snapshot.
pub const MAX_BANNER_CHARS: usize = 64;

/// Single read-only accessor: produce a bounded, redacted [`ViewModel`] from
/// existing core state.
///
/// - `machine`: identity presence only (booleans; key material is never read).
/// - `queue`: outbound queue length only (no content, room, txn or failures).
/// - `backoff`: consecutive-failure count and degraded flag only.
///
/// The returned view model serializes with [`ViewModel::to_json_bytes`]; the
/// bytes are the message body carried over the unchanged protocol v3 framing.
pub fn view_model(
    machine: Option<&CoreMachine>,
    queue: Option<&OutboundQueue>,
    backoff: Option<&BackoffState>,
) -> ViewModel {
    let mut status = Status::Offline;
    let mut banner: Option<String> = None;
    let mut lines: Vec<Line> = Vec::new();

    match machine {
        None => lines.push(Line::new("Core not started.", LineKind::System)),
        Some(machine) => {
            let presence = machine.identity_presence();
            if presence.ed25519_present && presence.curve25519_present {
                status = Status::Online;
                lines.push(Line::new("Core identity ready.", LineKind::System));
            } else {
                status = Status::Error;
                banner = Some("Identity unavailable".to_string());
                lines.push(Line::new("Core identity unavailable.", LineKind::System));
            }
        }
    }

    if let Some(queue) = queue {
        let queued = queue.len();
        lines.push(Line::new(
            if queued == 0 {
                "Outbox empty.".to_string()
            } else {
                format!("Outbox queued: {queued}.")
            },
            LineKind::System,
        ));
    }

    if let Some(backoff) = backoff {
        if backoff.is_degraded() {
            status = Status::Error;
            banner = Some("Connection degraded".to_string());
            lines.push(Line::new(
                format!("Sync degraded after {} failures.", backoff.attempts()),
                LineKind::System,
            ));
        } else if backoff.attempts() > 0 {
            if status == Status::Online {
                status = Status::Connecting;
            }
            lines.push(Line::new(
                format!("Sync retries: {}.", backoff.attempts()),
                LineKind::System,
            ));
        }
    }

    if lines.len() > MAX_TRANSCRIPT_LINES {
        lines.drain(..lines.len() - MAX_TRANSCRIPT_LINES);
    }
    if let Some(text) = banner.as_mut() {
        *text = text.chars().take(MAX_BANNER_CHARS).collect();
    }

    ViewModel { status, transcript: lines, draft: String::new(), cursor: 0, banner }
}

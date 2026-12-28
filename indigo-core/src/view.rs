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

    ViewModel {
        status,
        transcript: lines,
        draft: String::new(),
        cursor: 0,
        banner,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backoff::{BackoffState, SplitMix64, MAX_CONSECUTIVE_FAILURES};
    use crate::outbox::{OutboundQueue, QueueCaps};
    use crate::secret::SecretString;
    use ruma::{OwnedDeviceId, UserId};
    use std::fs;

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("current-thread runtime")
            .block_on(fut)
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("indigo-view-{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn view_model_never_contains_secrets_identities_or_message_bodies() {
        let root = temp_root("redaction");
        let passphrase = "view-model-queue-passphrase-7c2a";
        let pass = SecretString::new(passphrase, 256).unwrap();
        let message_canary = "INDIGO-VIEW-MODEL-CANARY-BODY-9a4e2d";
        let room_id = "!secret-room:view.invalid";
        let txn_id = "txn-secret-view-1";
        let mut queue = OutboundQueue::open(&root, &pass, QueueCaps::default()).unwrap();
        queue
            .enqueue_at(
                room_id,
                "m.room.message",
                serde_json::json!({"msgtype": "m.text", "body": message_canary}),
                txn_id,
                100,
            )
            .unwrap();

        let user = UserId::parse("@secret-user:view.invalid").unwrap();
        let device: OwnedDeviceId = "SECRETDEVICE9".into();
        let (identity_hash, public_keys, vm) = block_on(async {
            let machine = CoreMachine::new_in_memory(&user, &device).await.unwrap();
            let identity_hash = machine.identity_hash_hex();
            let public_keys = machine.identity_public_keys_for_scan();
            let mut backoff = BackoffState::new();
            let mut jitter = SplitMix64::new(7);
            for _ in 0..MAX_CONSECUTIVE_FAILURES {
                backoff.on_failure(None, &mut jitter);
            }
            let vm = view_model(Some(&machine), Some(&queue), Some(&backoff));
            (identity_hash, public_keys, vm)
        });
        assert_eq!(vm.status, Status::Error);
        assert_eq!(vm.banner.as_deref(), Some("Connection degraded"));
        assert!(vm.validate_bounds().is_ok());
        let json = String::from_utf8(vm.to_json_bytes().unwrap()).unwrap();
        let debug = format!("{vm:?}");
        for needle in [
            user.as_str(),
            device.as_str(),
            identity_hash.as_str(),
            public_keys.0.as_str(),
            public_keys.1.as_str(),
            message_canary,
            passphrase,
            room_id,
            txn_id,
            "syt_",
            "Bearer ",
        ] {
            assert!(!json.contains(needle), "ViewModel JSON leaked {needle:?}");
            assert!(!debug.contains(needle), "ViewModel Debug leaked {needle:?}");
        }
        assert!(vm
            .transcript
            .iter()
            .all(|line| !line.text.contains(message_canary)));
        assert!(vm
            .transcript
            .iter()
            .any(|line| line.text.contains("Outbox queued: 1")));
        // Only static sanitized system lines are emitted.
        assert!(vm
            .transcript
            .iter()
            .all(|line| line.kind == LineKind::System));
        let _ = fs::remove_dir_all(&root);
    }
}

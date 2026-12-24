//! Checkpoint 4: bounded minimal-sync response parsing + next_batch state.
//!
//! Parses a bounded classic `/sync` response (or Sliding Sync MSC4186
//! response, which shares `next_batch`/`to_device`/`device_lists`/
//! `device_one_time_keys_count` fields) with a minimal filter: to-device
//! events, device-list changes, one-time-key counts and (for E2EE only) room
//! timeline `m.room.encrypted` events. Everything else is ignored.
//!
//! The raw response buffer is zeroized after parsing. Only bounded,
//! non-secret summaries are returned; decrypted plaintext is never returned
//! from this module (processing happens in `CoreMachine::process_sync`).
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::fmt;

use matrix_sdk_crypto::types::events::room::encrypted::EncryptedEvent;
use ruma::events::AnyToDeviceEvent;
use ruma::serde::Raw;
use ruma::{OneTimeKeyAlgorithm, OwnedRoomId, OwnedUserId, UInt};
use zeroize::Zeroize;

/// Maximum `next_batch` token length (matches protocol `MAX_NEXT_POS`).
pub const MAX_NEXT_BATCH_LEN: usize = 1024;
/// Maximum to-device events processed from one sync response.
pub const MAX_TO_DEVICE_EVENTS: usize = 100;
/// Maximum device-list user ids per list (changed / left).
pub const MAX_DEVICE_LIST_USERS: usize = 100;
/// Maximum joined rooms inspected per sync response.
pub const MAX_JOINED_ROOMS: usize = 8;
/// Maximum timeline events per room (minimal E2EE state only).
pub const MAX_TIMELINE_EVENTS: usize = 8;
/// Maximum response size parsed (matches protocol sync cap).
pub const MAX_SYNC_RESPONSE: usize = crate::protocol::MAX_SYNC_BATCH_BODY;

/// Static, non-secret parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncError {
    TooLarge,
    BadJson,
    MissingNextBatch,
    BadNextBatch,
    TooManyToDeviceEvents,
    TooManyDeviceListUsers,
    TooManyRooms,
    TooManyTimelineEvents,
    BadToDeviceEvent,
    BadEncryptedEvent,
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            SyncError::TooLarge => "sync response too large",
            SyncError::BadJson => "sync response is not valid JSON",
            SyncError::MissingNextBatch => "sync response has no next_batch",
            SyncError::BadNextBatch => "sync next_batch token invalid",
            SyncError::TooManyToDeviceEvents => "too many to-device events",
            SyncError::TooManyDeviceListUsers => "too many device-list users",
            SyncError::TooManyRooms => "too many joined rooms",
            SyncError::TooManyTimelineEvents => "too many timeline events",
            SyncError::BadToDeviceEvent => "malformed to-device event",
            SyncError::BadEncryptedEvent => "malformed encrypted timeline event",
        };
        f.write_str(s)
    }
}

impl std::error::Error for SyncError {}

/// Boundary of one timeline event we may need for E2EE.
pub struct EncryptedTimelineEvent {
    pub room_id: OwnedRoomId,
    pub event: Raw<EncryptedEvent>,
}

/// Parsed minimal sync response. Never contains plaintext or secrets.
pub struct ParsedSync {
    pub next_batch: String,
    pub to_device_events: Vec<Raw<AnyToDeviceEvent>>,
    pub device_changed: Vec<OwnedUserId>,
    pub device_left: Vec<OwnedUserId>,
    pub otk_counts: BTreeMap<OneTimeKeyAlgorithm, UInt>,
    pub unused_fallback: Vec<OneTimeKeyAlgorithm>,
    pub encrypted_timeline: Vec<EncryptedTimelineEvent>,
    pub timeline_events_total: usize,
    pub joined_rooms: usize,
}

impl fmt::Debug for ParsedSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedSync")
            .field("next_batch_len", &self.next_batch.len())
            .field("to_device_events", &self.to_device_events.len())
            .field("device_changed", &self.device_changed.len())
            .field("device_left", &self.device_left.len())
            .field("otk_counts", &self.otk_counts.len())
            .field("unused_fallback", &self.unused_fallback.len())
            .field("encrypted_timeline", &self.encrypted_timeline.len())
            .field("timeline_events_total", &self.timeline_events_total)
            .field("joined_rooms", &self.joined_rooms)
            .finish()
    }
}

fn valid_next_batch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NEXT_BATCH_LEN
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn parse_otk_algorithm(s: &str) -> Option<OneTimeKeyAlgorithm> {
    match s {
        "signed_curve25519" => Some(OneTimeKeyAlgorithm::SignedCurve25519),
        _ => None,
    }
}

/// Parse a bounded minimal sync response, wiping `body` afterwards.
pub fn parse_sync_response(body: &mut Vec<u8>) -> Result<ParsedSync, SyncError> {
    if body.is_empty() || body.len() > MAX_SYNC_RESPONSE {
        body.zeroize();
        return Err(SyncError::TooLarge);
    }
    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(body);
    body.zeroize();
    let value = parsed.map_err(|_| SyncError::BadJson)?;

    let next_batch = value
        .get("next_batch")
        .and_then(|v| v.as_str())
        .ok_or(SyncError::MissingNextBatch)?
        .to_string();
    if !valid_next_batch(&next_batch) {
        return Err(SyncError::BadNextBatch);
    }

    // to_device.events
    let mut to_device_events: Vec<Raw<AnyToDeviceEvent>> = Vec::new();
    if let Some(events) = value.get("to_device").and_then(|v| v.get("events")).and_then(|v| v.as_array()) {
        if events.len() > MAX_TO_DEVICE_EVENTS {
            return Err(SyncError::TooManyToDeviceEvents);
        }
        for ev in events {
            let raw: Raw<AnyToDeviceEvent> =
                serde_json::from_value(ev.clone()).map_err(|_| SyncError::BadToDeviceEvent)?;
            to_device_events.push(raw);
        }
    }

    // device_lists.changed / left
    let mut device_changed: Vec<OwnedUserId> = Vec::new();
    let mut device_left: Vec<OwnedUserId> = Vec::new();
    if let Some(dl) = value.get("device_lists") {
        for (field, out) in [("changed", &mut device_changed), ("left", &mut device_left)] {
            if let Some(arr) = dl.get(field).and_then(|v| v.as_array()) {
                if arr.len() > MAX_DEVICE_LIST_USERS {
                    return Err(SyncError::TooManyDeviceListUsers);
                }
                for v in arr {
                    let s = v.as_str().ok_or(SyncError::BadJson)?;
                    let uid = OwnedUserId::try_from(s).map_err(|_| SyncError::BadJson)?;
                    out.push(uid);
                }
            }
        }
    }

    // device_one_time_keys_count
    let mut otk_counts: BTreeMap<OneTimeKeyAlgorithm, UInt> = BTreeMap::new();
    if let Some(map) = value.get("device_one_time_keys_count").and_then(|v| v.as_object()) {
        if map.len() > 8 {
            return Err(SyncError::BadJson);
        }
        for (k, v) in map {
            if let Some(alg) = parse_otk_algorithm(k) {
                let n = v.as_u64().ok_or(SyncError::BadJson)?;
                otk_counts.insert(alg, UInt::from(n.min(u32::MAX as u64) as u32));
            }
        }
    }

    // device_unused_fallback_key_types
    let mut unused_fallback: Vec<OneTimeKeyAlgorithm> = Vec::new();
    if let Some(arr) = value.get("device_unused_fallback_key_types").and_then(|v| v.as_array()) {
        if arr.len() > 8 {
            return Err(SyncError::BadJson);
        }
        for v in arr {
            if let Some(alg) = v.as_str().and_then(parse_otk_algorithm) {
                unused_fallback.push(alg);
            }
        }
    }

    // rooms.join -> timeline events (minimal E2EE: only m.room.encrypted need
    // timeline bodies; everything else is counted and dropped).
    let mut joined_rooms = 0usize;
    let mut timeline_events_total = 0usize;
    let mut encrypted_timeline: Vec<EncryptedTimelineEvent> = Vec::new();
    if let Some(join) = value.get("rooms").and_then(|v| v.get("join")).and_then(|v| v.as_object()) {
        if join.len() > MAX_JOINED_ROOMS {
            return Err(SyncError::TooManyRooms);
        }
        joined_rooms = join.len();
        for (room_id_str, room) in join {
            let room_id = OwnedRoomId::try_from(room_id_str.as_str()).map_err(|_| SyncError::BadJson)?;
            let events = room
                .get("timeline")
                .and_then(|t| t.get("events"))
                .and_then(|e| e.as_array());
            let Some(events) = events else { continue };
            if events.len() > MAX_TIMELINE_EVENTS {
                return Err(SyncError::TooManyTimelineEvents);
            }
            for ev in events {
                timeline_events_total += 1;
                let ty = ev.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if ty == "m.room.encrypted" {
                    let raw: Raw<EncryptedEvent> =
                        serde_json::from_value(ev.clone()).map_err(|_| SyncError::BadEncryptedEvent)?;
                    encrypted_timeline.push(EncryptedTimelineEvent { room_id: room_id.clone(), event: raw });
                }
            }
        }
    }

    Ok(ParsedSync {
        next_batch,
        to_device_events,
        device_changed,
        device_left,
        otk_counts,
        unused_fallback,
        encrypted_timeline,
        timeline_events_total,
        joined_rooms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNC: &str = r#"{
      "next_batch": "s72595_4483_1934",
      "to_device": {"events": [
        {"sender": "@alice:indigo-hs.test", "type": "m.dummy", "content": {}}
      ]},
      "device_lists": {"changed": ["@alice:indigo-hs.test"], "left": ["@bob:indigo-hs.test"]},
      "device_one_time_keys_count": {"signed_curve25519": 49},
      "device_unused_fallback_key_types": ["signed_curve25519"],
      "rooms": {"join": {
        "!r:indigo-hs.test": {"timeline": {"events": [
          {"type": "m.room.message", "content": {"msgtype": "m.text", "body": "ignored"}}
        ]}}
      }}
    }"#;

    #[test]
    fn parses_minimal_sync_and_wipes_body() {
        let mut body = SYNC.as_bytes().to_vec();
        let parsed = parse_sync_response(&mut body).unwrap();
        assert!(body.iter().all(|&b| b == 0), "response buffer must be wiped");
        assert_eq!(parsed.next_batch, "s72595_4483_1934");
        assert_eq!(parsed.to_device_events.len(), 1);
        assert_eq!(parsed.device_changed.len(), 1);
        assert_eq!(parsed.device_left.len(), 1);
        assert_eq!(parsed.otk_counts.get(&OneTimeKeyAlgorithm::SignedCurve25519), Some(&UInt::from(49u32)));
        assert_eq!(parsed.unused_fallback, vec![OneTimeKeyAlgorithm::SignedCurve25519]);
        assert_eq!(parsed.joined_rooms, 1);
        assert_eq!(parsed.timeline_events_total, 1);
        assert!(parsed.encrypted_timeline.is_empty());
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("ignored"));
        assert!(!dbg.contains("s72595_4483_1934"));
    }

    #[test]
    fn rejects_missing_and_bad_next_batch_and_oversize() {
        let mut missing = br#"{"to_device":{"events":[]}}"#.to_vec();
        assert_eq!(parse_sync_response(&mut missing).unwrap_err(), SyncError::MissingNextBatch);
        assert!(missing.iter().all(|&b| b == 0));
        let mut bad = br#"{"next_batch":"has space"}"#.to_vec();
        assert_eq!(parse_sync_response(&mut bad).unwrap_err(), SyncError::BadNextBatch);
        let mut long = format!("{{\"next_batch\":\"{}\"}}", "a".repeat(MAX_NEXT_BATCH_LEN + 1)).into_bytes();
        assert_eq!(parse_sync_response(&mut long).unwrap_err(), SyncError::BadNextBatch);
        let mut garbage = b"not json".to_vec();
        assert_eq!(parse_sync_response(&mut garbage).unwrap_err(), SyncError::BadJson);
        let mut huge = vec![b' '; MAX_SYNC_RESPONSE + 1];
        assert_eq!(parse_sync_response(&mut huge).unwrap_err(), SyncError::TooLarge);
        assert!(huge.iter().all(|&b| b == 0));
    }

    #[test]
    fn rejects_too_many_events_and_rooms() {
        let events: Vec<&str> = (0..MAX_TO_DEVICE_EVENTS + 1)
            .map(|_| r#"{"sender":"@a:x","type":"m.dummy","content":{}}"#)
            .collect();
        let mut too_many = format!(
            "{{\"next_batch\":\"t1\",\"to_device\":{{\"events\":[{}]}}}}",
            events.join(",")
        )
        .into_bytes();
        assert_eq!(parse_sync_response(&mut too_many).unwrap_err(), SyncError::TooManyToDeviceEvents);

        let mut rooms = String::from("{\"next_batch\":\"t1\",\"rooms\":{\"join\":{");
        for i in 0..=MAX_JOINED_ROOMS {
            if i > 0 {
                rooms.push(',');
            }
            rooms.push_str(&format!("\"!r{i}:x\":{{}}"));
        }
        rooms.push_str("}}}");
        let mut rooms = rooms.into_bytes();
        assert_eq!(parse_sync_response(&mut rooms).unwrap_err(), SyncError::TooManyRooms);
    }
}

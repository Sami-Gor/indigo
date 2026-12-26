//! In-memory `OlmMachine` wrapper for indigo-core (Stage 2, Checkpoint 1).
//!
//! No secrets are logged or returned through `Debug`: key material never
//! leaves this module as text, outgoing request bodies are held in
//! zeroizing `SecretBuffer`s, and reports carry only booleans, counts and
//! static reasons. No persistent store is used in Checkpoint 1 (the default
//! `MemoryStore` is keyed in memory only; the machine wipes its Rust-side
//! buffers on drop via vodozemac's own zeroizing types).
#![forbid(unsafe_code)]
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use matrix_sdk_crypto::types::events::room::encrypted::EncryptedEvent;
use matrix_sdk_crypto::types::requests::{AnyOutgoingRequest, OutgoingRequest};
use matrix_sdk_crypto::{
    CollectStrategy, DecryptionSettings, EncryptionSettings, EncryptionSyncChanges, LocalTrust,
    OlmError, OlmMachine, OlmMachineBuilder, SessionRecipientCollectionError, TrustRequirement,
};
use matrix_sdk_sqlite::SqliteCryptoStore;
use ruma::api::auth_scheme::SendAccessToken;
use ruma::api::client::keys::claim_keys::v3::OneTimeKeys;
use ruma::api::client::keys::{claim_keys, get_keys, upload_keys};
use ruma::api::client::sync::sync_events::DeviceLists;
use ruma::api::client::to_device::send_event_to_device::v3::Response as ToDeviceResponse;
use ruma::api::{MatrixVersion, OutgoingRequestExt, SupportedVersions};
use ruma::events::room::encryption::RoomEncryptionEventContent;
use ruma::events::room::history_visibility::HistoryVisibility;
use ruma::events::room::message::RoomMessageEventContent;
use ruma::events::{AnyMessageLikeEventContent, AnyToDeviceEvent, MessageLikeEventContent};
use ruma::serde::Raw;
use ruma::{DeviceId, OneTimeKeyAlgorithm, OwnedDeviceId, RoomId, TransactionId, UInt, UserId};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::auth::{AuthError, AuthorizedRequest, RequestAuth, RequestShape};
use crate::protocol::{
    MAX_HTTP_REQUEST_BODY, MAX_INFLIGHT_REQUESTS, MAX_PATH, METHOD_GET, METHOD_POST, METHOD_PUT,
};
use crate::secret::{SecretBuffer, SecretString};

/// Canary message body used by the Checkpoint 1 in-memory round trip. It must
/// never appear in any log line; the guest-log scan asserts its absence.
pub const CP1_CANARY_BODY: &str = "INDIGO-CP1-CANARY-BODY-7f3a9c2e-DO-NOT-LOG";

const MAX_SECRET_IN: usize = 4096;

/// Error type for the machine wrappers. Carries only static reasons — never
/// keys, tokens, bodies or upstream error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineError {
    Store(&'static str),
    Crypto(&'static str),
    Shape(&'static str),
    Auth(&'static str),
    Serialization(&'static str),
    MissingIdentityKeys,
    MissingDeviceKeys,
    MissingOneTimeKey,
    MissingSession,
    OutgoingTooMany,
    OutgoingBodyTooLarge,
    Roundtrip(&'static str),
    /// Room-key sharing refused/failed under the verified-only policy.
    RoomKeySharing(&'static str),
}

impl fmt::Display for MachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MachineError::Store(r) => write!(f, "crypto store error: {r}"),
            MachineError::Crypto(r) => write!(f, "crypto error: {r}"),
            MachineError::Shape(r) => write!(f, "request shape error: {r}"),
            MachineError::Auth(r) => write!(f, "authorization error: {r}"),
            MachineError::Serialization(r) => write!(f, "serialization error: {r}"),
            MachineError::MissingIdentityKeys => write!(f, "identity keys missing"),
            MachineError::MissingDeviceKeys => write!(f, "device keys missing from upload request"),
            MachineError::MissingOneTimeKey => write!(f, "one-time key missing"),
            MachineError::MissingSession => write!(f, "missing Olm session request"),
            MachineError::OutgoingTooMany => write!(f, "too many outgoing requests"),
            MachineError::OutgoingBodyTooLarge => write!(f, "outgoing request body exceeds cap"),
            MachineError::Roundtrip(r) => write!(f, "roundtrip failed: {r}"),
            MachineError::RoomKeySharing(r) => write!(f, "room-key sharing error: {r}"),
        }
    }
}

impl std::error::Error for MachineError {}

/// Indigo's default encryption/sharing settings for room keys: verified-only
/// distribution with [`CollectStrategy::OnlyTrustedDevices`]. Never uses the
/// vendored `EncryptionSettings::default()` (which is `AllDevices`).
pub fn default_encryption_settings() -> EncryptionSettings {
    EncryptionSettings::new(
        RoomEncryptionEventContent::with_recommended_defaults(),
        HistoryVisibility::Shared,
        CollectStrategy::OnlyTrustedDevices,
    )
}

fn map_key_sharing_error(e: &OlmError) -> MachineError {
    match e {
        OlmError::SessionRecipientCollectionError(
            SessionRecipientCollectionError::VerifiedUserHasUnsignedDevice(_),
        ) => MachineError::RoomKeySharing("verified_user_unsigned_device"),
        OlmError::SessionRecipientCollectionError(
            SessionRecipientCollectionError::VerifiedUserChangedIdentity(_),
        ) => MachineError::RoomKeySharing("verified_user_identity_changed"),
        OlmError::SessionRecipientCollectionError(
            SessionRecipientCollectionError::CrossSigningNotSetup,
        ) => MachineError::RoomKeySharing("cross_signing_not_setup"),
        OlmError::SessionRecipientCollectionError(
            SessionRecipientCollectionError::SendingFromUnverifiedDevice,
        ) => MachineError::RoomKeySharing("sending_from_unverified_device"),
        _ => MachineError::RoomKeySharing("share_failed"),
    }
}

/// Mirror the library's `CollectStrategy::OnlyTrustedDevices` trust decision.
fn device_allowed_by_trust_policy(device: &matrix_sdk_crypto::Device) -> bool {
    match device.local_trust_state() {
        LocalTrust::BlackListed => false,
        LocalTrust::Verified | LocalTrust::Ignored => true,
        LocalTrust::Unset => device.is_cross_signing_trusted(),
    }
}

/// Presence of public identity keys, as booleans only. The key bytes are never
/// exposed by this API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityPresence {
    pub ed25519_present: bool,
    pub curve25519_present: bool,
}

/// Outgoing Matrix client request mapped to the bounded IPC `HTTP_REQUEST`
/// shape: method code, path, and a zeroizing JSON body. `Debug` prints only
/// the method, path and body length.
pub struct OutgoingHttp {
    pub method: u8,
    pub path: String,
    body: SecretBuffer,
}

impl OutgoingHttp {
    pub fn body(&self) -> &[u8] {
        self.body.as_slice()
    }
    pub fn body_len(&self) -> usize {
        self.body.len()
    }
    pub fn body_is_wiped(&self) -> bool {
        self.body.is_wiped()
    }
    /// A shape never carries authorization. Convert it into a real request
    /// only through `AuthorizedRequest`, which requires a validated
    /// `AccessToken` (or an explicit `Unauthenticated` for public endpoints)
    /// and rejects empty/whitespace bearer tokens before any header exists.
    pub fn authorized(&self, auth: RequestAuth<'_>) -> Result<AuthorizedRequest, MachineError> {
        AuthorizedRequest::build(
            self.method,
            self.path.clone(),
            auth,
            self.body.as_slice().to_vec(),
        )
        .map_err(|e| MachineError::Auth(auth_error_code(e)))
    }
}

fn auth_error_code(e: AuthError) -> &'static str {
    match e {
        AuthError::EmptyToken => "empty_token",
        AuthError::WhitespaceOrControl => "whitespace_or_control",
        AuthError::NonAscii => "non_ascii",
        AuthError::TokenTooLong { .. } => "token_too_long",
        AuthError::SchemeWordNotToken => "scheme_word",
        AuthError::BadMethod(_) => "bad_method",
        AuthError::Path(_) => "bad_path",
        AuthError::BodyTooLarge { .. } => "body_too_large",
        AuthError::HeaderTooLong { .. } => "header_too_long",
        AuthError::ShapeHasNoAuth => "shape_has_no_auth",
    }
}

impl fmt::Debug for OutgoingHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutgoingHttp")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Non-secret result of processing one minimal sync response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyncOutcome {
    pub to_device_processed: usize,
    pub room_keys_received: usize,
    pub joined_rooms: usize,
    pub timeline_events: usize,
    pub decrypted_events: usize,
    pub unable_to_decrypt: usize,
}

/// Non-secret evidence from one probe encryption: whether ciphertext hides
/// the plaintext, and a SHA-256 fingerprint of the outbound Megolm session id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptMeta {
    pub hides_plaintext: bool,
    pub session_id_fingerprint: String,
}

/// Wrapper around an in-memory `OlmMachine` for one user/device.
pub struct CoreMachine {
    machine: OlmMachine,
}

impl fmt::Debug for CoreMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreMachine")
            .field("user_id", &self.machine.user_id().as_str())
            .field("device_id", &self.machine.device_id().as_str())
            .field("keys_redacted", &true)
            .finish()
    }
}

impl CoreMachine {
    /// Create an in-memory OlmMachine (default MemoryStore; no persistent keys
    /// exist after the process exits).
    pub async fn new_in_memory(
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<Self, MachineError> {
        let machine = OlmMachineBuilder::new(user_id, device_id)
            .build()
            .await
            .map_err(|_| MachineError::Store("build"))?;
        Ok(CoreMachine { machine })
    }

    /// Create an OlmMachine backed by the encrypted SQLite crypto store. The
    /// same user_id/device_id restores the same identity keys and ratchet
    /// state across reopen/reboot.
    pub async fn new_with_store(
        user_id: &UserId,
        device_id: &DeviceId,
        store: Arc<SqliteCryptoStore>,
    ) -> Result<Self, MachineError> {
        let machine = OlmMachineBuilder::new(user_id, device_id)
            .with_crypto_store(store)
            .build()
            .await
            .map_err(|_| MachineError::Store("build_persistent"))?;
        Ok(CoreMachine { machine })
    }

    /// Non-reversible fingerprint of the public device identity keys
    /// (SHA-256 over ed25519||curve25519 base64 strings). Used only for
    /// in-memory equality checks across reopen/reboot; never logged and
    /// stored only encrypted inside `session.enc`.
    pub fn identity_hash_hex(&self) -> String {
        let keys = self.machine.identity_keys();
        let mut h = Sha256::new();
        h.update(keys.ed25519.to_base64().as_bytes());
        h.update(b"|");
        h.update(keys.curve25519.to_base64().as_bytes());
        let out = h.finalize();
        let mut s = String::with_capacity(64);
        for b in out {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Public identity-key strings for in-memory ciphertext scanning only
    /// (used by the Checkpoint 2 test to prove no plaintext key material is
    /// written to `/data`). Callers must never log or persist the result.
    pub fn identity_public_keys_for_scan(&self) -> (String, String) {
        let keys = self.machine.identity_keys();
        (keys.ed25519.to_base64(), keys.curve25519.to_base64())
    }

    /// Store a committed custom value inside the encrypted crypto store
    /// (used as a monotonic commit counter by the Checkpoint 2 crash test).
    pub async fn store_custom_u64(&self, key: &str, value: u64) -> Result<(), MachineError> {
        self.machine
            .store()
            .set_value(key, &value)
            .await
            .map_err(|_| MachineError::Store("set_custom_value"))
    }

    /// Read a committed custom value from the encrypted crypto store.
    pub async fn load_custom_u64(&self, key: &str) -> Result<Option<u64>, MachineError> {
        self.machine
            .store()
            .get_value::<u64>(key)
            .await
            .map_err(|_| MachineError::Store("get_custom_value"))
    }

    /// Persist a bounded string value inside the encrypted crypto store
    /// (used for the minimal-sync `next_batch` cursor; never a secret).
    pub async fn store_custom_string(&self, key: &str, value: &str) -> Result<(), MachineError> {
        self.machine
            .store()
            .set_value(key, &value.to_string())
            .await
            .map_err(|_| MachineError::Store("set_custom_string"))
    }

    /// Read a persisted string value from the encrypted crypto store.
    pub async fn load_custom_string(&self, key: &str) -> Result<Option<String>, MachineError> {
        self.machine
            .store()
            .get_value::<String>(key)
            .await
            .map_err(|_| MachineError::Store("get_custom_string"))
    }

    /// Process one parsed minimal sync response: feed to-device events,
    /// device-list changes and one-time-key counts into the OlmMachine, and
    /// attempt to decrypt any `m.room.encrypted` timeline events. Decrypted
    /// plaintext is never returned, stored or logged; only counts are
    /// reported.
    pub async fn process_sync(
        &self,
        parsed: &crate::sync::ParsedSync,
    ) -> Result<SyncOutcome, MachineError> {
        let mut dl = DeviceLists::default();
        dl.changed = parsed.device_changed.clone();
        dl.left = parsed.device_left.clone();
        let unused: Option<&[OneTimeKeyAlgorithm]> = if parsed.unused_fallback.is_empty() {
            None
        } else {
            Some(&parsed.unused_fallback)
        };
        let settings = Self::decryption_settings();
        let (processed, room_keys) = self
            .machine
            .receive_sync_changes(
                EncryptionSyncChanges {
                    to_device_events: parsed.to_device_events.clone(),
                    changed_devices: &dl,
                    one_time_keys_counts: &parsed.otk_counts,
                    unused_fallback_keys: unused,
                    next_batch_token: None,
                },
                &settings,
            )
            .await
            .map_err(|_| MachineError::Crypto("receive_sync_changes"))?;
        let mut decrypted_events = 0usize;
        let mut unable_to_decrypt = 0usize;
        for ev in &parsed.encrypted_timeline {
            match self
                .machine
                .decrypt_room_event(&ev.event, &ev.room_id, &settings)
                .await
            {
                Ok(_) => decrypted_events += 1,
                Err(_) => unable_to_decrypt += 1,
            }
        }
        Ok(SyncOutcome {
            to_device_processed: processed.len(),
            room_keys_received: room_keys.len(),
            joined_rooms: parsed.joined_rooms,
            timeline_events: parsed.timeline_events_total,
            decrypted_events,
            unable_to_decrypt,
        })
    }

    /// Ensure an outbound Megolm session exists for `room_id` under the
    /// verified-only room-key distribution policy.
    pub async fn ensure_outbound_group_session(
        &self,
        room_id: &RoomId,
    ) -> Result<(), MachineError> {
        let _ = self
            .machine
            .share_room_key(
                room_id,
                std::iter::once(self.machine.user_id()),
                default_encryption_settings(),
            )
            .await
            .map_err(|e| map_key_sharing_error(&e))?;
        Ok(())
    }

    /// Share the room key for `room_id` with explicit users under the
    /// verified-only policy. Fails closed with a typed static error when no
    /// trusted recipient device exists, instead of sharing with unverified
    /// devices or panicking.
    async fn share_room_key_verified_only(
        &self,
        room_id: &RoomId,
        users: &[&UserId],
    ) -> Result<Vec<Arc<matrix_sdk_crypto::types::requests::ToDeviceRequest>>, MachineError> {
        let mut known_devices = 0usize;
        let mut trusted_devices = 0usize;
        for &user in users {
            let devices = self
                .machine
                .get_user_devices(user, None)
                .await
                .map_err(|_| MachineError::Store("get_user_devices"))?;
            for device in devices.devices() {
                if device.user_id() == self.machine.user_id()
                    && device.device_id() == self.machine.device_id()
                {
                    continue;
                }
                known_devices += 1;
                if device_allowed_by_trust_policy(&device) {
                    trusted_devices += 1;
                }
            }
        }
        if trusted_devices == 0 {
            return Err(MachineError::RoomKeySharing(if known_devices == 0 {
                "no_trusted_recipients"
            } else {
                "unverified_recipients"
            }));
        }
        self.machine
            .share_room_key(
                room_id,
                users.iter().copied(),
                default_encryption_settings(),
            )
            .await
            .map_err(|e| map_key_sharing_error(&e))
    }

    /// Verify that a usable outbound Megolm session exists before encrypting,
    /// so a missing/expired session returns a typed static error instead of
    /// hitting `encrypt_room_event`'s internal panic.
    async fn require_usable_outbound_session(&self, room_id: &RoomId) -> Result<(), MachineError> {
        let session = self
            .machine
            .store()
            .get_outbound_group_session(room_id)
            .await
            .map_err(|_| MachineError::Store("outbound_group_session"))?;
        match session {
            Some(s) if !s.expired() && !s.invalidated() => Ok(()),
            Some(_) => Err(MachineError::RoomKeySharing("outbound_session_expired")),
            None => Err(MachineError::RoomKeySharing("no_outbound_session")),
        }
    }

    /// Rotate (discard) the outbound Megolm session for `room_id`.
    pub async fn discard_outbound_group_session(
        &self,
        room_id: &RoomId,
    ) -> Result<bool, MachineError> {
        self.machine
            .discard_room_key(room_id)
            .await
            .map_err(|_| MachineError::Store("discard_room_key"))
    }

    /// Encrypt a probe message on the room's outbound Megolm session,
    /// committing the advanced ratchet to the store. Returns only whether the
    /// ciphertext hides the plaintext canary (never logs the plaintext).
    pub async fn encrypt_probe_message(
        &self,
        room_id: &RoomId,
        text: &str,
    ) -> Result<bool, MachineError> {
        Ok(self
            .encrypt_probe_meta(room_id, text)
            .await?
            .hides_plaintext)
    }

    /// Encrypt a probe message and return non-secret evidence about the
    /// outbound Megolm session used: whether the ciphertext hides the probe
    /// plaintext, plus a SHA-256 fingerprint of the opaque `session_id`
    /// (hex, never the plaintext or key material). Used by Checkpoint 3 to
    /// prove the SAME persisted outbound Megolm session (ratchet state)
    /// survives a restart.
    pub async fn encrypt_probe_meta(
        &self,
        room_id: &RoomId,
        text: &str,
    ) -> Result<EncryptMeta, MachineError> {
        self.require_usable_outbound_session(room_id).await?;
        let content =
            AnyMessageLikeEventContent::RoomMessage(RoomMessageEventContent::text_plain(text));
        let encrypted = self
            .machine
            .encrypt_room_event(room_id, content)
            .await
            .map_err(|_| MachineError::Crypto("encrypt_room_event"))?;
        let json = encrypted.content.json().get();
        let hides_plaintext = !json.contains(text);
        let value: Value = serde_json::from_str(json)
            .map_err(|_| MachineError::Serialization("encrypted_json"))?;
        let session_id = value
            .get("session_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if session_id.is_empty() {
            return Err(MachineError::Crypto("missing_session_id"));
        }
        let mut h = Sha256::new();
        h.update(session_id.as_bytes());
        let mut fingerprint = String::with_capacity(64);
        for b in h.finalize() {
            fingerprint.push_str(&format!("{b:02x}"));
        }
        Ok(EncryptMeta {
            hides_plaintext,
            session_id_fingerprint: fingerprint,
        })
    }

    /// Encrypt a room message body on the room's outbound Megolm session and
    /// return the `m.room.encrypted` event content JSON plus whether the
    /// ciphertext hides the plaintext. The plaintext is never logged; the
    /// returned JSON is meant to be sent as the bounded room-message body
    /// (and persisted only inside the encrypted outbox/transcript store).
    pub async fn encrypt_room_content(
        &self,
        room_id: &RoomId,
        text: &str,
    ) -> Result<(Value, bool), MachineError> {
        self.require_usable_outbound_session(room_id).await?;
        let content =
            AnyMessageLikeEventContent::RoomMessage(RoomMessageEventContent::text_plain(text));
        let encrypted = self
            .machine
            .encrypt_room_event(room_id, content)
            .await
            .map_err(|_| MachineError::Crypto("encrypt_room_event"))?;
        let json = encrypted.content.json().get();
        let hides_plaintext = !json.contains(text);
        let value: Value = serde_json::from_str(json)
            .map_err(|_| MachineError::Serialization("encrypted_json"))?;
        Ok((value, hides_plaintext))
    }

    pub fn user_id(&self) -> &UserId {
        self.machine.user_id()
    }

    pub fn device_id(&self) -> &DeviceId {
        self.machine.device_id()
    }

    /// Assert that both public identity keys exist, returning only booleans.
    pub fn identity_presence(&self) -> IdentityPresence {
        let keys = self.machine.identity_keys();
        let ed = !keys.ed25519.to_base64().is_empty();
        let curve = !keys.curve25519.to_base64().is_empty();
        IdentityPresence {
            ed25519_present: ed,
            curve25519_present: curve,
        }
    }

    fn decryption_settings() -> DecryptionSettings {
        DecryptionSettings {
            sender_device_trust_requirement: TrustRequirement::Untrusted,
        }
    }

    /// Trigger one-time-key generation via the normal sync path (a sync
    /// reporting zero uploaded signed_curve25519 keys) and return how many
    /// one-time keys the machine now has ready to upload (count only).
    pub async fn create_one_time_keys(&self) -> Result<usize, MachineError> {
        let counts = BTreeMap::from([(OneTimeKeyAlgorithm::SignedCurve25519, UInt::from(0u32))]);
        let changed = DeviceLists::default();
        let settings = Self::decryption_settings();
        self.machine
            .receive_sync_changes(
                EncryptionSyncChanges {
                    to_device_events: Vec::new(),
                    changed_devices: &changed,
                    one_time_keys_counts: &counts,
                    unused_fallback_keys: None,
                    next_batch_token: None,
                },
                &settings,
            )
            .await
            .map_err(|_| MachineError::Crypto("receive_sync_changes"))?;
        let requests = self
            .machine
            .outgoing_requests()
            .await
            .map_err(|_| MachineError::Store("outgoing"))?;
        for outgoing in &requests {
            if let AnyOutgoingRequest::KeysUpload(req) = outgoing.request() {
                return Ok(req.one_time_keys.len());
            }
        }
        Ok(0)
    }

    /// SHAPE-ONLY extraction for outgoing crypto requests.
    ///
    /// ruma's `try_into_http_request` is called ONLY to obtain method, path
    /// and JSON body. `shape_only_from_http` destructures the `http::Request`
    /// and drops the headers immediately (including the invalid
    /// `Authorization: Bearer ` placeholder that `SendAccessToken::Always("")`
    /// produces); the result is a `RequestShape` with no header/auth fields.
    /// Real requests are built exclusively through `OutgoingHttp::authorized`
    /// -> `AuthorizedRequest`, which requires a validated `AccessToken` or an
    /// explicit `RequestAuth::Unauthenticated` and rejects empty/whitespace
    /// bearer tokens before any header can be emitted.
    fn shape_only_from_http(
        req: ruma::exports::http::Request<Vec<u8>>,
    ) -> Result<OutgoingHttp, MachineError> {
        // Split the request: headers are dropped here and never read.
        let (parts, body) = req.into_parts();
        let method = match parts.method.as_str() {
            "GET" => METHOD_GET,
            "POST" => METHOD_POST,
            "PUT" => METHOD_PUT,
            _ => return Err(MachineError::Shape("method")),
        };
        let path = parts.uri.path().to_string();
        let shape = RequestShape::new(method, path, body)
            .map_err(|e| MachineError::Auth(auth_error_code(e)))?;
        Ok(OutgoingHttp {
            method: shape.method,
            path: shape.path.clone(),
            body: {
                let limit =
                    crate::protocol::max_body_len(crate::protocol::MSG_HTTP_REQUEST).unwrap_or(0);
                SecretBuffer::from_vec(shape.body_bytes().to_vec(), limit)
                    .map_err(|_| MachineError::OutgoingBodyTooLarge)?
            },
        })
    }

    fn ruma_shape_only(outgoing: &OutgoingRequest) -> Result<OutgoingHttp, MachineError> {
        let wrap =
            |method: u8, path: String, bytes: Vec<u8>| -> Result<OutgoingHttp, MachineError> {
                let shape = RequestShape::new(method, path, bytes)
                    .map_err(|e| MachineError::Auth(auth_error_code(e)))?;
                Ok(OutgoingHttp {
                    method: shape.method,
                    path: shape.path.clone(),
                    body: {
                        let limit =
                            crate::protocol::max_body_len(crate::protocol::MSG_HTTP_REQUEST)
                                .unwrap_or(0);
                        SecretBuffer::from_vec(shape.body_bytes().to_vec(), limit)
                            .map_err(|_| MachineError::OutgoingBodyTooLarge)?
                    },
                })
            };
        let versions = || {
            Cow::Owned(SupportedVersions {
                versions: BTreeSet::from([MatrixVersion::V1_19]),
                features: BTreeSet::new(),
            })
        };
        match outgoing.request() {
            AnyOutgoingRequest::KeysUpload(req) => {
                let http = req
                    .clone()
                    .try_into_http_request::<Vec<u8>>(
                        "https://indigo.invalid",
                        SendAccessToken::Always(""), // SHAPE ONLY: headers dropped below
                        versions(),
                    )
                    .map_err(|_| MachineError::Shape("keys_upload"))?;
                Self::shape_only_from_http(http)
            }
            AnyOutgoingRequest::KeysQuery(req) => {
                let timeout_ms: Option<u64> = req.timeout.map(|d| d.as_millis() as u64);
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "device_keys".into(),
                    serde_json::to_value(&req.device_keys)
                        .map_err(|_| MachineError::Serialization("keys_query"))?,
                );
                if let Some(ms) = timeout_ms {
                    obj.insert("timeout".into(), Value::from(ms));
                }
                let bytes = serde_json::to_vec(&Value::Object(obj))
                    .map_err(|_| MachineError::Serialization("keys_query"))?;
                wrap(
                    METHOD_POST,
                    "/_matrix/client/v3/keys/query".to_string(),
                    bytes,
                )
            }
            AnyOutgoingRequest::KeysClaim(req) => {
                let http = req
                    .clone()
                    .try_into_http_request::<Vec<u8>>(
                        "https://indigo.invalid",
                        SendAccessToken::Always(""), // SHAPE ONLY: headers dropped below
                        versions(),
                    )
                    .map_err(|_| MachineError::Shape("keys_claim"))?;
                Self::shape_only_from_http(http)
            }
            AnyOutgoingRequest::ToDeviceRequest(req) => {
                let bytes = serde_json::to_vec(&json!({ "messages": req.messages }))
                    .map_err(|_| MachineError::Serialization("to_device"))?;
                wrap(
                    METHOD_PUT,
                    format!(
                        "/_matrix/client/v3/sendToDevice/{}/{}",
                        req.event_type, req.txn_id
                    ),
                    bytes,
                )
            }
            AnyOutgoingRequest::SignatureUpload(req) => {
                let http = req
                    .clone()
                    .try_into_http_request::<Vec<u8>>(
                        "https://indigo.invalid",
                        SendAccessToken::Always(""), // SHAPE ONLY: headers dropped below
                        versions(),
                    )
                    .map_err(|_| MachineError::Shape("signature_upload"))?;
                Self::shape_only_from_http(http)
            }
            AnyOutgoingRequest::RoomMessage(req) => {
                let bytes = serde_json::to_vec(&req.content)
                    .map_err(|_| MachineError::Serialization("room_message"))?;
                wrap(
                    METHOD_PUT,
                    format!(
                        "/_matrix/client/v3/rooms/{}/send/{}/{}",
                        req.room_id,
                        req.content.event_type(),
                        req.txn_id
                    ),
                    bytes,
                )
            }
        }
    }

    /// Current outgoing crypto requests converted to bounded IPC-ready HTTP
    /// shapes. Bodies are zeroizing secret buffers; a shape carries no
    /// authorization. Callers must attach a validated `AccessToken` via
    /// `authorized()` before building a real request and call
    /// `mark_request_as_sent` with the matching request id.
    pub async fn outgoing_requests(&self) -> Result<Vec<(String, OutgoingHttp)>, MachineError> {
        let outgoing = self
            .machine
            .outgoing_requests()
            .await
            .map_err(|_| MachineError::Store("outgoing"))?;
        if outgoing.len() > MAX_INFLIGHT_REQUESTS {
            return Err(MachineError::OutgoingTooMany);
        }
        let mut out = Vec::with_capacity(outgoing.len());
        for req in &outgoing {
            out.push((req.request_id().to_string(), Self::ruma_shape_only(req)?));
        }
        Ok(out)
    }

    /// Cross-signing key status for the own identity (from the crypto store).
    /// Explicit-only: an empty summary simply means no cross-signing keys.
    pub async fn cross_signing_summary(&self) -> crate::trust::CrossSigningSummary {
        let s = self.machine.cross_signing_status().await;
        crate::trust::CrossSigningSummary {
            has_master: s.has_master,
            has_self_signing: s.has_self_signing,
            has_user_signing: s.has_user_signing,
        }
    }

    /// Trust verdict for one device of a user, from the crypto store.
    /// Explicit-only: an unverified device always carries a warning and is
    /// never auto-trusted; `None` means the device is unknown.
    pub async fn device_trust(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<Option<crate::trust::DeviceTrust>, MachineError> {
        let dev = self
            .machine
            .get_device(user_id, device_id, None)
            .await
            .map_err(|_| MachineError::Store("get_device"))?;
        Ok(dev
            .map(|d| crate::trust::classify_device(d.is_verified(), d.is_cross_signed_by_owner())))
    }

    /// Persist a local trust decision for a device in the encrypted crypto
    /// store (called only after an EXPLICIT SAS confirmation). Returns false
    /// when the device is not in the store.
    pub async fn set_device_locally_verified(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<bool, MachineError> {
        let Some(dev) = self
            .machine
            .get_device(user_id, device_id, None)
            .await
            .map_err(|_| MachineError::Store("get_device"))?
        else {
            return Ok(false);
        };
        dev.set_local_trust(matrix_sdk_crypto::LocalTrust::Verified)
            .await
            .map_err(|_| MachineError::Store("set_local_trust"))?;
        Ok(true)
    }

    /// Sign a message with the device key and verify the signature with the
    /// machine's own public identity key. Also verifies that a tampered
    /// message is rejected. Returns `(verified_ok, tampered_rejected)` only.
    pub async fn sign_verify_selftest(&self, message: &str) -> Result<(bool, bool), MachineError> {
        let signatures = self
            .machine
            .sign(message)
            .await
            .map_err(|_| MachineError::Store("sign"))?;
        let keys = self.machine.identity_keys();
        let map = signatures
            .get(self.machine.user_id())
            .ok_or(MachineError::Crypto("signature missing"))?;
        let mut verified_ok = false;
        for key_id in map.keys() {
            if key_id.algorithm() == ruma::DeviceKeyAlgorithm::Ed25519 {
                let Some(sig) = signatures.get_signature(self.machine.user_id(), key_id) else {
                    continue;
                };
                if keys.ed25519.verify(message.as_bytes(), &sig).is_ok() {
                    verified_ok = true;
                }
            }
        }
        let tampered_rejected = match signatures.get_signature(
            self.machine.user_id(),
            map.keys()
                .find(|k| k.algorithm() == ruma::DeviceKeyAlgorithm::Ed25519)
                .ok_or(MachineError::Crypto("ed25519 signature key id missing"))?,
        ) {
            Some(sig) => {
                let tampered = format!("{message}-tampered");
                keys.ed25519.verify(tampered.as_bytes(), &sig).is_err()
            }
            None => false,
        };
        Ok((verified_ok, tampered_rejected))
    }

    /// Mark an outgoing request as sent with a successful, bounded response.
    /// Used by the in-memory roundtrip: upload response carries the count of
    /// keys we just uploaded; keys/claim response carries a claimed one-time
    /// key; to-device response is empty.
    pub async fn mark_upload_sent(
        &self,
        request_id: &str,
        uploaded_keys: usize,
    ) -> Result<(), MachineError> {
        let count = UInt::from(uploaded_keys as u32);
        let resp = upload_keys::v3::Response::new(BTreeMap::from([(
            OneTimeKeyAlgorithm::SignedCurve25519,
            count,
        )]));
        let tid: &TransactionId = request_id.into();
        self.machine
            .mark_request_as_sent(tid, &resp)
            .await
            .map_err(|_| MachineError::Crypto("mark_upload_sent"))
    }

    pub async fn mark_keys_query_sent(
        &self,
        response: &get_keys::v3::Response,
    ) -> Result<(), MachineError> {
        self.machine
            .mark_request_as_sent(&TransactionId::new(), response)
            .await
            .map_err(|_| MachineError::Crypto("mark_keys_query_sent"))
    }

    pub async fn mark_keys_claim_sent(
        &self,
        request_id: &str,
        response: &claim_keys::v3::Response,
    ) -> Result<(), MachineError> {
        let tid: &TransactionId = request_id.into();
        self.machine
            .mark_request_as_sent(tid, response)
            .await
            .map_err(|_| MachineError::Crypto("mark_keys_claim_sent"))
    }

    pub async fn mark_to_device_sent(&self, txn_id: &str) -> Result<(), MachineError> {
        let resp = ToDeviceResponse::new();
        let tid: &TransactionId = txn_id.into();
        self.machine
            .mark_request_as_sent(tid, &resp)
            .await
            .map_err(|_| MachineError::Crypto("mark_to_device_sent"))
    }
}

/// Non-secret result of the Checkpoint 1 in-memory probe. Only booleans and
/// counts; never key material, tokens or plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeReport {
    pub identity_created: bool,
    pub ed25519_present: bool,
    pub curve25519_present: bool,
    pub one_time_keys_created: usize,
    pub outgoing_requests: usize,
    pub outgoing_has_keys_upload: bool,
    pub outgoing_bounded: bool,
    pub sign_verified: bool,
    pub tampered_rejected: bool,
    pub megolm_roundtrip_ok: bool,
    pub olm_roundtrip_ok: bool,
    pub ciphertext_hides_plaintext: bool,
    pub canary_zeroized: bool,
    pub debug_redacted: bool,
}

async fn find_keys_upload(
    machine: &OlmMachine,
) -> Result<
    (
        String,
        usize,
        Raw<ruma::encryption::DeviceKeys>,
        (ruma::OwnedOneTimeKeyId, Raw<ruma::encryption::OneTimeKey>),
    ),
    MachineError,
> {
    let outgoing = machine
        .outgoing_requests()
        .await
        .map_err(|_| MachineError::Store("outgoing"))?;
    let mut found = None;
    for req in outgoing {
        if let AnyOutgoingRequest::KeysUpload(upload) = req.request() {
            let device_keys = upload
                .device_keys
                .clone()
                .ok_or(MachineError::MissingDeviceKeys)?;
            let otk = upload
                .one_time_keys
                .iter()
                .next()
                .map(|(k, v)| (k.clone(), v.clone()))
                .ok_or(MachineError::MissingOneTimeKey)?;
            found = Some((
                req.request_id().to_string(),
                upload.one_time_keys.len(),
                device_keys,
                otk,
            ));
            break;
        }
    }
    found.ok_or(MachineError::Shape("no keys upload request"))
}

fn raw_json_value(raw_json: &str) -> Result<Value, MachineError> {
    serde_json::from_str::<Value>(raw_json).map_err(|_| MachineError::Serialization("raw json"))
}

/// Deliver a to-device request produced by `share_room_key` to the recipient
/// machine's `receive_sync_changes_msc4186`. Returns the number of to-device
/// events delivered.
async fn deliver_to_device(
    sender: &CoreMachine,
    recipient: &CoreMachine,
    requests: &[std::sync::Arc<matrix_sdk_crypto::types::requests::ToDeviceRequest>],
) -> Result<usize, MachineError> {
    let mut events: Vec<Raw<AnyToDeviceEvent>> = Vec::new();
    for req in requests {
        let event_type = req.event_type.to_string();
        for (user_id, devices) in &req.messages {
            if user_id != recipient.user_id() {
                continue;
            }
            for (device, content) in devices {
                let _ = device;
                let content_value = raw_json_value(content.json().get())?;
                let event_json = json!({
                    "sender": sender.user_id().as_str(),
                    "type": event_type,
                    "content": content_value,
                });
                let raw_event: Raw<AnyToDeviceEvent> = serde_json::from_value(event_json)
                    .map_err(|_| MachineError::Serialization("to_device_event"))?;
                events.push(raw_event);
            }
        }
    }
    let delivered = events.len();
    let counts = BTreeMap::new();
    let changed = DeviceLists::default();
    let settings = CoreMachine::decryption_settings();
    recipient
        .machine
        .receive_sync_changes_msc4186(
            EncryptionSyncChanges {
                to_device_events: events,
                changed_devices: &changed,
                one_time_keys_counts: &counts,
                unused_fallback_keys: None,
                next_batch_token: None,
            },
            &settings,
        )
        .await
        .map_err(|_| MachineError::Crypto("receive_sync_changes_msc4186"))?;
    Ok(delivered)
}

/// Test-harness key exchange between two in-memory machines: one-time keys,
/// device-key query responses, and a one-time-key claim so Alice has an Olm
/// session with Bob's device. Returns the total one-time keys created.
async fn in_memory_peer_key_exchange(
    alice: &CoreMachine,
    bob: &CoreMachine,
) -> Result<usize, MachineError> {
    let alice_otks = alice.create_one_time_keys().await?;
    let bob_otks = bob.create_one_time_keys().await?;
    if alice_otks == 0 || bob_otks == 0 {
        return Err(MachineError::Roundtrip("no one-time keys"));
    }

    let (alice_upload_id, alice_upload_count, alice_device_keys, _alice_otk) =
        find_keys_upload(&alice.machine).await?;
    let (bob_upload_id, bob_upload_count, bob_device_keys, (bob_otk_id, bob_otk)) =
        find_keys_upload(&bob.machine).await?;

    alice
        .mark_upload_sent(&alice_upload_id, alice_upload_count)
        .await?;
    bob.mark_upload_sent(&bob_upload_id, bob_upload_count)
        .await?;

    // Exchange device keys through `/keys/query` responses.
    let mut bob_kq = get_keys::v3::Response::new();
    bob_kq.device_keys.insert(
        alice.user_id().to_owned(),
        BTreeMap::from([(alice.device_id().to_owned(), alice_device_keys)]),
    );
    bob.mark_keys_query_sent(&bob_kq).await?;
    let mut alice_kq = get_keys::v3::Response::new();
    alice_kq.device_keys.insert(
        bob.user_id().to_owned(),
        BTreeMap::from([(bob.device_id().to_owned(), bob_device_keys)]),
    );
    alice.mark_keys_query_sent(&alice_kq).await?;

    // Claim one of bob's one-time keys to establish the Olm session.
    let (claim_id, _claim_req) = alice
        .machine
        .get_missing_sessions(std::iter::once(bob.user_id()))
        .await
        .map_err(|_| MachineError::Store("get_missing_sessions"))?
        .ok_or(MachineError::MissingSession)?;
    let one_time_keys: OneTimeKeys = BTreeMap::from([(
        bob.device_id().to_owned(),
        BTreeMap::from([(bob_otk_id, bob_otk)]),
    )]);
    let claim_resp =
        claim_keys::v3::Response::new(BTreeMap::from([(bob.user_id().to_owned(), one_time_keys)]));
    alice
        .mark_keys_claim_sent(claim_id.as_ref(), &claim_resp)
        .await?;

    Ok(alice_otks + bob_otks)
}

/// Full in-memory exchange between two `CoreMachine`s: key uploads, device
/// key exchange, one-time-key claim, Olm session, Megolm room key share,
/// room encryption, decryption and plaintext comparison. Only booleans and
/// counts are returned; the canary plaintext is never formatted into an error
/// or report.
pub async fn in_memory_roundtrip(
    alice: &CoreMachine,
    bob: &CoreMachine,
    room_id: &RoomId,
    canary: &SecretString,
) -> Result<RoundtripReport, MachineError> {
    let one_time_keys_created = in_memory_peer_key_exchange(alice, bob).await?;

    // Test harness: explicitly mark Bob's device as verified (equivalent to a
    // completed SAS confirmation). Production only trusts devices through the
    // explicit verification path; room-key sharing is verified-only.
    if !alice
        .set_device_locally_verified(bob.user_id(), bob.device_id())
        .await?
    {
        return Err(MachineError::Roundtrip("peer device missing"));
    }

    // Share the Megolm room key to the verified peer via Olm to-device
    // messages under the verified-only distribution policy.
    let recipients = [bob.user_id()];
    let to_device = alice
        .share_room_key_verified_only(room_id, &recipients)
        .await?;
    let delivered = deliver_to_device(alice, bob, &to_device).await?;
    if delivered == 0 {
        return Err(MachineError::Roundtrip("no to-device room key delivered"));
    }
    for req in &to_device {
        alice.mark_to_device_sent(req.txn_id.as_ref()).await?;
    }

    // Encrypt a room message on alice; ciphertext must not contain plaintext.
    let content = AnyMessageLikeEventContent::RoomMessage(RoomMessageEventContent::text_plain(
        canary.as_str(),
    ));
    let encrypted = alice
        .machine
        .encrypt_room_event(room_id, content)
        .await
        .map_err(|_| MachineError::Crypto("encrypt_room_event"))?;
    let encrypted_content_json = encrypted.content.json().get().to_owned();
    let ciphertext_hides_plaintext = !encrypted_content_json.contains(canary.as_str());

    // Wrap the ciphertext as a room event and decrypt it on bob.
    let encrypted_content_value = raw_json_value(&encrypted_content_json)?;
    let event_json = json!({
        "type": "m.room.encrypted",
        "event_id": "$indigo-cp1-probe:test.invalid",
        "sender": alice.user_id().as_str(),
        "origin_server_ts": 1,
        "room_id": room_id.as_str(),
        "content": encrypted_content_value,
    });
    let raw_event: Raw<EncryptedEvent> = serde_json::from_value(event_json)
        .map_err(|_| MachineError::Serialization("encrypted_event"))?;
    let settings = CoreMachine::decryption_settings();
    let decrypted = bob
        .machine
        .decrypt_room_event(&raw_event, room_id, &settings)
        .await
        .map_err(|_| MachineError::Crypto("decrypt_room_event"))?;
    let decrypted_json = serde_json::to_value(&decrypted.event)
        .map_err(|_| MachineError::Serialization("decrypted_event"))?;
    let recovered = decrypted_json
        .get("content")
        .and_then(|c| c.get("body"))
        .and_then(|b| b.as_str())
        .unwrap_or("");
    let plaintext_matches = recovered == canary.as_str();
    let megolm_ok = plaintext_matches && ciphertext_hides_plaintext;
    let olm_roundtrip_ok = delivered > 0 && decrypted.encryption_info.session_id().is_some();

    Ok(RoundtripReport {
        one_time_keys_created,
        to_device_requests: to_device.len(),
        to_device_events_delivered: delivered,
        plaintext_matches,
        ciphertext_hides_plaintext,
        megolm_roundtrip_ok: megolm_ok,
        olm_roundtrip_ok,
    })
}

/// Non-secret summary of `in_memory_roundtrip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoundtripReport {
    pub one_time_keys_created: usize,
    pub to_device_requests: usize,
    pub to_device_events_delivered: usize,
    pub plaintext_matches: bool,
    pub ciphertext_hides_plaintext: bool,
    pub megolm_roundtrip_ok: bool,
    pub olm_roundtrip_ok: bool,
}

/// Run the complete Checkpoint 1 in-memory machine probe. Uses two fresh
/// in-memory machines, signs/verifies, produces bounded outgoing request
/// shapes, performs an Olm/Megolm room-event roundtrip with `CP1_CANARY_BODY`,
/// and wipes the canary buffer. Returns only non-secret booleans/counts.
pub async fn in_memory_probe() -> Result<ProbeReport, MachineError> {
    let alice_id =
        UserId::parse("@indigo-alice:test.invalid").map_err(|_| MachineError::Shape("user id"))?;
    let bob_id =
        UserId::parse("@indigo-bob:test.invalid").map_err(|_| MachineError::Shape("user id"))?;
    let alice_device: OwnedDeviceId = "INDIGOALICE1".into();
    let bob_device: OwnedDeviceId = "INDIGOBOB2".into();
    let room_id =
        RoomId::parse("!cp1probe:test.invalid").map_err(|_| MachineError::Shape("room id"))?;

    let alice = CoreMachine::new_in_memory(&alice_id, &alice_device).await?;
    let bob = CoreMachine::new_in_memory(&bob_id, &bob_device).await?;

    let presence = alice.identity_presence();
    let identity_created = presence.ed25519_present && presence.curve25519_present;

    let (sign_verified, tampered_rejected) =
        alice.sign_verify_selftest("indigo-cp1-sign-probe").await?;

    let mut canary = SecretString::new(CP1_CANARY_BODY, MAX_SECRET_IN)
        .map_err(|_| MachineError::Shape("canary"))?;

    // Outgoing request shape after creating one-time keys (before roundtrip
    // marks anything sent).
    let otk_count = alice.create_one_time_keys().await?;
    let outgoing = alice.outgoing_requests().await?;
    let outgoing_requests = outgoing.len();
    let outgoing_has_keys_upload = outgoing.iter().any(|(_, r)| {
        r.method == METHOD_POST && r.path == "/_matrix/client/v3/keys/upload" && r.body_len() > 0
    });
    let outgoing_bounded = outgoing
        .iter()
        .all(|(_, r)| r.body_len() <= MAX_HTTP_REQUEST_BODY + 5 + MAX_PATH + 1024);

    let roundtrip = in_memory_roundtrip(&alice, &bob, &room_id, &canary).await?;

    // Redaction check: Debug/Display of every wrapper must avoid the canary.
    let debug_text = format!("{alice:?} {bob:?} {roundtrip:?} {outgoing:?} {canary} {canary:?}");
    let debug_redacted = !debug_text.contains(canary.as_str()) && debug_text.contains("redacted");

    let canary_zeroized = canary.wipe_and_check();

    Ok(ProbeReport {
        identity_created,
        ed25519_present: presence.ed25519_present,
        curve25519_present: presence.curve25519_present,
        one_time_keys_created: otk_count.max(roundtrip.one_time_keys_created),
        outgoing_requests,
        outgoing_has_keys_upload,
        outgoing_bounded,
        sign_verified,
        tampered_rejected,
        megolm_roundtrip_ok: roundtrip.megolm_roundtrip_ok,
        olm_roundtrip_ok: roundtrip.olm_roundtrip_ok,
        ciphertext_hides_plaintext: roundtrip.ciphertext_hides_plaintext,
        canary_zeroized,
        debug_redacted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("current-thread runtime")
            .block_on(fut)
    }

    #[test]
    fn identity_created_and_debug_redacted() {
        block_on(async {
            let user = UserId::parse("@indigo-alice:test.invalid").unwrap();
            let device: OwnedDeviceId = "INDIGOALICE1".into();
            let m = CoreMachine::new_in_memory(&user, &device).await.unwrap();
            let p = m.identity_presence();
            assert!(p.ed25519_present);
            assert!(p.curve25519_present);
            // Keys exist, but the Debug output of the wrapper and of the
            // public presence struct must never contain key material.
            let keys = m.machine.identity_keys();
            let dbg = format!("{m:?}");
            assert!(!dbg.contains(&keys.ed25519.to_base64()));
            assert!(!dbg.contains(&keys.curve25519.to_base64()));
            assert!(dbg.contains("keys_redacted: true"));
            assert!(!format!("{p:?}").contains(&keys.ed25519.to_base64()));
        });
    }

    #[test]
    fn sign_verify_and_tamper_rejection() {
        block_on(async {
            let user = UserId::parse("@indigo-alice:test.invalid").unwrap();
            let device: OwnedDeviceId = "INDIGOALICE1".into();
            let m = CoreMachine::new_in_memory(&user, &device).await.unwrap();
            let (ok, tampered) = m
                .sign_verify_selftest("indigo-cp1-sign-probe")
                .await
                .unwrap();
            assert!(ok);
            assert!(tampered);
        });
    }

    #[test]
    fn cross_signing_and_unverified_device_warning() {
        block_on(async {
            let alice_id = UserId::parse("@indigo-alice:test.invalid").unwrap();
            let bob_id = UserId::parse("@indigo-bob:test.invalid").unwrap();
            let alice_dev: OwnedDeviceId = "INDIGOALICE1".into();
            let bob_dev: OwnedDeviceId = "INDIGOBOB2".into();
            let alice = CoreMachine::new_in_memory(&alice_id, &alice_dev)
                .await
                .unwrap();
            let bob = CoreMachine::new_in_memory(&bob_id, &bob_dev).await.unwrap();
            // Before any key exchange no device is known/trusted.
            assert_eq!(alice.device_trust(&bob_id, &bob_dev).await.unwrap(), None);
            // Fresh in-memory machine has no cross-signing keys.
            assert!(!alice.cross_signing_summary().await.complete());
            let _ = in_memory_peer_key_exchange(&alice, &bob).await.unwrap();
            // After key exchange bob's device is known on alice but is
            // UNVERIFIED with a clear warning (no auto-trust).
            let trust = alice
                .device_trust(&bob_id, &bob_dev)
                .await
                .unwrap()
                .expect("bob device known");
            assert_eq!(trust.level, crate::trust::TrustLevel::Unverified);
            assert!(trust.warning.is_some());
        });
    }

    #[test]
    fn custom_string_and_sync_processing_roundtrip() {
        block_on(async {
            let user = UserId::parse("@indigo-cp4:test.invalid").unwrap();
            let device: OwnedDeviceId = "INDIGOCP4001".into();
            let m = CoreMachine::new_in_memory(&user, &device).await.unwrap();
            m.store_custom_string("indigo.cp4.next_batch", "s72595_4483_1934")
                .await
                .unwrap();
            assert_eq!(
                m.load_custom_string("indigo.cp4.next_batch")
                    .await
                    .unwrap()
                    .as_deref(),
                Some("s72595_4483_1934")
            );
            let mut body = br#"{"next_batch":"t2","to_device":{"events":[{"sender":"@alice:test.invalid","type":"m.dummy","content":{}}]},"device_lists":{"changed":["@alice:test.invalid"],"left":[]}}"#.to_vec();
            let parsed = crate::sync::parse_sync_response(&mut body).unwrap();
            let outcome = m.process_sync(&parsed).await.unwrap();
            assert_eq!(outcome.to_device_processed, 1);
            // A changed device list makes the machine ask for /keys/query.
            let outgoing = m.outgoing_requests().await.unwrap();
            assert!(outgoing
                .iter()
                .any(|(_, r)| r.path == "/_matrix/client/v3/keys/query"));
            let dbg = format!("{outcome:?} {parsed:?}");
            assert!(!dbg.contains("s72595_4483_1934"));
        });
    }

    #[test]
    fn encrypt_probe_meta_tracks_outbound_session_across_rotation() {
        block_on(async {
            let user = UserId::parse("@indigo-cp3:test.invalid").unwrap();
            let device: OwnedDeviceId = "INDIGOCP3001".into();
            let room = RoomId::parse("!cp3probe:test.invalid").unwrap();
            let m = CoreMachine::new_in_memory(&user, &device).await.unwrap();
            m.ensure_outbound_group_session(&room).await.unwrap();
            let canary = "INDIGO-CP3-PROBE-CANARY";
            let a = m.encrypt_probe_meta(&room, canary).await.unwrap();
            assert!(a.hides_plaintext);
            assert_eq!(a.session_id_fingerprint.len(), 64);
            assert!(!format!("{a:?}").contains(canary));
            // Same outbound session -> same fingerprint.
            let b = m.encrypt_probe_meta(&room, canary).await.unwrap();
            assert_eq!(a.session_id_fingerprint, b.session_id_fingerprint);
            // Rotating the outbound session yields a different session id.
            assert!(m.discard_outbound_group_session(&room).await.unwrap());
            m.ensure_outbound_group_session(&room).await.unwrap();
            let c = m.encrypt_probe_meta(&room, canary).await.unwrap();
            assert_ne!(a.session_id_fingerprint, c.session_id_fingerprint);
        });
    }

    #[test]
    fn outgoing_requests_shape_and_redaction() {
        block_on(async {
            let user = UserId::parse("@indigo-alice:test.invalid").unwrap();
            let device: OwnedDeviceId = "INDIGOALICE1".into();
            let m = CoreMachine::new_in_memory(&user, &device).await.unwrap();
            let otks = m.create_one_time_keys().await.unwrap();
            assert!(otks > 0);
            let outgoing = m.outgoing_requests().await.unwrap();
            assert!(!outgoing.is_empty());
            assert!(outgoing.len() <= MAX_INFLIGHT_REQUESTS);
            let (id, req) = outgoing
                .iter()
                .find(|(_, r)| r.path == "/_matrix/client/v3/keys/upload")
                .expect("keys upload request");
            assert_eq!(req.method, METHOD_POST);
            assert!(!id.is_empty());
            let body = req.body();
            assert!(body.len() <= MAX_HTTP_REQUEST_BODY + 5 + MAX_PATH + 1024);
            let parsed: Value = serde_json::from_slice(body).unwrap();
            assert!(parsed.get("device_keys").is_some());
            assert!(parsed
                .get("one_time_keys")
                .and_then(|v| v.as_object())
                .is_some_and(|o| !o.is_empty()));
            // Debug of the outgoing wrapper shows only lengths/paths.
            let dbg = format!("{req:?}");
            assert!(dbg.contains("body_len"));
            let text = String::from_utf8_lossy(body).to_string();
            for line in text.lines().take(5) {
                let _ = line;
            }
            // Key material from the body must not appear in Debug output.
            if let Some(dk) = parsed
                .get("device_keys")
                .and_then(|v| v.get("keys"))
                .and_then(|v| v.get("ed25519"))
                .and_then(|v| v.as_str())
            {
                assert!(!dbg.contains(dk));
            }
        });
    }

    #[test]
    fn outgoing_shape_has_no_auth_and_real_request_requires_validated_token() {
        use crate::auth::AccessToken;
        block_on(async {
            let user = UserId::parse("@indigo-cp2:test.invalid").unwrap();
            let device: OwnedDeviceId = "INDIGOCP20001".into();
            let m = CoreMachine::new_in_memory(&user, &device).await.unwrap();
            let otks = m.create_one_time_keys().await.unwrap();
            assert!(otks > 0);
            let outgoing = m.outgoing_requests().await.unwrap();
            let (_, shape) = outgoing
                .iter()
                .find(|(_, r)| r.path == "/_matrix/client/v3/keys/upload")
                .expect("keys upload shape");
            // A shape is not a real request: it needs an explicit auth decision.
            let tok = AccessToken::parse("syt_cp2_shape_test_token").unwrap();
            let real = shape.authorized(RequestAuth::Bearer(&tok)).unwrap();
            let line = real.authorization_header_line().unwrap();
            assert_eq!(
                line.as_str(),
                "Authorization: Bearer syt_cp2_shape_test_token"
            );
            assert!(!line.ends_with(' '));
            assert!(!format!("{shape:?}")
                .to_lowercase()
                .contains("authorization"));
            // Explicitly unauthenticated public request emits no header.
            let public = shape.authorized(RequestAuth::Unauthenticated).unwrap();
            assert!(public.authorization_header_line().is_none());
            // The token wrapper can never be built from empty/whitespace.
            assert!(AccessToken::parse("").is_err());
            assert!(AccessToken::parse("  ").is_err());
            assert!(AccessToken::parse("Bearer").is_err());
            // Real request serializes a valid bearer grant into IPC form.
            let ipc = real.to_ipc_http_request_body().unwrap();
            crate::protocol::validate_message(crate::protocol::MSG_HTTP_REQUEST, &ipc).unwrap();
        });
    }

    #[test]
    fn in_memory_olm_megolm_roundtrip_with_canary_and_zeroization() {
        block_on(async {
            // Also verify secret wrapper redaction explicitly.
            let mut canary = SecretString::new(CP1_CANARY_BODY, MAX_SECRET_IN).unwrap();
            assert_eq!(canary.as_str(), CP1_CANARY_BODY);
            assert!(!format!("{canary:?} {canary}").contains(CP1_CANARY_BODY));

            let alice_id = UserId::parse("@indigo-alice:test.invalid").unwrap();
            let bob_id = UserId::parse("@indigo-bob:test.invalid").unwrap();
            let alice_dev: OwnedDeviceId = "INDIGOALICE1".into();
            let bob_dev: OwnedDeviceId = "INDIGOBOB2".into();
            let room = RoomId::parse("!cp1probe:test.invalid").unwrap();
            let alice = CoreMachine::new_in_memory(&alice_id, &alice_dev)
                .await
                .unwrap();
            let bob = CoreMachine::new_in_memory(&bob_id, &bob_dev).await.unwrap();

            let report = in_memory_roundtrip(&alice, &bob, &room, &canary)
                .await
                .unwrap();
            assert!(report.one_time_keys_created > 0);
            assert!(report.to_device_requests > 0);
            assert!(report.to_device_events_delivered > 0);
            assert!(report.plaintext_matches);
            assert!(report.ciphertext_hides_plaintext);
            assert!(report.megolm_roundtrip_ok);
            assert!(report.olm_roundtrip_ok);

            let dbg = format!("{alice:?} {bob:?} {report:?}");
            assert!(!dbg.contains(CP1_CANARY_BODY));
            assert!(!dbg.contains("ed25519:"));
            assert!(canary.wipe_and_check());
            assert!(canary.is_wiped());
        });
    }

    #[test]
    fn probe_report_is_non_secret_and_complete() {
        block_on(async {
            let report = in_memory_probe().await.unwrap();
            assert!(report.identity_created);
            assert!(report.ed25519_present);
            assert!(report.curve25519_present);
            assert!(report.one_time_keys_created > 0);
            assert!(report.outgoing_requests >= 1);
            assert!(report.outgoing_has_keys_upload);
            assert!(report.outgoing_bounded);
            assert!(report.sign_verified);
            assert!(report.tampered_rejected);
            assert!(report.megolm_roundtrip_ok);
            assert!(report.olm_roundtrip_ok);
            assert!(report.ciphertext_hides_plaintext);
            assert!(report.canary_zeroized);
            assert!(report.debug_redacted);
            let dbg = format!("{report:?}");
            assert!(!dbg.contains(CP1_CANARY_BODY));
            for forbidden in ["ed25519_key", "curve25519_key", "signed_curve25519:"] {
                assert!(!dbg.contains(forbidden));
            }
        });
    }

    async fn peer_pair_after_key_exchange() -> (CoreMachine, CoreMachine) {
        let alice_id = UserId::parse("@indigo-alice:test.invalid").unwrap();
        let bob_id = UserId::parse("@indigo-bob:test.invalid").unwrap();
        let alice_dev: OwnedDeviceId = "INDIGOALICE1".into();
        let bob_dev: OwnedDeviceId = "INDIGOBOB2".into();
        let alice = CoreMachine::new_in_memory(&alice_id, &alice_dev)
            .await
            .unwrap();
        let bob = CoreMachine::new_in_memory(&bob_id, &bob_dev).await.unwrap();
        in_memory_peer_key_exchange(&alice, &bob).await.unwrap();
        (alice, bob)
    }

    async fn encrypt_wrapped_for_test(
        alice: &CoreMachine,
        room: &RoomId,
        text: &str,
    ) -> (Raw<EncryptedEvent>, String) {
        let (content, hides_plaintext) = alice.encrypt_room_content(room, text).await.unwrap();
        assert!(hides_plaintext);
        let session_id = content
            .get("session_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let event_json = json!({
            "type": "m.room.encrypted",
            "event_id": "$indigo-key-policy:test.invalid",
            "sender": alice.user_id().as_str(),
            "origin_server_ts": 1,
            "room_id": room.as_str(),
            "content": content,
        });
        let raw: Raw<EncryptedEvent> = serde_json::from_value(event_json).unwrap();
        (raw, session_id)
    }

    async fn decrypt_body_for_test(
        machine: &CoreMachine,
        room: &RoomId,
        raw: &Raw<EncryptedEvent>,
    ) -> Result<String, MachineError> {
        let settings = CoreMachine::decryption_settings();
        let decrypted = machine
            .machine
            .decrypt_room_event(raw, room, &settings)
            .await
            .map_err(|_| MachineError::Crypto("decrypt_room_event"))?;
        let value = serde_json::to_value(&decrypted.event)
            .map_err(|_| MachineError::Serialization("decrypted_event"))?;
        Ok(value
            .get("content")
            .and_then(|c| c.get("body"))
            .and_then(|b| b.as_str())
            .unwrap_or("")
            .to_string())
    }

    #[test]
    fn default_encryption_settings_enforce_only_trusted_devices() {
        let settings = default_encryption_settings();
        assert_eq!(
            settings.sharing_strategy,
            CollectStrategy::OnlyTrustedDevices
        );
        assert_ne!(settings.sharing_strategy, CollectStrategy::AllDevices);
        // The vendored default is AllDevices; indigo-core must never use it
        // directly for room-key sharing.
        assert_eq!(
            EncryptionSettings::default().sharing_strategy,
            CollectStrategy::AllDevices
        );
    }

    #[test]
    fn unverified_peer_does_not_receive_room_key_or_decrypt() {
        block_on(async {
            let room = RoomId::parse("!keypolicy1:test.invalid").unwrap();
            let (alice, bob) = peer_pair_after_key_exchange().await;
            let recipients = [bob.user_id()];
            // Fails closed with a typed static error: no trusted recipient.
            let err = alice
                .share_room_key_verified_only(&room, &recipients)
                .await
                .unwrap_err();
            assert_eq!(err, MachineError::RoomKeySharing("unverified_recipients"));
            let unknown = UserId::parse("@indigo-unknown:test.invalid").unwrap();
            let err = alice
                .share_room_key_verified_only(&room, &[&unknown])
                .await
                .unwrap_err();
            assert_eq!(err, MachineError::RoomKeySharing("no_trusted_recipients"));

            // The library-level strict settings withhold the key: only
            // withheld notices (never m.room.encrypted room-key shares) are
            // produced for the unverified device.
            let requests = alice
                .machine
                .share_room_key(
                    &room,
                    std::iter::once(bob.user_id()),
                    default_encryption_settings(),
                )
                .await
                .unwrap();
            assert!(requests
                .iter()
                .all(|r| r.event_type.to_string() != "m.room.encrypted"));
            let _ = deliver_to_device(&alice, &bob, &requests).await.unwrap();
            for req in &requests {
                alice
                    .mark_to_device_sent(req.txn_id.as_ref())
                    .await
                    .unwrap();
            }

            let (raw, session_id) = encrypt_wrapped_for_test(&alice, &room, CP1_CANARY_BODY).await;
            assert!(!session_id.is_empty());
            // Bob has no inbound session key and cannot decrypt the event.
            assert!(bob
                .machine
                .store()
                .get_inbound_group_session(&room, &session_id)
                .await
                .unwrap()
                .is_none());
            let err = decrypt_body_for_test(&bob, &room, &raw).await.unwrap_err();
            assert_eq!(err, MachineError::Crypto("decrypt_room_event"));
        });
    }

    #[test]
    fn encrypt_without_usable_outbound_session_returns_static_error() {
        block_on(async {
            let alice_id = UserId::parse("@indigo-alice:test.invalid").unwrap();
            let alice_dev: OwnedDeviceId = "INDIGOALICE1".into();
            let room = RoomId::parse("!keypolicy-nosession:test.invalid").unwrap();
            let alice = CoreMachine::new_in_memory(&alice_id, &alice_dev)
                .await
                .unwrap();
            let err = alice
                .encrypt_room_content(&room, "probe")
                .await
                .unwrap_err();
            assert_eq!(err, MachineError::RoomKeySharing("no_outbound_session"));
            let err = alice
                .encrypt_probe_message(&room, "probe")
                .await
                .unwrap_err();
            assert_eq!(err, MachineError::RoomKeySharing("no_outbound_session"));
        });
    }

    #[test]
    fn verified_peer_receives_room_key_and_decrypts() {
        block_on(async {
            let room = RoomId::parse("!keypolicy2:test.invalid").unwrap();
            let (alice, bob) = peer_pair_after_key_exchange().await;
            let trust = alice
                .device_trust(bob.user_id(), bob.device_id())
                .await
                .unwrap()
                .expect("bob device known");
            assert_eq!(trust.level, crate::trust::TrustLevel::Unverified);
            // Explicit verification/trust (same explicit path as SAS confirm).
            assert!(alice
                .set_device_locally_verified(bob.user_id(), bob.device_id())
                .await
                .unwrap());
            let trust = alice
                .device_trust(bob.user_id(), bob.device_id())
                .await
                .unwrap()
                .expect("bob device known");
            assert_eq!(trust.level, crate::trust::TrustLevel::Verified);

            let recipients = [bob.user_id()];
            let requests = alice
                .share_room_key_verified_only(&room, &recipients)
                .await
                .unwrap();
            assert!(requests
                .iter()
                .any(|r| r.event_type.to_string() == "m.room.encrypted"));
            let delivered = deliver_to_device(&alice, &bob, &requests).await.unwrap();
            assert!(delivered > 0);
            for req in &requests {
                alice
                    .mark_to_device_sent(req.txn_id.as_ref())
                    .await
                    .unwrap();
            }

            let (raw, session_id) = encrypt_wrapped_for_test(&alice, &room, CP1_CANARY_BODY).await;
            assert!(bob
                .machine
                .store()
                .get_inbound_group_session(&room, &session_id)
                .await
                .unwrap()
                .is_some());
            let body = decrypt_body_for_test(&bob, &room, &raw).await.unwrap();
            assert_eq!(body, CP1_CANARY_BODY);
        });
    }

    #[test]
    fn untrusted_previously_verified_peer_stops_receiving_room_keys() {
        block_on(async {
            let room = RoomId::parse("!keypolicy3:test.invalid").unwrap();
            let (alice, bob) = peer_pair_after_key_exchange().await;
            assert!(alice
                .set_device_locally_verified(bob.user_id(), bob.device_id())
                .await
                .unwrap());
            let recipients = [bob.user_id()];
            let requests = alice
                .share_room_key_verified_only(&room, &recipients)
                .await
                .unwrap();
            assert!(requests
                .iter()
                .any(|r| r.event_type.to_string() == "m.room.encrypted"));
            deliver_to_device(&alice, &bob, &requests).await.unwrap();
            for req in &requests {
                alice
                    .mark_to_device_sent(req.txn_id.as_ref())
                    .await
                    .unwrap();
            }
            let (raw1, sid1) = encrypt_wrapped_for_test(&alice, &room, CP1_CANARY_BODY).await;
            assert_eq!(
                decrypt_body_for_test(&bob, &room, &raw1).await.unwrap(),
                CP1_CANARY_BODY
            );

            // Revoke/untrust the previously verified device.
            let bob_device = alice
                .machine
                .get_device(bob.user_id(), bob.device_id(), None)
                .await
                .unwrap()
                .expect("bob device known");
            bob_device.set_local_trust(LocalTrust::Unset).await.unwrap();
            let trust = alice
                .device_trust(bob.user_id(), bob.device_id())
                .await
                .unwrap()
                .expect("bob device known");
            assert_eq!(trust.level, crate::trust::TrustLevel::Unverified);

            // Subsequent shares fail closed with a typed static error.
            let err = alice
                .share_room_key_verified_only(&room, &recipients)
                .await
                .unwrap_err();
            assert_eq!(err, MachineError::RoomKeySharing("unverified_recipients"));
            let requests = alice
                .machine
                .share_room_key(
                    &room,
                    std::iter::once(bob.user_id()),
                    default_encryption_settings(),
                )
                .await
                .unwrap();
            assert!(requests
                .iter()
                .all(|r| r.event_type.to_string() != "m.room.encrypted"));

            // The room key rotates after the recipient becomes untrusted and
            // the new key is never delivered to the untrusted device.
            alice.ensure_outbound_group_session(&room).await.unwrap();
            let (raw2, sid2) = encrypt_wrapped_for_test(&alice, &room, CP1_CANARY_BODY).await;
            assert_ne!(
                sid1, sid2,
                "session rotates after a recipient becomes untrusted"
            );
            assert!(bob
                .machine
                .store()
                .get_inbound_group_session(&room, &sid2)
                .await
                .unwrap()
                .is_none());
            let err = decrypt_body_for_test(&bob, &room, &raw2).await.unwrap_err();
            assert_eq!(err, MachineError::Crypto("decrypt_room_event"));
        });
    }
}

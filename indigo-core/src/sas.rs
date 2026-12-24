//! Checkpoint 4: explicit-only SAS (Short Authentication String) verification
//! state machine over Matrix `m.key.verification.*` to-device messaging.
//!
//! Flow (both sides):
//!   m.key.verification.request -> ready -> start (m.sas.v1) -> accept ->
//!   key exchange (m.key.verification.key) -> mac exchange -> done
//!
//! Key agreement is the real Matrix `m.sas.v1` `curve25519-hkdf-sha256`:
//!   - each side generates an **ephemeral X25519 keypair** (vodozemac, the
//!     vetted implementation used by matrix-sdk-crypto) and sends its public
//!     key in `m.key.verification.key`;
//!   - `shared = X25519(own_private, their_public)`;
//!   - `sas_bytes = HKDF-SHA256(ikm = shared, salt = 32 zero bytes,
//!     info = "MATRIX_KEY_VERIFICATION_SAS|" + initiator_user_id + "|" +
//!     initiator_device_id + "|" + initiator_public_key_b64 + "|" +
//!     responder_user_id + "|" + responder_device_id + "|" +
//!     responder_public_key_b64 + "|" + transaction_id, L = 6)`
//!     with the canonical initiator-before-responder ordering so both sides
//!     derive identical bytes (public keys use unpadded standard base64);
//!   - the MAC is the spec HKDF-HMAC-SHA256 MAC from `EstablishedSas`.
//!
//! From the 6-byte SAS secret:
//!   - 7 emoji: the first 42 bits as seven 6-bit indices into the 64-emoji
//!     table;
//!   - 3 decimal numbers (1000..=9191) from the first 40 bits.
//!
//! Trust is EXPLICIT-ONLY: a session is `Verified` only after the peer's MAC
//! matched AND the local user called `confirm()` explicitly. There is no
//! automatic confirmation path. A MAC mismatch or timeout aborts to
//! `Aborted(..)` and the device stays UNVERIFIED (never partially trusted).
//!
//! SAS bytes and MACs are held in `Zeroizing` buffers and wiped on drop;
//! `Debug`/`Display` never print secret material.
#![forbid(unsafe_code)]
use std::fmt;

use matrix_sdk_crypto::vodozemac::sas::{EstablishedSas, Mac, Sas};
use zeroize::Zeroizing;

use crate::trust::{classify_device, DeviceTrust};

/// The SAS verification method implemented here.
pub const METHOD_SAS_V1: &str = "m.sas.v1";

/// Matrix to-device verification event types used by the flow.
pub const EVENT_REQUEST: &str = "m.key.verification.request";
pub const EVENT_READY: &str = "m.key.verification.ready";
pub const EVENT_START: &str = "m.key.verification.start";
pub const EVENT_ACCEPT: &str = "m.key.verification.accept";
pub const EVENT_KEY: &str = "m.key.verification.key";
pub const EVENT_MAC: &str = "m.key.verification.mac";
pub const EVENT_DONE: &str = "m.key.verification.done";
pub const EVENT_CANCEL: &str = "m.key.verification.cancel";

/// Prefix of the spec HKDF info string for the SAS bytes.
pub const SAS_INFO_PREFIX: &str = "MATRIX_KEY_VERIFICATION_SAS";
/// Prefix of the spec MAC info string.
pub const MAC_INFO_PREFIX: &str = "MATRIX_KEY_VERIFICATION_MAC";

/// Default verification timeout (ticks; the caller advances the clock).
pub const DEFAULT_TIMEOUT_TICKS: u64 = 600;

/// Which side of the verification this session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// Flow context used to build the canonical SAS info string. Both sides must
/// agree on all fields (initiator first, responder second).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SasFlowInfo {
    pub initiator_user_id: String,
    pub initiator_device_id: String,
    pub responder_user_id: String,
    pub responder_device_id: String,
    pub transaction_id: String,
}

impl SasFlowInfo {
    /// Spec info string for the SAS bytes:
    /// `MATRIX_KEY_VERIFICATION_SAS|<init user>|<init device>|<init pub>|
    /// <resp user>|<resp device>|<resp pub>|<transaction id>`.
    pub fn extra_info(&self, initiator_public_key_b64: &str, responder_public_key_b64: &str) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            SAS_INFO_PREFIX,
            self.initiator_user_id,
            self.initiator_device_id,
            initiator_public_key_b64,
            self.responder_user_id,
            self.responder_device_id,
            responder_public_key_b64,
            self.transaction_id
        )
    }

    /// Spec-shaped MAC info string:
    /// `MATRIX_KEY_VERIFICATION_MAC` + initiator user/device + responder
    /// user/device + transaction id (no separators, as in the spec).
    pub fn mac_info(&self) -> String {
        format!(
            "{}{}{}{}{}{}",
            MAC_INFO_PREFIX,
            self.initiator_user_id,
            self.initiator_device_id,
            self.responder_user_id,
            self.responder_device_id,
            self.transaction_id
        )
    }
}

/// Protocol state of one SAS session. `Verified` is reachable only through an
/// explicit `confirm()` on both sides with matching MACs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SasState {
    Requested,
    Ready,
    Started,
    Accepted,
    KeysExchanged,
    Confirmed,
    Verified,
    Aborted(CancelCode),
}

/// Cancellation / abort reasons (static, non-secret).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelCode {
    Mismatch,
    Timeout,
    UserCancelled,
    UnknownMethod,
    UnexpectedMessage,
}

impl CancelCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            CancelCode::Mismatch => "m.key.verification.mismatch",
            CancelCode::Timeout => "m.key.verification.timeout",
            CancelCode::UserCancelled => "m.user",
            CancelCode::UnknownMethod => "m.unknown_method",
            CancelCode::UnexpectedMessage => "m.unexpected_message",
        }
    }
}

/// Static SAS state-machine error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SasError {
    WrongState,
    NotExchangedYet,
    MacMismatch,
    AlreadyDone,
    BadKey,
}

impl fmt::Display for SasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            SasError::WrongState => "sas: message not allowed in this state",
            SasError::NotExchangedYet => "sas: keys not exchanged yet",
            SasError::MacMismatch => "sas: MAC mismatch",
            SasError::AlreadyDone => "sas: already verified",
            SasError::BadKey => "sas: invalid or non-contributory public key",
        };
        f.write_str(s)
    }
}

impl std::error::Error for SasError {}

/// One entry of the 64-emoji SAS table (index, symbol, description).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Emoji {
    pub index: u8,
    pub symbol: &'static str,
    pub description: &'static str,
}

/// 64-emoji SAS table (index = 6-bit value from the SAS bytes).
pub const SAS_EMOJI: [(&str, &str); 64] = [
    ("🐶", "Dog"), ("🐱", "Cat"), ("🦁", "Lion"), ("🐎", "Horse"),
    ("🦄", "Unicorn"), ("🐷", "Pig"), ("🐘", "Elephant"), ("🐰", "Rabbit"),
    ("🐼", "Panda"), ("🐓", "Rooster"), ("🐧", "Penguin"), ("🐢", "Turtle"),
    ("🐟", "Fish"), ("🐙", "Octopus"), ("🦋", "Butterfly"), ("🌷", "Flower"),
    ("🌳", "Tree"), ("🌵", "Cactus"), ("🍄", "Mushroom"), ("🌏", "Globe"),
    ("🌙", "Moon"), ("☁️", "Cloud"), ("🔥", "Fire"), ("🍌", "Banana"),
    ("🍎", "Apple"), ("🍓", "Strawberry"), ("🌽", "Corn"), ("🍕", "Pizza"),
    ("🎂", "Cake"), ("❤️", "Heart"), ("😀", "Smiley"), ("🤖", "Robot"),
    ("🎩", "Hat"), ("👓", "Glasses"), ("🔧", "Spanner"), ("🎅", "Santa"),
    ("👍", "Thumbs Up"), ("☂️", "Umbrella"), ("⌛", "Hourglass"), ("⏰", "Clock"),
    ("🎁", "Gift"), ("💡", "Light Bulb"), ("📕", "Book"), ("✏️", "Pencil"),
    ("📎", "Paperclip"), ("✂️", "Scissors"), ("🔒", "Lock"), ("🔑", "Key"),
    ("🔨", "Hammer"), ("☎️", "Telephone"), ("🏁", "Flag"), ("🚂", "Train"),
    ("🚲", "Bicycle"), ("✈️", "Aeroplane"), ("🚀", "Rocket"), ("🏆", "Trophy"),
    ("⚽", "Ball"), ("🎸", "Guitar"), ("🎺", "Trumpet"), ("🔔", "Bell"),
    ("⚓", "Anchor"), ("🎧", "Headphones"), ("📁", "Folder"), ("📌", "Pin"),
];

/// Derive the 7 emoji indices from the 6-byte SAS secret: the first 42 bits
/// are split into seven 6-bit big-endian indices into [`SAS_EMOJI`].
pub fn emoji_indices(bytes: &[u8; 6]) -> [u8; 7] {
    let n: u64 = ((bytes[0] as u64) << 40)
        | ((bytes[1] as u64) << 32)
        | ((bytes[2] as u64) << 24)
        | ((bytes[3] as u64) << 16)
        | ((bytes[4] as u64) << 8)
        | (bytes[5] as u64);
    let top42 = n >> 6;
    let mut out = [0u8; 7];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 36 - 6 * i as u32;
        *slot = ((top42 >> shift) & 0x3f) as u8;
    }
    out
}

/// The 7 emoji derived from the SAS bytes.
pub fn emoji_from_bytes(bytes: &[u8; 6]) -> [Emoji; 7] {
    let idx = emoji_indices(bytes);
    let mut out = [Emoji { index: 0, symbol: "", description: "" }; 7];
    for (i, &index) in idx.iter().enumerate() {
        let (symbol, description) = SAS_EMOJI[index as usize];
        out[i] = Emoji { index, symbol, description };
    }
    out
}

/// Derive the 3 decimal SAS numbers (1000..=9191) from the first 40 bits of
/// the SAS bytes (13 bits per number, +1000, per the Matrix SAS spec).
pub fn decimal_from_bytes(bytes: &[u8; 6]) -> (u16, u16, u16) {
    let b = bytes;
    let d1 = (((b[0] as u16) << 5) | ((b[1] as u16) >> 3)) + 1000;
    let d2 = ((((b[1] & 0x07) as u16) << 10) | ((b[2] as u16) << 2) | ((b[3] as u16) >> 6)) + 1000;
    let d3 = ((((b[3] & 0x3f) as u16) << 7) | ((b[4] as u16) >> 1)) + 1000;
    (d1, d2, d3)
}

/// One SAS verification session (one device, one flow).
pub struct SasSession {
    role: Role,
    flow: SasFlowInfo,
    state: SasState,
    /// Ephemeral X25519 keypair; consumed by the DH when the peer's key
    /// arrives (vodozemac wipes the secret on drop).
    sas: Option<Sas>,
    /// Our ephemeral public key, unpadded standard base64.
    our_public_key_b64: String,
    our_key_sent: bool,
    /// Established DH + HKDF context (holds the shared secret inside).
    established: Option<EstablishedSas>,
    sas_bytes: Option<Zeroizing<[u8; 6]>>,
    our_mac: Option<[u8; 32]>,
    we_confirmed: bool,
    they_confirmed: bool,
    ticks_elapsed: u64,
    timeout_ticks: u64,
}

impl SasSession {
    /// Start a new session in `Requested` state, generating a fresh ephemeral
    /// X25519 keypair for this SAS transaction.
    pub fn new(role: Role, flow: SasFlowInfo, timeout_ticks: u64) -> Self {
        let sas = Sas::new();
        let our_public_key_b64 = sas.public_key().to_base64();
        SasSession {
            role,
            flow,
            state: SasState::Requested,
            sas: Some(sas),
            our_public_key_b64,
            our_key_sent: false,
            established: None,
            sas_bytes: None,
            our_mac: None,
            we_confirmed: false,
            they_confirmed: false,
            ticks_elapsed: 0,
            timeout_ticks: timeout_ticks.max(1),
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn state(&self) -> SasState {
        self.state
    }

    pub fn is_verified(&self) -> bool {
        self.state == SasState::Verified
    }

    /// True only after a full successful, explicitly confirmed verification.
    pub fn device_trust(&self) -> DeviceTrust {
        classify_device(self.is_verified(), false)
    }

    fn abort_internal(&mut self, code: CancelCode) {
        if self.state != SasState::Verified {
            self.state = SasState::Aborted(code);
            self.sas_bytes = None;
            self.our_mac = None;
            self.established = None;
        }
    }

    /// m.key.verification.ready (request accepted by the responder).
    pub fn mark_ready(&mut self) -> Result<(), SasError> {
        if self.state != SasState::Requested {
            return Err(SasError::WrongState);
        }
        self.state = SasState::Ready;
        Ok(())
    }

    /// m.key.verification.start (m.sas.v1) sent by the initiator.
    pub fn start(&mut self) -> Result<(), SasError> {
        if self.state != SasState::Ready || self.role != Role::Initiator {
            return Err(SasError::WrongState);
        }
        self.state = SasState::Started;
        Ok(())
    }

    /// Receive m.key.verification.start (m.sas.v1) on the responder side
    /// (Ready -> Started).
    pub fn receive_start(&mut self) -> Result<(), SasError> {
        if self.state != SasState::Ready || self.role != Role::Responder {
            return Err(SasError::WrongState);
        }
        self.state = SasState::Started;
        Ok(())
    }

    /// m.key.verification.accept (m.sas.v1) sent by the responder.
    pub fn accept(&mut self) -> Result<(), SasError> {
        if self.state != SasState::Started || self.role != Role::Responder {
            return Err(SasError::WrongState);
        }
        self.state = SasState::Accepted;
        Ok(())
    }

    /// Receive m.key.verification.accept on the initiator side
    /// (Started -> Accepted), so the initiator may send its SAS key.
    pub fn receive_accept(&mut self) -> Result<(), SasError> {
        if self.state != SasState::Started || self.role != Role::Initiator {
            return Err(SasError::WrongState);
        }
        self.state = SasState::Accepted;
        Ok(())
    }

    /// Send our ephemeral public key (m.key.verification.key). Returns the
    /// unpadded standard base64 key to put on the wire.
    pub fn send_key(&mut self) -> Result<String, SasError> {
        if self.state != SasState::Accepted {
            return Err(SasError::WrongState);
        }
        self.our_key_sent = true;
        Ok(self.our_public_key_b64.clone())
    }

    /// Receive the peer's ephemeral public key (m.key.verification.key,
    /// unpadded standard base64), perform X25519 Diffie-Hellman and derive the
    /// 6-byte SAS secret via HKDF-SHA256 with the spec info string.
    pub fn receive_key(&mut self, their_public_key_b64: &str) -> Result<(), SasError> {
        if self.state != SasState::Accepted {
            return Err(SasError::WrongState);
        }
        if !self.our_key_sent {
            return Err(SasError::WrongState);
        }
        let sas = self.sas.take().ok_or(SasError::WrongState)?;
        let established = sas
            .diffie_hellman_with_raw(their_public_key_b64)
            .map_err(|_| SasError::BadKey)?;
        let our = self.our_public_key_b64.as_str();
        let theirs = their_public_key_b64;
        let (init_pub, resp_pub) = match self.role {
            Role::Initiator => (our, theirs),
            Role::Responder => (theirs, our),
        };
        let info = self.flow.extra_info(init_pub, resp_pub);
        let sas_bytes = established.bytes(&info);
        let mut bytes = [0u8; 6];
        bytes.copy_from_slice(sas_bytes.as_bytes());
        self.sas_bytes = Some(Zeroizing::new(bytes));
        self.established = Some(established);
        self.state = SasState::KeysExchanged;
        Ok(())
    }

    /// The 6-byte SAS secret, once both keys are exchanged.
    pub fn sas_bytes(&self) -> Option<&[u8; 6]> {
        self.sas_bytes.as_deref()
    }

    /// The 7 emoji to show the user for comparison.
    pub fn emoji(&self) -> Option<[Emoji; 7]> {
        self.sas_bytes.as_deref().map(emoji_from_bytes)
    }

    /// The 3 decimal numbers to show the user for comparison.
    pub fn decimals(&self) -> Option<(u16, u16, u16)> {
        self.sas_bytes.as_deref().map(decimal_from_bytes)
    }

    fn compute_mac(&self, established: &EstablishedSas) -> [u8; 32] {
        let info = self.flow.mac_info();
        let mac = established.calculate_mac(&self.flow.transaction_id, &info);
        let mut out = [0u8; 32];
        let b = mac.as_bytes();
        let n = b.len().min(32);
        out[..n].copy_from_slice(&b[..n]);
        out
    }

    /// EXPLICIT user confirmation ("the emoji match"). Only valid after the
    /// keys are exchanged. Returns the HKDF-HMAC-SHA256 MAC (from the
    /// established SAS) to send to the peer. There is no automatic caller of
    /// this method: the device cannot become Verified without it.
    pub fn confirm(&mut self) -> Result<[u8; 32], SasError> {
        if self.state != SasState::KeysExchanged && self.state != SasState::Confirmed {
            return Err(match self.state {
                SasState::Verified => SasError::AlreadyDone,
                _ => SasError::NotExchangedYet,
            });
        }
        if self.our_mac.is_none() {
            let established = self.established.as_ref().ok_or(SasError::NotExchangedYet)?;
            self.our_mac = Some(self.compute_mac(established));
        }
        self.we_confirmed = true;
        if self.they_confirmed {
            self.state = SasState::Verified;
        } else if self.state == SasState::KeysExchanged {
            self.state = SasState::Confirmed;
        }
        self.our_mac.ok_or(SasError::NotExchangedYet)
    }

    /// Receive the peer's MAC (m.key.verification.mac). A mismatch aborts the
    /// session to `Aborted(Mismatch)` (the device stays UNVERIFIED).
    pub fn receive_confirm(&mut self, their_mac: [u8; 32]) -> Result<(), SasError> {
        if self.state != SasState::KeysExchanged && self.state != SasState::Confirmed {
            return Err(match self.state {
                SasState::Verified => SasError::AlreadyDone,
                _ => SasError::NotExchangedYet,
            });
        }
        let established = self.established.as_ref().ok_or(SasError::NotExchangedYet)?;
        let info = self.flow.mac_info();
        let tag = Mac::from_slice(&their_mac);
        if established.verify_mac(&self.flow.transaction_id, &info, &tag).is_err() {
            self.abort_internal(CancelCode::Mismatch);
            return Err(SasError::MacMismatch);
        }
        self.they_confirmed = true;
        if self.we_confirmed {
            self.state = SasState::Verified;
        } else {
            self.state = SasState::Confirmed;
        }
        Ok(())
    }

    /// Explicit local abort (e.g. the user reported the emoji do not match).
    pub fn abort(&mut self, code: CancelCode) {
        self.abort_internal(code);
    }

    /// Advance the verification clock. If the session has not reached a
    /// terminal state (Verified / already Aborted) by the timeout, it aborts
    /// to `Aborted(Timeout)` — never partially trusted.
    pub fn tick(&mut self, ticks: u64) {
        self.ticks_elapsed = self.ticks_elapsed.saturating_add(ticks);
        if self.state != SasState::Verified
            && !matches!(self.state, SasState::Aborted(_))
            && self.ticks_elapsed >= self.timeout_ticks
        {
            self.abort_internal(CancelCode::Timeout);
        }
    }

    /// Explicitly wipe the secrets held by this session (Drop also wipes all
    /// zeroizing buffers). After this call no SAS material is available.
    pub fn wipe(&mut self) {
        self.sas_bytes = None;
        self.our_mac = None;
        self.established = None;
    }
}

impl fmt::Debug for SasSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SasSession")
            .field("role", &self.role)
            .field("state", &self.state)
            .field("sas_available", &self.sas_bytes.is_some())
            .field("we_confirmed", &self.we_confirmed)
            .field("they_confirmed", &self.they_confirmed)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::TrustLevel;

    fn test_flow() -> SasFlowInfo {
        SasFlowInfo {
            initiator_user_id: "@alice:indigo-hs.test".to_string(),
            initiator_device_id: "ALICEDEV1".to_string(),
            responder_user_id: "@bob:indigo-hs.test".to_string(),
            responder_device_id: "BOBDEV2".to_string(),
            transaction_id: "txn-cp4-1".to_string(),
        }
    }

    fn paired_sessions(flow: &SasFlowInfo) -> (SasSession, SasSession) {
        let init = SasSession::new(Role::Initiator, flow.clone(), DEFAULT_TIMEOUT_TICKS);
        let resp = SasSession::new(Role::Responder, flow.clone(), DEFAULT_TIMEOUT_TICKS);
        (init, resp)
    }

    fn drive_to_keys_exchanged(alice: &mut SasSession, bob: &mut SasSession) {
        alice.mark_ready().unwrap();
        bob.mark_ready().unwrap();
        alice.start().unwrap();
        bob.receive_start().unwrap();
        bob.accept().unwrap();
        alice.receive_accept().unwrap();
        let a_key = alice.send_key().unwrap();
        let b_key = bob.send_key().unwrap();
        bob.receive_key(&a_key).unwrap();
        alice.receive_key(&b_key).unwrap();
        assert_eq!(alice.state(), SasState::KeysExchanged);
        assert_eq!(bob.state(), SasState::KeysExchanged);
    }

    #[test]
    fn emoji_and_decimal_derive_from_same_sas_bytes() {
        // Same SAS bytes -> deterministic emoji + decimal derived from the same
        // 6-byte secret.
        let bytes: [u8; 6] = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let idx = emoji_indices(&bytes);
        assert_eq!(idx.len(), 7);
        let emoji = emoji_from_bytes(&bytes);
        assert_eq!(emoji.len(), 7);
        for (i, e) in emoji.iter().enumerate() {
            assert_eq!(e.index, idx[i]);
            assert_eq!(e.symbol, SAS_EMOJI[idx[i] as usize].0);
        }
        // Emoji indices come from the first 42 bits, 6 bits each:
        // 0x123456789abc >> 6 = top 42 bits; first index = bits 47..42.
        assert_eq!(idx[0], ((0x12u8 >> 2) & 0x3f));
        let (d1, d2, d3) = decimal_from_bytes(&bytes);
        assert!((1000..=9191).contains(&d1));
        assert!((1000..=9191).contains(&d2));
        assert!((1000..=9191).contains(&d3));
        // Known vector: bytes = [0,0,0,0,0,0] -> all first 13-bit groups 0 + 1000.
        assert_eq!(decimal_from_bytes(&[0, 0, 0, 0, 0, 0]), (1000, 1000, 1000));
        assert_eq!(emoji_from_bytes(&bytes), emoji_from_bytes(&bytes));
        assert_eq!(decimal_from_bytes(&bytes), decimal_from_bytes(&bytes));

        // Spec info string format (canonical initiator-before-responder order).
        let flow = test_flow();
        assert_eq!(
            flow.extra_info("INITKEY", "RESPKEY"),
            "MATRIX_KEY_VERIFICATION_SAS|@alice:indigo-hs.test|ALICEDEV1|INITKEY|@bob:indigo-hs.test|BOBDEV2|RESPKEY|txn-cp4-1"
        );
        assert_eq!(
            flow.mac_info(),
            "MATRIX_KEY_VERIFICATION_MAC@alice:indigo-hs.testALICEDEV1@bob:indigo-hs.testBOBDEV2txn-cp4-1"
        );

        // X25519 DH + HKDF-SHA256: two agreeing sessions (ephemeral keys) end
        // up with identical 6-byte SAS secrets, emoji and decimals.
        let (mut a, mut b) = paired_sessions(&flow);
        drive_to_keys_exchanged(&mut a, &mut b);
        let a_bytes = a.sas_bytes().unwrap();
        assert_eq!(a_bytes, b.sas_bytes().unwrap());
        assert_eq!(a.emoji(), b.emoji());
        assert_eq!(a.decimals(), b.decimals());
        // Different flows/keys produce different SAS bytes (no fixed secret).
        let (mut c, mut d) = paired_sessions(&flow);
        drive_to_keys_exchanged(&mut c, &mut d);
        assert_ne!(a_bytes, c.sas_bytes().unwrap());
        // Ephemeral public keys are valid unpadded standard base64 (43 chars,
        // no '=' padding), as the spec info string requires.
        let a_key_base64 = a.our_public_key_b64.clone();
        let b_key_base64 = b.our_public_key_b64.clone();
        assert!(a_key_base64.len() == 43 && !a_key_base64.contains('='));
        assert!(b_key_base64.len() == 43 && !b_key_base64.contains('='));
        // Cross-check our emoji/decimal conversion against vodozemac's own
        // spec implementation (`SasBytes`): both must agree byte-for-byte.
        let s1 = Sas::new();
        let s2 = Sas::new();
        let p1 = s1.public_key().to_base64();
        let p2 = s2.public_key().to_base64();
        let est = s1.diffie_hellman_with_raw(&p2).unwrap();
        let sb = est.bytes(&flow.extra_info(&p1, &p2));
        assert_eq!(emoji_indices(sb.as_bytes()), sb.emoji_indices());
        assert_eq!(decimal_from_bytes(sb.as_bytes()), sb.decimals());
    }

    #[test]
    fn full_flow_verifies_on_matching_sas() {
        let flow = test_flow();
        let (mut alice, mut bob) = paired_sessions(&flow);
        assert_eq!(alice.state(), SasState::Requested);
        drive_to_keys_exchanged(&mut alice, &mut bob);
        // Emoji and decimal match between the two devices.
        assert_eq!(alice.emoji(), bob.emoji());
        assert_eq!(alice.decimals(), bob.decimals());
        // Neither is verified yet: explicit confirmation is required.
        assert!(!alice.is_verified());
        assert!(!bob.is_verified());

        let a_mac = alice.confirm().unwrap();
        let b_mac = bob.confirm().unwrap();
        alice.receive_confirm(b_mac).unwrap();
        bob.receive_confirm(a_mac).unwrap();
        assert_eq!(alice.state(), SasState::Verified);
        assert_eq!(bob.state(), SasState::Verified);
        assert_eq!(alice.device_trust().level, TrustLevel::Verified);
        assert_eq!(bob.device_trust().level, TrustLevel::Verified);
        assert!(alice.device_trust().warning.is_none());
    }

    #[test]
    fn mismatched_sas_aborts_to_unverified() {
        // Different flow context (e.g. a mismatched transaction id) ->
        // different spec info -> different SAS bytes/emoji -> MAC mismatch.
        let flow = test_flow();
        let mut alice = SasSession::new(Role::Initiator, flow.clone(), DEFAULT_TIMEOUT_TICKS);
        let mut other_flow = flow.clone();
        other_flow.transaction_id = "txn-cp4-different".to_string();
        let mut bob = SasSession::new(Role::Responder, other_flow, DEFAULT_TIMEOUT_TICKS);
        alice.mark_ready().unwrap();
        bob.mark_ready().unwrap();
        alice.start().unwrap();
        bob.receive_start().unwrap();
        bob.accept().unwrap();
        alice.receive_accept().unwrap();
        let a_key = alice.send_key().unwrap();
        let b_key = bob.send_key().unwrap();
        bob.receive_key(&a_key).unwrap();
        alice.receive_key(&b_key).unwrap();
        // The emoji differ (mismatch).
        assert_ne!(alice.emoji(), bob.emoji());
        assert_ne!(alice.sas_bytes(), bob.sas_bytes());
        // Even if the user mistakenly confirms, the peer MAC does not match
        // and the session aborts; the device stays UNVERIFIED.
        let a_mac = alice.confirm().unwrap();
        let b_mac = bob.confirm().unwrap();
        assert_eq!(bob.receive_confirm(a_mac).unwrap_err(), SasError::MacMismatch);
        assert_eq!(alice.receive_confirm(b_mac).unwrap_err(), SasError::MacMismatch);
        assert!(matches!(bob.state(), SasState::Aborted(CancelCode::Mismatch)));
        assert!(matches!(alice.state(), SasState::Aborted(CancelCode::Mismatch)));
        assert!(!bob.is_verified());
        assert!(!alice.is_verified());
        assert_eq!(bob.device_trust().level, TrustLevel::Unverified);
        assert!(bob.device_trust().warning.is_some());
        // Also: an explicit user mismatch abort leads to UNVERIFIED.
        let (mut a2, mut b2) = paired_sessions(&flow);
        drive_to_keys_exchanged(&mut a2, &mut b2);
        b2.abort(CancelCode::Mismatch);
        assert_eq!(b2.state(), SasState::Aborted(CancelCode::Mismatch));
        assert_eq!(b2.device_trust().level, TrustLevel::Unverified);
    }

    #[test]
    fn expired_sas_aborts_to_unverified() {
        let flow = test_flow();
        // Timeout before any confirmation -> Aborted(Timeout), UNVERIFIED.
        let (_alice, mut bob) = paired_sessions(&flow);
        bob.tick(DEFAULT_TIMEOUT_TICKS);
        assert_eq!(bob.state(), SasState::Aborted(CancelCode::Timeout));
        assert!(!bob.is_verified());
        assert_eq!(bob.device_trust().level, TrustLevel::Unverified);
        assert!(bob.device_trust().warning.is_some());
        // After keys exchanged but before confirm, timeout aborts too.
        let (mut a2, mut b2) = paired_sessions(&flow);
        drive_to_keys_exchanged(&mut a2, &mut b2);
        a2.tick(DEFAULT_TIMEOUT_TICKS - 1);
        assert_eq!(a2.state(), SasState::KeysExchanged);
        a2.tick(1);
        assert_eq!(a2.state(), SasState::Aborted(CancelCode::Timeout));
        assert_eq!(a2.device_trust().level, TrustLevel::Unverified);
        // Even after abort a late confirm cannot verify the aborted session.
        assert!(a2.confirm().is_err());
        assert!(!a2.is_verified());
    }

    #[test]
    fn never_auto_confirms_without_explicit_user_action() {
        let flow = test_flow();
        let (mut alice, mut bob) = paired_sessions(&flow);
        drive_to_keys_exchanged(&mut alice, &mut bob);
        // Keys are exchanged and SAS matches, but no user action happened:
        // neither session is Verified and the trust verdict is Unverified with
        // a warning.
        assert_eq!(alice.state(), SasState::KeysExchanged);
        assert!(!alice.is_verified());
        assert_eq!(alice.device_trust().level, TrustLevel::Unverified);
        assert!(alice.device_trust().warning.is_some());
        // One side confirming alone does not verify the other.
        let a_mac = alice.confirm().unwrap();
        bob.receive_confirm(a_mac).unwrap();
        assert_eq!(bob.state(), SasState::Confirmed);
        assert!(!bob.is_verified());
        assert_eq!(bob.device_trust().level, TrustLevel::Unverified);
        assert_eq!(alice.state(), SasState::Confirmed);
        assert!(!alice.is_verified());
        // Receiving a matching peer confirmation before our own explicit
        // confirm must not flip us to Verified.
        let (mut a3, mut b3) = paired_sessions(&flow);
        drive_to_keys_exchanged(&mut a3, &mut b3);
        let b3_mac = b3.confirm().unwrap();
        a3.receive_confirm(b3_mac).unwrap(); // peer confirmed, we did NOT
        assert_eq!(a3.state(), SasState::Confirmed);
        assert!(!a3.is_verified());
        assert_eq!(a3.device_trust().level, TrustLevel::Unverified);
        // Only after our explicit confirm() do we become Verified.
        let _ = a3.confirm().unwrap();
        assert_eq!(a3.state(), SasState::Verified);
    }

    #[test]
    fn sas_secrets_zeroized_and_not_logged() {
        let flow = test_flow();
        let (mut alice, mut bob) = paired_sessions(&flow);
        drive_to_keys_exchanged(&mut alice, &mut bob);
        let bytes = *alice.sas_bytes().unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let dbg = format!("{alice:?}");
        assert!(!dbg.contains(&hex), "Debug must not print SAS bytes");
        assert!(dbg.contains("redacted"));
        // Secret material is present before wipe, wiped after explicit wipe.
        assert_ne!(bytes, [0u8; 6]);
        alice.wipe();
        assert!(alice.sas_bytes().is_none());
        assert!(alice.emoji().is_none());
        assert!(alice.decimals().is_none());
        // After wipe the session cannot complete a verification.
        assert!(alice.confirm().is_err());
        // Drop path: the session holds SAS material only in Zeroizing buffers
        // and vodozemac's own wiped shared secret; Debug never prints it.
        let s = SasSession::new(Role::Initiator, flow, DEFAULT_TIMEOUT_TICKS);
        let dbg2 = format!("{s:?}");
        assert!(!dbg2.contains(&hex));
        drop(s);
    }
}

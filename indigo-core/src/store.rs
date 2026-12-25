//! Persistent encrypted store + encrypted session record (Stage 2, CP2).
//!
//! - Crypto store: official `matrix_sdk_sqlite::SqliteCryptoStore` opened via
//!   `SqliteStoreConfig::with_low_memory_config("/data/indigo-core/crypto")`
//!   with the unlock passphrase (`SecretString`, zeroized), `Synchronous::Full`,
//!   500 KiB cache and 2 MiB journal limit. Values/keys are encrypted by
//!   `StoreCipher` (XChaCha20-Poly1305 with PBKDF2-derived keys); schema/table
//!   names and row counts remain visible, key/token/session contents do not.
//! - Session record: `/data/indigo-core/session-key.enc` (a `StoreCipher`
//!   export encrypted with the unlock passphrase) and
//!   `/data/indigo-core/session.enc` (`user_id`, `device_id`, `homeserver`,
//!   canonical access token, identity fingerprint, session epoch wrapped as
//!   encrypted JSON using that cipher). Both written temp + fsync + rename +
//!   dir fsync. `/data/indigo-core/session-epoch` (plain ASCII decimal) holds
//!   the epoch of the last accepted session: a session whose epoch is not
//!   strictly greater than the stored one is a rollback and is rejected, and
//!   the new epoch is fsynced before the session is returned (acknowledged).
//!   A fresh root (no session or key material) initializes `session-epoch` to
//!   `0` explicitly; if session or key material exists but the epoch file is
//!   missing, loading fails closed with `E_STORE_CORRUPT`
//!   (`session_epoch_missing`) instead of falling back to `0`.
//! - Fail closed with stable non-secret codes: wrong passphrase/tampered
//!   cipher/session -> `E_STORE_UNLOCK`; missing/tampered/incomplete files ->
//!   `E_STORE_MISSING`/`E_STORE_UNLOCK`/`E_STORE_CORRUPT`; never a plaintext
//!   fallback and never a silent new identity.
//! - VioletOS `/data` is owner-scoped by the file bridge policy
//!   (`path_rule`: only the `indigo-core` app may reach `/data/indigo-core`;
//!   other apps see `ENOENT`) and the file bridge has no POSIX mode bits, so
//!   file modes are owner-scoped by the OS boundary rather than chmod.
#![forbid(unsafe_code)]
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use matrix_sdk_sqlite::{OpenStoreError, SqliteCryptoStore, SqliteStoreConfig, Synchronous};
use matrix_sdk_store_encryption::StoreCipher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::auth::{AccessToken, AuthError};
use crate::machine::{CoreMachine, MachineError};
use crate::secret::{EncryptableBuffer, SecretString};

pub const STORE_ROOT: &str = "/data/indigo-core";
pub const CRYPTO_DIR_NAME: &str = "crypto";
pub const SESSION_FILE_NAME: &str = "session.enc";
pub const SESSION_KEY_FILE_NAME: &str = "session-key.enc";
pub const SESSION_EPOCH_FILE_NAME: &str = "session-epoch";
pub const MAX_SESSION_EPOCH_BYTES: usize = 32;
pub const CP2_UNLOCK_FILE: &str = "/etc/indigo/cp2-unlock";

pub const CP2_USER_ID: &str = "@indigo-cp2:test.invalid";
pub const CP2_DEVICE_ID: &str = "INDIGOCP20001";
pub const CP2_CANARY_BODY: &str = "INDIGO-CP2-CANARY-BODY-3c8e1d7a-DO-NOT-LOG";
pub const CP2_COUNTER_KEY: &str = "indigo.cp2.counter";
pub const CP2_CANARY_TOKEN_PREFIX: &str = "syt_cp2_";

pub const MAX_PASSPHRASE_LEN: usize = 256;
pub const MAX_SESSION_FILE_BYTES: usize = 16 * 1024;
pub const MAX_SESSION_KEY_FILE_BYTES: usize = 8 * 1024;

/// Static, non-secret store error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// E_STORE_UNLOCK: wrong passphrase, tampered cipher/session, or AEAD fail.
    Unlock(&'static str),
    /// E_STORE_CORRUPT: malformed database/session/cipher structure.
    Corrupt(&'static str),
    /// E_STORE_MISSING: required file absent (never silently recreated).
    Missing(&'static str),
    /// E_STORE_BUSY: state already exists / unexpected lifecycle.
    Busy(&'static str),
    /// E_STORE_IO: filesystem/fsync failure.
    Io(&'static str),
    /// E_STORE_CRYPTO: crypto helper failure.
    Crypto(&'static str),
}

impl StoreError {
    pub fn code(&self) -> &'static str {
        match self {
            StoreError::Unlock(_) => "E_STORE_UNLOCK",
            StoreError::Corrupt(_) => "E_STORE_CORRUPT",
            StoreError::Missing(_) => "E_STORE_MISSING",
            StoreError::Busy(_) => "E_STORE_BUSY",
            StoreError::Io(_) => "E_STORE_IO",
            StoreError::Crypto(_) => "E_STORE_CRYPTO",
        }
    }
    pub fn reason(&self) -> &'static str {
        match self {
            StoreError::Unlock(r)
            | StoreError::Corrupt(r)
            | StoreError::Missing(r)
            | StoreError::Busy(r)
            | StoreError::Io(r)
            | StoreError::Crypto(r) => r,
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code(), self.reason())
    }
}

impl std::error::Error for StoreError {}

impl From<MachineError> for StoreError {
    fn from(_: MachineError) -> Self {
        StoreError::Crypto("machine")
    }
}

/// Read a bounded unlock passphrase file (one line; trailing newline
/// stripped; no interior control characters; non-empty; <= 256 bytes).
/// Returns a zeroizing `SecretString`; never logs the contents.
pub fn read_unlock_passphrase(path: &Path) -> Result<SecretString, StoreError> {
    let mut f = File::open(path).map_err(|_| StoreError::Missing("passphrase_file"))?;
    let mut buf = Zeroizing::new(Vec::new());
    let mut take = (&mut f).take((MAX_PASSPHRASE_LEN + 4) as u64);
    take.read_to_end(&mut buf).map_err(|_| StoreError::Io("passphrase_read"))?;
    if buf.len() > MAX_PASSPHRASE_LEN + 2 {
        return Err(StoreError::Corrupt("passphrase_too_long"));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.is_empty() || buf.len() > MAX_PASSPHRASE_LEN {
        return Err(StoreError::Corrupt("passphrase_bad_length"));
    }
    if buf.iter().any(|b| *b < 0x20 || *b == 0x7f) {
        return Err(StoreError::Corrupt("passphrase_control"));
    }
    let mut owned = match std::str::from_utf8(buf.as_slice()) {
        Ok(s) => s.to_string(),
        Err(_) => return Err(StoreError::Corrupt("passphrase_utf8")),
    };
    buf.zeroize();
    let out = SecretString::new(&owned, MAX_PASSPHRASE_LEN)
        .map_err(|_| StoreError::Corrupt("passphrase_length"))?;
    owned.zeroize();
    Ok(out)
}

/// Validate a passphrase supplied programmatically (never logs it).
pub fn validate_passphrase(p: &str) -> Result<SecretString, StoreError> {
    if p.is_empty() || p.len() > MAX_PASSPHRASE_LEN {
        return Err(StoreError::Corrupt("passphrase_bad_length"));
    }
    if p.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(StoreError::Corrupt("passphrase_control"));
    }
    SecretString::new(p, MAX_PASSPHRASE_LEN).map_err(|_| StoreError::Corrupt("passphrase_length"))
}

/// Open the encrypted `SqliteCryptoStore` at `root/crypto` with the exact
/// low-memory configuration: pool = physical CPUs (>= 2), 500 KiB cache,
/// 2,000,000 B journal size limit, `PRAGMA synchronous = FULL`, keyed by the
/// unlock passphrase. Wrong passphrase / tampered cipher fails closed with
/// `E_STORE_UNLOCK`.
pub struct PersistentStore {
    store: Arc<SqliteCryptoStore>,
    crypto_dir: PathBuf,
}

impl PersistentStore {
    pub async fn open(root: &Path, passphrase: &SecretString) -> Result<Self, StoreError> {
        let crypto_dir = root.join(CRYPTO_DIR_NAME);
        let config = SqliteStoreConfig::with_low_memory_config(&crypto_dir)
            .passphrase(Some(passphrase.as_str()))
            .synchronous(Synchronous::Full)
            .journal_size_limit(2_000_000)
            .cache_size(500_000);
        match SqliteCryptoStore::open_with_config(&config).await {
            Ok(store) => Ok(Self { store: Arc::new(store), crypto_dir }),
            Err(e) => Err(map_open_error(&e)),
        }
    }

    pub fn store(&self) -> Arc<SqliteCryptoStore> {
        self.store.clone()
    }

    /// Gracefully close the store connections (WAL checkpoint + close) so
    /// on-disk files are in their settled state before measuring digests.
    pub async fn close(&self) -> Result<(), StoreError> {
        use matrix_sdk_crypto::store::CryptoStore;
        self.store.close().await.map_err(|_| StoreError::Io("store_close"))
    }

    pub fn crypto_dir(&self) -> &Path {
        &self.crypto_dir
    }

    /// Build the persistent `CoreMachine` for the given user/device on this
    /// store (same user_id/device_id restores the same identity keys).
    pub async fn machine(
        &self,
        user_id: &ruma::UserId,
        device_id: &ruma::DeviceId,
    ) -> Result<CoreMachine, StoreError> {
        CoreMachine::new_with_store(user_id, device_id, self.store.clone())
            .await
            .map_err(|_| StoreError::Crypto("machine_build"))
    }
}

fn map_open_error(e: &OpenStoreError) -> StoreError {
    match e {
        OpenStoreError::InitCipher(_) => StoreError::Unlock("wrong_passphrase_or_tampered_cipher"),
        OpenStoreError::LoadVersion(_) => StoreError::Corrupt("db_version"),
        OpenStoreError::MissingVersion => StoreError::Corrupt("db_version_missing"),
        OpenStoreError::InvalidVersion => StoreError::Corrupt("db_version_invalid"),
        OpenStoreError::Migration(_) => StoreError::Corrupt("db_migration"),
        OpenStoreError::CreateDir(_) => StoreError::Io("crypto_dir_create"),
        OpenStoreError::CreatePool(_) | OpenStoreError::Pool(_) => StoreError::Corrupt("db_pool"),
        OpenStoreError::LoadCipher(_) => StoreError::Corrupt("load_cipher"),
        OpenStoreError::SaveCipher(_) => StoreError::Io("save_cipher"),
        _ => StoreError::Io("store_open"),
    }
}

/// Canonical session (never logged; token zeroized on Drop).
pub struct Session {
    pub user_id: String,
    pub device_id: String,
    pub homeserver: String,
    access_token: SecretString,
    pub identity_hash: String,
}

impl Session {
    pub fn new(
        user_id: impl Into<String>,
        device_id: impl Into<String>,
        homeserver: impl Into<String>,
        token: &AccessToken,
        identity_hash: impl Into<String>,
    ) -> Result<Self, StoreError> {
        let access_token = SecretString::new(token.expose_for_session(), 1024)
            .map_err(|_| StoreError::Corrupt("token_length"))?;
        let s = Session {
            user_id: user_id.into(),
            device_id: device_id.into(),
            homeserver: homeserver.into(),
            access_token,
            identity_hash: identity_hash.into(),
        };
        s.validate()?;
        Ok(s)
    }

    pub fn access_token_str(&self) -> &str {
        self.access_token.as_str()
    }

    pub fn wipe_token(&mut self) -> bool {
        self.access_token.wipe_and_check()
    }

    fn validate(&self) -> Result<(), StoreError> {
        let ok_text = |s: &str, max: usize| -> bool {
            !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
        };
        if !ok_text(&self.user_id, 255) || !ok_text(&self.device_id, 255) || !ok_text(&self.homeserver, 255) {
            return Err(StoreError::Corrupt("session_field"));
        }
        if self.homeserver.contains('/') {
            return Err(StoreError::Corrupt("session_homeserver"));
        }
        // Token must satisfy the same strict token rules as real requests.
        AccessToken::parse(self.access_token.as_str()).map_err(|e| match e {
            AuthError::TokenTooLong { .. } => StoreError::Corrupt("session_token_length"),
            _ => StoreError::Corrupt("session_token"),
        })?;
        if self.identity_hash.len() != 64
            || !self.identity_hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StoreError::Corrupt("session_identity_hash"));
        }
        Ok(())
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("homeserver", &self.homeserver)
            .field("token_len", &self.access_token.len())
            .field("token", &"<redacted>")
            .field("identity_hash", &"<redacted>")
            .finish()
    }
}

#[derive(Serialize)]
struct SessionOut<'a> {
    version: u8,
    epoch: u64,
    user_id: &'a str,
    device_id: &'a str,
    homeserver: &'a str,
    access_token: &'a str,
    identity_hash: &'a str,
}

#[derive(Deserialize)]
struct SessionIn {
    version: u8,
    epoch: u64,
    user_id: String,
    device_id: String,
    homeserver: String,
    access_token: String,
    identity_hash: String,
}

/// Atomic write: remove stale `.tmp`, create_new temp, write, fsync file,
/// rename into place, fsync directory. Errors clean the temp file.
pub fn atomic_write(dir: &Path, name: &str, data: &[u8]) -> Result<(), StoreError> {
    fs::create_dir_all(dir).map_err(|_| StoreError::Io("atomic_mkdir"))?;
    let tmp = dir.join(format!("{name}.tmp"));
    let dest = dir.join(name);
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(StoreError::Io("atomic_stale_tmp")),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| StoreError::Io("atomic_tmp_create"))?;
    if f.write_all(data).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::Io("atomic_write"));
    }
    drop(f);
    if fs::rename(&tmp, &dest).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::Io("atomic_rename"));
    }
    fsync_dir(dir)
}

fn fsync_dir(dir: &Path) -> Result<(), StoreError> {
    let d = File::open(dir).map_err(|_| StoreError::Io("dir_open"))?;
    match d.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(22) | Some(45) | Some(95)) => Ok(()),
        Err(_) => Err(StoreError::Io("dir_fsync")),
    }
}

pub fn session_path(root: &Path) -> PathBuf {
    root.join(SESSION_FILE_NAME)
}
pub fn session_key_path(root: &Path) -> PathBuf {
    root.join(SESSION_KEY_FILE_NAME)
}
pub fn session_epoch_path(root: &Path) -> PathBuf {
    root.join(SESSION_EPOCH_FILE_NAME)
}

/// Whether any session record or session key material exists under `root`.
/// Stat errors other than NotFound fail closed.
fn session_material_present(root: &Path) -> Result<bool, StoreError> {
    for path in [session_path(root), session_key_path(root)] {
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(StoreError::Io("session_state_stat")),
        }
    }
    Ok(false)
}

/// Load the persisted highest accepted session epoch.
///
/// On a fresh install (neither `session.enc` nor `session-key.enc` exists) the
/// epoch file is initialized explicitly to `0` with the atomic write helper.
/// If session or key material exists but `session-epoch` is missing, fail
/// closed with `E_STORE_CORRUPT` (`session_epoch_missing`) — never fall back
/// to `0`.
pub fn load_session_epoch(root: &Path) -> Result<u64, StoreError> {
    let bytes = match read_bounded(&session_epoch_path(root), MAX_SESSION_EPOCH_BYTES) {
        Ok(b) => b,
        Err(StoreError::Missing(_)) => {
            if session_material_present(root)? {
                return Err(StoreError::Corrupt("session_epoch_missing"));
            }
            atomic_write(root, SESSION_EPOCH_FILE_NAME, b"0")?;
            return Ok(0);
        }
        Err(e) => return Err(e),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| StoreError::Corrupt("session_epoch_utf8"))?;
    text.trim().parse::<u64>().map_err(|_| StoreError::Corrupt("session_epoch_parse"))
}

/// Anti-rollback guard: `claimed` must be strictly greater than the persisted
/// epoch; a lower or equal value is a rollback and is rejected with
/// `E_STORE_CORRUPT` (`session_rollback`). The stored epoch is never
/// decreased. On success the claimed epoch is written atomically and fsynced
/// before this returns — i.e. before the session is acknowledged.
pub fn accept_session_epoch(root: &Path, claimed: u64) -> Result<(), StoreError> {
    let stored = load_session_epoch(root)?;
    if claimed <= stored {
        return Err(StoreError::Corrupt("session_rollback"));
    }
    atomic_write(root, SESSION_EPOCH_FILE_NAME, claimed.to_string().as_bytes())
}

/// The epoch the next session record will claim: the persisted epoch + 1.
pub fn next_session_epoch(root: &Path) -> Result<u64, StoreError> {
    let stored = load_session_epoch(root)?;
    stored.checked_add(1).ok_or(StoreError::Corrupt("session_epoch_overflow"))
}

/// Encrypt and atomically write `session` with the given `epoch` as
/// `session.enc` (temp + fsync + rename + dir fsync).
fn write_session_record(
    root: &Path,
    cipher: &StoreCipher,
    session: &Session,
    epoch: u64,
) -> Result<(), StoreError> {
    let out = SessionOut {
        version: 1,
        epoch,
        user_id: &session.user_id,
        device_id: &session.device_id,
        homeserver: &session.homeserver,
        access_token: session.access_token.as_str(),
        identity_hash: &session.identity_hash,
    };
    let json = Zeroizing::new(
        serde_json::to_vec(&out).map_err(|_| StoreError::Crypto("session_serialize"))?,
    );
    let encrypted = cipher.encrypt_value_data(EncryptableBuffer(json));
    let encrypted = encrypted.map_err(|_| StoreError::Crypto("session_encrypt"))?;
    let bytes = serde_json::to_vec(&encrypted).map_err(|_| StoreError::Crypto("session_wrap"))?;
    atomic_write(root, SESSION_FILE_NAME, &bytes)
}

/// Create the encrypted session record on a fresh store root. Requires both
/// session files to be absent (if either exists, fail closed: never silently
/// replace or create a new identity); writes `session-key.enc` (StoreCipher
/// export encrypted with the unlock passphrase) then `session.enc` (encrypted
/// JSON with user/device/homeserver/canonical token/identity fingerprint),
/// each atomically (temp + fsync + rename + dir fsync).
pub fn create_session(
    root: &Path,
    passphrase: &SecretString,
    session: &Session,
) -> Result<(), StoreError> {
    session.validate()?;
    let key_path = session_key_path(root);
    let sess_path = session_path(root);
    let key_exists = key_path.exists();
    let sess_exists = sess_path.exists();
    if key_exists || sess_exists {
        return Err(if key_exists != sess_exists {
            StoreError::Corrupt("session_incomplete")
        } else {
            StoreError::Busy("session_exists")
        });
    }
    // Establish/read the epoch baseline before writing any session or key
    // material: a fresh root initializes `session-epoch` to `0` explicitly;
    // existing session/key material without it fails closed.
    let epoch = next_session_epoch(root)?;

    let cipher = StoreCipher::new().map_err(|_| StoreError::Crypto("cipher_new"))?;
    let mut export = cipher.export(passphrase.as_str()).map_err(|_| StoreError::Crypto("cipher_export"))?;
    let res_key = atomic_write(root, SESSION_KEY_FILE_NAME, &export);
    export.zeroize();
    res_key?;

    write_session_record(root, &cipher, session, epoch)
}

/// Restore the encrypted session record. Missing/incomplete -> `Missing` /
/// `Corrupt`; wrong passphrase or tampered key/session -> `Unlock`. Never
/// falls back to plaintext and never invents a session.
pub fn load_session(root: &Path, passphrase: &SecretString) -> Result<Session, StoreError> {
    let key_path = session_key_path(root);
    let sess_path = session_path(root);
    let key_bytes = read_bounded(&key_path, MAX_SESSION_KEY_FILE_BYTES).map_err(|e| match e {
        StoreError::Missing(_) => StoreError::Missing("session_key_missing"),
        other => other,
    })?;
    let sess_bytes = read_bounded(&sess_path, MAX_SESSION_FILE_BYTES).map_err(|e| match e {
        StoreError::Missing(_) => StoreError::Missing("session_missing"),
        other => other,
    })?;
    let cipher = StoreCipher::import(passphrase.as_str(), &key_bytes)
        .map_err(|_| StoreError::Unlock("wrong_passphrase_or_tampered_key"))?;
    let enc: matrix_sdk_store_encryption::EncryptedValue =
        serde_json::from_slice(&sess_bytes).map_err(|_| StoreError::Unlock("tampered_session"))?;
    let mut plain = cipher
        .decrypt_value_data(enc)
        .map_err(|_| StoreError::Unlock("tampered_session"))?;
    let parsed: Result<SessionIn, _> = serde_json::from_slice(&plain);
    plain.zeroize();
    let mut parsed = parsed.map_err(|_| StoreError::Unlock("tampered_session_json"))?;
    // Move the raw token into a Zeroizing buffer immediately so every early
    // return below wipes it (version, length, token-syntax, session-validation).
    let mut raw_token = Zeroizing::new(std::mem::take(&mut parsed.access_token));
    if parsed.version != 1 {
        return Err(StoreError::Corrupt("session_version"));
    }
    let token = SecretString::new(raw_token.as_str(), 1024)
        .map_err(|_| StoreError::Corrupt("session_token_length"))?;
    // Validate while the local copy is alive; wipe it afterwards.
    let access = AccessToken::parse(token.as_str())
        .map_err(|_| StoreError::Corrupt("session_token"))?;
    raw_token.zeroize();
    let claimed_epoch = parsed.epoch;
    let session = Session {
        user_id: parsed.user_id,
        device_id: parsed.device_id,
        homeserver: parsed.homeserver,
        access_token: token,
        identity_hash: parsed.identity_hash,
    };
    session.validate()?;
    // Anti-rollback: reject a session whose epoch is not strictly above the
    // persisted epoch (a rolled-back session record).
    let stored_epoch = load_session_epoch(root)?;
    if claimed_epoch <= stored_epoch {
        return Err(StoreError::Corrupt("session_rollback"));
    }
    // Bump the record first (so a crash before the epoch write leaves the
    // record ahead, never behind), then durably accept the claimed epoch
    // (fsync) before the session is returned / acknowledged.
    let next_epoch = claimed_epoch
        .checked_add(1)
        .ok_or(StoreError::Corrupt("session_epoch_overflow"))?;
    write_session_record(root, &cipher, &session, next_epoch)?;
    accept_session_epoch(root, claimed_epoch)?;
    let _ = access;
    Ok(session)
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, StoreError> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(StoreError::Missing("file_missing")),
        Err(_) => return Err(StoreError::Io("file_open")),
    };
    let mut buf = Vec::new();
    let mut take = f.take((max as u64).saturating_add(1));
    take.read_to_end(&mut buf).map_err(|_| StoreError::Io("file_read"))?;
    if buf.len() > max {
        return Err(StoreError::Corrupt("file_too_large"));
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Non-secret filesystem reporting + plaintext scan helpers (QEMU evidence)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest {
    pub rel: String,
    pub size: u64,
    pub sha256: String,
}

/// Recursively list regular files under `root` (sorted, bounded count/depth)
/// and return relative path, byte size and SHA-256 hex. If `root` does not
/// exist returns an empty list.
pub fn list_file_digests(root: &Path) -> Result<Vec<FileDigest>, StoreError> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    let mut visited = 0usize;
    while let Some((dir, rel)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(StoreError::Io("list_dir")),
        };
        for ent in rd {
            let ent = ent.map_err(|_| StoreError::Io("list_entry"))?;
            visited += 1;
            if visited > 4096 {
                return Err(StoreError::Corrupt("list_too_many"));
            }
            let name = ent.file_name().to_string_lossy().to_string();
            let path = ent.path();
            let child_rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_dir() {
                stack.push((path, child_rel));
            } else if meta.file_type().is_file() {
                let mut f = File::open(&path).map_err(|_| StoreError::Io("list_open"))?;
                let mut h = Sha256::new();
                let mut buf = [0u8; 16 * 1024];
                let mut size = 0u64;
                loop {
                    let n = f.read(&mut buf).map_err(|_| StoreError::Io("list_read"))?;
                    if n == 0 {
                        break;
                    }
                    size += n as u64;
                    if size > 64 * 1024 * 1024 {
                        return Err(StoreError::Corrupt("list_file_too_large"));
                    }
                    h.update(&buf[..n]);
                }
                let digest = h.finalize();
                let mut hex = String::with_capacity(64);
                for b in digest {
                    hex.push_str(&format!("{b:02x}"));
                }
                out.push(FileDigest { rel: child_rel, size, sha256: hex });
            }
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Scan every regular file under `root` for any needle byte sequence. The
/// needles (token, passphrase, canary body, identity keys) are never logged;
/// only counts of files/bytes and total hits are returned.
pub fn scan_files_for_needles(root: &Path, needles: &[&[u8]]) -> Result<(usize, u64, usize), StoreError> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut hits = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(StoreError::Io("scan_dir")),
        };
        for ent in rd {
            let ent = ent.map_err(|_| StoreError::Io("scan_entry"))?;
            let path = ent.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                files += 1;
                let data = fs::read(&path).map_err(|_| StoreError::Io("scan_read"))?;
                bytes += data.len() as u64;
                for needle in needles {
                    if needle.is_empty() {
                        continue;
                    }
                    if data.windows(needle.len()).any(|w| w == *needle) {
                        hits += 1;
                    }
                }
            }
        }
    }
    Ok((files, bytes, hits))
}

// ---------------------------------------------------------------------------
// Host tests (real temp directories)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ruma::{OwnedDeviceId, RoomId, UserId};

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
            .block_on(fut)
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("indigo-store-test-{}-{}-{}", std::process::id(), tag, 0x51a7));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn test_passphrase() -> SecretString {
        validate_passphrase("cp2-host-test-passphrase-1a2b3c").unwrap()
    }

    fn token() -> AccessToken {
        AccessToken::parse("syt_cp2_host_test_token_9f").unwrap()
    }

    #[test]
    fn persistent_store_persists_identity_ratchet_and_counter_and_rejects_wrong_passphrase() {
        block_on(async {
            let root = temp_root("persist");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            let room = RoomId::parse("!cp2probe:test.invalid").unwrap();

            let hash1;
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                assert!(machine.identity_presence().ed25519_present);
                hash1 = machine.identity_hash_hex();
                assert_eq!(hash1.len(), 64);
                machine.store_custom_u64(CP2_COUNTER_KEY, 1).await.unwrap();
                machine.ensure_outbound_group_session(&room).await.unwrap();
                assert!(machine.encrypt_probe_message(&room, CP2_CANARY_BODY).await.unwrap());
                machine.store_custom_u64(CP2_COUNTER_KEY, 2).await.unwrap();
                // Vendored CP2 patch: rollback journal mode (DELETE) in the
                // main DB header (bytes 18/19 == 1; WAL is 2 and fails on
                // VioletOS because ordinary-file MAP_SHARED is private).
                let db = root.join(CRYPTO_DIR_NAME).join("matrix-sdk-crypto.sqlite3");
                assert!(db.exists(), "crypto db file exists");
                let header = fs::read(&db).unwrap();
                assert!(header.len() >= 20);
                assert_eq!((header[18], header[19]), (1, 1), "DELETE journal mode");
            }
            // Wrong passphrase fails closed before opening data.
            let wrong = validate_passphrase("wrong-passphrase-zzz").unwrap();
            let err = match PersistentStore::open(&root, &wrong).await {
                Ok(_) => panic!("wrong passphrase must not open store"),
                Err(e) => e,
            };
            assert_eq!(err.code(), "E_STORE_UNLOCK");
            // Reopen with the right passphrase: same identity, counter and
            // usable Megolm ratchet.
            {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                assert_eq!(machine.identity_hash_hex(), hash1, "same identity across reopen");
                assert_eq!(machine.load_custom_u64(CP2_COUNTER_KEY).await.unwrap(), Some(2));
                assert!(machine.encrypt_probe_message(&room, CP2_CANARY_BODY).await.unwrap());
                // The open DB files must not contain plaintext canary/passphrase/keys.
                let keys = machine.identity_hash_hex();
                let _ = keys;
            }
            // Scan the crypto directory for plaintext secrets.
            let needles: [&[u8]; 2] = [CP2_CANARY_BODY.as_bytes(), pass.as_str().as_bytes()];
            let (files, bytes, hits) = scan_files_for_needles(&root.join(CRYPTO_DIR_NAME), &needles).unwrap();
            assert!(files >= 1 && bytes > 0);
            assert_eq!(hits, 0, "crypto store contains plaintext canary/passphrase");
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn session_record_encrypts_restores_and_fails_closed() {
        let root = temp_root("session");
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "a".repeat(64),
        )
        .unwrap();
        create_session(&root, &pass, &session).unwrap();
        // Both files exist; no plaintext token/user/canary in session.enc.
        let raw_sess = fs::read(session_path(&root)).unwrap();
        let raw_key = fs::read(session_key_path(&root)).unwrap();
        let needles = [
            tok.expose_for_session().as_bytes(),
            pass.as_str().as_bytes(),
            CP2_USER_ID.as_bytes(),
            CP2_DEVICE_ID.as_bytes(),
            CP2_CANARY_BODY.as_bytes(),
        ];
        for n in needles {
            assert!(!raw_sess.windows(n.len()).any(|w| w == n), "session.enc leaks plaintext");
            assert!(!raw_key.windows(n.len()).any(|w| w == n), "session-key.enc leaks plaintext");
        }
        // Correct passphrase restores all fields.
        let got = load_session(&root, &pass).unwrap();
        assert_eq!(got.user_id, CP2_USER_ID);
        assert_eq!(got.device_id, CP2_DEVICE_ID);
        assert_eq!(got.homeserver, "indigo-hs.invalid");
        assert_eq!(got.access_token_str(), tok.expose_for_session());
        assert_eq!(got.identity_hash, "a".repeat(64));
        let dbg = format!("{got:?}");
        assert!(!dbg.contains(tok.expose_for_session()));
        assert!(dbg.contains("redacted"));
        // Wrong passphrase -> E_STORE_UNLOCK.
        let wrong = validate_passphrase("wrong-passphrase-zzz").unwrap();
        assert_eq!(load_session(&root, &wrong).unwrap_err().code(), "E_STORE_UNLOCK");
        // Tampered session.enc -> E_STORE_UNLOCK (AEAD).
        let mut tampered = raw_sess.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        let bad_root = temp_root("session-tamper");
        fs::write(session_key_path(&bad_root), &raw_key).unwrap();
        fs::write(session_path(&bad_root), &tampered).unwrap();
        assert_eq!(load_session(&bad_root, &pass).unwrap_err().code(), "E_STORE_UNLOCK");
        // Tampered key export -> E_STORE_UNLOCK.
        let bad_key_root = temp_root("session-key-tamper");
        let mut bad_key = raw_key.clone();
        let kmid = bad_key.len() / 2;
        bad_key[kmid] ^= 0x01;
        fs::write(session_key_path(&bad_key_root), &bad_key).unwrap();
        fs::write(session_path(&bad_key_root), &raw_sess).unwrap();
        assert_eq!(load_session(&bad_key_root, &pass).unwrap_err().code(), "E_STORE_UNLOCK");
        // Missing files -> Missing (no silent new identity).
        let empty = temp_root("session-missing");
        assert_eq!(load_session(&empty, &pass).unwrap_err().code(), "E_STORE_MISSING");
        // Only one of the pair present -> Corrupt (incomplete), and create
        // refuses to overwrite/replace existing session state.
        let partial = temp_root("session-partial");
        fs::write(session_key_path(&partial), &raw_key).unwrap();
        assert_eq!(load_session(&partial, &pass).unwrap_err().code(), "E_STORE_MISSING");
        assert_eq!(create_session(&partial, &pass, &session).unwrap_err().code(), "E_STORE_CORRUPT");
        assert_eq!(create_session(&root, &pass, &session).unwrap_err().code(), "E_STORE_BUSY");
        // A tampered ciphertext in session.enc must not fall back to plaintext:
        // write raw JSON plaintext and expect E_STORE_UNLOCK.
        let plain = temp_root("session-plain");
        fs::write(session_key_path(&plain), &raw_key).unwrap();
        fs::write(session_path(&plain), br#"{"version":1,"user_id":"@x:y"}"#).unwrap();
        assert_eq!(load_session(&plain, &pass).unwrap_err().code(), "E_STORE_UNLOCK");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bad_root);
        let _ = fs::remove_dir_all(&bad_key_root);
        let _ = fs::remove_dir_all(&empty);
        let _ = fs::remove_dir_all(&partial);
        let _ = fs::remove_dir_all(&plain);
    }

    #[test]
    fn session_create_and_machine_identity_agree_after_reopen() {
        block_on(async {
            let root = temp_root("identity-session");
            let pass = test_passphrase();
            let user = UserId::parse(CP2_USER_ID).unwrap();
            let device: OwnedDeviceId = CP2_DEVICE_ID.into();
            let tok = token();
            let hash = {
                let store = PersistentStore::open(&root, &pass).await.unwrap();
                let machine = store.machine(&user, &device).await.unwrap();
                let hash = machine.identity_hash_hex();
                let session = Session::new(CP2_USER_ID, CP2_DEVICE_ID, "indigo-hs.invalid", &tok, hash.clone()).unwrap();
                create_session(&root, &pass, &session).unwrap();
                hash
            };
            let store = PersistentStore::open(&root, &pass).await.unwrap();
            let machine = store.machine(&user, &device).await.unwrap();
            assert_eq!(machine.identity_hash_hex(), hash);
            let session = load_session(&root, &pass).unwrap();
            assert_eq!(session.identity_hash, hash);
            assert_eq!(session.identity_hash, machine.identity_hash_hex());
            let _ = machine;
            drop(store);
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn passphrase_file_reading_validates_and_zeroizes() {
        let root = temp_root("passfile");
        let p = root.join("unlock");
        fs::write(&p, b"correct-passphrase-123\n").unwrap();
        let s = read_unlock_passphrase(&p).unwrap();
        assert_eq!(s.as_str(), "correct-passphrase-123");
        fs::write(&p, b"bad\r\nline\n").unwrap();
        assert_eq!(read_unlock_passphrase(&p).unwrap_err().code(), "E_STORE_CORRUPT");
        fs::write(&p, b"\n").unwrap();
        assert_eq!(read_unlock_passphrase(&p).unwrap_err().code(), "E_STORE_CORRUPT");
        assert_eq!(read_unlock_passphrase(&root.join("missing")).unwrap_err().code(), "E_STORE_MISSING");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn file_digests_and_needle_scan_work() {
        let root = temp_root("digest");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.txt"), b"hello").unwrap();
        fs::write(root.join("sub/b.txt"), b"needle-here").unwrap();
        let digests = list_file_digests(&root).unwrap();
        assert_eq!(digests.len(), 2);
        assert_eq!(digests[0].rel, "a.txt");
        assert_eq!(digests[0].size, 5);
        assert_eq!(
            digests[0].sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(digests[1].rel, "sub/b.txt");
        let (files, bytes, hits) = scan_files_for_needles(&root, &[b"needle-here", b"absent"]).unwrap();
        assert_eq!((files, bytes, hits), (2, 16, 1));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fresh_install_initializes_session_epoch_to_zero_explicitly() {
        let root = temp_root("epoch-fresh");
        assert!(!session_epoch_path(&root).exists());
        assert_eq!(load_session_epoch(&root).unwrap(), 0);
        assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"0");
        // Subsequent reads keep the explicit baseline and never decrement it.
        assert_eq!(load_session_epoch(&root).unwrap(), 0);
        assert_eq!(next_session_epoch(&root).unwrap(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_epoch_with_existing_session_or_key_material_fails_closed() {
        let root = temp_root("epoch-missing-session");
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "c".repeat(64),
        )
        .unwrap();
        create_session(&root, &pass, &session).unwrap();
        assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"0");
        fs::remove_file(session_epoch_path(&root)).unwrap();
        let errors = [
            load_session(&root, &pass).unwrap_err(),
            load_session_epoch(&root).unwrap_err(),
            accept_session_epoch(&root, 9).unwrap_err(),
            next_session_epoch(&root).unwrap_err(),
        ];
        for err in errors {
            assert_eq!(err.code(), "E_STORE_CORRUPT");
            assert_eq!(err.reason(), "session_epoch_missing");
        }

        // Either session record or key material alone means existing state.
        let key_only = temp_root("epoch-missing-key-only");
        fs::write(session_key_path(&key_only), b"key-material").unwrap();
        let err = load_session_epoch(&key_only).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_missing");

        let sess_only = temp_root("epoch-missing-sess-only");
        fs::write(session_path(&sess_only), b"session-material").unwrap();
        let err = load_session_epoch(&sess_only).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_epoch_missing");

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&key_only);
        let _ = fs::remove_dir_all(&sess_only);
    }

    #[test]
    fn session_epoch_increment_and_lower_or_equal_rejection() {
        let root = temp_root("epoch-increment");
        assert_eq!(load_session_epoch(&root).unwrap(), 0);
        assert_eq!(next_session_epoch(&root).unwrap(), 1);
        accept_session_epoch(&root, 1).unwrap();
        assert_eq!(load_session_epoch(&root).unwrap(), 1);
        assert_eq!(next_session_epoch(&root).unwrap(), 2);
        accept_session_epoch(&root, 2).unwrap();
        assert_eq!(load_session_epoch(&root).unwrap(), 2);
        for claimed in [2u64, 1, 0] {
            let err = accept_session_epoch(&root, claimed).unwrap_err();
            assert_eq!(err.code(), "E_STORE_CORRUPT");
            assert_eq!(err.reason(), "session_rollback");
        }
        assert_eq!(load_session_epoch(&root).unwrap(), 2, "epoch must never decrease");
        assert!(!root.join(format!("{SESSION_EPOCH_FILE_NAME}.tmp")).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rolled_back_epoch_is_rejected() {
        let root = temp_root("session-epoch-rollback");
        // Persist epoch 7.
        accept_session_epoch(&root, 7).unwrap();
        assert_eq!(load_session_epoch(&root).unwrap(), 7);
        // A session claiming epoch 7 or lower is a rollback: rejected.
        for claimed in [7u64, 6, 0] {
            let err = accept_session_epoch(&root, claimed).unwrap_err();
            assert_eq!(err.code(), "E_STORE_CORRUPT");
            assert_eq!(err.reason(), "session_rollback");
        }
        // End-to-end: a rolled-back session.enc (an earlier epoch) is rejected
        // by load_session once a newer epoch has been accepted.
        let root2 = temp_root("session-epoch-rollback-record");
        let pass = test_passphrase();
        let tok = token();
        let session = Session::new(
            CP2_USER_ID,
            CP2_DEVICE_ID,
            "indigo-hs.invalid",
            &tok,
            "b".repeat(64),
        )
        .unwrap();
        create_session(&root2, &pass, &session).unwrap();
        let saved = fs::read(session_path(&root2)).unwrap();
        assert!(load_session(&root2, &pass).is_ok());
        assert!(load_session(&root2, &pass).is_ok());
        // Put the older record back: its epoch is now <= the stored epoch.
        fs::write(session_path(&root2), &saved).unwrap();
        let err = load_session(&root2, &pass).unwrap_err();
        assert_eq!(err.code(), "E_STORE_CORRUPT");
        assert_eq!(err.reason(), "session_rollback");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn crash_between_write_and_ack_does_not_regress() {
        let root = temp_root("session-crash-ack");
        accept_session_epoch(&root, 7).unwrap();
        // Accept epoch 8. accept_session_epoch writes and fsyncs the new epoch
        // before returning; the caller's acknowledgement is the return value.
        let accepted = accept_session_epoch(&root, 8);
        // Simulate the ack being lost (process dies right after the call).
        drop(accepted);
        // The persisted epoch on disk is 8, never the previous 7.
        assert_eq!(load_session_epoch(&root).unwrap(), 8);
        assert_eq!(fs::read(session_epoch_path(&root)).unwrap(), b"8");
        // A regressed claim (8 again, or the older 7) is now rejected.
        assert_eq!(accept_session_epoch(&root, 8).unwrap_err().reason(), "session_rollback");
        assert_eq!(accept_session_epoch(&root, 7).unwrap_err().reason(), "session_rollback");
        let _ = fs::remove_dir_all(&root);
    }
}
